use std::fs;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use unlatch_core::identity::{process_start_time, sensitive_process_reason};
use unlatch_core::model::LockKind;
use unlatch_core::safety::plan_deletion;
use unlatch_core::scanner::{ScanOptions, scan_target};
use unlatch_core::unlock::{UnlockOptions, unlock_target};
use unlatch_core::unlock::{close_remote_handle, terminate_pid};
use unlatch_core::volumes::list_volumes;

fn unique_temp_dir(prefix: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("{prefix}_{}_{}", std::process::id(), nanos));
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Spawns a PowerShell child holding an exclusive FileShare::None handle on `file_path`
/// and prints `READY` once the lock is held.
fn spawn_exclusive_locker(file_path: &std::path::Path) -> Child {
    let escaped = file_path.to_string_lossy().replace('\'', "''");
    let script = format!(
        "$fs = [System.IO.File]::Open('{escaped}', [System.IO.FileMode]::OpenOrCreate, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None); Write-Output 'READY'; [Console]::Out.Flush(); Start-Sleep -Seconds 30; $fs.Close()"
    );
    Command::new("powershell.exe")
        .args(["-NoProfile", "-Command", &script])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("failed to spawn powershell locker")
}

fn wait_for_ready(child: &mut Child) {
    use std::io::{BufRead, BufReader};
    let stdout = child.stdout.take().expect("stdout piped");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).expect("failed reading READY");
    assert!(
        line.contains("READY"),
        "expected READY from locker child, got: {line:?}"
    );
}

#[test]
fn scans_file_and_parent_dir_and_releases_handle_without_killing_process() {
    let dir = unique_temp_dir("unlatch_test");
    let locked_file = dir.join("locked_sample.txt");
    fs::write(&locked_file, b"hello unlatch").unwrap();

    let mut child = spawn_exclusive_locker(&locked_file);
    let child_pid = child.id();
    wait_for_ready(&mut child);

    // 1. Confirm Windows currently rejects deleting the exclusively locked file.
    assert!(
        fs::remove_file(&locked_file).is_err(),
        "expected locked file deletion to fail before unlock"
    );

    // 2. Scan the file directly: must locate child_pid with a raw FileHandle.
    let file_scan = scan_target(&locked_file.to_string_lossy(), ScanOptions::default())
        .expect("file scan failed");
    let file_hit = file_scan
        .locks
        .iter()
        .find(|l| l.pid == child_pid && l.lock_kind == LockKind::FileHandle)
        .expect("expected NT handle scanner to detect locked file in child process");
    assert!(file_hit.handle_value.is_some());

    // 3. Scan the parent DIRECTORY: Restart Manager alone misses directory locks,
    //    but our NT handle engine must detect the child file lock inside the folder!
    let dir_scan =
        scan_target(&dir.to_string_lossy(), ScanOptions::default()).expect("directory scan failed");
    assert!(
        dir_scan.locks.iter().any(|l| l.pid == child_pid),
        "expected directory scan to find lock held inside folder"
    );

    // 4. Tier 2 must refuse without explicit --ack-handle-risk.
    let refused = unlock_target(
        &locked_file.to_string_lossy(),
        &UnlockOptions {
            close_handles: true,
            ack_handle_risk: false,
            ..Default::default()
        },
    );
    assert!(refused.is_err(), "expected Tier 2 without risk ack to fail");

    // 5. Tier 2 WITH explicit risk ack: close ONLY the file handle, delete the file,
    //    and verify the child PowerShell process is STILL ALIVE!
    let report = unlock_target(
        &locked_file.to_string_lossy(),
        &UnlockOptions {
            close_handles: true,
            ack_handle_risk: true,
            delete_after_unlock: true,
            filter_pids: vec![child_pid],
            ..Default::default()
        },
    )
    .expect("unlock failed");

    assert_eq!(
        report.remaining_lock_count, 0,
        "expected 0 locks after handle close"
    );
    assert!(
        report.deleted_immediately,
        "expected file deleted after handle close"
    );
    assert!(!locked_file.exists(), "locked file should no longer exist");

    // Verify child process was NOT killed by Tier 2 handle closing!
    std::thread::sleep(Duration::from_millis(100));
    assert!(
        child.try_wait().unwrap().is_none(),
        "child process should still be alive after individual handle release"
    );

    // Clean up child and temp dir.
    let _ = child.kill();
    let _ = child.wait();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn enumerates_system_volumes_with_nt_paths() {
    let vols = list_volumes(true);
    let c_drive = vols
        .iter()
        .find(|v| v.drive_letter == "C:")
        .expect("expected C: drive in volume list");
    assert!(
        c_drive
            .nt_device_path
            .as_deref()
            .is_some_and(|p| p.starts_with(r"\Device\")),
        "expected NT kernel device path for C:"
    );
}

#[test]
fn deleting_a_junction_removes_only_the_link() {
    let base = unique_temp_dir("unlatch_junction");
    let real = base.join("real");
    fs::create_dir_all(&real).unwrap();
    fs::write(real.join("keep.txt"), b"keep").unwrap();
    let link = base.join("link");
    let status = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&link)
        .arg(&real)
        .stdout(Stdio::null())
        .status()
        .expect("failed to run mklink");
    assert!(status.success(), "mklink /J failed");

    let plan = plan_deletion(&link.to_string_lossy()).expect("plan failed");
    assert!(
        plan.is_link && plan.is_dir,
        "expected junction plan, got {plan:?}"
    );

    let report = unlock_target(
        &link.to_string_lossy(),
        &UnlockOptions {
            delete_after_unlock: true,
            ..Default::default()
        },
    )
    .expect("unlock failed");
    assert!(
        report.deleted_immediately,
        "warnings: {:?}",
        report.warnings
    );
    assert!(
        fs::symlink_metadata(&link).is_err(),
        "junction should be gone"
    );
    assert!(
        real.join("keep.txt").exists(),
        "junction target must be untouched"
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn folder_delete_is_skipped_while_a_lock_remains() {
    let dir = unique_temp_dir("unlatch_skip");
    let held = dir.join("held.txt");
    let other = dir.join("other.txt");
    fs::write(&held, b"held").unwrap();
    fs::write(&other, b"other").unwrap();

    let mut child = spawn_exclusive_locker(&held);
    wait_for_ready(&mut child);

    let report = unlock_target(
        &dir.to_string_lossy(),
        &UnlockOptions {
            delete_after_unlock: true,
            ..Default::default()
        },
    )
    .expect("unlock failed");

    assert!(!report.deleted_immediately);
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.starts_with("Skipped immediate deletion")),
        "warnings: {:?}",
        report.warnings
    );
    assert!(
        held.exists() && other.exists(),
        "no file may be deleted while locked"
    );

    let _ = child.kill();
    let _ = child.wait();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn terminate_requires_matching_process_identity() {
    let mut child = Command::new("powershell.exe")
        .args(["-NoProfile", "-Command", "Start-Sleep -Seconds 30"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("failed to spawn child");
    let pid = child.id();
    std::thread::sleep(Duration::from_millis(300));

    assert!(
        terminate_pid(pid, None).is_err(),
        "unknown identity must be refused"
    );
    assert!(
        terminate_pid(pid, Some(1)).is_err(),
        "mismatched start time must be refused"
    );
    assert!(
        child.try_wait().unwrap().is_none(),
        "child must survive refused kills"
    );

    let start = process_start_time(pid).expect("start time");
    terminate_pid(pid, Some(start)).expect("matching identity should terminate");
    std::thread::sleep(Duration::from_millis(200));
    assert!(
        child.try_wait().unwrap().is_some(),
        "child should have exited"
    );
}

#[test]
fn handle_close_refuses_when_identity_does_not_match() {
    let dir = unique_temp_dir("unlatch_c3");
    let file = dir.join("held.txt");
    fs::write(&file, b"x").unwrap();
    let mut child = spawn_exclusive_locker(&file);
    let pid = child.id();
    wait_for_ready(&mut child);

    let report = scan_target(&file.to_string_lossy(), ScanOptions::default()).unwrap();
    let lock = report
        .locks
        .iter()
        .find(|l| l.pid == pid && l.lock_kind == LockKind::FileHandle)
        .expect("file handle not found")
        .clone();

    let mut wrong_name = lock.clone();
    wrong_name.nt_path = Some(r"\Device\HarddiskVolume999\not\the\file.txt".into());
    assert!(
        close_remote_handle(&wrong_name).is_err(),
        "name mismatch must refuse"
    );

    let mut wrong_process = lock.clone();
    wrong_process.process_start_time = Some(1);
    assert!(
        close_remote_handle(&wrong_process).is_err(),
        "PID reuse must refuse"
    );

    let mut wrong_type = lock.clone();
    wrong_type.object_type_index = lock.object_type_index.map(|t| t.wrapping_add(1));
    if wrong_type.object_type_index.is_some() {
        assert!(
            close_remote_handle(&wrong_type).is_err(),
            "type mismatch must refuse"
        );
    }

    if let Some(obj) = lock.kernel_object {
        let mut wrong_object = lock.clone();
        wrong_object.kernel_object = Some(obj ^ 0x10);
        assert!(
            close_remote_handle(&wrong_object).is_err(),
            "object reuse must refuse"
        );
    }

    let mut wrong_slot = lock.clone();
    wrong_slot.handle_value = lock.handle_value.map(|h| h + 0x4000_0000);
    assert!(
        close_remote_handle(&wrong_slot).is_err(),
        "missing handle must refuse"
    );

    assert!(
        fs::remove_file(&file).is_err(),
        "refused closes must leave the lock intact"
    );

    close_remote_handle(&lock).expect("verified close should succeed");
    std::thread::sleep(Duration::from_millis(100));
    fs::remove_file(&file).expect("file should be deletable after the handle is closed");
    assert!(
        child.try_wait().unwrap().is_none(),
        "owner process must survive"
    );

    let _ = child.kill();
    let _ = child.wait();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn protected_and_credential_processes_are_never_inspected() {
    // An ordinary child process may be inspected.
    let mut child = Command::new("powershell.exe")
        .args(["-NoProfile", "-Command", "Start-Sleep -Seconds 10"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("failed to spawn child");
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(sensitive_process_reason(child.id()), None);
    let _ = child.kill();
    let _ = child.wait();

    // The System process is protected; csrss/lsass are PPL or unqueryable: all are skipped.
    assert!(sensitive_process_reason(4).is_some());
    let lsass = Command::new("tasklist")
        .args(["/FI", "IMAGENAME eq lsass.exe", "/FO", "CSV", "/NH"])
        .output()
        .expect("tasklist failed");
    let text = String::from_utf8_lossy(&lsass.stdout);
    if let Some(pid) = text
        .split(',')
        .nth(1)
        .and_then(|f| f.trim_matches('"').parse::<u32>().ok())
    {
        assert!(
            sensitive_process_reason(pid).is_some(),
            "lsass must be skipped"
        );
    }
}

/// Holds an exclusive handle on an alternate data stream (`file:stream`) via CreateFileW;
/// .NET Framework's File.Open rejects ':' in paths.
fn spawn_stream_locker(stream_path: &std::path::Path) -> Child {
    let escaped = stream_path.to_string_lossy().replace('\'', "''");
    let script = format!(
        "$sig = '[DllImport(\"kernel32.dll\", CharSet = CharSet.Unicode)] public static extern IntPtr CreateFileW(string n, uint a, uint s, IntPtr p, uint c, uint f, IntPtr t);'; \
         $k = Add-Type -MemberDefinition $sig -Name K -Namespace W -PassThru; \
         $h = $k::CreateFileW('{escaped}', [uint32]'0xC0000000', 0, [IntPtr]::Zero, 4, 0, [IntPtr]::Zero); \
         if ($h -eq [IntPtr]-1) {{ Write-Output 'FAILED' }} else {{ Write-Output 'READY' }}; [Console]::Out.Flush(); Start-Sleep -Seconds 30"
    );
    Command::new("powershell.exe")
        .args(["-NoProfile", "-Command", &script])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("failed to spawn powershell stream locker")
}

#[test]
fn finds_a_lock_held_on_an_alternate_data_stream() {
    let dir = unique_temp_dir("unlatch_ads");
    let file = dir.join("download.txt");
    fs::write(&file, b"main stream").unwrap();
    let stream = dir.join("download.txt:Zone.Identifier");

    let mut child = spawn_stream_locker(&stream);
    let pid = child.id();
    wait_for_ready(&mut child);

    let report = scan_target(&file.to_string_lossy(), ScanOptions::default()).unwrap();
    let hit = report
        .locks
        .iter()
        .find(|l| l.pid == pid && l.lock_kind == LockKind::FileHandle)
        .unwrap_or_else(|| panic!("stream handle not reported: {:?}", report.locks));
    assert!(
        hit.locked_path.ends_with(":Zone.Identifier"),
        "reported path should name the stream: {}",
        hit.locked_path
    );

    let _ = child.kill();
    let _ = child.wait();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scan_records_process_start_time() {
    let dir = unique_temp_dir("unlatch_start");
    let file = dir.join("held.txt");
    fs::write(&file, b"x").unwrap();
    let mut child = spawn_exclusive_locker(&file);
    let pid = child.id();
    wait_for_ready(&mut child);

    let report = scan_target(&file.to_string_lossy(), ScanOptions::default()).unwrap();
    let hit = report
        .locks
        .iter()
        .find(|l| l.pid == pid)
        .expect("lock not found");
    assert_eq!(hit.process_start_time, process_start_time(pid));
    assert!(hit.process_start_time.is_some());

    let _ = child.kill();
    let _ = child.wait();
    let _ = fs::remove_dir_all(&dir);
}
