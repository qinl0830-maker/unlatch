use std::fs;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use unlatch_core::error::UnlatchError;
use unlatch_core::identity::{process_start_time, sensitive_process_reason};
use unlatch_core::model::LockKind;
use unlatch_core::safety::{plan_deletion, query_file_object_id};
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

    // 5. Tier 2 WITH explicit risk ack:
    //    - When kernel object addresses are visible (Administrator), closes ONLY the file handle,
    //      deletes the file, and leaves the child PowerShell process alive.
    //    - When Windows hides kernel object addresses (Standard User on Win11), fails closed:
    //      refuses handle close, skips deletion, and leaves both file and child untouched.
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

    if file_hit.kernel_object.is_some() {
        assert!(file_hit.can_attempt_handle_close);
        assert_eq!(
            report.remaining_lock_count, 0,
            "expected 0 locks after handle close"
        );
        assert!(
            report.deleted_immediately,
            "expected file deleted after handle close"
        );
        assert!(!locked_file.exists(), "locked file should no longer exist");
    } else {
        assert!(
            !file_hit.can_attempt_handle_close,
            "hidden kernel object must not be marked closable"
        );
        assert!(
            !report.deleted_immediately,
            "file must not be deleted when handle close fails closed"
        );
        assert!(
            report.remaining_lock_count >= 1,
            "lock must still remain when handle close refused"
        );
        assert!(
            locked_file.exists(),
            "locked file must stay intact when unlock refused"
        );
    }

    // Verify child process was NOT killed by Tier 2 handle closing!
    std::thread::sleep(Duration::from_millis(100));
    assert!(
        child.try_wait().unwrap().is_none(),
        "child process should still be alive after Tier 2"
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
        report.deleted_was_link,
        "junction deletion must report deleted_was_link = true"
    );
    assert_eq!(
        report.deletion_target.as_deref(),
        Some(link.to_string_lossy().as_ref()),
        "deletion_target must name the junction itself, not its target"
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

    // Missing or zero kernel object must ALWAYS refuse (even when elevated).
    let mut missing_obj = lock.clone();
    missing_obj.kernel_object = None;
    assert!(
        close_remote_handle(&missing_obj).is_err(),
        "missing kernel object must fail closed"
    );
    let mut zero_obj = lock.clone();
    zero_obj.kernel_object = Some(0);
    assert!(
        close_remote_handle(&zero_obj).is_err(),
        "zero kernel object must fail closed"
    );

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

    if lock.kernel_object.is_some() {
        close_remote_handle(&lock).expect("verified close should succeed when elevated");
        std::thread::sleep(Duration::from_millis(100));
        fs::remove_file(&file).expect("file should be deletable after the handle is closed");
        assert!(
            child.try_wait().unwrap().is_none(),
            "owner process must survive"
        );
    } else {
        let err = close_remote_handle(&lock)
            .expect_err("close must fail closed when kernel object address is hidden");
        assert!(matches!(err, UnlatchError::Blocked(_)));
        assert!(
            fs::remove_file(&file).is_err(),
            "file must stay locked after fail-closed refusal"
        );
    }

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

/// Regression test for audit Finding #1 (P0):
/// Deleting `\\?\...\example.` must remove ONLY `example.`, leaving sibling `example` intact,
/// while a non-verbatim `...\example.` path must be refused.
#[test]
fn verbatim_trailing_dot_deletes_exact_file_not_sibling() {
    let dir = unique_temp_dir("unlatch_p0_dot");
    let sibling = dir.join("example");
    fs::write(&sibling, b"sibling-must-survive").unwrap();

    let dir_verbatim = format!(r"\\?\{}", dir.to_string_lossy());
    let dotted_verbatim = format!(r"{dir_verbatim}\example.");
    fs::write(&dotted_verbatim, b"dotted-victim").unwrap();

    let sibling_id = query_file_object_id(&sibling).expect("sibling file id");
    let dotted_id =
        query_file_object_id(std::path::Path::new(&dotted_verbatim)).expect("dotted file id");
    assert_ne!(
        sibling_id, dotted_id,
        "sibling `example` and `example.` must be distinct files"
    );

    // Non-verbatim path with trailing dot is ambiguous under Win32 normalization and must refuse.
    let dotted_non_verbatim = format!(r"{}\example.", dir.to_string_lossy());
    assert!(
        plan_deletion(&dotted_non_verbatim).is_err(),
        "non-verbatim trailing dot path must be refused"
    );

    // Verbatim path must delete ONLY `example.` and leave `example` untouched.
    let report = unlock_target(
        &dotted_verbatim,
        &UnlockOptions {
            delete_after_unlock: true,
            ..Default::default()
        },
    )
    .expect("verbatim delete failed");
    assert!(
        report.deleted_immediately,
        "expected verbatim target deleted, warnings: {:?}",
        report.warnings
    );
    assert!(
        fs::symlink_metadata(&dotted_verbatim).is_err(),
        "dotted file should be removed"
    );
    assert_eq!(
        fs::read(&sibling).expect("sibling must still exist"),
        b"sibling-must-survive"
    );
    assert_eq!(
        query_file_object_id(&sibling),
        Some(sibling_id),
        "sibling file identity must be unchanged"
    );

    // Also verify trailing SPACE (`\\?\...\example `) deletes ONLY `example `, leaving `example` intact.
    let spaced_verbatim = format!(r"{dir_verbatim}\example ");
    fs::write(&spaced_verbatim, b"spaced-victim").unwrap();
    let spaced_non_verbatim = format!(r"{}\example ", dir.to_string_lossy());
    assert!(
        plan_deletion(&spaced_non_verbatim).is_err(),
        "non-verbatim trailing space path must be refused"
    );
    let spaced_report = unlock_target(
        &spaced_verbatim,
        &UnlockOptions {
            delete_after_unlock: true,
            ..Default::default()
        },
    )
    .expect("verbatim trailing-space delete failed");
    assert!(spaced_report.deleted_immediately);
    assert!(fs::symlink_metadata(&spaced_verbatim).is_err());
    assert_eq!(
        fs::read(&sibling).expect("sibling must survive trailing-space delete"),
        b"sibling-must-survive"
    );

    let _ = fs::remove_dir_all(&dir);
}

/// Regression test for audit Finding #2 (P0):
/// `--pid` filtering must never narrow the pre-delete full-lock check or cause partial deletion.
#[test]
fn pid_filter_does_not_allow_partial_folder_deletion() {
    let dir = unique_temp_dir("unlatch_p0_pid");
    let unlocked = dir.join("aaa_unlocked.txt");
    let locked_a = dir.join("mmm_locked_a.txt");
    let locked_b = dir.join("zzz_locked_b.txt");
    fs::write(&unlocked, b"keep-unlocked").unwrap();
    fs::write(&locked_a, b"keep-a").unwrap();
    fs::write(&locked_b, b"keep-b").unwrap();

    let mut child_a = spawn_exclusive_locker(&locked_a);
    let pid_a = child_a.id();
    wait_for_ready(&mut child_a);

    let mut child_b = spawn_exclusive_locker(&locked_b);
    let pid_b = child_b.id();
    wait_for_ready(&mut child_b);

    // 1. Unrelated PID filter + delete: must skip deletion and keep ALL files intact.
    let rep1 = unlock_target(
        &dir.to_string_lossy(),
        &UnlockOptions {
            delete_after_unlock: true,
            filter_pids: vec![999_999],
            ..Default::default()
        },
    )
    .expect("unlock failed");
    assert!(!rep1.deleted_immediately);
    assert!(
        rep1.remaining_lock_count >= 2,
        "must report unfiltered remaining lock count, got {}",
        rep1.remaining_lock_count
    );
    assert!(unlocked.exists() && locked_a.exists() && locked_b.exists());

    // 2. Kill only pid_a + delete while pid_b still holds locked_b:
    //    pid_a exits, yet pid_b still locks the folder -> NO file may be deleted!
    let rep2 = unlock_target(
        &dir.to_string_lossy(),
        &UnlockOptions {
            terminate_processes: true,
            delete_after_unlock: true,
            filter_pids: vec![pid_a],
            ..Default::default()
        },
    )
    .expect("unlock failed");
    assert!(!rep2.deleted_immediately);
    assert!(rep2.remaining_lock_count >= 1);
    assert!(
        unlocked.exists() && locked_a.exists() && locked_b.exists(),
        "partial folder deletion occurred while another PID still held a lock!"
    );

    // 3. Kill final locker pid_b + delete -> now all locks clear and whole folder deletes cleanly.
    let rep3 = unlock_target(
        &dir.to_string_lossy(),
        &UnlockOptions {
            terminate_processes: true,
            delete_after_unlock: true,
            filter_pids: vec![pid_b],
            ..Default::default()
        },
    )
    .expect("unlock failed");
    assert!(
        rep3.deleted_immediately,
        "expected folder deleted once all locks cleared, warnings: {:?}",
        rep3.warnings
    );
    assert!(!dir.exists());

    let _ = child_a.kill();
    let _ = child_a.wait();
    let _ = child_b.kill();
    let _ = child_b.wait();
    let _ = fs::remove_dir_all(&dir);
}

/// Regression test for audit Finding #3 (P1):
/// Volume root aliases (`C:\.`, `C:\Windows\..`, `\\?\C:\`, and junctions to `C:\`) must all
/// trigger whole-volume kill protection unless `--force-volume-kill` or `--pid` is specified.
#[test]
fn volume_root_aliases_refuse_whole_volume_kill() {
    let base = unique_temp_dir("unlatch_p1_vol");
    let link = base.join("to_c_root");
    let status = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&link)
        .arg(r"C:\")
        .stdout(Stdio::null())
        .status()
        .expect("mklink");
    assert!(status.success(), "mklink /J failed");

    let aliases = [
        r"C:\.".to_string(),
        r"C:\Windows\..".to_string(),
        r"\\?\C:\".to_string(),
        link.to_string_lossy().into_owned(),
    ];
    for alias in &aliases {
        let err = unlock_target(
            alias,
            &UnlockOptions {
                terminate_processes: true,
                ..Default::default()
            },
        )
        .expect_err(&format!("{alias} must refuse whole-volume kill"));
        assert!(
            matches!(err, UnlatchError::Blocked(_)),
            "expected Blocked for {alias}, got {err:?}"
        );
    }

    let _ = fs::remove_dir(&link);
    let _ = fs::remove_dir_all(&base);
}
