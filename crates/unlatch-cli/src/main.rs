use std::process::ExitCode;

use clap::{Parser, Subcommand};
use unlatch_core::eject::{EjectOptions, safe_eject_volume};
use unlatch_core::model::{EjectReport, LockKind, ScanReport, UnlockReport, VolumeInfo};
use unlatch_core::runtime_status;
use unlatch_core::scanner::{ScanOptions, scan_target};
use unlatch_core::unlock::{UnlockOptions, unlock_target};
use unlatch_core::volumes::list_volumes;

#[derive(Parser)]
#[command(
    name = "unlatch",
    version,
    about = "Lightweight Windows utility in Rust to inspect locked files, folders, USB drives, and VHDX volumes, release locks progressively, and inspect real USB link speeds."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan a file, folder, or drive (e.g. C:\path or E:) for processes holding locks.
    Scan {
        /// File path, directory path, or drive letter (e.g. E: or E:\).
        target: String,
        /// For single files, skip NT handle enumeration and use Restart Manager only.
        #[arg(long)]
        fast: bool,
        /// Skip scanning loaded DLL and executable modules.
        #[arg(long)]
        no_modules: bool,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },

    /// Progressively unlock a file or folder (Tier 1 close windows -> Tier 2 close handles -> Tier 3 kill -> Tier 4 delete on reboot).
    Unlock {
        /// File or directory path to unlock.
        target: String,
        /// Tier 1: Send WM_CLOSE to visible windows of locking processes.
        #[arg(long)]
        close_windows: bool,
        /// Tier 2: Attempt individual remote handle closure via DUPLICATE_CLOSE_SOURCE (requires --ack-handle-risk).
        #[arg(long)]
        close_handles: bool,
        /// Explicitly acknowledge that closing remote handles can destabilize or crash target apps.
        #[arg(long)]
        ack_handle_risk: bool,
        /// Tier 3: Terminate remaining locking processes.
        #[arg(long)]
        kill: bool,
        /// Allow --kill on a whole drive without --pid (terminates every locking process).
        #[arg(long)]
        force_volume_kill: bool,
        /// Restrict unlock actions to one or more specific PIDs.
        #[arg(long = "pid")]
        pids: Vec<u32>,
        /// Delete the target file or folder immediately after locks clear.
        #[arg(long)]
        delete: bool,
        /// Tier 4: Schedule target deletion on next Windows reboot (requires Administrator).
        #[arg(long)]
        delete_on_reboot: bool,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },

    /// List USB drives and mounted VHD/VHDX virtual disks with negotiated USB link speeds.
    Drives {
        /// Include internal fixed disks, CD-ROMs, and network drives.
        #[arg(long)]
        all: bool,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },

    /// Check volume locks and safely eject a USB drive or dismount a mounted VHD/VHDX volume.
    Eject {
        /// Drive letter such as E or E:.
        drive: String,
        /// Tier 1: Send WM_CLOSE to locking apps before ejecting.
        #[arg(long)]
        close_windows: bool,
        /// Tier 2: Close individual open handles on the volume (requires --ack-handle-risk).
        #[arg(long)]
        close_handles: bool,
        /// Explicitly acknowledge remote handle-closing risk.
        #[arg(long)]
        ack_handle_risk: bool,
        /// Tier 3: Terminate remaining locking processes before ejecting (requires --force-volume-kill).
        #[arg(long)]
        kill: bool,
        /// Acknowledge that --kill terminates every process holding files on the drive.
        #[arg(long)]
        force_volume_kill: bool,
        /// Inspect volume locks without actually ejecting or dismounting.
        #[arg(long)]
        dry_run: bool,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },

    /// Show current privilege level and runtime capabilities.
    Status {
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(1)
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode, Box<dyn std::error::Error>> {
    match cli.command {
        Commands::Scan {
            target,
            fast,
            no_modules,
            json,
        } => {
            let report = scan_target(
                &target,
                ScanOptions {
                    deep: !fast,
                    include_loaded_modules: !no_modules,
                },
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_scan_report(&report);
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Unlock {
            target,
            close_windows,
            close_handles,
            ack_handle_risk,
            kill,
            force_volume_kill,
            pids,
            delete,
            delete_on_reboot,
            json,
        } => {
            if !close_windows && !close_handles && !kill && !delete && !delete_on_reboot {
                eprintln!(
                    "No unlock action selected. Specify at least one of --close-windows, --close-handles --ack-handle-risk, --kill, --delete, or --delete-on-reboot."
                );
                return Ok(ExitCode::from(2));
            }
            let opts = UnlockOptions {
                close_windows,
                close_handles,
                ack_handle_risk,
                terminate_processes: kill,
                allow_volume_kill: force_volume_kill,
                delete_after_unlock: delete,
                delete_on_reboot,
                filter_pids: pids,
                confirmed_locks: None,
            };
            let report = unlock_target(&target, &opts)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_unlock_report(&report);
            }
            Ok(unlock_exit_code(&opts, &report))
        }

        Commands::Drives { all, json } => {
            let drives = list_volumes(all);
            if json {
                println!("{}", serde_json::to_string_pretty(&drives)?);
            } else {
                print_drives(&drives, all);
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Eject {
            drive,
            close_windows,
            close_handles,
            ack_handle_risk,
            kill,
            force_volume_kill,
            dry_run,
            json,
        } => {
            let report = safe_eject_volume(
                &drive,
                &EjectOptions {
                    close_windows,
                    close_handles,
                    ack_handle_risk,
                    terminate_processes: kill,
                    force_volume_kill,
                    dry_run,
                },
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_eject_report(&report);
            }
            Ok(eject_exit_code(&report))
        }

        Commands::Status { json } => {
            let st = runtime_status();
            if json {
                println!("{}", serde_json::to_string_pretty(&st)?);
            } else {
                println!("unlatch v{} ({})", st.version, st.os_arch);
                println!("  Elevated (Admin)  : {}", st.is_elevated);
                println!("  SeDebugPrivilege  : {}", st.debug_privilege_enabled);
                println!("  Capabilities      : {}", st.capabilities_note);
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn print_scan_report(r: &ScanReport) {
    println!("Target : {} [{:?}]", r.normalized_dos_path, r.target_kind);
    if let Some(nt) = &r.normalized_nt_path {
        println!("NT Path: {nt}");
    }
    println!(
        "Scan   : {} lock(s) found in {} ms (elevated={}, inspected_handles={}, denied_procs={})",
        r.locks.len(),
        r.diagnostics.elapsed_ms,
        r.diagnostics.is_elevated,
        r.diagnostics.nt_handles_inspected,
        r.diagnostics.processes_access_denied
    );

    if r.locks.is_empty() {
        println!("\nNo accessible locks detected.");
    } else {
        println!();
        for lock in &r.locks {
            let kind = match lock.lock_kind {
                LockKind::FileHandle => "HANDLE",
                LockKind::RestartManagerProcess => "RM_PROC",
                LockKind::LoadedModule => "MODULE",
                LockKind::KernelOrSystem => "KERNEL",
            };
            let handle_str = lock
                .handle_value
                .map(|h| format!("0x{h:x}"))
                .unwrap_or_else(|| "-".into());
            println!(
                "  [{kind:<7}] PID {:<6} {:<24} handle={:<8} path={}",
                lock.pid, lock.process_name, handle_str, lock.locked_path
            );
            if let Some(exe) = &lock.exe_path {
                println!("            exe: {exe}");
            }
            if !lock.window_titles.is_empty() {
                println!("            win: {}", lock.window_titles.join(" | "));
            }
            if let Some(note) = &lock.note {
                println!("            note: {note}");
            }
        }
    }

    if !r.diagnostics.warnings.is_empty() {
        println!("\nWarnings:");
        for w in &r.diagnostics.warnings {
            println!("  - {w}");
        }
    }
}

fn print_unlock_report(r: &UnlockReport) {
    println!("Target          : {}", r.target);
    println!(
        "Locks           : {} initial -> {} remaining",
        r.initial_lock_count, r.remaining_lock_count
    );
    if let Some(path) = &r.deletion_target {
        println!("Delete path     : {path}");
        if r.deleted_was_link {
            println!("Delete kind     : link only (target untouched)");
        }
    }
    println!("Deleted now     : {}", r.deleted_immediately);
    println!("Delete on reboot: {}", r.scheduled_delete_on_reboot);
    if r.scan_incomplete {
        println!("Scan status     : INCOMPLETE (NT handle scan failed)");
    }

    if !r.actions.is_empty() {
        println!("\nActions:");
        for a in &r.actions {
            let tag = if a.succeeded { "OK  " } else { "FAIL" };
            let who = match (a.pid, &a.process_name) {
                (Some(pid), Some(name)) => format!("PID {pid} ({name}) "),
                (Some(pid), None) => format!("PID {pid} "),
                _ => String::new(),
            };
            println!("  [{tag}] {:?} {}{}", a.tier, who, a.detail);
        }
    }

    if !r.warnings.is_empty() {
        println!("\nWarnings:");
        for w in &r.warnings {
            println!("  - {w}");
        }
    }
}

fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.1} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn print_drives(drives: &[VolumeInfo], show_all: bool) {
    if drives.is_empty() {
        if show_all {
            println!("No mounted volumes found.");
        } else {
            println!(
                "No USB drives or mounted VHD/VHDX virtual disks detected. Use --all to show internal drives."
            );
        }
        return;
    }

    for v in drives {
        let label = v.label.as_deref().unwrap_or("<no label>");
        let fs = v.filesystem.as_deref().unwrap_or("?");
        let size = match (v.total_bytes, v.free_bytes) {
            (Some(t), Some(f)) => format!("{} total, {} free", format_bytes(t), format_bytes(f)),
            _ => "size unavailable".into(),
        };
        println!(
            "{}  {:16}  [{:?} | {} | {}]  {}",
            v.drive_letter, label, v.drive_kind, v.bus_type, fs, size
        );
        if let Some(nt) = &v.nt_device_path {
            println!("    NT Device : {nt}");
        }
        if v.vendor.is_some() || v.product.is_some() {
            println!(
                "    Hardware  : {} {}",
                v.vendor.as_deref().unwrap_or(""),
                v.product.as_deref().unwrap_or("")
            );
        }
        if let Some(usb) = &v.usb_speed {
            let warn = if usb.bottlenecked_on_slow_port {
                " [SLOW PORT WARNING]"
            } else {
                ""
            };
            println!("    USB Link  : {}{}", usb.negotiated_label, warn);
            if usb.bottlenecked_on_slow_port {
                println!("    Note      : {}", usb.detail);
            }
        }
    }
}

fn unlock_exit_code(opts: &UnlockOptions, report: &UnlockReport) -> ExitCode {
    let goal_met = match (opts.delete_after_unlock, opts.delete_on_reboot) {
        (true, true) => report.deleted_immediately || report.scheduled_delete_on_reboot,
        (true, false) => report.deleted_immediately,
        (false, true) => report.scheduled_delete_on_reboot,
        (false, false) => !report.scan_incomplete && report.remaining_lock_count == 0,
    };
    if goal_met {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(3)
    }
}

fn eject_exit_code(report: &EjectReport) -> ExitCode {
    if report.scan_incomplete {
        return ExitCode::from(4);
    }
    if report.ejected || (report.dry_run && report.remaining_locks.is_empty()) {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(4)
    }
}

fn print_eject_report(r: &EjectReport) {
    println!("Drive    : {} [{:?}]", r.drive, r.drive_kind);
    if r.affected_volumes.len() > 1 {
        println!("Affected : {}", r.affected_volumes.join(", "));
    }
    let result_label = if r.ejected {
        "EJECTED"
    } else if r.scan_incomplete {
        "UNCERTAIN (SCAN FAILED)"
    } else {
        "NOT EJECTED"
    };
    println!("Result   : {result_label} (dry_run={})", r.dry_run);
    println!("Message  : {}", r.message);

    if let Some(vt) = &r.veto_type {
        println!(
            "PnP Veto : {} ({})",
            vt,
            r.veto_name.as_deref().unwrap_or("unknown")
        );
    }

    if !r.remaining_locks.is_empty() {
        println!("\nBlocking locks ({}):", r.remaining_locks.len());
        for lock in &r.remaining_locks {
            println!(
                "  PID {:<6} {:<24} path={}",
                lock.pid, lock.process_name, lock.locked_path
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use unlatch_core::model::DriveKind;

    fn sample_unlock_report(remaining: usize, deleted: bool, reboot: bool) -> UnlockReport {
        UnlockReport {
            target: r"C:\Temp\demo.txt".into(),
            deletion_target: Some(r"C:\Temp\demo.txt".into()),
            deleted_was_link: false,
            initial_lock_count: 1,
            remaining_lock_count: remaining,
            actions: Vec::new(),
            deleted_immediately: deleted,
            scheduled_delete_on_reboot: reboot,
            scan_incomplete: false,
            warnings: Vec::new(),
        }
    }

    fn sample_eject_report(ejected: bool, dry_run: bool, scan_incomplete: bool) -> EjectReport {
        EjectReport {
            drive: "E:".into(),
            affected_volumes: vec!["E:".into()],
            drive_kind: DriveKind::UsbRemovable,
            initial_locks: Vec::new(),
            unlock_actions: Vec::new(),
            dry_run,
            ejected,
            scan_incomplete,
            remaining_locks: Vec::new(),
            veto_type: None,
            veto_name: None,
            message: String::new(),
        }
    }

    #[test]
    fn unlock_delete_requires_deleted_immediately_even_with_zero_locks() {
        let opts = UnlockOptions {
            delete_after_unlock: true,
            ..Default::default()
        };
        assert_eq!(
            unlock_exit_code(&opts, &sample_unlock_report(0, false, false)),
            ExitCode::from(3)
        );
        assert_eq!(
            unlock_exit_code(&opts, &sample_unlock_report(0, true, false)),
            ExitCode::SUCCESS
        );
    }

    #[test]
    fn unlock_delete_on_reboot_requires_scheduled_even_with_zero_locks() {
        let opts = UnlockOptions {
            delete_on_reboot: true,
            ..Default::default()
        };
        assert_eq!(
            unlock_exit_code(&opts, &sample_unlock_report(0, false, false)),
            ExitCode::from(3)
        );
        assert_eq!(
            unlock_exit_code(&opts, &sample_unlock_report(1, false, true)),
            ExitCode::SUCCESS
        );
    }

    #[test]
    fn unlock_both_delete_flags_succeeds_if_either_succeeded() {
        let opts = UnlockOptions {
            delete_after_unlock: true,
            delete_on_reboot: true,
            ..Default::default()
        };
        assert_eq!(
            unlock_exit_code(&opts, &sample_unlock_report(0, false, false)),
            ExitCode::from(3)
        );
        assert_eq!(
            unlock_exit_code(&opts, &sample_unlock_report(0, true, false)),
            ExitCode::SUCCESS
        );
        assert_eq!(
            unlock_exit_code(&opts, &sample_unlock_report(1, false, true)),
            ExitCode::SUCCESS
        );
    }

    #[test]
    fn unlock_without_delete_flags_checks_remaining_locks() {
        let opts = UnlockOptions {
            close_windows: true,
            ..Default::default()
        };
        assert_eq!(
            unlock_exit_code(&opts, &sample_unlock_report(0, false, false)),
            ExitCode::SUCCESS
        );
        assert_eq!(
            unlock_exit_code(&opts, &sample_unlock_report(1, false, false)),
            ExitCode::from(3)
        );
        let mut incomplete = sample_unlock_report(0, false, false);
        incomplete.scan_incomplete = true;
        assert_eq!(unlock_exit_code(&opts, &incomplete), ExitCode::from(3));
    }

    #[test]
    fn eject_incomplete_scan_returns_nonzero_even_on_dry_run_with_empty_locks() {
        assert_eq!(
            eject_exit_code(&sample_eject_report(false, true, true)),
            ExitCode::from(4)
        );
        assert_eq!(
            eject_exit_code(&sample_eject_report(false, true, false)),
            ExitCode::SUCCESS
        );
        assert_eq!(
            eject_exit_code(&sample_eject_report(true, false, false)),
            ExitCode::SUCCESS
        );
    }
}
