# unlatch

[简体中文](README.zh-CN.md)

Lightweight Windows utility written in Rust to inspect locked files, folders, USB drives, and mounted VHD/VHDX volumes, release locks progressively, and inspect real negotiated USB link speeds.

![unlatch 7-second demo](assets/demo.gif)

## Why unlatch

| Metric | unlatch (Rust + Win32) | PowerToys File Locksmith | LockHunter / USB Safely Remove |
| --- | --- | --- | --- |
| Binary size | ~556 KB GUI / ~784 KB CLI | ~280 MB full suite | Closed source / paid |
| Idle private memory | ~2.6 MB | Suite background host | Varies |
| Telemetry & bundled ads | None | Opt-out telemetry | Closed source |
| Files, folders & whole volumes | Yes (NT handle table + RM + DLL modules) | Files & folders | Separate tools |
| Progressive 4-tier unlock | Yes (Close Window -> Release Handle -> Kill -> Reboot Delete) | Kill process only | Separate tools |
| USB real link speed & VHDX eject | Yes (flags USB 3.x on USB 2.0 ports + VHDX detach) | No | Paid tool only |

## Features

- Dual-engine lock scanner combining Windows Restart Manager, direct NT kernel handle enumeration (`NtQuerySystemInformation`), loaded DLL/EXE module inspection, and virtual disk attachment detection (`VHD`/`VHDX`/`ISO`).
- Deadlock-resistant name resolution with disk-type filtering and `CancelSynchronousIo` timeouts so wedged named pipes do not freeze scans.
- Multi-layer safety guardrails:
  - Preserves verbatim `\\?\` native paths and verifies `FILE_ID_INFO` (volume serial + file ID) before deleting; refuses ambiguous non-verbatim trailing-dot/space paths so a sibling file can never be deleted by mistake.
  - Blocks deletion of drive roots, share roots, Windows system locations, and any ancestor containing them.
  - Deletes only the link when targeting symlinks or junctions, never their targets, and clearly reports link-only removal.
  - Runs an independent, unfiltered full-target lock scan before immediate deletion even when `--pid` or a GUI selection narrows unlock actions, preventing partial folder deletion.
  - Fails closed before closing a remote handle: requires verifiable process start time (captured atomically at scan time), live non-zero kernel object address and type, and matching duplicated handle NT path; refuses whenever kernel addresses are hidden by Windows.
  - Protects critical system processes (`csrss.exe`, `lsass.exe`, etc.), checks process start times against PID reuse, canonicalizes volume-root aliases (`D:\.`, `D:\sub\..`, junctions to `D:\`) before whole-volume kill checks, and never opens PP/PPL or LSASS processes for handle duplication or VM reads.
  - Passes confirmed handle and process-instance identities from the GUI into the execution layer so rescans can only narrow (never widen) the confirmed scope.
  - Enables `SeDebugPrivilege` only inside a reference-counted RAII scope during active scans or unlocks, restoring it automatically when idle.
- Honest 4-tier progressive unlocking plus one-click **Unlock & Delete** when verifiable closable file handles are present:
  1. Tier 1: Graceful `WM_CLOSE` (skipping Explorer desktop, taskbar, and owned dialogs; waiting up to 10s so apps asking to save are not killed).
  2. Tier 2: Individual remote file handle closure via `DUPLICATE_CLOSE_SOURCE` with explicit risk acknowledgement and strict handle-level scoping.
  3. Tier 3: Process termination (guarded against critical processes, PID reuse, and accidental whole-volume kill).
  4. Tier 4: Bottom-up `Delete on Reboot` via `MoveFileExW` (`\\?\` long-path aware, symlink/junction guarded).
- USB & VHDX volume inspector showing real negotiated USB link speeds, slow-port bottleneck warnings, multi-partition/multi-slot protection (validates all sibling volumes behind the same removable PnP node before unlocking or ejecting), fail-closed scan diagnostics (never reports ready to eject when a volume scan failed), and safe PnP ejection / virtual disk detachment.
- Native HiDPI Windows 11 desktop GUI (`unlatch-gui.exe`) with automatic dark/light theme sync, drag-and-drop support, system tray quick-eject menu, and `--tray` background startup.
- Script-friendly CLI (`unlatch.exe`) with `--json` output across every subcommand.

## Honest Technical Boundaries

- Closing a remote handle inside another running process is not guaranteed lossless. Removing an open handle from a live application can destabilize or crash it. unlatch always requires explicit confirmation in the GUI or `--ack-handle-risk` in the CLI.
- User-mode APIs cannot duplicate or close handles inside Protected Process Light targets or kernel drivers, and closing a file handle cannot unload a loaded DLL or memory-mapped executable. unlatch classifies these locks honestly and guides you to close/terminate the process, detach the virtual disk, or schedule delete-on-reboot.
- Standard user mode only sees accessible current-user processes, and modern Windows builds hide kernel handle object addresses from non-elevated callers. Because unlatch refuses to close a remote handle without verifying its kernel object identity (fail-closed against handle-value reuse), Tier 2 individual handle release and Tier 4 delete-on-reboot require **Administrator** privileges. Use the **Elevate (Admin)** button or an elevated shell to inspect elevated/system locks, release individual handles safely, or schedule delete-on-reboot.
- CLI exit codes strictly reflect the requested goal: `unlock --delete` returns `0` only if the target was actually deleted; `unlock --delete-on-reboot` returns `0` only if registration succeeded; `eject --dry-run` returns non-zero whenever a volume scan failed or locks remain.
- Unsigned Windows binaries that query system handle tables and call `DuplicateHandle` may trigger heuristic SmartScreen or antivirus warnings until open-source code signing is added. All official releases are built reproducibly via GitHub Actions with published `SHA256SUMS.txt`.

## Desktop GUI & System Tray

- Double-click `unlatch-gui.exe` to open the main window, or drag a file/folder onto the window to scan immediately.
- Launch `unlatch-gui.exe --tray` to start minimized in the system tray. Right-click the tray icon to inspect and safely eject mounted USB drives or VHD/VHDX volumes.
- Closing the window or pressing `Esc` minimizes to tray; right-click the tray icon and choose **Exit unlatch** to quit completely.

## CLI Usage

```powershell
# Check current privilege level and capabilities
unlatch status

# Scan a locked file, folder, or entire drive / VHDX volume
unlatch scan "C:\path\to\locked.docx"
unlatch scan "D:\my-folder"
unlatch scan E: --json

# Tier 1: Ask locking apps to close their windows gracefully
unlatch unlock "C:\path\to\locked.docx" --close-windows

# Tier 2: Release individual file handles without killing the host process
unlatch unlock "C:\path\to\locked.docx" --close-handles --ack-handle-risk --delete

# Tier 3 or Tier 4 fallbacks
unlatch unlock "C:\path\to\locked.dll" --kill --pid 12345 --delete
unlatch unlock "C:\path\to\stubborn.bin" --delete-on-reboot

# List USB drives and mounted VHD/VHDX volumes with negotiated USB link speeds
unlatch drives
unlatch drives --all

# Check locks and safely eject a USB drive or detach a mounted VHDX volume
unlatch eject E: --dry-run
unlatch eject E: --close-windows
unlatch eject E: --close-handles --ack-handle-risk
```

## Build from Source

Requires Rust stable on `x86_64-pc-windows-msvc` and Visual Studio C++ Build Tools (with Windows 10/11 SDK `rc.exe`).

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --workspace
```

Compiled single-file binaries are written to `target\release\unlatch.exe` and `target\release\unlatch-gui.exe`.

## License

MIT. See [LICENSE-MIT](LICENSE-MIT).
