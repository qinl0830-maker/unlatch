# unlatch

[English](README.md)

基于 Rust 与原生 Win32 API 开发的轻量 Windows 桌面工具，用于一键排查被占用的文件、文件夹、U 盘和已挂载的 VHD/VHDX 虚拟磁盘，提供四级渐进解锁、真实 USB 协商速率识别与安全弹出。

![unlatch 7秒演示](assets/demo.gif)

## 核心优势

| 对比项 | unlatch（Rust + 原生 Win32） | PowerToys File Locksmith | LockHunter / USB Safely Remove |
| --- | --- | --- | --- |
| 单文件体积 | 桌面端约 516 KB / 命令行约 758 KB | 约 280 MB 全家桶 | 闭源或收费 |
| 静置私有内存 | 约 2.6 MB | 套件后台常驻 | 不等 |
| 遥测与捆绑 | 零遥测、零广告、零外部运行时 | 含遥测 | 闭源 |
| 扫描范围 | 单文件、完整目录、整盘、U 盘、VHDX、已加载 DLL | 单文件与文件夹 | 需装多款工具 |
| 解锁策略 | 四级渐进（关窗 -> 释句柄 -> 杀进程 -> 重启删）+ 一键解锁删除 | 仅强杀进程 | 需装多款工具 |
| USB 速率与安全弹出 | 支持真实协商速率与慢口警告、多分区联弹、VHDX 分离 | 不支持 | 仅收费软件 |

## 核心功能

- **多引擎占用扫描**：结合 Windows Restart Manager、直接枚举 NT 内核句柄表、已加载 DLL/EXE 模块检测与虚拟磁盘挂载检测，全面覆盖单文件、文件夹、备用数据流（ADS）、8.3 短文件名、UNC 共享路径及 VHD/VHDX/ISO。
- **防卡死机制**：通过磁盘句柄类型预过滤与 `CancelSynchronousIo` 超时中断，避免挂起的命名管道卡死扫描。
- **严格安全护栏**：
  - 禁止删除盘符根目录、系统关键目录及其任意上级目录。
  - 删除符号链接或目录联接时仅删除链接本身，绝不误删真实目标。
  - 释放远程句柄前实时三重校验进程创建时间、内核对象地址/类型与实时路径，防止句柄号复用误操作。
  - 屏蔽 `csrss.exe`、`lsass.exe` 等系统关键进程，校验进程创建时间防 PID 复用，绝不以跨进程句柄权限打开受保护进程（PP/PPL）或凭据隔离进程。
  - `SeDebugPrivilege` 仅在扫描和解锁作用域内按引用计数临时启用，结束后自动关闭。
- **四级渐进解锁与一键解锁删除**：
  1. 温和关窗：跳过资源管理器桌面与任务栏，仅关闭相关文件夹窗口并等待应用保存提示。
  2. 释放单个句柄：经用户确认风险后单独关闭文件句柄，尽量不杀宿主软件。
  3. 结束占用进程：受关键进程黑名单与整盘保护约束。
  4. 重启后删除：自底向上安全登记长路径重启删除，拒绝穿越符号链接。
- **原生 Windows 11 桌面与系统托盘**：高分屏自适应、跟随系统自动切换深浅色、支持拖放扫描、托盘右键一键安全弹出 U 盘与 VHDX 虚拟盘，传入 `--tray` 可静默驻留托盘。

## 诚实的技术边界

- 单独关闭另一个正在运行进程里的文件句柄并非绝对无损，可能导致目标软件异常或崩溃。因此软件始终要求显式确认（GUI 确认弹窗或 CLI 参数 `--ack-handle-risk`）。
- 纯用户态接口无法打开受保护进程（PPL）或内核驱动持有的锁，关闭文件句柄也无法卸载已加载的 DLL。软件会清晰标注锁类型，引导使用关窗、结束进程、分离虚拟盘或重启删除。
- 普通权限仅能查看当前用户可访问的进程。点击顶部 **Elevate (Admin)** 或使用管理员终端即可排查系统/高权限占用并登记重启删除。
- 未进行商业代码签名的系统句柄工具可能触发 SmartScreen 或杀软启发式提示。官方发布包全部通过 GitHub Actions 公开源码构建并附带 `SHA256SUMS.txt`。

## 从源码编译

需要 `x86_64-pc-windows-msvc` 稳定版 Rust 工具链与 Visual Studio C++ 生成工具（含 Windows 10/11 SDK `rc.exe`）。

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --workspace
```

编译产物位于 `target\release\unlatch.exe` 和 `target\release\unlatch-gui.exe`。

## 开源协议

MIT，详见 [LICENSE-MIT](LICENSE-MIT)。
