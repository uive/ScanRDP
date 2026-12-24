## ScanRDP 0.2.0 - Windows 单文件版

本 Release 对应分支 `scanrdp/0.2.0`。

### 新增

- **远程发送 Ctrl + Alt + Del**：新增独立的安全序列服务，在被控端以服务身份发送 Ctrl + Alt + Del，支持在登录界面弹出「任务管理器 / 锁定 / 注销」安全界面；「发送快捷键」子菜单新增「Ctrl + Alt + Del」项。
- **主界面服务管理**：主界面底部状态栏新增「增强服务」条目，可一键安装 / 卸载该服务并查看安装状态，安装与卸载在后台进行，完成后才会提示结果。

### 已知限制

- **Windows Server 2019 上 Ctrl + Alt + Del 不生效**。已在 Windows 10 22H2 实测可用。Server 2019 在满足全部前置条件（`SoftwareSASGeneration` 为 1 与 3、UAC 开启、发送进程以 SYSTEM 身份运行于控制台会话）后仍不弹出安全界面，判断为系统侧限制。

### 下载

- `ScanRDP-0.2.0.exe`：Windows x64 单文件便携版。

请仅用于授权设备管理。
