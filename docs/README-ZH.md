<p align="center">
  <img src="../res/logo-header.svg" alt="ScanRDP" width="420"><br>
  <strong>面向局域网直连 IP 的远程桌面工具。</strong>
</p>

<p align="center">
  <a href="#功能">功能</a> •
  <a href="#快速开始">快速开始</a> •
  <a href="#安全模型">安全模型</a> •
  <a href="#单文件版与安装版">单文件版与安装版</a> •
  <a href="#从源码构建">构建</a> •
  <a href="#项目结构">结构</a><br>
  [English](../README.md) | [中文]
</p>

> [!IMPORTANT]
> ScanRDP 仅用于授权范围内的设备管理与维护。未经授权访问、控制他人设备或侵犯隐私的行为不在支持范围内。

## ScanRDP 是什么？

ScanRDP 是 RustDesk 的 Windows 优先分支，当前版本为 **0.1.0**。它保留了成熟的 Rust 远程桌面内核和 Flutter 界面，但把默认首页替换成更小的直连 IP 工作流：

- 显示本机 IPv4 地址，物理网卡优先；
- 直接输入 IPv4 地址连接对端，无需 ID、注册服务器或中继；
- 通过短指纹核对对端身份；
- 管理已信任主控端和最近连接；
- 自动检测并修复直连所需的防火墙规则；
- 可打包为单文件 `ScanRDP-<版本>.exe`。

仓库中仍保留上游的 ID / 注册 / 中继代码，但 ScanRDP 自定义首页才是当前分支的默认桌面体验。本文描述的是本分支已实现的功能，而不是上游 RustDesk 的通用说明。

## 功能

### 直连 IP

- **固定端口：** 监听 TCP **929**，端口不在界面显示，0.1.0 中不可配置。
- **纯 IPv4 目标：** 在 **连接到** 输入框填写被控端地址并点击 **连接**；最近连接条目可直接点击。
- **接入开关：** **允许接入** 控制是否启动直连监听。
- **托盘行为：** 点击窗口关闭按钮会隐藏到系统托盘，只有在托盘菜单中退出才结束进程。

### 本机地址识别

**本机地址** 显示可用 IPv4，自动跳过回环、未指定地址和 APIPA（`169.254.*.*`）。Windows 上地址枚举使用 `GetAdaptersAddresses`，不再调用 `default_net` 的网关 `SendARP` 探测，避免不可达网关导致界面卡顿数秒。

网卡不会隐藏，只会排序：

1. 以太网和 802.11 类型优先；
2. 名称或描述含 Hyper-V、VMware、VirtualBox、WSL、Docker、VPN、TAP/TUN、网桥等虚拟标识的网卡靠后；
3. 其余按 Intel、Realtek、Qualcomm、MediaTek、Ethernet、WLAN、Wi-Fi、有线 / 无线等厂商或介质关键词识别。

无法识别的网卡排在物理网卡之后，但仍会列出，因为它们在某些网络里是有效路由。

### 对端身份与信任

- 每个直连对端在会话前会发送带签名的身份消息。
- 首次连接时固定对端公钥（**TOFU**，首次使用即信任），并以短指纹显示在圆角框中。
- 同一 IP 的指纹发生变化时连接会被拒绝，需要撤销旧信任后重新接受新身份。
- **已信任的主控端** 显示本机接受过的控制端。每行第一行为 `IP + 指纹`，第二行是对端自报 ID；可逐条撤销信任。
- **最近的连接** 最多保留 10 条，包含方向和记录到的对端指纹。`未记录指纹` 表示对端尚未发送身份信息，不代表连接失败。

### 允许网段与防火墙

允许网段和操作系统防火墙是两层独立策略：

| 层 | 作用 | 状态 |
| --- | --- | --- |
| Windows 防火墙规则 `ScanRDP-Direct-IP` | 放通入站 **TCP 929**，来源 **Any** | 仅在缺失或未确认时创建 / 修复 |
| 程序内 `whitelist` 选项 | 判断哪些来源 IP 可以建立会话 | 默认 `0.0.0.0/0`；支持逗号分隔 IPv4 / CIDR；界面可编辑 |

修改 **允许网段** 只写入程序内选项，不会改写防火墙规则。防火墙规则故意保持 `Any / TCP 929`，因为真正的访问控制由 `Connection::check_whitelist()` 在拿到 socket 地址后执行。

直连监听首次成功启动，或从未确认过规则时，ScanRDP 会检查规则。缺失时通过提权的 PowerShell helper 创建，并把结果写入临时文件供非提权父进程读取。已有可用规则会保留；只有在确认已有好规则后才会清理重复项。**检测** 按钮会强制重新检查，并返回 `已开放`、`已自动创建` 或 `创建失败`。

## 快速开始

1. 获取 `ScanRDP-0.1.0.exe`（或按下方命令自行构建）并运行。单文件程序会把内置负载解压到 `%LOCALAPPDATA%\scanrdp`，然后启动 `ScanRDP.exe`。
2. 在被控机器上打开 **允许接入**。
3. 查看 **连接安全** 中的盾牌状态；如果未开放，点击 **检测**，系统弹出提权提示时确认。
4. 从 **本机地址** 读取该机器的 IPv4 地址。
5. 在控制端机器的 **连接到** 输入框填写该地址，点击 **连接**，按正常会话流程完成授权并核对对端指纹。

请只在授权的网络和设备上使用。

## 安全模型

- 会话使用继承自上游的加密传输与认证逻辑。
- 直连对端身份来自长期签名密钥；短指纹用于人工比对和 TOFU 固定。
- 被接受的控制端会记录 IP、对端 ID、硬件 ID 和身份指纹。撤销后会删除快捷信任，下次连接需要重新接受。
- 程序内允许网段在每次入站连接时校验。默认 `0.0.0.0/0` 是便于使用的起点，不是单独的安全边界；受控环境建议收窄。
- 防火墙规则只是系统级端口开关，不负责身份或网段策略。它固定为 `Any / TCP 929`，因此修改允许网段不会把端口意外关闭。

## 单文件版与安装版

|  | 单文件便携版（当前默认） | 安装版 |
| --- | --- | --- |
| 产物 | `ScanRDP-<版本>.exe` | 以 `--install` 启动的安装流程 |
| 行为 | 把 Release 目录用 Brotli 压缩进 `data.bin`，嵌入小体积 packer，运行时解压并启动 `ScanRDP.exe` | 走上游安装流程，包含快捷方式和卸载支持 |
| 释放 / 安装位置 | 默认 `%LOCALAPPDATA%\scanrdp` | 由安装器决定 |
| 开始菜单 / 卸载入口 | 无 | 有 |
| 更新行为 | 内嵌构建时间戳变化时重新解压，并移除包中已删除的文件 | 由安装器管理 |
| 触发方式 | 普通双击 | `--install`，或 packer 文件名以 `install.exe` 结尾 |

`build.py` 故意把便携产物命名为 `ScanRDP-<版本>.exe`。如果 packer 文件叫 `install.exe`，同一个程序会进入安装流程，而不是便携解压流程。

## 从源码构建

Windows 构建前置条件：

- Rust 1.75+，Visual Studio C++ 构建工具和 Windows SDK；
- 兼容 Dart 3.1+ 的 Flutter SDK；
- Python 3 和 `pip`；
- 已设置 `VCPKG_ROOT` 的 vcpkg，并安装目标 triplet 对应的 `libvpx`、`libyuv`、`opus`、`aom`。

在仓库根目录执行：

```powershell
git clone https://github.com/uive/ScanRDP.git
cd ScanRDP
python build.py --flutter
```

脚本会依次构建 Rust 库、Flutter Windows runner、复制虚拟显示辅助库、压缩 Release 目录、构建便携 packer，并输出：

```text
ScanRDP-0.1.0.exe
```

其它常用命令：

```powershell
# 只保留 Release 目录，不生成自解压包
python build.py --flutter --skip-portable-pack

# 复用已有 Flutter 构建，只刷新打包
python build.py --flutter --skip-cargo

# 查看给定参数会选择的 cargo feature
python build.py --flutter --print-features
```

packer 的资源编译器通过扫描已安装的 Windows Kits 目录查找。SDK 位于非标准路径时，可设置 `WINRES_RC_DIR` 指向包含 `rc.exe` 的目录。

## 项目结构

| 路径 | 作用 |
| --- | --- |
| `src/direct_ip.rs` | 网卡枚举、允许网段校验、指纹 / TOFU、信任列表、最近连接、防火墙 helper |
| `src/flutter_ffi.rs` | 暴露给 Flutter 界面的 FFI 函数 |
| `src/rendezvous_mediator.rs` | 固定端口直连监听与启动防火墙检查 |
| `src/server/connection.rs` | 入站允许网段校验、身份固定、信任记录 |
| `flutter/lib/desktop/pages/scanrdp_home_page.dart` | ScanRDP 首页 |
| `flutter/assets/icon.svg`、`res/` | 标题栏图标、应用图标、logo 和横幅 |
| `libs/portable/` | 单文件 packer 与 Brotli 负载生成器 |
| `build.py` | 构建与打包入口 |
| `libs/hbb_common/`、`libs/base/`、`libs/scrap/`、`libs/enigo/`、`libs/clipboard/` | 继承自上游的 Rust 公共组件 |

Cargo 包名和部分内部路径仍沿用上游的 `rustdesk` 命名，以保持兼容。发布的 Windows 可执行文件、界面、图标和防火墙规则均使用 ScanRDP 名称。

## 许可与致谢

ScanRDP 使用 **GNU Affero General Public License v3.0**（见 `LICENCE`）。项目基于开源 RustDesk，版权归上游作者及贡献者所有。ScanRDP 与上游 RustDesk 项目无关联，也未获得其背书。
