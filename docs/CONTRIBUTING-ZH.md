# 为 ScanRDP 做贡献

感谢参与 ScanRDP 的维护与改进。本仓库是 `scanrdp/0.1.0` 分支：桌面默认是直连 IP 首页，Rust 引擎和公共库继承自 RustDesk。

## 开始前

- 阅读 [AGENTS.md](../AGENTS.md)，其中包含 ScanRDP 约束、Rust / Tokio 规则、Flutter 桥规则以及回归面检查要求。
- 阅读 [`.github/pull_request_template.md`](../.github/pull_request_template.md)。
- 涉及行为修改时，先在当前分支复现问题，并说明修改前后用户看到的变化。
- 涉及界面修改时，请附截图或短视频。涉及 Windows 外壳行为（防火墙、UAC、托盘、安装器）时，请说明测试使用的账户类型和提权状态。

## 分支与提交

- 从 `scanrdp/0.1.0` 分支创建工作分支；必要时在提交 PR 前 rebase 到该分支。
- 提交尽量小，且每个 commit 都应能独立编译并通过测试。
- 使用 `git commit -s` 添加 Signed-off-by，表示您同意开发者证书来源声明
  (https://developercertificate.org) 和项目[许可证](../LICENCE)。
- 除非改动本身针对生成物，否则不要提交生成文件。特别是
  `flutter/lib/generated_bridge.dart`、`src/bridge_generated.rs`、
  `src/bridge_generated.io.rs` 由 CI 生成；新增 FFI 函数时按 `AGENTS.md`
  的说明手写 Dart wrapper。

## 测试

- Rust 单元测试：`cargo test --lib`。
- Dart 测试：`cd flutter && flutter test`。
- Windows 桌面构建与单文件打包：
  ```powershell
  python build.py --flutter
  ```
- 直连 IP 相关改动至少验证：本机 IPv4 列表顺序、输入 IP 连接、对端指纹显示、
  已信任主控端撤销、最近连接点击重连、允许网段编辑、防火墙检测按钮。
- 请不要把允许网段校验和防火墙规则创建/删除混在一起；两者是本分支明确分离的策略层。

## Pull Request

- 标题说明用户可见变化，正文说明动机、实现范围、验证方式、已知限制。
- 列出所有被修改的既有运行时路径，以及为什么这些修改不可避免。
- 文档或纯翻译改动可以省略实机测试截图，但仍需说明校验方式。

## 行为准则

请遵守项目的[贡献者公约行为准则](CODE_OF_CONDUCT-ZH.md)。
