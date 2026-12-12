<div align="center">

# Proxy Config

把多个订阅中的节点、策略和分流规则整理成一份可导入的代理配置。

![Windows x64](https://img.shields.io/badge/Windows-x64-0078D4?style=flat-square) ![Rust](https://img.shields.io/badge/Rust-egui-555555?style=flat-square)

[快速上手](docs/quick-start.md) · [使用指南](docs/usage.md) · [隐私说明](docs/privacy.md) · [开发与构建](docs/development.md)

<img src="docs/images/nodes.jpg" alt="Proxy Config 节点管理界面，展示虚构来源、地区筛选与节点状态" width="1000">

<sub>真实应用界面，使用独立工作区和虚构演示数据。</sub>

</div>

## 用它做什么

Proxy Config 是 Windows 桌面订阅管理工具。你可以合并多个来源，按地区和条件组织节点，为不同业务选择策略，再生成面向 FlClash 或 Clash Verge Rev 的配置。

- **管理来源与节点**：按来源、地区、协议和检测状态筛选，在“节点概览”和“入口与出口”间切换。跨筛选保留选择，也可以只保留当前可见项。
- **编辑策略与分流**：预览固定选择或动态筛选得到的候选，查看共享策略影响，按顺序匹配业务规则。
- **配置链式代理**：分别选择前置与落地节点，检查引用、循环和空候选；连通检测需要兼容的 Mihomo 内核。
- **校验并导出**：先生成草稿并调用目标内核校验，再导出内嵌节点的 YAML，保存配置历史。

应用负责配置管理。代理连接由你已安装的客户端和内核执行，客户端导入与线路选择仍按其官方流程操作。

## 获取与启动

Windows x64 便携版从 [Releases](https://github.com/Leestars21/proxy-config/releases) 下载，也可以从源码构建。

下载 `proxy-config-2.1.0-windows-x64.zip` 和 `SHA256SUMS.txt`，核对校验值后解压到可写目录，双击其中的 `ProxyConfig.exe`。便携版运行不需要 Python 或 Rust 工具链；配置校验和连接检测仍需你已安装的兼容内核。详细步骤见[快速上手](docs/quick-start.md)。

项目代码采用 [MIT](LICENSE) 许可证。第三方代码、字体和构建组件保留各自的许可，见[第三方许可声明](THIRD_PARTY_NOTICES.md)。

<details>
<summary>从源码构建</summary>

先安装 [Rust MSVC 工具链](https://www.rust-lang.org/tools/install) 和 [Visual Studio C++ Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/)，然后在仓库根目录打开 PowerShell：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-rust.ps1 -Action build
python .\scripts\collect-third-party-licenses.py
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\package-rust.ps1
.\start-rust.cmd
```

构建与打包后，启动文件位于 `dist/ProxyConfigRust/ProxyConfig.exe`。以上为 MSVC 开发入口；正式便携包使用 GNU/MinGW 构建，步骤见[开发说明](docs/development.md)。许可清单生成使用 Python 3.10 或更新版本，Rust 桌面版运行时不需要 Python。

</details>

## 第一次使用

1. 在「设置」中选择目标客户端，并指定已经安装的兼容内核。
2. 在「订阅来源」中添加订阅地址或本地节点文件，手动更新来源。
3. 在「节点管理」「策略组」「业务分流」中检查候选节点，选择策略并调整分流规则。
4. 在「配置管理」中点击「1. 生成并校验」，成功后点击「2. 导出配置」。
5. 复制界面显示的最终路径，在客户端中导入并应用该 YAML。

最终配置默认写入 `output/`，文件名包含入口、目标和内容版本。`drafts/` 中的文件用于中间校验；客户端应导入「导出配置」生成的最终文件。完整流程见[快速上手](docs/quick-start.md)。

## 常见用法

你可以把两个订阅中的日本节点放入同一个策略，新增「工作」业务并让指定域名走该策略。固定选择会保留所选节点的身份；动态选择会按筛选条件重新计算候选，适合随来源更新而变化的节点池。

需要链式代理时，先检查来源自带的拨号关系，再为自定义链式分别配置前置和落地。结构有效与网络检测通过是两种状态，界面会分别记录。

<details>
<summary>查看策略管理界面</summary>

<img src="docs/images/policies.jpg" alt="虚构演示工作区中的策略管理界面" width="1000">

</details>

更多操作及「节点存在但未进入策略」「生成成功却没有导出文件」等问题，见[使用指南](docs/usage.md)。

## 数据与网络请求

Rust 工作区默认位于项目或独立运行目录下的 `data/proxy-config-rust`，以「设置」页面显示的路径为准。来源、缓存和编辑模型使用当前 Windows 用户的 DPAPI 保护；导出的 YAML、校验草稿和历史配置包含明文连接参数，应按私人文件管理。

订阅更新直接请求你配置的来源。检测会通过本地兼容内核连接所选节点和检测地址；应用不使用在线订阅转换服务，也不依赖 AI 服务。Rust 桌面版目前通过手动操作更新来源，更新周期字段不代表后台定时刷新。具体存储、备份和请求范围见[隐私说明](docs/privacy.md)。

## 平台与兼容性

- 当前支持 Windows x64；其他平台没有完成适配与验证。
- 导出目标为 FlClash 与 Clash Verge Rev 使用的 Clash / Mihomo 配置。节点协议支持取决于目标内核，应用不附带内核或 GeoDB。
- 目标内核的静态校验用于检查配置。实际客户端加载和网络可用性还取决于客户端版本、来源和本机环境。
- Rust 桌面版、旧 Python 桌面版和数字菜单 CLI 使用各自的工作区。旧入口仍保留，使用方法见[旧版工具](docs/legacy.md)。

## 开发与反馈

源码以 `rust-ui/` 为当前桌面应用，`proxy_config/` 和根目录 Python 模块保留兼容入口；构建脚本位于 `scripts/`，公共文档位于 `docs/`，虚构样例位于 `examples/`。

[构建与测试](docs/development.md) · [贡献指南](CONTRIBUTING.md) · [更新记录](CHANGELOG.md) · [问题反馈](https://github.com/Leestars21/proxy-config/issues) · [安全说明](SECURITY.md)

提交问题时请提供版本、复现步骤和脱敏后的最小示例。请勿附上真实订阅、节点凭据、完整配置、私人日志或包含个人路径的截图。
