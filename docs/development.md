# 开发与构建

主应用位于 `rust-ui/`，使用 Rust 与 egui/eframe。旧 Python 桌面版位于 `proxy_config/`；根目录 Python 模块保留数字菜单及其兼容导入，参见[旧版入口](legacy.md)。

## 源码结构

| 路径 | 用途 |
| --- | --- |
| `rust-ui/src/` | 桌面界面、后台任务、来源解析、配置生成、存储和客户端适配 |
| `proxy_config/` | 旧 Python 桌面版 |
| 根目录 Python 模块 | 旧数字菜单、生成器和客户端操作 |
| `templates/` | 共享策略与分流规则模板 |
| `tests/` | Python 虚构数据回归用例 |
| `scripts/` | 构建、打包和仓库检查 |
| `docs/` | 用户指南、隐私与开发说明 |
| `.github/` | 工作流和反馈模板 |

`data/`、`output/`、`build/`、`dist/` 和 `release/` 是本机数据或可重建产物，不属于源码。不要递归打包项目根目录，也不要将内部任务记录、聊天资料和验收报告放入用户文档。

## Windows 开发环境

需要 Windows x64、Rust MSVC 工具链、Visual Studio C++ Build Tools 和 Windows SDK。构建脚本会使用已安装的 Cargo，并尝试加载 Visual Studio 的编译环境。首次构建需要联网获取依赖；`rust-ui/Cargo.lock` 纳入版本管理。

许可收集需要工具链的 Rust 标准库版权文件。使用最小安装配置时，先运行 `rustup component add rust-docs` 补齐文档组件。

在仓库根目录执行：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-rust.ps1 -Action check
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-rust.ps1 -Action test
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-rust.ps1 -Action build
python .\scripts\collect-third-party-licenses.py
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\package-rust.ps1
```

构建使用 `--locked`，缓存默认放在 `build/rust-target/`。在源码树中打包后启动 `start-rust.cmd`；便携 ZIP 解压后直接运行根目录的 `ProxyConfig.exe`。打包采用明确文件白名单，不包含真实数据、代理内核、GeoDB 或工具链。

## GNU 便携包构建

正式 Windows x64 便携包使用 `x86_64-pc-windows-gnu`。安装 Rust 目标及 MinGW-w64 x64 GCC，将 `gcc.exe` 所在目录加入当前终端的 `PATH`；`gcc -dumpmachine` 应返回 `x86_64-w64-mingw32`。Rust 工具链、Cargo 依赖缓存和 GNU 构建输出目录应使用英文路径，避免链接器无法打开含中文路径的库文件。本版本使用 Rust 1.100.1 和 GCC 14.3.0 构建。

```powershell
rustup target add x86_64-pc-windows-gnu
$env:CARGO_TARGET_DIR = 'C:\proxy-config-build'
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-rust.ps1 -Action build -Target x86_64-pc-windows-gnu
python .\scripts\collect-third-party-licenses.py --target x86_64-pc-windows-gnu
```

GNU 构建缓存目录应使用不含中文或空格的路径，以避免原生汇编器创建输出文件失败。上述命令的可执行文件位于 `C:/proxy-config-build/x86_64-pc-windows-gnu/release/proxy-config.exe`，打包时用 `-ExecutablePath` 指定它。未设置 `CARGO_TARGET_DIR` 时，脚本默认使用 `build/rust-target/`。构建脚本为 Rust 和原生 C 输入重映射源码与依赖缓存路径。正式打包前还需核对实际链接的 MinGW 与 GCC 运行时来源，将对应许可和运行时例外条款随包提供；更换工具链后不能沿用其他版本的许可清单。

许可收集脚本使用 Python 3.10 或更新版本和 Cargo，将锁定的 Windows 构建依赖、内嵌字体及 Rust 标准库的许可文本写入 `build/first-release/third-party-licenses.txt`。缺失上游文本时从固定提交通过 HTTPS 获取并核验 SHA256；缺失声明、文本或校验失败时停止。更新依赖或工具链后应重新生成并审查，详见[第三方许可声明](../THIRD_PARTY_NOTICES.md)。

运行依赖由使用者准备：校验需要已安装且兼容的 Mihomo 或 FlClashCore；配置所需 GeoDB 按目标内核要求保存在本机。项目未承诺 Linux 或 macOS 支持，不能仅凭 egui 支持这些平台就标注为可用。

## 桌面设计约定

- 颜色、字号和控件尺寸统一在 `rust-ui/src/ui/design.rs` 管理。默认浅色，正文和按钮 15、辅助信息 14；用间距与层级减少拥挤，不缩字，不用颜色单独传达状态。
- 核心列优先适配 900 × 560，长名称提供完整悬停提示。表格按需绘制；筛选与选择分离，批量操作前提示隐藏的选择。无对象时不堆叠禁用按钮。
- 预计路径只解释配置，不能代替实测。策略预览复用编译器的候选判定，不另写一套筛选规则，不暴露订阅与端点。
- 更改页面后用虚构数据检查默认和最小宽度、深浅主题、长名称、错误与空状态。公开截图只截应用内容，不含个人目录、凭据或真实来源。

## 代码与验证

保持固定节点 ID、原生拨号依赖、规则优先级、更新失败缓存和历史语义。网络、内核调用与磁盘保存应放在后台任务中，旧任务不能覆盖新编辑。

修改解析、生成、策略或存储时，先运行相关 Rust 单元测试；修改旧入口时运行相应 Python 用例。纯文档修改只检查链接、图片和渲染，不重复真实订阅或客户端测试。

界面验证使用独立目录和 `--demo`。测试样本使用保留示例域名和地址；不要从真实订阅复制节点后只替换名称。客户端实际加载、内核静态校验和真实网络检测应分别记录，不能用其中一项推断其他项通过。

README、用户操作和脚本发生变化时同步更新现有文档。仓库提供一个只使用 Python 标准库的轻量检查脚本：

```powershell
python .\scripts\check-repository.py
```

它检查本地文档链接、图片引用和不应提交的内容；视觉调整还需要查看渲染页面。Rust 应用本身不依赖 Python。

旧 Python 回归可在安装 `requirements.txt` 后运行 `python -m unittest discover -s tests -p 'test*.py'`。可选内核集成测试需要显式设置 `PROXY_CONFIG_TEST_MIHOMO` 或 `PROXY_CONFIG_TEST_FLCLASH`，值为自备测试内核 EXE 的完整路径；未设置时对应测试会跳过，配置无效或行为不兼容时会失败。默认回归不代表真实内核集成验收通过。测试使用虚构节点和本地临时服务，不指向正在使用的客户端工作区。

## 版本与分发

版本以 `rust-ui/Cargo.toml` 为准，当前为 `2.1.0`。实际已发行版本见 [Releases](https://github.com/Leestars21/proxy-config/releases)。未发布的用户可见变化记录在 [CHANGELOG](../CHANGELOG.md) 的 `Unreleased` 中；发行时归入对应版本，核对标签、日期、兼容性和资产清单。

当前 Windows x64 便携包使用 `proxy-config-2.1.0-windows-x64.zip`，校验文件为 `SHA256SUMS.txt`。资产应从最终发布源码构建，在独立目录解包后验证启动、虚构配置生成、目标内核校验和显式导出。记录内核版本及验证范围；静态校验、客户端加载和真实网络结果分别说明。未完成的网络验证不能写成通过。

上传前检查 ZIP 全部条目、许可证文本和 SHA-256；发布后下载回读，确认哈希与本地一致。已有运行目录和历史发行包不得覆盖或直接作为新版本上传。

正式发行获得授权并完成许可检查后，使用新的空打包目录及固定资产名，并生成同名校验条目：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\package-rust.ps1 -ExecutablePath C:\proxy-config-build\x86_64-pc-windows-gnu\release\proxy-config.exe -RuntimeLicensesPath build\first-release\gnu-runtime-licenses.txt -RuntimeDirectory build\release-runtime -ArchivePath release\proxy-config-2.1.0-windows-x64.zip
$asset = Get-Item .\release\proxy-config-2.1.0-windows-x64.zip
$digest = (Get-FileHash -LiteralPath $asset.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
Set-Content -LiteralPath .\release\SHA256SUMS.txt -Value ($digest + '  ' + $asset.Name) -Encoding ASCII
```

`gnu-runtime-licenses.txt` 由维护者按实际链接来源整理，包含 MinGW 运行时声明、GCC 运行库许可及适用的 Runtime Library Exception；不是编译器的完整安装目录。默认打包命令为本地构建保留带时间戳的 ZIP，固定发行名通过 `-ArchivePath` 显式指定。打包脚本会拒绝覆盖不同内容或已有同名归档。

项目代码采用 [MIT](../LICENSE) 许可证。第三方依赖与资源保留自身许可，正式分发前核对其授权义务。变更许可证、发布正式 Release 和修改仓库可见性需要维护者明确授权。

Rust 直接依赖的上游许可声明主要为 `MIT OR Apache-2.0`；`rusqlite`、`winreg` 与 `rfd` 声明为 MIT。具体版本以 `Cargo.lock` 为准，依赖声明以各上游 crate 为准。构建还包含传递依赖、bundled SQLite 和 egui/eframe 内嵌的默认字体，分发二进制时需随包提供适用的许可文本与版权声明。Windows 中文字体只在运行时读取本机文件，便携包不附带这些字体、代理内核或 GeoDB。第三方组件遵循各自的许可证。
