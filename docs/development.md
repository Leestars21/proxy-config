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

## Windows 构建环境

需要 Windows x64、Rust MSVC 工具链、Visual Studio C++ Build Tools 和 Windows SDK。构建脚本会使用已安装的 Cargo，并尝试加载 Visual Studio 的编译环境。首次构建需要联网获取依赖；`rust-ui/Cargo.lock` 纳入版本管理。

在仓库根目录执行：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-rust.ps1 -Action check
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-rust.ps1 -Action test
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-rust.ps1 -Action build
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\package-rust.ps1
```

构建使用 `--locked`，缓存默认放在 `build/rust-target/`。打包后启动 `start-rust.cmd`。打包采用明确文件白名单，不包含真实数据、代理内核、GeoDB 或工具链。

运行依赖由使用者准备：校验需要已安装且兼容的 Mihomo 或 FlClashCore；配置所需 GeoDB 按目标内核要求保存在本机。项目未承诺 Linux 或 macOS 支持，不能仅凭 egui 支持这些平台就标注为可用。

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

`rust-ui/Cargo.toml` 当前声明 `2.0.0`，不表示已有正式 Release。未发布的用户可见变化记录在 [CHANGELOG](../CHANGELOG.md) 的 `Unreleased` 中。维护者决定发布时，再核对版本、日期、兼容性和分发清单。

项目许可证和版权归属尚待维护者确认。不要自动添加许可证、发布二进制、创建正式 Release 或修改仓库公开状态。第三方依赖与资源的授权义务也需要在正式分发前核对。

Rust 直接依赖的上游许可声明主要为 `MIT OR Apache-2.0`；`rusqlite`、`winreg` 与 `rfd` 声明为 MIT。具体版本以 `Cargo.lock` 为准，依赖声明以各上游 crate 为准。构建还包含传递依赖和 bundled SQLite，正式分发二进制时需汇总适用许可文本与版权声明。项目源码不附带 Windows 字体、代理内核或 GeoDB；界面读取本机系统字体。第三方许可声明不替代维护者对本项目代码授权的决定。
