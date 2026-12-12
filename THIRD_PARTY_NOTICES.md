# 第三方许可声明

项目代码采用 [MIT](LICENSE) 许可证。第三方代码、字体和运行时组件保留各自的许可证与版权声明，不因项目许可的选择而改变授权方式。

Windows 便携包随附 `third-party-licenses.txt` 和 `toolchain-runtime-licenses.txt`，分别列出锁定的 Rust 依赖、资源及 GNU/MinGW 运行时的来源、许可与版权声明。清单保守纳入构建期依赖和其他平台条目；列入清单不代表每个组件都链接进 Windows 可执行文件。

许可文本还包含 egui 默认字体的四份授权文件、ring 的附加声明、内置 SQLite 的版权放弃声明，以及 Rust 标准库版权文件转换后的纯文本。原始上游署名与版权信息按其许可证保留。

便携包不附带 Windows 系统中文字体、代理内核、GeoDB、Rust 工具链或独立的 Windows 系统 DLL。使用者另行安装的客户端及其组件遵循各自的许可证。

## GNU / MinGW 运行时

正式 Windows x64 便携包使用 Rust GNU 目标和 GCC/MinGW-w64 工具链构建。GCC 运行时、MinGW 启动代码及其他运行时组件保留各自的许可证与版权声明，详见包内 `toolchain-runtime-licenses.txt`。

GCC 运行时保留 GPL-3.0 及 GCC Runtime Library Exception 3.1。该例外允许在满足其条件时，将运行时与独立应用模块组合后按应用自身条款分发；项目代码采用 MIT，第三方组件不随之改标。应用通过导入库调用 Windows 系统组件；便携包不附带编译器、独立 GNU 运行时 DLL 或 Windows 系统 DLL。

构建期与运行期组件的准确版本、原文和校验值随发行包提供。MSVC 仍作为源码开发入口保留；自行分发其他工具链的产物时，应重新核对其许可条件。

- [GCC Runtime Library Exception 3.1](https://www.gnu.org/licenses/gcc-exception-3.1.html)
- [MinGW-w64](https://www.mingw-w64.org/)

## 重新生成许可清单

安装 Python 3.10 或更新版本及项目开发文档指定的 Rust 工具链后，在仓库根目录运行：

```powershell
python scripts/collect-third-party-licenses.py --target x86_64-pc-windows-gnu
```

脚本使用 `rust-ui/Cargo.lock` 和 Windows 目标的实际依赖树，输出到忽略目录 `build/first-release/`。首次补齐 crate 未包含的工作区许可证时，会通过 HTTPS 从固定的 GitHub 上游提交下载，并核验预设 SHA256；后续运行使用通过校验的本地缓存。可用 `--ca-file` 指定可信 CA 文件，HTTPS 证书验证始终启用。

文本中的哈希对应输入字节；展示时仅移除 UTF-8 BOM 和首尾空白。Rust 标准库条目同时记录原始 HTML 和转换后纯文本的哈希。缺少许可声明、原文或准确上游版本时，脚本会失败；更新依赖或工具链后应重新生成并审查清单，将生成文本随对应便携包分发。
