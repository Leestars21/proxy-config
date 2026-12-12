# 旧版入口

仓库保留 Python 桌面版与数字菜单，供已有使用者继续使用。新使用者建议先阅读 Rust 版[快速上手](quick-start.md)。三个入口的数据、更新和客户端操作有差异，不要直接共用工作区。

## 安装 Python 依赖

需要带 Tkinter 的 Windows Python 3.10 或更高版本。在仓库根目录创建虚拟环境：

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

启动脚本通过 `scripts/python.ps1` 寻找解释器，优先使用明确设置的 `PROXY_CONFIG_PYTHON` 或项目 `.venv`，再使用 PATH 中的 Python。需要其他环境时，将 `PROXY_CONFIG_PYTHON` 设置为解释器文件路径，不必修改脚本中的个人路径。

## Python 桌面版

双击 `start-ui.cmd`，或执行：

```powershell
.\.venv\Scripts\python.exe -m proxy_config
```

默认工作区为 `data/proxy-config/`，可用 `--data-dir` 或 `PROXY_CONFIG_DATA_DIR` 指定。桌面版使用 DPAPI 保存核心工作区；草稿、历史和导出 YAML 仍按私人文件保管。

独立虚构演示可执行：

```powershell
.\.venv\Scripts\python.exe -m proxy_config --demo --data-dir .\build\python-demo\data
```

Python 桌面版与 Rust 版都需要先生成校验，再导出并由用户在客户端导入。Python 导出文件名包含 `python` 和目标标识，以界面提供的最终路径为准。

## 数字菜单

双击 `start.cmd`，或执行：

```powershell
.\.venv\Scripts\python.exe main.py menu
```

数字菜单默认工作目录为 `data/`，可用 `FLCLASH_UNIFIED_DATA_DIR` 指定。设置、缓存、状态和客户端备份可能含明文私人数据。

常用菜单通过 `90` 展开更多操作。初次接入时先完成初始化、添加来源和生成：

- FlClash 默认导出为内嵌 Provider 的 YAML。生成后，在客户端导入并使用最终文件。已有项目的“13 应用到 FlClash”会处理项目管理的配置并保存备份；不要把它当作 Rust 桌面版的导出步骤。
- Clash Verge Rev 使用“15 同步到 Clash Verge”准备配置；首次按输出路径导入并使用。已有项目可用“16 更新并同步 Clash Verge”，再在客户端重新激活。
- “19 启用原生订阅自动更新”是旧 CLI 的可选 HTTP Provider 功能，“20”立即更新，“21”查看状态。这与 Rust 版手动来源更新不同。自动下载需要由客户端内核承担，转换来源和严格链式候选仍需本地维护。

旧 CLI 的应用、同步和回滚可能修改它管理的客户端文件，并建立备份。操作前核对目标客户端与目录，不要在真实客户端上运行测试样本。

## 迁移到 Rust

Rust 的“设置”提供“导入旧版工作区”，用于读取旧桌面版的 `workspace.dat`。该操作在本机读取，保留旧文件，并先备份当前工作区。迁移后核对来源、固定选择和业务规则，再生成校验与导出。

这不等于合并数字菜单的全部设置和状态。旧工作区在不同 Windows 用户或设备上也可能无法解密，应保留原用户环境和原始文件。
