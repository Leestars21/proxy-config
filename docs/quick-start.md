# 快速上手

Proxy Config 将多个订阅来源、本地 YAML 和独立节点整理为可导入客户端的配置。以下步骤使用 Rust 桌面版。

## 准备与启动

支持 Windows x64。前往 [Releases](https://github.com/Leestars21/proxy-config/releases)，下载 `proxy-config-2.1.0-windows-x64.zip` 与 `SHA256SUMS.txt`。

可以在下载目录打开 PowerShell，计算 ZIP 的校验值，并与 `SHA256SUMS.txt` 中的同名条目比较：

```powershell
Get-FileHash .\proxy-config-2.1.0-windows-x64.zip -Algorithm SHA256
```

将 ZIP 解压到可写目录，双击其中的 `ProxyConfig.exe`。便携版运行不需要安装 Python 或 Rust；应用不附带代理内核和 GeoDB，配置校验与检测所需资源由你准备。

从源码运行 Rust 桌面版，请先按下方步骤构建并打包，再运行仓库根目录的 `start-rust.cmd`。源码根目录的 `start.cmd` 打开旧版数字菜单，`start-ui.cmd` 打开旧版 Python 桌面版，详见[旧版工具](legacy.md)。

<details>
<summary>从源码构建</summary>

先安装 Rust 的 MSVC 工具链、Visual Studio C++ Build Tools 和 Windows SDK。详细依赖见[开发与构建](development.md)。

在仓库根目录打开 PowerShell：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-rust.ps1 -Action build
python .\scripts\collect-third-party-licenses.py
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\package-rust.ps1
.\start-rust.cmd
```

启动入口使用 `dist/ProxyConfigRust/ProxyConfig.exe`。许可清单生成使用 Python 3.10 或更新版本，Rust 桌面版运行不需要 Python。

</details>

想先了解界面，可以在独立目录中运行虚构演示：

```powershell
.\ProxyConfig.exe --demo --data-dir .\demo\data
```

演示模式使用虚构节点，不发送订阅或路径检测请求。演示数据不能用于实际代理连接。

上述命令在便携版解压目录运行；源码构建时将 EXE 路径换为 `.\dist\ProxyConfigRust\ProxyConfig.exe`。`--data-dir` 用于单独保存演示工作区。

## 导出第一份配置

1. 打开“设置”，选择目标客户端：通用 Mihomo、FlClash 或 Clash Verge Rev。选择本机已安装且与目标兼容的内核 EXE，再保存设置。应用不附带或安装代理内核。
2. 打开“订阅来源”并添加来源。可以填写订阅 URL、选择本地 YAML，或输入独立节点 YAML。订阅地址属于私人凭据，只在本机填写。[虚构节点示例](../examples/fictional-nodes.yaml)可用于了解 YAML 格式，其服务器和密码不能用于实际连接。
3. 点击“更新全部”或“更新所选”。在“节点管理”页面核对数量、地区和可用性状态；来源更新失败时会保留最近有效缓存。
4. 在“策略组”调整候选与默认选择，在“业务分流”设置关联策略和匹配规则。第一次使用可先保留默认配置。
5. 打开“配置管理”，点击“1. 生成并校验”。核对来源、节点、策略组和规则摘要，并确认结构校验及内核校验通过。
6. 点击“2. 导出配置”。成功后，界面会显示客户端应导入的最终文件，可点击“复制最终文件路径”。
7. 在客户端中按其官方流程导入这份文件并启用。核对实际加载的节点与策略，再选择线路。

最终文件默认直接写入 `output/`，名称形如 `Proxy Config-rust-flclash-<版本摘要>.yaml`。可在“设置”中选择其他导出目录；实际位置以界面显示为准。

“生成并校验”会先创建本机草稿，尚未写入最终导出目录。不要把 `data/` 下草稿目录中的 `Proxy Config.yaml` 单独导入客户端：草稿依赖旁边的 Provider 文件，最终导出才将这些节点快照内嵌到主 YAML。

## 更新与保管

来源发生变化后，执行更新、重新生成校验和导出，再在客户端使用新文件。Rust 版当前采用手动更新；来源编辑器中的“更新周期”不表示已运行定时刷新任务。

便携版默认 Rust 工作区位于 EXE 旁的 `data/proxy-config-rust/`，最终配置默认位于旁边的 `output/`；从源码树启动时使用项目目录。可用 `--data-dir` 指定工作区，当前路径显示在“设置 → 本地工作区”中。更新便携版前先退出应用并保留工作区及导出文件。不要把真实工作区、草稿、历史和导出配置提交到 Git 或发给 AI 模型。加密范围与备份限制见[数据与隐私](privacy.md)。

导出按钮不可用、节点缺失或客户端加载失败时，见[使用与排错](usage.md)。
