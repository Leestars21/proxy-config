# 快速上手

Proxy Config 将多个订阅来源、本地 YAML 和独立节点整理为可导入客户端的配置。以下步骤使用 Rust 桌面版。

## 准备与启动

目前没有正式 Release 安装包，需要从源码构建。支持环境为 Windows x64；先安装 Rust 的 MSVC 工具链、Visual Studio C++ Build Tools 和 Windows SDK。详细依赖见[开发与构建](development.md)。

在仓库根目录打开 PowerShell：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-rust.ps1 -Action build
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\package-rust.ps1
.\start-rust.cmd
```

启动入口使用 `dist/ProxyConfigRust/ProxyConfig.exe`。Rust 桌面版运行不需要 Python。

想先了解界面，可以在独立目录中运行虚构演示：

```powershell
.\dist\ProxyConfigRust\ProxyConfig.exe --demo --data-dir .\build\demo\data
```

演示模式使用虚构节点，不发送订阅或路径检测请求。演示数据不能用于实际代理连接。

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

默认 Rust 工作区位于项目 `data/proxy-config-rust/`；独立运行目录则以 EXE 附近的工作区为默认值。可用 `--data-dir` 指定目录，当前路径显示在“设置”中。不要把真实工作区、草稿、历史和导出配置提交到 Git 或发给 AI 模型。加密范围与备份限制见[数据与隐私](privacy.md)。

导出按钮不可用、节点缺失或客户端加载失败时，见[使用与排错](usage.md)。
