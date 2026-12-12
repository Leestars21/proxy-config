"""Compact native Windows UI. Sensitive text stays inside the local process."""
from __future__ import annotations

import copy
import json
import os
import queue
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from node_engine import safe_display
from .controller import Controller
from .model import REGIONS, group, identifier
from . import source_manager, discovery
from .compiler import _availability, matching_nodes, dependency_edges, eligible_nodes

PAGES = ["订阅来源", "节点管理", "策略组", "业务分流", "配置管理", "设置"]
BG, INK, MUTED, ACCENT = "#f5f7fa", "#182538", "#66758a", "#087e70"


def safe_error(error):
    code = str(error)
    return code if code and len(code) < 100 and all(c.isascii() and (c.isalnum() or c in "_-. ") for c in code) else type(error).__name__


class App(tk.Tk):
    def __init__(self, data_root, demo=False):
        super().__init__()
        self.title("Proxy Config" + (" · 虚构数据演示" if demo else ""))
        self.geometry("1240x790")
        self.minsize(1000, 640)
        self.configure(bg=BG)
        self.controller = Controller(data_root, demo)
        self.events = queue.Queue()
        self.busy = False
        self.clients = []
        self.page = "订阅来源"
        self._style()
        self.columnconfigure(1, weight=1)
        self.rowconfigure(0, weight=1)
        sidebar = tk.Frame(self, bg="#182538", width=180)
        sidebar.grid(row=0, column=0, rowspan=2, sticky="nsew")
        sidebar.grid_propagate(False)
        tk.Label(sidebar, text="Proxy Config", font=("Segoe UI", 18, "bold"), fg="white", bg="#182538").pack(anchor="w", padx=20, pady=(28, 6))
        tk.Label(sidebar, text="本地代理配置管理", font=("Microsoft YaHei UI", 10), fg="#a6b9ce", bg="#182538").pack(anchor="w", padx=20, pady=(0, 26))
        self.nav = {}
        for page in PAGES:
            button = tk.Button(sidebar, text=page, command=lambda p=page: self.show(p), anchor="w", relief="flat", bd=0,
                               padx=20, pady=13, font=("Microsoft YaHei UI", 11), bg="#182538", fg="#d5dfeb", activebackground="#2c4056", activeforeground="white")
            button.pack(fill="x", padx=8, pady=2)
            self.nav[page] = button
        tk.Label(sidebar, text="1.0  ·  独立运行\n" + ("演示模式 · 无网络请求" if demo else "凭据使用本机 DPAPI 保存"), justify="left", bg="#182538", fg="#a6b9ce", font=("Microsoft YaHei UI", 9)).pack(side="bottom", padx=20, pady=24, anchor="w")
        self.body = ttk.Frame(self, padding=(26, 20))
        self.body.grid(row=0, column=1, sticky="nsew")
        self.status = tk.StringVar(value="请选择来源，或导入本地 YAML。所有编辑独立于原客户端。")
        ttk.Label(self, textvariable=self.status, padding=(24, 9), style="Status.TLabel").grid(row=1, column=1, sticky="ew")
        self.protocol("WM_DELETE_WINDOW", self.close)
        self.after(120, self.poll)
        self.show(self.page)

    @property
    def state(self):
        return self.controller.workspace

    def _style(self):
        s = ttk.Style(self)
        s.theme_use("clam")
        s.configure(".", font=("Microsoft YaHei UI", 10), background=BG, foreground=INK)
        s.configure("TFrame", background=BG)
        s.configure("TLabel", background=BG)
        s.configure("Title.TLabel", font=("Microsoft YaHei UI", 22, "bold"))
        s.configure("Muted.TLabel", foreground=MUTED)
        s.configure("Status.TLabel", background="#e9eef4", foreground=MUTED)
        s.configure("TButton", padding=(12, 7), background="white", borderwidth=1)
        s.configure("Accent.TButton", background=ACCENT, foreground="white")
        s.map("Accent.TButton", background=[("active", "#096d63")])
        s.configure("Treeview", rowheight=34, background="white", fieldbackground="white", borderwidth=0)
        s.configure("Treeview.Heading", font=("Microsoft YaHei UI", 10, "bold"), background="#e9eef4", padding=(6, 8))
        s.map("Treeview", background=[("selected", "#d4eee8")], foreground=[("selected", INK)])
        s.configure("TNotebook", background=BG, borderwidth=0)
        s.configure("TNotebook.Tab", padding=(12, 7))

    def show(self, page):
        self.page = page
        for p, b in self.nav.items():
            b.configure(bg="#2c4056" if p == page else "#182538", fg="white" if p == page else "#d5dfeb")
        for widget in self.body.winfo_children():
            widget.destroy()
        self.body.rowconfigure(3, weight=1)
        self.body.columnconfigure(0, weight=1)
        ttk.Label(self.body, text=page, style="Title.TLabel").grid(row=0, column=0, sticky="w", pady=(0, 6))
        getattr(self, "page_" + str(PAGES.index(page)))()

    def note(self, text):
        ttk.Label(self.body, text=text, style="Muted.TLabel", wraplength=max(700, self.winfo_width() - 260)).grid(row=1, column=0, sticky="w", pady=(0, 18))

    def toolbar(self, buttons, parent=None):
        bar = ttk.Frame(parent or self.body)
        if parent:
            bar.pack(fill="x", pady=(8, 8))
        else:
            bar.grid(row=2, column=0, sticky="ew", pady=(0, 14))
        for i, (label, command) in enumerate(buttons):
            ttk.Button(bar, text=label, command=lambda f=command: self.action(f), style="Accent.TButton" if i == 0 else "TButton").pack(side="left", padx=(0, 7))
        return bar

    def table(self, columns, parent=None):
        frame = ttk.Frame(parent or self.body)
        if parent:
            frame.pack(fill="both", expand=True)
        else:
            frame.grid(row=3, column=0, sticky="nsew")
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(0, weight=1)
        tree = ttk.Treeview(frame, columns=[c[0] for c in columns], show="headings", selectmode="extended")
        for key, label, width in columns:
            tree.heading(key, text=label, command=lambda k=key: self.sort(tree, k))
            tree.column(key, width=width, minwidth=65, stretch=True)
        tree.grid(row=0, column=0, sticky="nsew")
        y = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
        y.grid(row=0, column=1, sticky="ns")
        x = ttk.Scrollbar(frame, orient="horizontal", command=tree.xview)
        x.grid(row=1, column=0, sticky="ew")
        tree.configure(yscrollcommand=y.set, xscrollcommand=x.set)
        return tree

    def sort(self, tree, column):
        def key(pair):
            try:
                return (0, float(pair[0]))
            except ValueError:
                return (1, pair[0])
        pairs = [(tree.set(i, column), i) for i in tree.get_children()]
        reverse = getattr(tree, "sort_column", None) == column and not getattr(tree, "sort_reverse", False)
        for n, (_, item) in enumerate(sorted(pairs, key=key, reverse=reverse)):
            tree.move(item, "", n)
        tree.sort_column, tree.sort_reverse = column, reverse

    def action(self, function):
        if self.busy:
            self.status.set("正在处理上一项任务，请稍候。")
            return
        try:
            function()
        except Exception as error:
            self.status.set("操作失败：" + safe_error(error))
            messagebox.showerror("操作失败", "错误类别：" + safe_error(error) + "\n请根据使用手册检查；详细凭据不写入日志。", parent=self)

    def background(self, function, done=None):
        self.busy = True
        self.status.set("正在本机处理，请稍候…")
        def work():
            try:
                result = function()
                self.events.put((True, result, done))
            except Exception as error:
                self.events.put((False, safe_error(error), done))
        threading.Thread(target=work, daemon=True).start()

    def poll(self):
        try:
            ok, result, done = self.events.get_nowait()
            self.busy = False
            if ok:
                self.status.set("本机处理完成。")
                if done:
                    self.action(lambda: done(result))
                else:
                    self.show(self.page)
            else:
                self.status.set("处理失败：" + result)
                messagebox.showerror("处理失败", "错误类别：" + result, parent=self)
        except queue.Empty:
            pass
        self.after(120, self.poll)

    def save(self, refresh=True):
        self.controller.save()
        self.status.set("已保存。策略和固定选择会在下次订阅更新时保留。")
        if refresh:
            self.show(self.page)

    def selected(self, tree, multiple=False):
        ids = list(tree.selection())
        if not ids:
            raise ValueError("select_item_first")
        return ids if multiple else ids[0]

    def page_0(self):
        self.note("管理独立的聚合来源。读取客户端仅提取所选订阅；禁用或删除不会修改原机场配置。")
        self.toolbar([("添加来源", self.source_dialog), ("读取客户端", self.client_dialog), ("更新全部", lambda: self.background(self.controller.update)),
                      ("更新所选", lambda: self.background(lambda: self.controller.update(self.selected(self.source_tree)))),
                      ("编辑", lambda: self.source_dialog(self.selected(self.source_tree))), ("启用 / 禁用", self.toggle_source), ("删除", self.delete_source)])
        self.source_tree = self.table([("name", "机场 / 来源", 210), ("kind", "方式", 85), ("enabled", "启用", 60), ("count", "节点", 55), ("status", "更新状态", 130), ("traffic", "可获取用量 / 总量", 150), ("expiry", "有效期", 95)])
        for source in self.state["sources"]:
            metadata = source.get("metadata", {})
            total = metadata.get("total")
            used = (metadata.get("upload", 0) or 0) + (metadata.get("download", 0) or 0)
            traffic = f"{used / 2**30:.1f} / {total / 2**30:.1f} GB" if isinstance(total, (int, float)) and total > 0 else "未提供"
            expiry = "未提供"
            if metadata.get("expire"):
                from datetime import datetime
                try:
                    value = metadata["expire"]
                    expiry = (datetime.fromisoformat(value.replace("Z", "+00:00")) if isinstance(value, str) and "T" in value else datetime.fromtimestamp(float(value))).strftime("%Y-%m-%d")
                except (ValueError, OSError, OverflowError):
                    pass
            status = {"ok": "有效", "stale": "失败 · 保留缓存", "unavailable": "无有效缓存", "not_checked": "待更新"}.get(source.get("status"), source.get("status", "待更新"))
            error = source.get("error") or source.get("error_category")
            if error:
                status += " · " + str(error)
            count = sum(r["source_id"] == source["id"] for r in self.state["records"])
            self.source_tree.insert("", "end", iid=source["id"], values=(safe_display(source["name"]), source["kind"], "是" if source.get("enabled", True) else "否", count, status, traffic, expiry))
        self.source_tree.bind("<Double-1>", lambda _: self.action(lambda: self.source_dialog(self.selected(self.source_tree))))

    def toggle_source(self):
        sid = self.selected(self.source_tree)
        source = next(s for s in self.state["sources"] if s["id"] == sid)
        source_manager.edit_source(self.state, sid, {"enabled": not source.get("enabled", True)})
        self.save()

    def delete_source(self):
        sid = self.selected(self.source_tree)
        if messagebox.askyesno("删除聚合来源", "删除本应用中的来源和缓存？固定节点 ID 会保留为缺失提示，原客户端保持原样。", parent=self):
            source_manager.remove_source(self.state, sid)
            self.save()

    def dialog(self, title, size="760x660"):
        dialog = tk.Toplevel(self)
        dialog.title(title)
        width, height = map(int, size.split("x"))
        width, height = min(width, self.winfo_screenwidth() - 60), min(height, self.winfo_screenheight() - 80)
        left = max(0, min(self.winfo_rootx() + (self.winfo_width() - width) // 2, self.winfo_screenwidth() - width))
        top = max(0, min(self.winfo_rooty() + (self.winfo_height() - height) // 2, self.winfo_screenheight() - height - 40))
        dialog.geometry(f"{width}x{height}+{left}+{top}")
        dialog.minsize(650, 500)
        dialog.transient(self)
        dialog.grab_set()
        dialog.configure(bg=BG)
        frame = ttk.Frame(dialog, padding=20)
        frame.pack(fill="both", expand=True)
        return dialog, frame

    def field(self, parent, label, value="", choices=None, secret=False):
        row = ttk.Frame(parent)
        row.pack(fill="x", pady=5)
        ttk.Label(row, text=label, width=15).pack(side="left")
        variable = tk.StringVar(value=str(value))
        if choices is not None:
            widget = ttk.Combobox(row, textvariable=variable, values=choices, state="readonly")
        else:
            widget = ttk.Entry(row, textvariable=variable, show="●" if secret else "")
        widget.pack(side="left", fill="x", expand=True)
        return variable

    def textfield(self, parent, label, text="", height=5):
        ttk.Label(parent, text=label).pack(anchor="w", pady=(10, 5))
        box = tk.Text(parent, height=height, wrap="word", font=("Microsoft YaHei UI", 10), relief="solid", bd=1)
        box.insert("1.0", text)
        box.pack(fill="both", expand=True)
        return box

    def source_dialog(self, sid=None):
        source = next((s for s in self.state["sources"] if s["id"] == sid), {})
        dialog, frame = self.dialog("编辑来源" if sid else "添加来源", "720x550")
        name = self.field(frame, "机场名称", source.get("name", ""))
        kind = self.field(frame, "来源方式", source.get("kind", "url"), ["url", "file", "node"])
        value = self.field(frame, "URL（隐藏输入）", "", secret=True)
        path = self.field(frame, "本地 YAML 路径", source.get("path", ""))
        ttk.Button(frame, text="选择 YAML 文件", command=lambda: path.set(filedialog.askopenfilename(parent=dialog, filetypes=[("YAML", "*.yaml *.yml"), ("全部文件", "*.*")]) or path.get())).pack(anchor="e", pady=4)
        interval = self.field(frame, "更新周期（秒）", source.get("interval", 3600))
        ttk.Label(frame, text="已有 URL 留空表示保留。独立节点在下方输入 YAML 列表，只在本机解析保存。", style="Muted.TLabel", wraplength=650).pack(anchor="w", pady=7)
        nodes = self.textfield(frame, "独立节点 YAML（kind=node）", "", height=4)
        def submit():
            item = {"name": name.get().strip(), "kind": kind.get(), "interval": int(interval.get()), "enabled": source.get("enabled", True)}
            if kind.get() == "url":
                if value.get().strip():
                    item["url"] = value.get().strip()
                elif not sid:
                    raise ValueError("subscription_url_required")
            elif kind.get() == "file":
                item["path"] = path.get().strip()
            else:
                import yaml
                text = nodes.get("1.0", "end").strip()
                if text:
                    payload = yaml.safe_load(text)
                    item["payload"] = {"proxies": payload} if isinstance(payload, list) else payload
                elif not sid:
                    raise ValueError("node_yaml_required")
            if sid:
                source_manager.edit_source(self.state, sid, item)
                added_id = sid
            else:
                added_id = source_manager.add_source(self.state, item)
            self.controller.save()
            dialog.destroy()
            self.show("订阅来源")
            if item["kind"] in {"file", "node"} and not self.controller.demo:
                self.background(lambda: self.controller.update(added_id))
        self.toolbar([("保存来源", submit), ("取消", dialog.destroy)], frame)

    def client_dialog(self):
        def ready(clients):
            self.clients = clients
            dialog, frame = self.dialog("选择客户端中的来源", "800x570")
            ttk.Label(frame, text="仅读取与导入勾选项，不修改客户端。未识别的便携目录可在设置页手动指定。", wraplength=720).pack(anchor="w", pady=(0, 12))
            tree = self.table([("client", "客户端", 150), ("name", "配置名称", 280), ("kind", "方式", 80)], frame)
            entries = {}
            for client in clients:
                for profile in client.get("profiles", []):
                    key = str(len(entries))
                    entries[key] = {"client_id": client["id"], "profile_id": profile["id"]}
                    tree.insert("", "end", iid=key, values=(client.get("name", client["id"]), safe_display(profile.get("name", "配置")), profile.get("kind", "")))
            def submit():
                selections = [entries[i] for i in self.selected(tree, True)]
                dialog.destroy()
                def import_local():
                    result = discovery.import_profiles(self.state, selections, clients)
                    self.controller.save()
                    return result
                self.background(import_local)
            self.toolbar([("导入选中来源", submit), ("取消", dialog.destroy)], frame)
        dirs = self.state.get("settings", {}).get("config_dirs")
        self.background(lambda: discovery.discover_clients(dirs), ready)

    def page_1(self):
        self.note("地区列表示机场名称标注或人工分类。入口地区、真实出口和线路属性分别展示；未检测不会标记为可用。")
        bar = self.toolbar([("全部选中", lambda: self.node_tree.selection_set(self.node_tree.get_children())), ("批量排除", lambda: self.node_change({"exclude": True})),
                            ("恢复启用", lambda: self.node_change({"exclude": False, "enabled": True})), ("修改名称 / 地区", self.node_dialog), ("加入固定组", self.add_fixed), ("检测完整路径", self.probe_dialog)])
        filters = ttk.Frame(self.body)
        filters.grid(row=3, column=0, sticky="nsew")
        filter_bar = ttk.Frame(filters)
        filter_bar.pack(fill="x", pady=(0, 10))
        self.node_filters = {}
        options = {"source": ["全部机场"] + [s["name"] for s in self.state["sources"]], "region": ["全部地区"] + list(REGIONS),
                   "protocol": ["全部协议"] + sorted({r["protocol"] for r in self.state["records"]}),
                   "available": ["全部状态", "未检测", "已验证单跳", "已验证链式", "已排除"], "line": ["全部线路标注", "residential", "native_ip", "transit_route", "dedicated_route"]}
        for key, choices in options.items():
            var = tk.StringVar(value=choices[0])
            combo = ttk.Combobox(filter_bar, textvariable=var, values=choices, width=12, state="readonly")
            combo.pack(side="left", padx=(0, 5))
            combo.bind("<<ComboboxSelected>>", lambda _: self.refresh_nodes())
            self.node_filters[key] = var
        self.search = tk.StringVar()
        entry = ttk.Entry(filter_bar, textvariable=self.search, width=18)
        entry.pack(side="left", fill="x", expand=True, padx=(5, 0))
        self.search.trace_add("write", lambda *_: self.refresh_nodes())
        self.node_tree = self.table([("name", "显示名称", 220), ("source", "机场", 95), ("original", "原始名称", 170), ("region", "标注地区", 75), ("protocol", "协议", 90), ("single", "单跳", 75), ("chain", "链式", 75), ("entry", "入口地区", 80), ("exit", "单跳出口", 80), ("chain_exit", "链式出口", 80), ("enabled", "启用", 55)], filters)
        self.refresh_nodes()
        self.node_tree.bind("<Double-1>", lambda _: self.action(self.node_dialog))

    def refresh_nodes(self):
        selected = self.node_tree.selection()
        self.node_tree.delete(*self.node_tree.get_children())
        filters = {k: v.get() for k, v in self.node_filters.items()}
        enabled_sources = {s["id"] for s in self.state["sources"] if s.get("enabled", True)}
        for r in self.state["records"]:
            correction = self.state.get("overrides", {}).get(r["id"], {})
            enabled = r["source_id"] in enabled_sources and not correction.get("exclude") and correction.get("enabled", True)
            verification = r.get("verification", {})
            name = correction.get("name") or r["name"]
            region = correction.get("region") or r["region"]
            if filters["source"] != "全部机场" and r["source_name"] != filters["source"]:
                continue
            if filters["region"] != "全部地区" and region != filters["region"]:
                continue
            if filters["protocol"] != "全部协议" and r["protocol"] != filters["protocol"]:
                continue
            status = filters["available"]
            if status == "已排除" and enabled:
                continue
            if status == "未检测" and all(_availability(r, connection) != "unmeasured"
                                         for connection in ("single", "chain")):
                continue
            if status == "已验证单跳" and verification.get("single") is not True or status == "已验证链式" and verification.get("chain_compatible") is not True:
                continue
            if filters["line"] != "全部线路标注" and not any(a.get("property") == filters["line"] for a in r.get("attributes", [])):
                continue
            if self.search.get().lower() not in (str(name) + " " + r["original_name"] + " " + r["source_name"]).lower():
                continue
            single = f"{verification['single_ms']} ms" if verification.get("single") and verification.get("single_ms") is not None else "通过" if verification.get("single") else "失败" if verification.get("single") is False else "未检测"
            chain = ("未检测" if verification.get("chain_probe_status") == "unmeasured" else
                f"{verification['chain_ms']} ms" if verification.get("chain_compatible") and verification.get("chain_ms") is not None
                else "通过" if verification.get("chain_compatible") else "失败"
                if verification.get("chain_compatible") is False else "未检测")
            if verification.get("synthetic"):
                single, chain = "模拟 " + single, "模拟 " + chain
            self.node_tree.insert("", "end", iid=r["id"], values=(safe_display(name), safe_display(r["source_name"]), safe_display(r["original_name"]), region, r["protocol"], single, chain,
                r.get("entry_region", {}).get("value", "UNKNOWN"), verification.get("exit_region", "UNKNOWN"), verification.get("chain_exit_region", "UNKNOWN"), "是" if enabled else "否"))
        valid = [i for i in selected if self.node_tree.exists(i)]
        self.node_tree.selection_set(valid)

    def node_change(self, changes):
        self.controller.edit_nodes(self.selected(self.node_tree, True), changes)
        self.refresh_nodes()

    def probe_dialog(self):
        if self.controller.demo:
            self.report("演示路径检测", {"状态": "模拟数据不访问网络", "说明": "演示中的验证记录是虚构数据，真实工作区需要在本机独立检测。"})
            return
        dialog, frame = self.dialog("本机完整路径检测", "730x530")
        names = [g["name"] for g in self.state["groups"] if g.get("connection", "single") == "single"]
        front = self.field(frame, "前置组", "前置节点", names)
        limit = self.field(frame, "本批路径上限（1–48）", 12)
        retry_failed = tk.BooleanVar(value=False)
        ttk.Checkbutton(frame, text="重试已失败路径（先继续未测路径）", variable=retry_failed).pack(anchor="w", pady=6)
        ttk.Label(frame, text="使用已安装的 Mihomo 临时检测所选前置与落地组合。实际 HTTP 完整路径和两个出站依赖分别验证；单跳和链式结果分开保存。不会修改客户端选择。\n\n建议先建立含少量节点的固定前置组。自动前置的全部成员均需有对应验证记录，未覆盖的组合保持不可用。FlClash 专用内核暂仅支持配置校验；完整路径检测请选择已安装的 Mihomo / Verge 内核。", wraplength=650, style="Muted.TLabel").pack(anchor="w", pady=24)
        def submit():
            from .probe import probe_workspace
            core = self.state["settings"].get("core_path", "")
            count = int(limit.get())
            selected_front = front.get()
            retry = retry_failed.get()
            dialog.destroy()
            def work():
                result = probe_workspace(self.state, core, selected_front, count,
                                         runtime_root=self.controller.root / "probes", retry_failed=retry)
                self.controller.save()
                return result
            self.background(work, lambda result: self.report("完整路径检测结果", result))
        self.toolbar([("开始本机检测", submit), ("取消", dialog.destroy)], frame)

    def node_dialog(self):
        node_id = self.selected(self.node_tree)
        record = next(r for r in self.state["records"] if r["id"] == node_id)
        dialog, frame = self.dialog("修改节点分类", "700x520")
        correction = self.state["overrides"].get(node_id, {})
        name = self.field(frame, "自定义名称", correction.get("name", ""))
        region = self.field(frame, "人工地区分类", correction.get("region", record["region"]), list(REGIONS))
        ttk.Label(frame, text="原名：" + safe_display(record["original_name"]), wraplength=620).pack(anchor="w", pady=12)
        claims = [a.get("value", "") + "（来源标注，未验证）" for a in record.get("attributes", [])]
        ttk.Label(frame, text="属性依据：" + ("；".join(claims) or "没有线路属性证据") + "\n人工分类不会改变真实出口验证记录。连接参数和原始名称完整保存在加密缓存中。", wraplength=620, style="Muted.TLabel").pack(anchor="w")
        def submit():
            self.controller.edit_nodes([node_id], {"name": name.get().strip(), "region": region.get()})
            dialog.destroy()
            self.refresh_nodes()
        self.toolbar([("保存", submit), ("取消", dialog.destroy)], frame)

    def add_fixed(self):
        ids = self.selected(self.node_tree, True)
        dialog, frame = self.dialog("加入固定节点组", "680x500")
        names = [g["name"] for g in self.state["groups"] if g.get("mode") == "fixed"]
        choice = self.field(frame, "目标固定组", names[0] if names else "", names)
        new_name = self.field(frame, "或新建组名称", "固定节点")
        ttk.Label(frame, text=f"已勾选 {len(ids)} 个节点。固定组只保存这些 ID；订阅中新出现的节点不会自动加入。", wraplength=600).pack(anchor="w", pady=20)
        def submit():
            if choice.get():
                item = next(g for g in self.state["groups"] if g["name"] == choice.get())
                item["node_ids"] = list(dict.fromkeys(item.get("node_ids", []) + ids))
            else:
                self.state["groups"].append(group(new_name.get().strip(), mode="fixed", node_ids=ids))
            self.save()
            dialog.destroy()
        self.toolbar([("保存固定选择", submit), ("取消", dialog.destroy)], frame)

    def page_2(self):
        self.note("模板可以修改或删除。成员来源和连接方式独立配置；链式候选要求实际完整路径验证，空池默认 REJECT。")
        self.toolbar([("新建组", self.group_dialog), ("编辑", lambda: self.group_dialog(self.selected(self.group_tree))), ("复制", self.copy_group),
                      ("删除", lambda: self.delete_item("groups", self.group_tree)), ("上移", lambda: self.move_item("groups", self.group_tree, -1)),
                      ("下移", lambda: self.move_item("groups", self.group_tree, 1)), ("依赖预览", self.graph), ("检查", self.check_groups)])
        self.group_tree = self.table([("name", "策略组", 210), ("type", "方式", 110), ("connection", "连接", 100), ("mode", "选择规则", 105), ("count", "当前候选", 80), ("refs", "引用策略组", 230), ("hidden", "隐藏", 50)])
        for item in self.state["groups"]:
            count = len(eligible_nodes(self.state, item)) + len(item.get("references", []))
            self.group_tree.insert("", "end", iid=item["id"], values=(item["name"], item["type"], {"single": "单跳", "native": "原生链式", "chain": "自定义链式"}.get(item.get("connection", "single")), "固定勾选" if item.get("mode") == "fixed" else "动态筛选", count, "、".join(item.get("references", [])), "是" if item.get("hidden") else "否"))
        self.group_tree.bind("<Double-1>", lambda _: self.action(lambda: self.group_dialog(self.selected(self.group_tree))))

    def copy_group(self):
        item = copy.deepcopy(next(g for g in self.state["groups"] if g["id"] == self.selected(self.group_tree)))
        item.update(id=identifier("group"), name=item["name"] + " 副本")
        self.state["groups"].append(item)
        self.save()

    def delete_item(self, key, tree):
        iid = self.selected(tree)
        if messagebox.askyesno("删除", "删除此项？引用检查会提示受影响的其他组和业务。", parent=self):
            self.state[key] = [g for g in self.state[key] if g["id"] != iid]
            self.save()

    def move_item(self, key, tree, direction):
        iid = self.selected(tree)
        items = self.state[key]
        index = next(i for i, g in enumerate(items) if g["id"] == iid)
        target = index + direction
        if 0 <= target < len(items):
            items[index], items[target] = items[target], items[index]
            self.save()

    def group_dialog(self, gid=None):
        item = copy.deepcopy(next((g for g in self.state["groups"] if g["id"] == gid), group("新策略组")))
        dialog, frame = self.dialog("编辑策略组", "860x730")
        notebook = ttk.Notebook(frame)
        notebook.pack(fill="both", expand=True)
        tabs = [ttk.Frame(notebook, padding=12) for _ in range(3)]
        for tab, label in zip(tabs, ["基本与筛选", "固定成员与引用", "测速与链式"]):
            notebook.add(tab, text=label)
        fields = {}
        for key, label, choices in [("name", "组名称", None), ("type", "类型", ["select", "url-test", "fallback", "load-balance"]), ("mode", "节点纳入方式", ["dynamic", "fixed"]), ("connection", "连接方式", ["single", "native", "chain"]), ("icon", "图标路径 / URL", None)]:
            fields[key] = self.field(tabs[0], label, item.get(key, ""), choices)
        hidden = tk.BooleanVar(value=item.get("hidden", False))
        ttk.Checkbutton(tabs[0], text="在客户端隐藏此辅助组", variable=hidden).pack(anchor="w", pady=8)
        filters = item.get("filter", {})
        for key, label in [("sources", "机场 ID（逗号分隔）"), ("regions", "地区代码（逗号）"), ("protocols", "协议（逗号）"), ("search", "名称包含"), ("line", "线路标注包含")]:
            value = filters.get(key, []) if key in {"sources", "regions", "protocols"} else filters.get(key, "")
            fields["filter_" + key] = self.field(tabs[0], label, ",".join(value) if isinstance(value, list) else value)
        fields["filter_availability"] = self.field(tabs[0], "可用性条件", filters.get("availability", "all"), ["all", "passed", "unmeasured", "failed"])
        ttk.Label(tabs[0], text="机场 ID：" + "；".join(s["name"] + " = " + s["id"] for s in self.state["sources"]), wraplength=740, style="Muted.TLabel").pack(anchor="w", pady=7)
        ttk.Label(tabs[1], text="固定模式只使用下方勾选的节点；动态模式使用筛选条件。节点 ID 在更新后保留。", wraplength=720).pack(anchor="w", pady=(0, 8))
        node_box = tk.Listbox(tabs[1], selectmode="extended", exportselection=False, font=("Microsoft YaHei UI", 10), height=8)
        node_box.pack(fill="both", expand=True)
        records = self.state["records"]
        for index, record in enumerate(records):
            node_box.insert("end", safe_display(record["name"]))
            if record["id"] in item.get("node_ids", []):
                node_box.selection_set(index)
        missing = [nid for nid in item.get("node_ids", []) if nid not in {r["id"] for r in records}]
        ttk.Label(tabs[1], text=f"缺失固定节点 {len(missing)} 个：会保留 ID，等待订阅恢复。", style="Muted.TLabel").pack(anchor="w", pady=8)
        refs = [g["name"] for g in self.state["groups"] if g["id"] != gid] + ["DIRECT", "REJECT"]
        ref_box = tk.Listbox(tabs[1], selectmode="extended", exportselection=False, font=("Microsoft YaHei UI", 10), height=6)
        ref_box.pack(fill="both", expand=True)
        for index, name in enumerate(refs):
            ref_box.insert("end", name)
            if name in item.get("references", []):
                ref_box.selection_set(index)
        ttk.Label(tabs[1], text="候选顺序可在高级设置中填写。组引用会连带影响关联业务。", style="Muted.TLabel").pack(anchor="w", pady=8)
        for key, label in [("front", "前置节点 / 组"), ("test_url", "测速地址"), ("interval", "周期（秒）"), ("timeout", "超时（毫秒）"), ("tolerance", "切换容差（毫秒）"), ("default", "默认选择 / 候选名"), ("strategy", "负载均衡策略")]:
            choices = [g["name"] for g in self.state["groups"] if g["id"] != gid] + [r["name"] for r in records] + ["DIRECT"] if key == "front" else ["consistent-hashing", "round-robin", "sticky-sessions"] if key == "strategy" else None
            fields[key] = self.field(tabs[2], label, item.get(key, ""), choices)
        fields["empty"] = self.field(tabs[2], "空候选处理", item.get("empty", "REJECT"), ["REJECT", "error"])
        order = self.textfield(tabs[2], "候选顺序（每行一个节点名或组名，可留空）", "\n".join(item.get("candidate_order", [])), height=3)
        def submit():
            old = item["name"]
            for key, variable in fields.items():
                if not key.startswith("filter_"):
                    item[key] = int(variable.get()) if key in {"interval", "timeout", "tolerance"} else variable.get().strip()
            item["filter"] = {key: [x.strip() for x in fields["filter_" + key].get().split(",") if x.strip()] for key in ("sources", "regions", "protocols")}
            item["filter"].update({key: fields["filter_" + key].get() for key in ("search", "line", "availability")})
            item["node_ids"] = [records[i]["id"] for i in node_box.curselection()] + missing
            item["references"] = [refs[i] for i in ref_box.curselection()]
            item["candidate_order"] = [line.strip() for line in order.get("1.0", "end").splitlines() if line.strip()]
            item["hidden"] = hidden.get()
            if gid:
                index = next(i for i, g in enumerate(self.state["groups"]) if g["id"] == gid)
                self.state["groups"][index] = item
                if old != item["name"]:
                    for g in self.state["groups"]:
                        g["references"] = [item["name"] if ref == old else ref for ref in g.get("references", [])]
                        if g.get("front") == old:
                            g["front"] = item["name"]
                    for b in self.state["businesses"]:
                        if b["policy"] == old:
                            b["policy"] = item["name"]
            else:
                self.state["groups"].append(item)
            self.controller.save()
            dialog.destroy()
            self.show("策略组")
        self.toolbar([("保存策略组", submit), ("取消", dialog.destroy)], frame)

    def check_groups(self):
        issues = self.controller.validate()
        self.report("配置模型检查", {"issues": issues, "scope": "引用、循环、空池及规则；真实连接另行检测"})

    def graph(self):
        dialog, frame = self.dialog("策略组依赖预览", "880x650")
        ttk.Label(frame, text="箭头指向被引用的组。改变共享策略会影响沿箭头反向关联的业务。", wraplength=760).pack(anchor="w", pady=(0, 12))
        canvas = tk.Canvas(frame, bg="white", highlightthickness=0)
        canvas.pack(fill="both", expand=True)
        groups = self.state["groups"]
        positions = {g["name"]: (140 + i % 3 * 250, 40 + i // 3 * 80) for i, g in enumerate(groups)}
        edges = dependency_edges(self.state)
        for edge in edges:
            if isinstance(edge, dict):
                left, right = edge.get("from", edge.get("source")), edge.get("to", edge.get("target"))
            else:
                left, right = edge[:2]
            if left in positions and right in positions:
                canvas.create_line(*positions[left], *positions[right], fill="#8ca7bb", arrow="last", width=2)
        for name, (x, y) in positions.items():
            canvas.create_rectangle(x - 105, y - 18, x + 105, y + 18, fill="#e4f1ed", outline="#92bcb3")
            canvas.create_text(x, y, text=name, fill=INK, width=205, font=("Microsoft YaHei UI", 10))
        canvas.configure(scrollregion=canvas.bbox("all"))
        scrollbar = ttk.Scrollbar(frame, orient="vertical", command=canvas.yview)
        scrollbar.pack(side="right", fill="y")
        canvas.configure(yscrollcommand=scrollbar.set)

    def page_3(self):
        self.note("按列表顺序匹配。每个业务可关联共享策略或固定节点；共享组变更会影响列出的全部业务。")
        self.toolbar([("新增业务", self.business_dialog), ("编辑", lambda: self.business_dialog(self.selected(self.business_tree))),
                      ("删除", lambda: self.delete_item("businesses", self.business_tree)), ("上移", lambda: self.move_item("businesses", self.business_tree, -1)),
                      ("下移", lambda: self.move_item("businesses", self.business_tree, 1)), ("检查规则", self.check_groups)])
        self.business_tree = self.table([("order", "优先级", 65), ("name", "业务组", 160), ("policy", "策略 / 固定出口", 240), ("rules", "规则数", 75), ("shared", "共享影响", 230), ("enabled", "启用", 55)])
        for index, b in enumerate(self.state["businesses"]):
            shared = [i["name"] for i in self.state["businesses"] if i["policy"] == b["policy"] and i["id"] != b["id"] and i.get("enabled", True)]
            self.business_tree.insert("", "end", iid=b["id"], values=(index + 1, b["name"], b["policy"], len(b["rules"]), "、".join(shared) or "独立", "是" if b.get("enabled", True) else "否"))
        self.business_tree.bind("<Double-1>", lambda _: self.action(lambda: self.business_dialog(self.selected(self.business_tree))))

    def business_dialog(self, bid=None):
        item = copy.deepcopy(next((b for b in self.state["businesses"] if b["id"] == bid), {"id": identifier("business"), "name": "新业务", "policy": "全机场聚合", "rules": [], "enabled": True}))
        dialog, frame = self.dialog("编辑业务分流", "770x630")
        name = self.field(frame, "业务名称", item["name"])
        policy = self.field(frame, "关联策略 / 节点", item["policy"], [g["name"] for g in self.state["groups"]] + [r["name"] for r in self.state["records"]] + ["DIRECT", "REJECT"])
        enabled = tk.BooleanVar(value=item.get("enabled", True))
        ttk.Checkbutton(frame, text="启用此业务", variable=enabled).pack(anchor="w", pady=8)
        ttk.Label(frame, text="每行一条匹配条件，不填策略目标。例如 DOMAIN-SUFFIX,example.org 或 IP-CIDR,192.0.2.0/24,no-resolve。MATCH 只能作为最终兜底。", wraplength=690, style="Muted.TLabel").pack(anchor="w", pady=10)
        rules = self.textfield(frame, "匹配规则", "\n".join(item["rules"]), height=12)
        def submit():
            item.update(name=name.get().strip(), policy=policy.get(), enabled=enabled.get(), rules=[line.strip() for line in rules.get("1.0", "end").splitlines() if line.strip()])
            if bid:
                self.state["businesses"][next(i for i, b in enumerate(self.state["businesses"]) if b["id"] == bid)] = item
            else:
                position = next((i for i, b in enumerate(self.state["businesses"]) if "MATCH" in b["rules"]), len(self.state["businesses"]))
                self.state["businesses"].insert(position, item)
            self.controller.save()
            dialog.destroy()
            self.show("业务分流")
        self.toolbar([("保存业务规则", submit), ("取消", dialog.destroy)], frame)

    def page_4(self):
        self.note("先生成摘要与差异，再校验并导出。历史回滚只恢复本应用的版本；导入和激活由客户端完成。")
        self.toolbar([("生成并校验", lambda: self.background(self.controller.prepare, self.generated)), ("导出 / 客户端导入", self.export_dialog),
                      ("另选导出目录", self.choose_export_directory),
                      ("保存历史版本", lambda: self.background(self.controller.commit)), ("回滚所选", self.rollback), ("打开文件夹", self.open_data)])
        pane = ttk.Panedwindow(self.body, orient="vertical")
        pane.grid(row=3, column=0, sticky="nsew")
        summary = ttk.Frame(pane, padding=(0, 0, 0, 12))
        pane.add(summary, weight=2)
        self.generation_text = tk.Text(summary, wrap="word", height=11, font=("Microsoft YaHei UI", 10), bg="white", relief="flat", padx=15, pady=15)
        self.generation_text.pack(fill="both", expand=True)
        result = self.controller.generation
        text = self.generation_description(result)
        self.generation_text.insert("1.0", text)
        self.generation_text.configure(state="disabled")
        versions = ttk.Frame(pane)
        pane.add(versions, weight=1)
        self.history_tree = self.table([("version", "历史版本", 190), ("target", "目标", 110), ("status", "校验", 160)], versions)
        for i, version in enumerate(self.controller.history()):
            vid = version.get("version_id", version.get("id", version.get("version", str(i))))
            self.history_tree.insert("", "end", iid=str(vid), values=(vid, version.get("target", ""), "已校验"))

    def generation_description(self, result):
        if not result:
            return "尚未生成配置。\n\n请在设置中选择目标客户端和本机内核，然后点击“生成并校验”。"
        summary, validation = result.get("summary", {}), result.get("validation", {})
        lines = ["配置摘要"]
        if summary.get("historical_version"):
            lines.append("已回滚至历史版本：" + summary["historical_version"])
        else:
            lines.append(f"启用来源 {summary.get('sources', 0)} 个 · 节点 {summary.get('nodes', 0)} 个 · 策略组 {summary.get('groups', 0)} 个")
            lines.append(f"业务 {summary.get('businesses', 0)} 组 · 规则 {summary.get('rules', 0)} 条 · 原生链式节点 {summary.get('native_nodes', 0)} 个 · 自定义链式副本 {summary.get('custom_chain_instances', 0)} 个")
        core = validation.get("core_ok")
        lines.extend(["", "校验：结构" + ("通过" if validation.get("structural_ok") else "未通过") + "；目标内核" + ("通过" if core is True else "未通过" if core is False else "未执行")])
        if validation.get("core_version"):
            lines.append("内核版本：" + validation["core_version"])
        if validation.get("target") == "flclash":
            lines.append("FlClash 静态接口通过后，仍需在客户端核对导入和实际候选加载。")
        changes = result.get("changes", {})
        previous, current = changes.get("previous", {}), changes.get("current", {})
        if previous:
            changed = [f"{label} {previous.get(key, 0)} → {current.get(key, 0)}" for key, label in [("sources", "来源"), ("nodes", "节点"), ("groups", "策略"), ("rules", "规则")] if previous.get(key) != current.get(key)]
            lines.append("与上次草稿：" + ("；".join(changed) if changed else "数量一致，" + ("配置内容有变化" if changes.get("content_changed") else "配置内容一致")))
        if result.get("revision") != self.controller._revision():
            lines.append("编辑内容已变化，需要重新生成后再导出。")
        warnings = result.get("warnings", [])
        if warnings:
            lines.extend(["", "需要关注："] + ["• " + (w.get("group", "") + "：" if w.get("group") else "") + w.get("message", w.get("code", "")) for w in warnings[:8]])
            if len(warnings) > 8:
                lines.append(f"另有 {len(warnings) - 8} 项，请在策略组页检查。")
        if validation.get("errors"):
            lines.append("校验错误：" + "、".join(validation["errors"]))
        lines.extend(["", "草稿文件：" + result.get("config_path", ""), "真实 GUI 导入和网络效果需在客户端核对；本应用不会自动切换线路。"])
        return "\n".join(lines)

    def generated(self, result):
        self.show("配置管理")
        validation = result.get("validation", {})
        self.status.set("生成完成 · " + ("内核校验通过，可导出。" if validation.get("core_ok") else "内核校验未通过 / 未执行，请核对设置；草稿仍保留。"))

    def export_dialog(self):
        self.background(self.controller.export, lambda result: self.report("导出与客户端导入", result))

    def choose_export_directory(self):
        destination = filedialog.askdirectory(title="选择其他导出目录（最终 YAML 直接放入此目录）",
                                              initialdir=self.controller.default_output_directory(), parent=self)
        if destination:
            self.background(lambda: self.controller.export(destination), lambda result: self.report("导出与客户端导入", result))

    def rollback(self):
        vid = self.selected(self.history_tree)
        def ready(result):
            self.show("配置管理")
            self.report("版本回滚", result)
        self.background(lambda: self.controller.rollback(vid), ready)

    def open_data(self):
        os.startfile(str(self.controller.root))

    def page_5(self):
        self.note("客户端无需运行即可编辑。使用已安装的目标内核进行本机校验；本应用不安装或运行常驻代理内核。")
        form = ttk.Frame(self.body)
        form.grid(row=3, column=0, sticky="new")
        settings = self.state["settings"]
        target = self.field(form, "目标客户端", settings.get("target", "mihomo"), ["mihomo", "flclash", "verge"])
        core = self.field(form, "校验内核路径", settings.get("core_path", ""))
        ttk.Button(form, text="选择已安装的内核 EXE", command=lambda: core.set(filedialog.askopenfilename(parent=self, filetypes=[("内核", "*.exe")]) or core.get())).pack(anchor="e", pady=6)
        fl = self.field(form, "FlClash 配置目录", settings.get("config_dirs", {}).get("flclash", ""))
        cv = self.field(form, "Verge 配置目录", settings.get("config_dirs", {}).get("verge", ""))
        ttk.Label(form, text="留空使用自动发现；便携安装可手动指定配置目录。URL、节点参数及缓存整体采用当前 Windows 用户的 DPAPI 加密。导出 YAML 由客户端读取，文件本身包含连接凭据。", wraplength=800, style="Muted.TLabel").pack(anchor="w", pady=20)
        def submit():
            settings.update(target=target.get(), core_path=core.get().strip(), config_dirs={key: value for key, value in {"flclash": fl.get().strip(), "verge": cv.get().strip()}.items() if value})
            self.save()
        def autodetect():
            def ready(clients):
                self.clients = clients
                match = next((c for c in clients if c["id"] == target.get() and c.get("core_path")), None)
                if match:
                    core.set(match["core_path"])
                self.report("客户端自动发现", [{"client": c.get("name", c["id"]), "installed": c.get("installed"), "profiles": len(c.get("profiles", [])), "core_detected": bool(c.get("core_path"))} for c in clients])
            self.background(lambda: discovery.discover_clients(settings.get("config_dirs")), ready)
        self.toolbar([("保存设置", submit), ("自动发现客户端", autodetect), ("打开使用说明", self.open_help)], form)

    def open_help(self):
        path = Path(__file__).resolve().parent.parent / "docs" / "legacy" / "Python桌面版使用说明.md"
        if path.exists():
            os.startfile(str(path))
        else:
            self.report("使用说明", {"入口": "订阅来源 → 节点 → 策略组 → 业务 → 配置管理", "导入": "生成并通过目标内核校验后导出，在客户端导入本地 standalone.yaml 并自行使用。"})

    def report(self, title, result):
        dialog, frame = self.dialog(title, "850x650")
        box = self.textfield(frame, "本机处理结果（凭据不会显示）", json.dumps(result, ensure_ascii=False, indent=2, default=str), height=20)
        box.configure(state="disabled")
        self.toolbar([("关闭", dialog.destroy)], frame)

    def close(self):
        if self.busy:
            messagebox.showinfo("正在处理", "请等待当前更新或校验结束后关闭。", parent=self)
            return
        self.action(lambda: self.controller.save())
        self.destroy()


def run(data_root, demo=False):
    app = App(data_root, demo)
    app.mainloop()
