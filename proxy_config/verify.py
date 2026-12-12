"""Independent local acceptance, with safe outputs and no model/service dependency."""
from __future__ import annotations

import argparse
import json
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from .adapters import validate_bundle, installed_cores
from .compiler import compile_workspace, validate_workspace
from .discovery import discover_clients
from .model import default_workspace, demo_workspace
from .storage import Vault


def verify(root, demo=False, core_path=None, target="mihomo"):
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    workspace = demo_workspace() if demo else Vault(root).load(default_workspace())
    sources = workspace.get("sources", [])
    report = {"date": datetime.now(timezone.utc).isoformat(timespec="seconds"), "synthetic_data": demo,
              "target": target, "sources": len(sources), "enabled_sources": sum(s.get("enabled", True) for s in sources),
              "nodes": len(workspace.get("records", [])), "model_issues": validate_workspace(workspace),
              "clients": [], "gui_import_tested": False, "real_subscription_network_tested": False,
              "client_selection_changed": False, "original_client_files_changed": False}
    # Metadata is deliberately reduced before printing or saving a report.
    for client in discover_clients():
        report["clients"].append({"client": client["id"], "installed": client.get("installed", False),
                                  "profiles_readable": client.get("profiles_readable", False), "core_found": bool(client.get("core_path"))})
    draft = Path(tempfile.mkdtemp(prefix="acceptance-", dir=root))
    try:
        built = compile_workspace(workspace, draft, target)
        report["generation"] = built["summary"]
        report["validation"] = validate_bundle(built["config_path"], core_path, target)
        report["success"] = report["validation"].get("structural_ok") is True and report["validation"].get("core_ok") is True
    except Exception as error:
        code = str(error)
        report["success"] = False
        report["error_category"] = code if code.isascii() and code.replace("_", "").isalnum() else type(error).__name__
    report["limits"] = ["实际内核解析不等于客户端 GUI 已导入并激活。", "演示验证不证明真实订阅、住宅属性、真实地区或网络效果。", "链式路径需要在本机节点页执行完整路径检测。"]
    (root / "acceptance.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    return report


def main():
    parser = argparse.ArgumentParser(description="Proxy Config 本机脱敏验收")
    parser.add_argument("--demo", action="store_true")
    parser.add_argument("--data-dir", type=Path, default=Path(__file__).resolve().parent.parent / "data" / "proxy-config")
    parser.add_argument("--target", choices=["mihomo", "flclash", "verge"], default="mihomo")
    parser.add_argument("--core-path", type=Path)
    args = parser.parse_args()
    report = verify(args.data_dir, args.demo, args.core_path, args.target)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["success"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
