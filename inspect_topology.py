"""Read topology locally and emit counts only, never nodes or credentials."""
from __future__ import annotations

import json
import os
from pathlib import Path

import yaml

from sources import load_json, parse_payload


def inspect(root: Path) -> dict:
    settings = load_json(root / "settings.json", {})
    records = load_json(root / "state/nodes.json", [])
    results = []
    for source in settings.get("sources", []):
        sid = str(source["id"])
        paths = [root / "cache" / (sid + ".yaml")]
        if source.get("kind") == "file" and source.get("path"):
            paths.append(Path(source["path"]))
        if source.get("profile_path"):
            paths.append(Path(source["profile_path"]))
        path = next((item for item in paths if item.is_file()), None)
        item = {"source_id": sid, "enabled": bool(source.get("enabled", True))}
        if path is None:
            item["status"] = "no_local_data"
            results.append(item)
            continue
        try:
            config = parse_payload(path.read_text(encoding="utf-8-sig"))
            proxies = [p for p in config.get("proxies", []) if isinstance(p, dict)]
            groups = [g for g in config.get("proxy-groups", []) if isinstance(g, dict)]
            proxy_names = {p.get("name") for p in proxies}
            group_names = {g.get("name") for g in groups}
            dialers = [p for p in proxies if p.get("dialer-proxy")]
            targets = {p["dialer-proxy"] for p in dialers}
            target_groups = [g for g in groups if g.get("name") in targets]
            normalized = [r for r in records if r.get("source_id") == sid]
            item.update({
                "status": "ok", "raw_proxy_count": len(proxies),
                "nodes_with_dialer_proxy": len(dialers),
                "dialer_targets_proxy": sum(p["dialer-proxy"] in proxy_names for p in dialers),
                "dialer_targets_group": sum(p["dialer-proxy"] in group_names for p in dialers),
                "dialer_targets_unresolved": sum(p["dialer-proxy"] not in proxy_names | group_names for p in dialers),
                "relay_groups": sum(g.get("type") == "relay" for g in groups),
                "referenced_group_types": {kind: sum(g.get("type") == kind for g in target_groups)
                                           for kind in ("select", "url-test", "fallback", "load-balance", "relay")},
                "referenced_groups_with_proxies": sum(bool(g.get("proxies")) for g in target_groups),
                "referenced_groups_with_use": sum(bool(g.get("use")) for g in target_groups),
                "referenced_groups_include_all": sum(bool(g.get("include-all") or g.get("include-all-proxies")
                                                         or g.get("include-all-providers")) for g in target_groups),
                "referenced_groups_with_filter": sum(bool(g.get("filter")) for g in target_groups),
                "normalized_inherited_dialer_nodes": sum(bool(r.get("inherited_dialer")) for r in normalized),
                "inherited_dialer_in_single_pool": sum(bool(r.get("inherited_dialer") and r.get("single")) for r in normalized),
                "inherited_dialer_chain_candidate_flags": sum(bool(r.get("inherited_dialer") and r.get("chain")) for r in normalized),
            })
        except Exception as error:
            item.update({"status": "inspection_failed", "error_category": type(error).__name__})
        results.append(item)
    return {"sources": results, "raw_nodes_printed": False, "network_tested": False}


if __name__ == "__main__":
    root = Path(os.environ.get("FLCLASH_UNIFIED_DATA_DIR", str(Path(__file__).resolve().parent / "data")))
    try:
        print(json.dumps(inspect(root), ensure_ascii=False, indent=2))
    except Exception as error:
        print(json.dumps({"success": False, "error_category": type(error).__name__}, ensure_ascii=False))
