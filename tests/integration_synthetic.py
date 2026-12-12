"""Installed-core integration checks with synthetic local providers only.

No real app configuration, subscription, cache, credentials or selection is read.
The existing FlClashCore executable is started temporarily with isolated homes.
JSON output contains check labels, booleans, counts and stable error categories.
"""
from __future__ import annotations

import copy
import gc
import hashlib
import json
from pathlib import Path
import shutil
import sqlite3
import sys
import tempfile
import time
import traceback

import yaml

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT))
from client import Core, LocalError, publish, stage_provider_cache
from generator import generate

CORE_EXE = Path(r"C:\Program Files\office91\FlClashCore.exe")


def synthetic_proxy(name, port=9):
    return {"name": name, "type": "ss", "server": "127.0.0.1", "port": port,
            "cipher": "aes-128-gcm", "password": "synthetic-not-a-real-credential"}


def write_yaml(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(data, allow_unicode=True, sort_keys=False), encoding="utf-8")


def make_config(provider):
    return {"mixed-port": 0, "port": 0, "socks-port": 0, "redir-port": 0, "tproxy-port": 0,
            "allow-lan": False, "tun": {"enable": False}, "dns": {"enable": False}, "mode": "rule",
            "proxy-providers": {"synthetic-provider": {"type": "file", "path": provider.as_posix(),
                "interval": 86400, "health-check": {"enable": False}}},
            "proxy-groups": [
                {"name": "测试统一", "type": "select", "use": ["synthetic-provider"], "empty-fallback": "REJECT"},
                {"name": "测试AI", "type": "select", "use": ["synthetic-provider"], "empty-fallback": "REJECT"},
                {"name": "测试Google", "type": "select", "use": ["synthetic-provider"], "empty-fallback": "REJECT"}],
            "profile": {"store-selected": True}, "rules": ["MATCH,REJECT"]}


def as_object(value):
    if isinstance(value, str):
        try:
            return json.loads(value)
        except ValueError:
            return {}
    return value if isinstance(value, (dict, list)) else {}


def entries(value):
    """Collect named objects without exposing their connection parameters."""
    value = as_object(value)
    result = {}
    def visit(obj, key=None):
        if isinstance(obj, dict):
            name = obj.get("name")
            if name:
                result[str(name)] = obj
            elif key and ("all" in obj or "now" in obj):
                result[str(key)] = obj
            for child_key, child in obj.items():
                visit(child, child_key)
        elif isinstance(obj, list):
            for child in obj:
                visit(child)
    visit(value)
    return result


def snapshot(core):
    proxies = as_object(core.call("proxy.list"))
    providers = as_object(core.call("provider.list"))
    proxy_entries = entries(proxies)
    provider_entries = entries(providers)
    group_names = []
    for obj in proxy_entries.values():
        group_names.extend(obj.get("all") or [])
    provider_names = [name for name in provider_entries if name.startswith("SYN_")]
    return {"proxies": proxy_entries, "providers": provider_entries,
            "provider_nodes": set(provider_names), "group_nodes": set(group_names),
            "proxy_top_count": len(proxies) if isinstance(proxies, dict) else 0,
            "proxy_object_count": len(proxy_entries), "provider_object_count": len(provider_entries),
            "proxy_shape_keys": sorted(proxies) if isinstance(proxies, dict) else []}


def wait_snapshot(core, names, timeout=7):
    stop = time.monotonic() + timeout
    result = snapshot(core)
    while not names.issubset(result["provider_nodes"] | result["group_nodes"]):
        if time.monotonic() > stop:
            break
        time.sleep(.15)
        result = snapshot(core)
    return result


def integration():
    results = []; evidence = {}
    def check(name, condition, extra=None):
        item = {"check": name, "passed": bool(condition)}
        if extra:
            item.update(extra)
        results.append(item)
    with tempfile.TemporaryDirectory(prefix="flclash-synthetic-") as temp:
        root = Path(temp)
        home = root / "core-home"
        provider = home / "providers" / "synthetic.yaml"
        write_yaml(provider, {"proxies": [synthetic_proxy("SYN_A"), synthetic_proxy("SYN_B")]})
        config = make_config(provider)
        write_yaml(home / "config.yaml", config)
        with Core(CORE_EXE, home, root) as core:
            core.call("config.setup", {"selected-map": {}, "options": {}}, timeout=60)
            current = wait_snapshot(core, {"SYN_A", "SYN_B"})
            evidence["initial_core"] = {k: current[k] for k in ["proxy_top_count", "proxy_object_count", "provider_object_count", "proxy_shape_keys"]}
            evidence["initial_core"].update({"provider_nodes": len(current["provider_nodes"]), "group_nodes": len(current["group_nodes"])})
            available = current["provider_nodes"] | current["group_nodes"]
            check("installed_core_native_file_provider_load", {"SYN_A", "SYN_B"}.issubset(available))
            core.call("proxy.select", {"group-name": "测试AI", "proxy-name": "SYN_B"})
            core.call("proxy.select", {"group-name": "测试Google", "proxy-name": "SYN_A"})
            selected = snapshot(core)["proxies"]
            check("independent_business_selector_selection", selected.get("测试AI", {}).get("now") == "SYN_B"
                  and selected.get("测试Google", {}).get("now") == "SYN_A")
            write_yaml(provider, {"proxies": [synthetic_proxy("SYN_A"), synthetic_proxy("SYN_B"), synthetic_proxy("SYN_C")]})
            core.call("provider.update", {"name": "synthetic-provider"})
            current = wait_snapshot(core, {"SYN_A", "SYN_B", "SYN_C"})
            check("native_provider_live_node_addition", "SYN_C" in current["provider_nodes"] | current["group_nodes"])
            check("native_provider_preserves_existing_manual_selection", current["proxies"].get("测试AI", {}).get("now") == "SYN_B")
            write_yaml(provider, {"proxies": [synthetic_proxy("SYN_B", port=19), synthetic_proxy("SYN_C_RENAMED")]})
            core.call("provider.update", {"name": "synthetic-provider"})
            current = wait_snapshot(core, {"SYN_B", "SYN_C_RENAMED"})
            available = current["provider_nodes"] | current["group_nodes"]
            check("native_provider_live_node_rename_deletion_parameter_change", {"SYN_B", "SYN_C_RENAMED"}.issubset(available)
                  and "SYN_A" not in available and "SYN_C" not in available)
            check("manual_selection_survives_other_node_removal", current["proxies"].get("测试AI", {}).get("now") == "SYN_B")
            provider.write_text("proxies: [\n", encoding="utf-8")
            failure_rejected = False
            try:
                core.call("provider.update", {"name": "synthetic-provider"})
            except LocalError:
                failure_rejected = True
            failed = snapshot(core)
            check("malformed_provider_update_retains_last_good_nodes", failure_rejected and
                  {"SYN_B", "SYN_C_RENAMED"}.issubset(failed["provider_nodes"] | failed["group_nodes"]))
            provider.unlink()
            missing_rejected = False
            try:
                core.call("provider.update", {"name": "synthetic-provider"})
            except LocalError:
                missing_rejected = True
            failed = snapshot(core)
            check("missing_provider_update_retains_last_good_nodes", missing_rejected and
                  {"SYN_B", "SYN_C_RENAMED"}.issubset(failed["provider_nodes"] | failed["group_nodes"]))
            write_yaml(provider, {"proxies": []})
            empty_rejected = False
            try:
                core.call("provider.update", {"name": "synthetic-provider"})
            except LocalError:
                empty_rejected = True
            empty = snapshot(core)
            now = empty["proxies"].get("测试AI", {}).get("now")
            check("empty_provider_never_falls_to_direct", now != "DIRECT" and
                  (now == "REJECT" or (empty_rejected and now in {"SYN_B", "SYN_C_RENAMED"})),
                  {"retained_last_good": empty_rejected})
        bad_home = root / "bad-core-home"
        bad = {"mixed-port": 0, "tun": {"enable": False}, "dns": {"enable": False},
               "proxy-groups": [{"name": "BROKEN", "type": "select", "proxies": ["MISSING_PROXY"]}], "rules": ["MATCH,REJECT"]}
        write_yaml(bad_home / "config.yaml", bad)
        rejected = False
        with Core(CORE_EXE, bad_home, root) as core:
            try:
                core.call("config.setup", {"selected-map": {}, "options": {}})
            except LocalError:
                rejected = True
        check("full_core_parse_rejects_missing_group_reference", rejected)

        # Validate the real generator's RE2 filters, naming overrides and graphs.
        generation_root = root / "synthetic-generator"
        generation_home = generation_root / "home"
        write_yaml(generation_root / "base.yaml", {"mixed-port": 0, "tun": {"enable": False}, "dns": {"enable": False}})
        (generation_root / "rules.json").write_text(json.dumps({"final_rules": ["MATCH,其他流量"]}), encoding="utf-8")
        generation_settings = {"base": "base.yaml", "sources": [
            {"id": "fake-a", "name": "虚构机场甲", "enabled": True},
            {"id": "fake-b", "name": "虚构机场乙", "enabled": True}],
            "require_verified_exit": True, "templates": {"rules": "rules.json"},
            "tests": {"url": "http://127.0.0.1:9/generate_204", "interval": 86400, "timeout": 1000, "tolerance": 50}}
        generation_records = []
        for sid, nid, region, verified in [("fake-a", "G_A_JP", "JP", True), ("fake-a", "G_A_US", "US", True),
                                           ("fake-b", "G_B_JP", "JP", True), ("fake-b", "G_B_SG", "SG", False)]:
            name = "虚构 " + sid + " | 标" + region + " | " + nid + " | Shadowsocks"
            generation_records.append({"id": nid, "source_id": sid, "source_name": "虚构机场",
                "name": name, "region": region, "protocol": "ss", "proxy": synthetic_proxy(name),
                "single": True, "front": True, "chain": True,
                "verification": {"exit_region": region, "chain_compatible": True} if verified else {}})
        generated_path = generate(generation_root, generation_settings, generation_records)
        generation_home.mkdir(parents=True)
        shutil.copy2(generated_path, generation_home / "config.yaml")
        with Core(CORE_EXE, generation_home, root) as core:
            core.call("config.setup", {"selected-map": {}, "options": {}}, timeout=60)
            generated_snapshot = wait_snapshot(core, set(r["name"] for r in generation_records))
            generated_groups = generated_snapshot["proxies"]
            all_manual = set(generated_groups.get("全机场手动选择", {}).get("all") or [])
            check("generated_core_loads_all_cross_source_names_with_re2_filters", all_manual == set(r["name"] for r in generation_records))
            expected_jp = {r["name"] + " | 链JP" for r in generation_records if r["region"] == "JP"}
            jp_landings = set(generated_groups.get("日本链式代理", {}).get("all") or [])
            jp_auto = set(generated_groups.get("日本链式自动", {}).get("all") or [])
            check("generated_chain_override_suffixes_and_region_isolation", expected_jp.issubset(jp_landings)
                  and jp_auto == expected_jp and jp_landings == expected_jp | {"日本链式自动"}
                  and not any(" | 链US" in name or " | 链SG" in name for name in jp_landings))
            check("generated_unverified_region_empty_pool_rejects", generated_groups.get("新加坡", {}).get("now") == "REJECT"
                  and generated_groups.get("新加坡链式代理", {}).get("now") == "REJECT")
            jp_fixed = next(iter(sorted(expected_jp)))
            google_fixed = next(r["name"] for r in generation_records if r["region"] == "US")
            core.call("proxy.select", {"group-name": "AI 服务", "proxy-name": jp_fixed})
            core.call("proxy.select", {"group-name": "Google 服务", "proxy-name": google_fixed})
            fixed = snapshot(core)["proxies"]
            check("generated_business_can_pin_concrete_provider_nodes_independently", fixed.get("AI 服务", {}).get("now") == jp_fixed
                  and fixed.get("Google 服务", {}).get("now") == google_fixed)

        # Synthetic client data exercises only the local adapter file boundary.
        app = root / "synthetic-flclash"
        app.mkdir()
        settings = {"client": {"app_dir": str(app), "core_exe": str(CORE_EXE), "profile_name": "多机场统一代理"}}
        db = sqlite3.connect(app / "database.sqlite")
        db.execute('CREATE TABLE profiles(id INTEGER PRIMARY KEY,label TEXT,selected_map TEXT,"order" INTEGER)')
        selections = json.dumps({"测试AI": "SYN_B", "测试Google": "SYN_A"}, ensure_ascii=False)
        db.execute('INSERT INTO profiles VALUES(?,?,?,?)', (731, "多机场统一代理", selections, 1))
        db.execute('INSERT INTO profiles VALUES(?,?,?,?)', (17, "虚构原机场", "{}", 0))
        db.commit(); db.close()
        source_before = root / "generation-before" / "providers" / "synthetic.yaml"
        write_yaml(source_before, {"proxies": [synthetic_proxy("SYN_A"), synthetic_proxy("SYN_B")]})
        cfg_before = make_config(source_before)
        path_before = root / "generation-before" / "多机场统一代理.yaml"
        write_yaml(path_before, cfg_before)
        deployed = app / "profiles" / "731.yaml"
        write_yaml(deployed, cfg_before)
        original = app / "profiles" / "17.yaml"
        write_yaml(original, {"rules": ["MATCH,DIRECT"]})
        original_hash = hashlib.sha256(original.read_bytes()).hexdigest()
        count = stage_provider_cache(settings, path_before, 731)
        expected_cache = app / "profiles" / "providers" / "731" / "proxies" / hashlib.md5(b"proxy-providers/synthetic-provider").hexdigest()
        check("flclash_adapter_md5_provider_staging", count == 1 and expected_cache.exists()
              and expected_cache.read_bytes() == source_before.read_bytes())
        source_after = root / "generation-after" / "providers" / "synthetic.yaml"
        write_yaml(source_after, {"proxies": [synthetic_proxy("SYN_NEW")]})
        path_after = root / "generation-after" / "多机场统一代理.yaml"
        write_yaml(path_after, make_config(source_after))
        published = publish(root, settings, path_after)
        check("project_publish_replaces_only_project_profile_and_provider_cache", published.get("published")
              and expected_cache.read_bytes() == source_after.read_bytes()
              and hashlib.sha256(original.read_bytes()).hexdigest() == original_hash)
        deployment = json.loads((root / "state" / "deployment.json").read_text(encoding="utf-8"))
        backup = Path(deployment["backup"])
        restored = backup / "profile.yaml"
        restore = json.loads((backup / "restore.json").read_text(encoding="utf-8"))
        stage_provider_cache(settings, restored, restore["profile_id"])
        shutil.copy2(restored, restore["target"])
        db = sqlite3.connect(app / "database.sqlite")
        preserved = db.execute('SELECT selected_map FROM profiles WHERE id=731').fetchone()[0]
        db.close()
        check("project_rollback_restores_previous_immutable_provider_and_profile", deployed.read_bytes() == path_before.read_bytes()
              and expected_cache.read_bytes() == source_before.read_bytes())
        check("project_apply_rollback_preserves_manual_selection_and_original_profile", preserved == selections
              and hashlib.sha256(original.read_bytes()).hexdigest() == original_hash)
        # sqlite3 connection context managers commit but do not close connections;
        # adapter-created connection cycles can otherwise delay Windows cleanup.
        gc.collect()
    return {"test_data": "synthetic only", "installed_core": True, "checks": results,
            "passed": sum(r["passed"] for r in results), "total": len(results), "evidence": evidence}


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    try:
        result = integration()
    except Exception as error:
        result = {"test_data": "synthetic only", "success": False,
                  "error_category": str(error) if isinstance(error, LocalError) else type(error).__name__,
                  "error_errno": getattr(error, "errno", None), "error_winerror": getattr(error, "winerror", None),
                  "stack": [{"module": Path(f.filename).name, "line": f.lineno, "function": f.name}
                            for f in traceback.extract_tb(error.__traceback__)]}
    serialized = json.dumps(result, ensure_ascii=False, indent=2)
    report = PROJECT / "reports" / "synthetic-integration.json"
    report.parent.mkdir(parents=True, exist_ok=True)
    report.write_text(serialized + "\n", encoding="utf-8")
    print(serialized)
    sys.exit(0 if result.get("passed") == result.get("total") and "total" in result else 1)
