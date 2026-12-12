"""Local target validation, portable export and immutable configuration history.

Only generated bundles are read. The adapter never edits a client profile,
starts production listeners, sets a system proxy or changes a client's choice.
Kernel output stays in this process because an error may include credentials.
"""
from __future__ import annotations

import copy
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

import yaml


TARGETS = {"mihomo", "flclash", "verge"}
BUILTINS = {"DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"}


class AdapterError(ValueError):
    """A stable error category with no input configuration in its message."""


def _atomic_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    pending = path.with_name(path.name + ".pending")
    try:
        pending.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(pending, path)
    finally:
        pending.unlink(missing_ok=True)


def _read_yaml(path: Path) -> dict:
    try:
        if path.stat().st_size > 64 * 1024 * 1024:
            raise AdapterError("bundle_too_large")
        value = yaml.safe_load(path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError, yaml.YAMLError):
        raise AdapterError("bundle_yaml_invalid") from None
    if not isinstance(value, dict):
        raise AdapterError("bundle_yaml_invalid")
    return value


def _provider_file(root: Path, raw: object) -> Path:
    if not isinstance(raw, str) or not raw or "\x00" in raw:
        raise AdapterError("provider_path_invalid")
    relative = Path(raw)
    # Windows drive syntax must also be rejected during tests on POSIX.
    if relative.is_absolute() or re.match(r"^[A-Za-z]:", raw) or raw.startswith(("\\\\", "//")):
        raise AdapterError("provider_path_outside_bundle")
    location = (root / relative).resolve()
    if not location.is_relative_to(root.resolve()):
        raise AdapterError("provider_path_outside_bundle")
    if not location.is_file():
        raise AdapterError("provider_file_missing")
    return location


def _bundle(config_path: Path) -> tuple[dict, dict[str, bytes]]:
    config = _read_yaml(config_path)
    files: dict[str, bytes] = {}
    for section in ("proxy-providers", "rule-providers"):
        providers = config.get(section) or {}
        if not isinstance(providers, dict):
            raise AdapterError("provider_section_invalid")
        for definition in providers.values():
            if not isinstance(definition, dict):
                raise AdapterError("provider_definition_invalid")
            kind = definition.get("type")
            if kind == "inline":
                if not isinstance(definition.get("payload"), list):
                    raise AdapterError("inline_provider_payload_invalid")
                continue
            # Validation never fetches a remote provider. A local seed is required.
            if kind not in {"file", "http"}:
                raise AdapterError("provider_type_invalid")
            file = _provider_file(config_path.parent, definition.get("path"))
            _read_yaml(file)
            files[file.relative_to(config_path.parent.resolve()).as_posix()] = file.read_bytes()
    return config, files


def _inline(config: dict, config_path: Path) -> dict:
    result = copy.deepcopy(config)
    for section in ("proxy-providers", "rule-providers"):
        for definition in (result.get(section) or {}).values():
            if definition.get("type") == "inline":
                continue
            file = _provider_file(config_path.parent, definition.get("path"))
            payload = _read_yaml(file)
            content = payload.get("proxies" if section == "proxy-providers" else "payload")
            if not isinstance(content, list):
                raise AdapterError("provider_payload_invalid")
            definition["type"] = "inline"
            definition["payload"] = content
            for key in ("path", "url", "proxy", "header", "interval"):
                definition.pop(key, None)
    return result


def _structure(config: dict, config_path: Path) -> list[str]:
    errors: list[str] = []
    groups = config.get("proxy-groups", [])
    if not isinstance(groups, list):
        return ["groups_invalid"]
    names = [g.get("name") for g in groups if isinstance(g, dict)]
    if len(names) != len(groups) or any(not isinstance(n, str) or not n for n in names):
        return ["group_name_invalid"]
    if len(set(names)) != len(names):
        errors.append("group_name_duplicate")
    nodes = list(config.get("proxies") or [])
    provider_names: dict[str, set[str]] = {}
    for name, definition in (config.get("proxy-providers") or {}).items():
        payload = definition.get("payload") if definition.get("type") == "inline" else _read_yaml(
            _provider_file(config_path.parent, definition.get("path"))).get("proxies")
        if not isinstance(payload, list):
            errors.append("provider_payload_invalid")
            continue
        override = definition.get("override") or {}
        prefix, suffix = override.get("additional-prefix", ""), override.get("additional-suffix", "")
        effective = []
        for proxy in payload:
            if not isinstance(proxy, dict) or not isinstance(proxy.get("name"), str):
                errors.append("proxy_name_invalid")
                continue
            proxy = copy.deepcopy(proxy)
            proxy["name"] = str(prefix) + proxy["name"] + str(suffix)
            if override.get("dialer-proxy"):
                proxy["dialer-proxy"] = override["dialer-proxy"]
            effective.append(proxy)
        nodes.extend(effective)
        provider_names[name] = {p["name"] for p in effective}
    node_names = [n.get("name") for n in nodes if isinstance(n, dict)]
    if len(node_names) != len(nodes) or len(set(node_names)) != len(node_names):
        errors.append("proxy_name_duplicate_or_invalid")
    known = set(names) | set(node_names) | BUILTINS
    graph: dict[str, set[str]] = {str(n): set() for n in names}
    for group in groups:
        refs = group.get("proxies") or []
        uses = group.get("use") or []
        if not isinstance(refs, list) or not isinstance(uses, list):
            errors.append("group_members_invalid")
            continue
        if any(r not in known for r in refs):
            errors.append("group_reference_invalid")
        if any(p not in provider_names for p in uses):
            errors.append("provider_reference_invalid")
        if not refs and not any(provider_names.get(p) for p in uses):
            errors.append("group_empty")
        graph[group["name"]].update(r for r in refs if r in graph)
    for proxy in nodes:
        dialer = proxy.get("dialer-proxy")
        if dialer and dialer not in known:
            errors.append("dialer_reference_invalid")
    # Include nodes when detecting native/custom dialer loops through groups.
    full_graph = {name: set(refs) for name, refs in graph.items()}
    for proxy in nodes:
        full_graph.setdefault(proxy["name"], set())
        if proxy.get("dialer-proxy") not in (None, *BUILTINS):
            full_graph[proxy["name"]].add(proxy["dialer-proxy"])
    for group in groups:
        full_graph[group["name"]].update(r for r in (group.get("proxies") or []) if r in full_graph)
        for provider in group.get("use") or []:
            # Respect explicit filters while checking actual group membership.
            try:
                pattern = re.compile(group.get("filter", ".*"))
                exclude = re.compile(group["exclude-filter"]) if group.get("exclude-filter") else None
            except (re.error, TypeError):
                errors.append("group_filter_invalid")
                continue
            full_graph[group["name"]].update(n for n in provider_names.get(provider, set())
                if pattern.search(n) and not (exclude and exclude.search(n)))
    visiting: set[str] = set()
    visited: set[str] = set()
    def visit(name: str) -> bool:
        if name in visiting:
            return True
        if name in visited:
            return False
        visiting.add(name)
        loop = any(visit(child) for child in full_graph.get(name, ()) if child in full_graph)
        visiting.remove(name)
        visited.add(name)
        return loop
    if any(visit(name) for name in full_graph):
        errors.append("group_or_dialer_cycle")
    rules = config.get("rules") or []
    if not isinstance(rules, list) or not rules:
        errors.append("rules_missing")
    else:
        matches = 0
        for index, rule in enumerate(rules):
            if not isinstance(rule, str):
                errors.append("rule_invalid")
                continue
            # The compiler has already parsed logical-rule expressions. Only
            # the terminal policy token is inspected here.
            tokens = rule.rsplit(",", 2)
            target = tokens[-2] if tokens[-1].strip() == "no-resolve" and len(tokens) > 1 else tokens[-1]
            if target.strip() not in known:
                errors.append("rule_reference_invalid")
            if rule.startswith("MATCH,"):
                matches += 1
                if index != len(rules) - 1:
                    errors.append("match_not_last")
        if matches != 1:
            errors.append("match_count_invalid")
    return sorted(set(errors))


def installed_cores() -> dict[str, str | None]:
    program_files = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
    local = Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData/Local")))
    verge = [program_files / "Clash Verge/verge-mihomo.exe",
             local / "Programs/Clash Verge/verge-mihomo.exe"]
    flclash = [program_files / "FlClash/FlClashCore.exe", program_files / "office91/FlClashCore.exe"]
    def first(paths):
        return next((str(path) for path in paths if path.is_file()), None)
    return {"verge": first(verge), "flclash": first(flclash), "mihomo": first(verge)}


def _version(exe: Path) -> str | None:
    if exe.name.lower() == "flclashcore.exe":
        # FlClashCore interprets its first argument as a named pipe, not '-v'.
        return None
    try:
        result = subprocess.run([str(exe), "-v"], capture_output=True, timeout=8,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.TimeoutExpired):
        return None
    text = (result.stdout + result.stderr).decode("utf-8", errors="ignore")
    match = re.search(r"(?:Mihomo(?:\s+Meta)?|Clash[ .]Meta|Clash)\s+(?:version\s+)?([vV]?\d[A-Za-z0-9._+-]{0,79})", text, re.I)
    return match.group(1) if match else None


def _flclash_check(exe: Path, home: Path, config: Path) -> bool:
    # A bounded worker contains the legacy pipe client's blocking startup.
    frozen = bool(getattr(sys, "frozen", False))
    command = ([sys.executable, "--internal-flclash-check", str(exe), str(home), str(config)] if frozen else
               [sys.executable, "-X", "utf8", "-m", "proxy_config.adapters", "--flclash-check",
                str(exe), str(home), str(config)])
    worker = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        cwd=str(Path(__file__).resolve().parents[1]),
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    try:
        output, _ = worker.communicate(timeout=30)
        return worker.returncode == 0 and (frozen or output.strip() == b"CORE_VALID")
    except subprocess.TimeoutExpired:
        # Only this validation worker's descendants are terminated. The
        # installed GUI and its production core are never enumerated/touched.
        import psutil
        try:
            children = psutil.Process(worker.pid).children(recursive=True)
        except psutil.Error:
            children = []
        for child in reversed(children):
            try:
                child.terminate()
            except psutil.Error:
                pass
        worker.kill()
        worker.communicate()
        _, alive = psutil.wait_procs(children, timeout=3)
        for child in alive:
            try:
                child.kill()
            except psutil.Error:
                pass
        raise


def _geodata_assets(config: dict, config_path: Path, exe: Path | None) -> dict[str, Path]:
    """Find already-installed public GeoDB files, without remote fallback."""
    text = yaml.safe_dump(config, allow_unicode=True)
    requires_geoip = bool(re.search(r"\bGEOIP\s*,", text, re.I))
    requires_geosite = bool(re.search(r"\bGEOSITE\s*,", text, re.I))
    requires_asn = bool(re.search(r"\bIP-ASN\s*,", text, re.I))
    dns = config.get("dns") or {}
    if isinstance(dns, dict) and dns.get("fallback"):
        fallback = dns.get("fallback-filter") or {}
        requires_geoip = requires_geoip or bool(fallback.get("geoip", True))
    appdata = Path(os.environ.get("APPDATA", str(Path.home() / "AppData/Roaming")))
    directories = [config_path.parent, config_path.parent / "assets"]
    if exe is not None:
        directories.append(exe.parent)
    directories.extend([appdata / "io.github.clash-verge-rev.clash-verge-rev",
                        appdata / "com.follow/clash"])
    requirements = []
    if requires_geoip:
        requirements.append(("geoip.dat", ("geoip.dat", "GEOIP.dat")) if config.get("geodata-mode") else
                            ("Country.mmdb", ("Country.mmdb",)))
    if requires_geosite:
        requirements.append(("geosite.dat", ("geosite.dat", "GEOSITE.dat")))
    if requires_asn:
        requirements.append(("GeoLite2-ASN.mmdb", ("GeoLite2-ASN.mmdb",)))
    result = {}
    for output_name, names in requirements:
        found = next((directory / name for directory in directories for name in names
                      if (directory / name).is_file()), None)
        if found is None:
            raise AdapterError("offline_geodata_assets_required")
        result[output_name] = found
    return result


def validate_bundle(config_path, core_path=None, target="mihomo") -> dict:
    """Validate syntax locally; no client activation or network claim is made."""
    report = {"target": target, "structural_ok": False, "core_ok": None,
              "core_version": None, "errors": [], "warnings": [],
              "gui_import_tested": False, "network_tested": False,
              "method": "structural_only"}
    if target not in TARGETS:
        report["errors"] = ["target_invalid"]
        return report
    config_path = Path(config_path).resolve()
    try:
        config, _ = _bundle(config_path)
        report["errors"] = _structure(config, config_path)
    except AdapterError as error:
        report["errors"] = [str(error)]
        return report
    except (TypeError, KeyError, ValueError, AttributeError):
        report["errors"] = ["bundle_structure_invalid"]
        return report
    report["structural_ok"] = not report["errors"]
    if not report["structural_ok"]:
        return report
    selected = core_path or installed_cores().get(target)
    if not selected or not Path(selected).is_file():
        report["warnings"] = ["target_core_not_found"]
        return report
    exe = Path(selected).resolve()
    if target == "flclash" and exe.name.lower() != "flclashcore.exe":
        report["errors"] = ["flclash_target_core_required"]
        return report
    if target != "flclash" and exe.name.lower() == "flclashcore.exe":
        report["errors"] = ["mihomo_cli_core_required"]
        return report
    report["core_version"] = _version(exe)
    try:
        # Inline materialization makes -t fully local and validates exactly the
        # representation subsequently exported for client import.
        checked = _inline(config, config_path)
        # GeoDB rules use only existing local assets; no fallback downloads.
        serialized = yaml.safe_dump(checked, allow_unicode=True, sort_keys=False)
        assets = _geodata_assets(checked, config_path, exe)
        report["geodata_files"] = sorted(assets)
        with tempfile.TemporaryDirectory(prefix=".proxy-config-check-", dir=config_path.parent) as temporary:
            home = Path(temporary)
            checked_path = home / "config.yaml"
            checked_path.write_text(serialized, encoding="utf-8")
            for name, source in assets.items():
                shutil.copy2(source, home / name)
            if target == "flclash":
                report["method"] = "installed_flclash_config_validate"
                ok = _flclash_check(exe, home, checked_path)
            else:
                report["method"] = "installed_mihomo_-t_inline"
                result = subprocess.run([str(exe), "-t", "-d", str(home), "-f", str(checked_path)],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
                ok = result.returncode == 0
            report["core_ok"] = ok
            if not ok:
                report["errors"] = ["target_core_config_rejected"]
    except subprocess.TimeoutExpired:
        report["core_ok"] = False
        report["errors"] = ["target_core_validation_timeout"]
    except OSError:
        report["core_ok"] = False
        report["errors"] = ["target_core_start_failed"]
    except AdapterError as error:
        report["core_ok"] = False
        report["errors"] = [str(error)]
    if target == "flclash":
        report["warnings"].append("flclash_core_version_not_exposed")
    return report


def _require_valid(report: dict) -> None:
    if not report.get("structural_ok") or report.get("errors"):
        raise AdapterError("configuration_validation_failed")
    if report.get("core_ok") is not True:
        raise AdapterError("target_core_validation_required")


def import_steps(target: str, config_path) -> list[str]:
    path = str(Path(config_path).resolve())
    if target == "flclash":
        return [f"在 FlClash 的配置页面选择本地文件导入：{path}",
                "确认名称为 Proxy Config；导入的是内嵌 provider 的独立 YAML，无需复制节点目录。",
                "由你在客户端选择该配置并重新加载；应用后检查代理组候选和实际网页。",
                "更新时重新生成并校验，再用客户端的本地配置编辑／重新导入流程替换本项目条目。"]
    if target == "verge":
        return [f"在 Clash Verge Rev 的订阅页面导入本地配置：{path}",
                "确认名称为 Proxy Config；内嵌 provider 不依赖客户端内部缓存目录。",
                "由你右键选择使用／重新激活，然后检查候选节点和实际网页。",
                "更新时重新生成并校验，再通过客户端本地配置编辑／重新导入流程更新本项目条目。"]
    return [f"将独立 Mihomo YAML 导入兼容客户端：{path}",
            "使用当前客户端的本地文件导入功能，并由你决定何时激活。"]


def export_bundle(config_path, destination, target="mihomo", core_path=None) -> dict:
    """Export one standalone YAML after target-core validation succeeds."""
    config_path = Path(config_path).resolve()
    report = validate_bundle(config_path, core_path=core_path, target=target)
    _require_valid(report)
    config, _ = _bundle(config_path)
    standalone = _inline(config, config_path)
    selected = core_path or installed_cores().get(target)
    assets = _geodata_assets(standalone, config_path, Path(selected) if selected else None)
    text = yaml.safe_dump(standalone, allow_unicode=True, sort_keys=False)
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    destination = Path(destination).resolve()
    if destination.exists() and not destination.is_dir():
        raise AdapterError("export_directory_invalid")
    destination.mkdir(parents=True, exist_ok=True)
    name = f"Proxy Config-python-{target}-{digest[:12]}.yaml"
    final = destination / name
    if final.exists() and final.read_text(encoding="utf-8") != text:
        raise AdapterError("export_version_conflict")
    for asset_name, source in assets.items():
        existing = destination / asset_name
        if existing.exists() and existing.read_bytes() != source.read_bytes():
            raise AdapterError("export_geodata_conflict_choose_new_directory")
    for asset_name, source in assets.items():
        existing = destination / asset_name
        if not existing.exists():
            shutil.copy2(source, existing)
    if not final.exists():
        pending = final.with_suffix(".yaml.pending")
        try:
            pending.write_text(text, encoding="utf-8")
            os.replace(pending, final)
        finally:
            pending.unlink(missing_ok=True)
    steps = import_steps(target, final)
    if assets:
        steps.append("该配置含 GEOIP／GEOSITE 等规则。已导出本机 GeoDB 资源；客户端须使用对应本地资源，通用 Mihomo 的 HomeDir 设为导出目录。客户端未识别时按其设置页显示的配置目录放入资源并重新加载。")
    return {"exported": True, "config_to_import": str(final), "fingerprint": digest,
            "validation": report, "standalone": not assets, "provider_files_required": 0,
            "geodata_files_required": sorted(assets),
            "client_files_changed": False, "client_selection_changed": False,
            "next_steps": steps}


def commit_version(config_path, history_root, target="mihomo", core_path=None) -> dict:
    """Keep an immutable validated snapshot; atomically update current.json."""
    config_path = Path(config_path).resolve()
    report = validate_bundle(config_path, core_path=core_path, target=target)
    _require_valid(report)
    config, files = _bundle(config_path)
    digest = hashlib.sha256(config_path.read_bytes())
    for name, content in sorted(files.items()):
        digest.update(name.encode("utf-8"))
        digest.update(content)
    version = digest.hexdigest()[:20]
    history_root = Path(history_root).resolve()
    history_root.mkdir(parents=True, exist_ok=True)
    final = history_root / version
    if not final.exists():
        with tempfile.TemporaryDirectory(prefix=".pending-", dir=history_root) as temporary:
            stage = Path(temporary) / version
            stage.mkdir()
            (stage / "config.yaml").write_bytes(config_path.read_bytes())
            for name, content in files.items():
                file = stage / name
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_bytes(content)
            manifest = {"version": version, "target": target,
                        "created": datetime.now(timezone.utc).isoformat(),
                        "validation": report, "groups": len(config.get("proxy-groups") or []),
                        "providers": len(config.get("proxy-providers") or {}),
                        "rules": len(config.get("rules") or [])}
            _atomic_json(stage / "manifest.json", manifest)
            os.replace(stage, final)
    else:
        # Existing snapshots may have been manually edited. Refuse to bless
        # them using the validation performed on a different source bundle.
        if (final / "config.yaml").read_bytes() != config_path.read_bytes() or any(
                not (final / name).is_file() or (final / name).read_bytes() != content
                for name, content in files.items()):
            raise AdapterError("history_version_modified")
    _atomic_json(history_root / "current.json", {"version": version, "target": target})
    return {"version": version, "config_path": str(final / "config.yaml"),
            "validation": report, "client_files_changed": False}


def history_versions(history_root) -> list[dict]:
    root = Path(history_root).resolve()
    result = []
    if not root.is_dir():
        return result
    for path in root.iterdir():
        if not path.is_dir() or not re.fullmatch(r"[0-9a-f]{20}", path.name):
            continue
        if path.is_symlink():
            continue
        try:
            manifest = json.loads((path / "manifest.json").read_text(encoding="utf-8"))
            result.append({key: manifest.get(key) for key in
                ("version", "target", "created", "groups", "providers", "rules")})
        except (OSError, ValueError, TypeError):
            continue
    return sorted(result, key=lambda r: r.get("created") or "", reverse=True)


def rollback_version(history_root, version_id, core_path=None, target="mihomo") -> dict:
    if not isinstance(version_id, str) or not re.fullmatch(r"[0-9a-f]{20}", version_id):
        raise AdapterError("history_version_invalid")
    root = Path(history_root).resolve()
    version = root / version_id
    if not version.is_dir() or version.is_symlink() or not version.resolve().is_relative_to(root):
        raise AdapterError("history_version_missing")
    _, files = _bundle(version / "config.yaml")
    digest = hashlib.sha256((version / "config.yaml").read_bytes())
    for name, content in sorted(files.items()):
        digest.update(name.encode("utf-8"))
        digest.update(content)
    if digest.hexdigest()[:20] != version_id:
        raise AdapterError("history_version_modified")
    report = validate_bundle(version / "config.yaml", core_path=core_path, target=target)
    _require_valid(report)
    _atomic_json(root / "current.json", {"version": version_id, "target": target})
    return {"restored": True, "version": version_id, "config_path": str(version / "config.yaml"),
            "validation": report, "client_files_changed": False,
            "next_steps": ["历史版本已设为本项目当前版本。导出该版本，并由你在客户端重新导入／应用。"]}


def internal_flclash_check(arguments) -> int:
    """Entry point for a frozen application's private validation worker."""
    if len(arguments) != 3:
        return 2
    try:
        from client import Core
        exe, home, config = map(Path, arguments)
        with Core(exe, home, home) as core:
            result = core.call("config.validate", {"path": str(config)}, timeout=20)
            if result not in (None, "", True):
                return 1
        return 0
    except Exception:
        return 1


def _worker() -> int:
    if len(sys.argv) != 5 or sys.argv[1] != "--flclash-check":
        return 2
    result = internal_flclash_check(sys.argv[2:])
    # A frozen windowed executable has no stdout. Its caller checks exit code.
    if result == 0 and sys.stdout is not None:
        print("CORE_VALID")
    return result


if __name__ == "__main__":
    sys.exit(_worker())
