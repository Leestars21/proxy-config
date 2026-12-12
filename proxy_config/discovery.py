"""Read-only client discovery. Private profile contents stay in local memory."""
from __future__ import annotations

from contextlib import closing
import hashlib
import os
from pathlib import Path
import sqlite3

import yaml

from .source_manager import SourceError, add_source, public_name, update_sources


def _flclash_rows(home: Path) -> list[dict]:
    database = home / "database.sqlite"
    if not database.is_file():
        return []
    try:
        with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as connection:
            connection.row_factory = sqlite3.Row
            rows = connection.execute("SELECT id,type,label,url FROM profiles").fetchall()
            return [dict(row) for row in rows]
    except sqlite3.Error:
        return []


def _verge_rows(home: Path) -> list[dict]:
    metadata = home / "profiles.yaml"
    if not metadata.is_file():
        return []
    try:
        if metadata.stat().st_size > 5_000_000:
            return []
        data = yaml.safe_load(metadata.read_text(encoding="utf-8-sig"))
        return [item for item in data.get("items", []) if isinstance(item, dict) and item.get("type") in {"local", "remote"}]
    except (OSError, ValueError, AttributeError, yaml.YAMLError):
        return []


def _install_dirs() -> list[Path]:
    roots = [Path(os.environ.get("ProgramFiles", r"C:\Program Files")),
             Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData/Local"))) / "Programs"]
    result = []
    for root in roots:
        for name in ("FlClash", "Clash Verge", "Clash Verge Rev", "office91", "office92"):
            result.append(root / name)
    if os.name == "nt":
        import winreg
        for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
            for subkey in (r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
                           r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"):
                try:
                    with winreg.OpenKey(hive, subkey) as key:
                        count = winreg.QueryInfoKey(key)[0]
                        for index in range(count):
                            try:
                                with winreg.OpenKey(key, winreg.EnumKey(key, index)) as item:
                                    display = str(winreg.QueryValueEx(item, "DisplayName")[0]).lower()
                                    if "flclash" in display or "clash verge" in display:
                                        location = winreg.QueryValueEx(item, "InstallLocation")[0]
                                        if isinstance(location, str) and location:
                                            result.append(Path(location))
                            except OSError:
                                continue
                except OSError:
                    continue
    return list(dict.fromkeys(result))


def discover_clients(config_dirs: dict | None = None) -> list[dict]:
    """Return public metadata only, without URLs, credentials or YAML contents."""
    roaming = Path(os.environ.get("APPDATA", str(Path.home() / "AppData/Roaming")))
    defaults = {"flclash": [roaming / "com.follow/clash", roaming / "com.follow/flclash"],
                "verge": [roaming / "io.github.clash-verge-rev.clash-verge-rev", roaming / "clash-verge"]}
    for client_id, directory in (config_dirs or {}).items():
        if client_id in defaults and directory:
            defaults[client_id] = [Path(directory).expanduser()]
    installs = _install_dirs()
    result = []
    for client_id, directories in defaults.items():
        probe = _flclash_rows if client_id == "flclash" else _verge_rows
        home = next((path for path in directories if (path / ("database.sqlite" if client_id == "flclash" else "profiles.yaml")).is_file()), directories[0])
        names = ("FlClashCore.exe", "mihomo.exe") if client_id == "flclash" else ("verge-mihomo.exe", "mihomo.exe")
        core = next((path / name for path in [home, *installs] for name in names if (path / name).is_file()), None)
        app_names = ("FlClash.exe", "flclash.exe") if client_id == "flclash" else ("clash-verge.exe", "Clash Verge.exe")
        app = next((path / name for path in installs for name in app_names if (path / name).is_file()), None)
        profiles = []
        for row in probe(home):
            identifier = str(row.get("id") if client_id == "flclash" else row.get("uid", ""))
            if not identifier:
                continue
            profiles.append({"id": identifier, "name": public_name(row.get("label") if client_id == "flclash" else row.get("name")) or "本地配置",
                             "kind": "url" if row.get("type") in {"url", "remote"} else "file"})
        result.append({"id": client_id, "name": "FlClash" if client_id == "flclash" else "Clash Verge Rev",
                       "config_dir": str(home), "core_path": str(core) if core else "", "app_path": str(app) if app else "",
                       "installed": bool(app or core), "profiles_readable": bool(profiles), "profiles": profiles})
    return result


def _safe_profile(home: Path, filename: str) -> Path:
    path = (home / "profiles" / filename).resolve()
    if not path.is_relative_to((home / "profiles").resolve()) or path.suffix.lower() not in {".yaml", ".yml"}:
        raise SourceError("client_profile_path_invalid")
    return path


def import_profiles(workspace: dict, selections: list[dict], clients: list[dict] | None = None) -> dict:
    available = {client["id"]: client for client in (clients if clients is not None else discover_clients())}
    imported = []
    errors = []
    for selection in selections:
        source_id = None
        client_id, profile_id = str(selection.get("client_id", "")), str(selection.get("profile_id", ""))
        client = available.get(client_id)
        if client is None:
            errors.append({"client_id": client_id, "error": "client_not_found"})
            continue
        home = Path(client["config_dir"]).resolve()
        rows = _flclash_rows(home) if client_id == "flclash" else _verge_rows(home)
        row = next((item for item in rows if str(item.get("id") if client_id == "flclash" else item.get("uid")) == profile_id), None)
        if row is None:
            errors.append({"client_id": client_id, "error": "client_profile_not_found"})
            continue
        key = hashlib.sha256((client_id + ":" + str(home) + ":" + profile_id).encode("utf-8")).hexdigest()
        if any(source.get("import_key") == key for source in workspace.get("sources", [])):
            errors.append({"client_id": client_id, "error": "profile_already_imported"})
            continue
        kind = "url" if row.get("type") in {"url", "remote"} else "file"
        name = row.get("label") if client_id == "flclash" else row.get("name")
        try:
            filename = profile_id + ".yaml" if client_id == "flclash" else str(row.get("file", ""))
            path = _safe_profile(home, filename)
            source = {"name": public_name(name) or "导入配置", "kind": kind, "enabled": True, "import_key": key}
            if kind == "url":
                source["url"] = str(row.get("url", ""))
            else:
                source["path"] = str(path)
            source_id = add_source(workspace, source)
            # Seed the LKG from the selected client's profile without fetching a URL.
            if path.is_file():
                from .source_manager import _close_providers, _parse, _read_file, _settings
                from node_engine import normalize_source
                from native_topology import compile_native_topology
                item = next(s for s in workspace["sources"] if s["id"] == source_id)
                original = _parse(_read_file(path))
                payload = _close_providers(original, home)
                records, excluded = normalize_source(item, payload, workspace.setdefault("records", []), _settings(workspace))
                if records:
                    item.update(payload=payload, original_payload=original, provider_payloads=payload.get("source-provider-payloads", {}),
                                topology=compile_native_topology(item, payload, records), status="ok", excluded_count=len(excluded))
                    workspace["records"].extend(records)
            imported.append({"source_id": source_id, "client_id": client_id})
        except Exception:
            if source_id is not None and any(s.get("id") == source_id for s in workspace.get("sources", [])):
                workspace["sources"] = [s for s in workspace["sources"] if s.get("id") != source_id]
                workspace["records"] = [r for r in workspace.get("records", []) if r.get("source_id") != source_id]
            errors.append({"client_id": client_id, "error": "client_profile_import_failed"})
    return {"imported": imported, "errors": errors, "count": len(imported)}
