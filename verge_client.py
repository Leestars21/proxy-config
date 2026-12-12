"""Private local Verge publishing; only the managed profile is replaced.

The client retains ownership of its metadata, selections and merged runtime.
Public tests use fictional homes. No credentials or raw exceptions are logged.
"""
from __future__ import annotations

from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import tempfile

import yaml

from client import LocalError, project_group_structure
from sources import load_json, save_json
from verge_export import CONFIG_NAME, export_verge, installed_core, installed_home


PROFILE_NAME = "多机场统一代理-ClashVerge"


def home_dir(settings: dict) -> Path:
    configured = (settings.get("verge") or {}).get("home_dir")
    return Path(configured).expanduser().resolve() if configured else installed_home().resolve()


def _safe_child(home: Path, relative: str) -> Path:
    if not isinstance(relative, str) or not relative or Path(relative).is_absolute():
        raise LocalError("verge_destination_invalid")
    target = home / relative
    if not target.resolve().is_relative_to(home.resolve()):
        raise LocalError("verge_destination_outside_home")
    for item in (target, *target.parents):
        if item == home:
            break
        reparse = (item.exists() and bool(getattr(item.lstat(), "st_file_attributes", 0)
                                         & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)))
        if item.is_symlink() or reparse or (hasattr(item, "is_junction") and item.is_junction()):
            raise LocalError("verge_destination_reparse_point")
    return target


def _read_profiles(home: Path) -> dict:
    path = home / "profiles.yaml"
    if not path.is_file():
        raise LocalError("verge_home_or_profiles_missing")
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8-sig"))
    except (OSError, yaml.YAMLError):
        raise LocalError("verge_profiles_metadata_invalid") from None
    if not isinstance(data, dict) or not isinstance(data.get("items"), list):
        raise LocalError("verge_profiles_metadata_invalid")
    return data


def _profile_file(home: Path, item: dict) -> Path:
    filename = item.get("file")
    if not isinstance(filename, str) or not re.fullmatch(r"[A-Za-z0-9_-]+\.ya?ml", filename):
        raise LocalError("verge_profile_filename_invalid")
    return _safe_child(home, "profiles/" + filename)


def _managed_file(path: Path) -> bool:
    try:
        config = yaml.safe_load(path.read_text(encoding="utf-8-sig"))
        providers = config.get("proxy-providers")
        return isinstance(providers, dict) and project_group_structure(config, require_manual=False)
    except (OSError, AttributeError, TypeError, yaml.YAMLError):
        return False


def find_profile(root: Path, settings: dict, home: Path, metadata: dict) -> dict:
    state = load_json(Path(root) / "state/verge-deployment.json", {})
    uid = (settings.get("verge") or {}).get("profile_uid") or state.get("profile_uid")
    name = (settings.get("verge") or {}).get("profile_name", PROFILE_NAME)
    names = {name, PROFILE_NAME, CONFIG_NAME, "多机场统一代理", "多机场统一代理.yaml"}
    candidates = []
    for item in metadata["items"]:
        if not isinstance(item, dict) or item.get("type") != "local":
            continue
        if uid and item.get("uid") != uid:
            continue
        if not uid and item.get("name") not in names:
            continue
        if not isinstance(item.get("uid"), str) or not item["uid"]:
            continue
        target = _profile_file(home, item)
        if target.is_file() and _managed_file(target):
            candidates.append(item)
    if not candidates:
        raise LocalError("import_project_profile_in_verge_first")
    if len(candidates) != 1:
        raise LocalError("verge_project_profile_ambiguous")
    filename = candidates[0]["file"].casefold()
    if sum(isinstance(other, dict) and isinstance(other.get("file"), str)
           and other["file"].casefold() == filename for other in metadata["items"]) != 1:
        raise LocalError("verge_profile_file_shared")
    return candidates[0]


def status(root: Path, settings: dict) -> dict:
    home = home_dir(settings)
    metadata = _read_profiles(home)
    result = {"home_exists": home.is_dir(), "profiles_metadata_readable": True,
              "core_found": installed_core() is not None,
              "local_profiles": sum(isinstance(item, dict) and item.get("type") == "local"
                                    for item in metadata["items"]),
              "client_files_changed": False}
    try:
        item = find_profile(root, settings, home, metadata)
        result.update({"project_profile_registered": True,
                       "project_is_current": metadata.get("current") == item["uid"]})
    except LocalError as error:
        result.update({"project_profile_registered": False, "registration_status": str(error)})
    return result


def current_front_id(root: Path, settings: dict) -> str | None:
    """Resolve the active project's front through its local controller.

    Controller credentials and proxy responses never leave this local function.
    Unavailable or non-project runtime returns no selection; callers must not
    label their independent automatic choice as the current GUI selection.
    """
    import urllib.parse
    import urllib.request
    try:
        home = home_dir(settings)
        metadata = _read_profiles(home)
        item = find_profile(root, settings, home, metadata)
        if metadata.get("current") != item["uid"]:
            return None
        runtime = yaml.safe_load(_safe_child(home, "clash-verge.yaml").read_text(encoding="utf-8-sig"))
        address = runtime.get("external-controller") if isinstance(runtime, dict) else None
        pipe_session=None
        if not address and isinstance(runtime,dict) and runtime.get('external-controller-pipe'):
            from local_controller import controller_session
            address='npipe:'+str(runtime['external-controller-pipe'])
            pipe_session=controller_session(address)
            pipe_session.headers['Authorization']='Bearer '+str(runtime.get('secret',''))
        if not isinstance(address, str) or not address:return None
        parsed = urllib.parse.urlsplit(address if "://" in address else "http://" + address)
        if pipe_session is None and (parsed.scheme not in {"http", "https"} or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}):
            return None
        if pipe_session is None and (parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment or not parsed.port):
            return None
        endpoint = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, "", "", ""))
        headers = {"Authorization": "Bearer " + str(runtime.get("secret", ""))}
        # A local controller request must not pass through environment proxies.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        records = load_json(Path(root) / "state/nodes.json", [])
        sources = {str(s["id"]) for s in settings.get("sources", []) if s.get("enabled", True)}
        candidates = {r["name"]: r["id"] for r in records
                      if r.get("front") and r.get("single") and str(r.get("source_id")) in sources
                      and not r.get("excluded") and not r.get("duplicate_of")}
        name = "前置节点选择"
        visited = set()
        for _ in range(12):
            if name in candidates:
                return candidates[name]
            if name in visited or name in {"DIRECT", "REJECT"}:
                return None
            visited.add(name)
            if pipe_session is not None:
                response=pipe_session.get(address+'/proxies/'+urllib.parse.quote(name,safe=''),timeout=3)
                response.raise_for_status()
                payload=response.json()
            else:
                request = urllib.request.Request(endpoint + "/proxies/" + urllib.parse.quote(name, safe=""), headers=headers)
                with opener.open(request, timeout=3) as response:
                    payload = json.loads(response.read(2 * 1024 * 1024))
            if not isinstance(payload, dict) or not isinstance(payload.get("now"), str):
                return None
            name = payload["now"]
    except Exception:
        return None
    return None


def _atomic_bytes(path: Path, content: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    pending = path.with_name(path.name + ".pending-" + secrets.token_hex(4))
    try:
        pending.write_bytes(content)
        os.replace(pending, path)
    finally:
        if pending.exists():
            pending.unlink()


def _commit_profile_and_state(target: Path, content: bytes, state_path: Path, state: dict) -> None:
    previous_profile = target.read_bytes()
    previous_state = state_path.read_bytes() if state_path.exists() else None
    _atomic_bytes(target, content)
    try:
        save_json(state_path, state)
    except Exception:
        try:
            _atomic_bytes(target, previous_profile)
            if previous_state is not None:
                _atomic_bytes(state_path, previous_state)
            elif state_path.exists():
                state_path.unlink()
        except Exception:
            raise LocalError("verge_commit_recovery_failed") from None
        raise LocalError("verge_deployment_state_write_failed") from None


def _validate_restore(root: Path, settings: dict, home: Path, profile: Path) -> None:
    config = yaml.safe_load(profile.read_text(encoding="utf-8-sig"))
    for section in ("proxy-providers", "rule-providers"):
        for value in (config.get(section) or {}).values():
            if value.get("type") == "inline":
                continue
            raw = value.get("path")
            if not isinstance(raw, str) or not raw:
                raise LocalError("verge_provider_path_missing")
            source = Path(raw)
            source = source if source.is_absolute() else home / source
            if not source.is_file():
                raise LocalError("verge_provider_cache_missing")
            if not source.resolve().is_relative_to(home.resolve()):
                raise LocalError("verge_restore_provider_outside_home")
    runtime = root / "runtime"
    runtime.mkdir(parents=True, exist_ok=True)
    local_settings = dict(settings)
    local_settings["client"] = dict(settings["client"], app_dir=str(home))
    with tempfile.TemporaryDirectory(prefix="verge-rollback-check-", dir=runtime) as staging:
        result = export_verge(Path(staging), local_settings, profile, client_home=home)
        if result["validation"].get("core_parse") is not True:
            raise LocalError("verge_core_validation_required")


def sync_verge(root: Path, settings: dict, config_path: Path, core_exe: Path | None = None) -> dict:
    root = Path(root).resolve()
    home = home_dir(settings)
    # Export is independently validated before the installed client is touched.
    exported = export_verge(root, settings, config_path, core_exe=core_exe, client_home=home)
    if exported["validation"].get("core_parse") is not True:
        raise LocalError("verge_core_validation_required")
    metadata = _read_profiles(home)
    registration_required = False
    try:
        item = find_profile(root, settings, home, metadata)
    except LocalError as error:
        if str(error) != "import_project_profile_in_verge_first":
            raise
        item = None
        registration_required = True
    bundle = Path(exported["config_to_import"])
    config = yaml.safe_load(bundle.read_text(encoding="utf-8"))
    copies = []
    for section in ("proxy-providers", "rule-providers"):
        for value in (config.get(section) or {}).values():
            if value.get("type") == "inline":
                continue
            relative = value["path"].removeprefix("./")
            mutable_http = section == "proxy-providers" and value.get("type") == "http"
            pattern = (r"flclash-unified/http/proxy-providers/[a-f0-9]{20}\.yaml" if mutable_http else
                       r"flclash-unified/[a-f0-9]{20}/(?:proxy-providers|rule-providers)/[a-f0-9]{20}\.yaml")
            if not re.fullmatch(pattern, relative):
                raise LocalError("verge_export_path_invalid")
            destination = _safe_child(home, relative)
            content = (bundle.parent / relative).read_bytes()
            if destination.exists() and destination.read_bytes() != content and not mutable_http:
                raise LocalError("verge_installed_provider_version_conflict")
            copies.append((destination, content))
    if registration_required:
        for destination, content in copies:
            if not destination.exists():
                _atomic_bytes(destination, content)
        return {"prepared": True, "synced": False, "registration_required": True,
                "provider_files": len(copies), "config_to_import": str(bundle),
                "validation": exported["validation"], "runtime_reloaded": False,
                "next_steps": ["首次使用：在 Clash Verge 的订阅页导入 config_to_import，名称设为多机场统一代理-ClashVerge，并使用它。provider 已自动准备，无需复制。"]}
    target = _profile_file(home, item)
    prior = load_json(root / "state/verge-deployment.json", {})
    original = target.read_bytes()
    if (prior.get("profile_uid") == item["uid"] and prior.get("profile_sha256")
            and hashlib.sha256(original).hexdigest() != prior["profile_sha256"]):
        raise LocalError("verge_project_profile_changed_locally")
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3)
    backup = root / "backups" / ("verge-apply-" + stamp)
    backup.mkdir(parents=True)
    (backup / "profile.yaml").write_bytes(original)
    save_json(backup / "restore.json", {"home": str(home), "profile_uid": item["uid"], "file": item["file"]})
    save_json(backup / "previous-deployment.json", prior)
    for destination, content in copies:
        if not destination.exists():
            _atomic_bytes(destination, content)
    # If metadata or the profile changed concurrently, keep the active file.
    fresh = _read_profiles(home)
    fresh_item = find_profile(root, settings, home, fresh)
    if fresh_item.get("uid") != item["uid"] or fresh_item.get("file") != item["file"]:
        raise LocalError("verge_profile_changed_during_sync")
    if target.read_bytes() != original:
        raise LocalError("verge_profile_changed_during_sync")
    new_content = bundle.read_bytes()
    _commit_profile_and_state(target, new_content, root / "state/verge-deployment.json", {
        "home": str(home), "profile_uid": item["uid"], "file": item["file"],
        "profile_sha256": hashlib.sha256(new_content).hexdigest(), "backup": str(backup),
        "export": str(bundle), "reload_required": True,
    })
    return {"synced": True, "provider_files": len(copies), "managed_profile_updated": True,
            "original_profile_items_preserved": True, "profile_uid_preserved": True,
            "backup": str(backup), "reload_required": True,
            "validation": exported["validation"], "runtime_reloaded": False,
            "next_steps": ["在 Clash Verge 的订阅页右键项目配置选择“使用”；当前已选中时，也可点击顶部“重新激活订阅”。无需复制或重新导入。"]}


def rollback_verge(root: Path, settings: dict) -> dict:
    root = Path(root).resolve()
    state = load_json(root / "state/verge-deployment.json", {})
    if not state.get("backup"):
        raise LocalError("verge_no_project_backup")
    backup = Path(state["backup"]).resolve()
    if not backup.is_relative_to((root / "backups").resolve()):
        raise LocalError("verge_backup_path_invalid")
    restore = load_json(backup / "restore.json", {})
    home = home_dir(settings)
    if str(home) != restore.get("home"):
        raise LocalError("verge_backup_home_mismatch")
    metadata = _read_profiles(home)
    item = find_profile(root, settings, home, metadata)
    if item["uid"] != restore.get("profile_uid") or item["file"] != restore.get("file"):
        raise LocalError("verge_backup_profile_mismatch")
    target = _profile_file(home, item)
    if state.get("profile_sha256") != hashlib.sha256(target.read_bytes()).hexdigest():
        raise LocalError("verge_project_profile_changed_locally")
    original = (backup / "profile.yaml").read_bytes()
    _validate_restore(root, settings, home, backup / "profile.yaml")
    prior = load_json(backup / "previous-deployment.json", {})
    prior.update({"home": str(home), "profile_uid": item["uid"], "file": item["file"],
                  "profile_sha256": hashlib.sha256(original).hexdigest(), "reload_required": True})
    _commit_profile_and_state(target, original, root / "state/verge-deployment.json", prior)
    return {"restored_project_profile": True, "reload_required": True,
            "runtime_reloaded": False, "original_profile_items_preserved": True}


if __name__ == "__main__":
    root = Path(os.environ.get("FLCLASH_UNIFIED_DATA_DIR", str(Path(__file__).resolve().parent / "data")))
    try:
        print(json.dumps(status(root, load_json(root / "settings.json", {})), ensure_ascii=False, indent=2))
    except Exception as error:
        print(json.dumps({"success": False, "error_category": str(error) if isinstance(error, LocalError)
                          else type(error).__name__}, ensure_ascii=False))
