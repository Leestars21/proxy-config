"""Export native providers for a separate Mihomo HomeDir, without GUI changes.

Private inputs and kernel output stay inside this local process. Public tests
use fictional providers. Exporting never writes to the installed client's home.
"""
from __future__ import annotations

import copy
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

import yaml

from client import LocalError
from generator import _output_directory


CONFIG_NAME = "多机场统一代理-ClashVerge.yaml"
GEO_FILES = ("Country.mmdb", "geoip.dat", "geosite.dat", "geoip.metadb",
             "GEOIP.dat", "GEOSITE.dat", "GEOIP.metadb", "GeoLite2-ASN.mmdb", "ASN.mmdb")


def installed_core() -> Path | None:
    override = os.environ.get("CLASH_VERGE_CORE_EXE")
    candidates = ([Path(override)] if override else []) + [
        Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Clash Verge" / "verge-mihomo.exe",
        Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData/Local")))
        / "Programs/Clash Verge/verge-mihomo.exe",
    ]
    return next((path for path in candidates if path.is_file()), None)


def installed_home() -> Path:
    return Path(os.environ.get("APPDATA", str(Path.home() / "AppData/Roaming"))) / "io.github.clash-verge-rev.clash-verge-rev"


def _local_provider(value: dict, original_home: Path) -> Path:
    raw = value.get("path")
    if not isinstance(raw, str) or not raw:
        raise LocalError("verge_provider_path_missing")
    path = Path(raw)
    if not path.is_absolute():
        # Inherited relative rule-provider paths belong to the original core's
        # HomeDir, not to the generated YAML's immutable version directory.
        path = original_home / path
    if not path.is_file():
        raise LocalError("verge_provider_cache_missing")
    return path


def check_core(exe: Path, home: Path, config: Path) -> dict:
    try:
        result = subprocess.run(
            [str(exe), "-t", "-d", str(home), "-f", str(config)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=45,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except subprocess.TimeoutExpired:
        raise LocalError("verge_core_validation_timeout") from None
    except OSError:
        raise LocalError("verge_core_start_failed") from None
    # The kernel may echo credentials or the complete failing node. Neither
    # stream is printed, logged, or included in exception text.
    if result.returncode != 0:
        raise LocalError("verge_core_config_rejected")
    return {"core_parse": True, "method": "installed_verge_mihomo_-t",
            "gui_import_tested": False, "network_tested": False}


def _geo_requirements(config: dict, payloads: dict) -> tuple[bool, bool, bool]:
    text = []

    def visit(value):
        if isinstance(value, dict):
            for key, child in value.items():
                visit(key)
                visit(child)
        elif isinstance(value, list):
            for child in value:
                visit(child)
        elif isinstance(value, str):
            text.append(value)

    visit(config)
    # Classical rule providers can also contain logical/GeoDB rules. Scan
    # locally without including their content in reports or error messages.
    for relative, content in payloads.items():
        if relative.startswith("rule-providers/"):
            text.append(content.decode("utf-8", errors="ignore"))
    combined = "\n".join(text).lower()
    dns = config.get("dns") or {}
    fallback_uses_geoip = (isinstance(dns, dict) and bool(dns.get("fallback"))
                          and (dns.get("fallback-filter") or {}).get("geoip", True))
    return (bool(re.search(r"\bgeoip\b", combined) or fallback_uses_geoip),
            bool(re.search(r"\bgeosite\b", combined)),
            bool(re.search(r"\bip-asn\b", combined)))


def export_verge(root: Path, settings: dict, config_path: Path,
                 core_exe: Path | None = None, client_home: Path | None = None) -> dict:
    root = Path(root).resolve()
    config_path = Path(config_path)
    if not config_path.is_file():
        raise LocalError("generate_first")
    try:
        config = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        raise LocalError("verge_input_config_invalid") from None
    if not isinstance(config, dict):
        raise LocalError("verge_input_config_invalid")
    original_home = Path(settings["client"]["app_dir"])
    home = Path(client_home) if client_home is not None else installed_home()
    exe = Path(core_exe) if core_exe is not None else installed_core()
    payloads = {}
    destinations = {}
    digest = hashlib.sha256(config_path.read_bytes())
    for section in ("proxy-providers", "rule-providers"):
        providers = config.get(section) or {}
        if not isinstance(providers, dict):
            raise LocalError("verge_provider_section_invalid")
        for name, value in providers.items():
            if not isinstance(value, dict):
                raise LocalError("verge_provider_definition_invalid")
            if value.get("type") == "inline":
                continue
            source = _local_provider(value, original_home)
            content = source.read_bytes()
            key = hashlib.sha256(str(name).encode("utf-8")).hexdigest()[:20]
            relative = f"{section}/{key}.yaml"
            payloads[relative] = content
            if section == "proxy-providers" and value.get("type") == "http":
                cache_key = hashlib.sha256((str(name) + "\0" + str(value.get("url", ""))).encode()).hexdigest()[:20]
                destinations[relative] = Path("flclash-unified/http/proxy-providers") / (cache_key + ".yaml")
            digest.update(relative.encode("utf-8"))
            digest.update(content)
    version = digest.hexdigest()[:20]
    config_name = f"Proxy Config-cli-verge-{version[:12]}.yaml"
    relative_home = Path("flclash-unified") / version
    result_config = copy.deepcopy(config)
    for section in ("proxy-providers", "rule-providers"):
        for name, value in (result_config.get(section) or {}).items():
            if value.get("type") != "inline":
                key = hashlib.sha256(str(name).encode("utf-8")).hexdigest()[:20]
                relative = f"{section}/{key}.yaml"
                destinations.setdefault(relative, relative_home / relative)
                value["path"] = "./" + destinations[relative].as_posix()
    # Network settings, rules, provider update parameters and chain overrides
    # are preserved. Only cache paths differ from the source configuration.
    yaml_text = yaml.safe_dump(result_config, allow_unicode=True, sort_keys=False)
    yaml_bytes = yaml_text.encode("utf-8")
    export_root = _output_directory(root, settings)
    export_root.mkdir(parents=True, exist_ok=True)
    final = export_root / config_name
    with tempfile.TemporaryDirectory(prefix=".verge-check-", dir=export_root) as staging:
        staging = Path(staging)
        staged_config = staging / config_name
        staged_config.write_bytes(yaml_bytes)
        for relative, content in payloads.items():
            target = staging / destinations[relative]
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
        geo_count = 0
        for filename in GEO_FILES:
            source = next((directory / filename for directory in (home, original_home)
                           if (directory / filename).is_file()), None)
            if source:
                shutil.copy2(source, staging / filename)
                geo_count += 1
        # Missing GEOIP assets would make -t download files. Stop instead.
        needs_geoip, needs_geosite, needs_asn = _geo_requirements(result_config, payloads)
        geodata = bool(result_config.get("geodata-mode", False))
        geoip_names = ("geoip.dat", "GEOIP.dat") if geodata else ("Country.mmdb", "geoip.metadb", "GEOIP.metadb")
        if needs_geoip and not any((staging / name).is_file() for name in geoip_names):
            raise LocalError("verge_local_geoip_missing")
        if needs_geosite and not any((staging / name).is_file() for name in ("geosite.dat", "GEOSITE.dat")):
            raise LocalError("verge_local_geosite_missing")
        if needs_asn and not (staging / "GeoLite2-ASN.mmdb").is_file():
            raise LocalError("verge_local_asn_missing")
        validation = (check_core(exe, staging, staged_config) if exe is not None else
                      {"core_parse": None, "method": "core_not_found", "gui_import_tested": False,
                       "network_tested": False})
        # Check before promoting: repeat execution cannot overwrite a modified
        # provider or damage an earlier complete export.
        if final.exists() and final.read_bytes() != yaml_bytes:
            raise LocalError("verge_export_version_conflict")
        for relative, content in payloads.items():
            target = export_root / destinations[relative]
            mutable_http = destinations[relative].parts[1] == "http"
            if target.exists() and target.read_bytes() != content and not mutable_http:
                raise LocalError("verge_export_version_conflict")
        for relative, content in payloads.items():
            target = export_root / destinations[relative]
            target.parent.mkdir(parents=True, exist_ok=True)
            if not target.exists():
                target.write_bytes(content)
        if not final.exists():
            pending = export_root / (config_name + ".pending")
            try:
                pending.write_bytes(yaml_bytes)
                os.replace(pending, final)
            finally:
                pending.unlink(missing_ok=True)
    return {
        "exported": True, "config_to_import": str(final),
        "fingerprint": digest.hexdigest(),
        "provider_folder_to_copy": str(export_root / "flclash-unified"),
        "suggested_verge_home": str(home), "provider_files": len(payloads),
        "local_geodata_files_for_validation": geo_count, "validation": validation,
        "client_files_changed": False,
        "next_steps": [
            "本命令仅导出并校验；首次接入请运行菜单 90 → 15，由脚本自动准备客户端节点文件。",
            "15 提示首次导入时，在 Clash Verge 导入其 config_to_import，然后右键选择使用；无需再运行一次 15。",
            "已有项目配置时，15 直接同步，随后重新激活；不重复导入或手动复制 provider。",
            "机场来源变更或兼容来源更新使用菜单 16，再在 Verge 重新激活。",
            "菜单 13 和 8 分别用于 FlClash 的应用和回滚。",
        ],
    }
