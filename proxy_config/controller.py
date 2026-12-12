"""Local application coordinator; only sanitized views leave processing methods."""
from __future__ import annotations

import copy
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path

from .model import default_workspace, demo_workspace
from .storage import Vault
from . import source_manager
from .compiler import compile_workspace, validate_workspace
from .adapters import validate_bundle, commit_version, export_bundle, history_versions, rollback_version


class Controller:
    def __init__(self, root, demo=False):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.demo = demo
        self.vault = Vault(self.root)
        self.workspace = demo_workspace() if demo else self.vault.load(default_workspace())
        self.generation = None

    def _revision(self):
        return hashlib.sha256(json.dumps(self.workspace, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")).hexdigest()

    def save(self):
        if not self.demo:
            self.vault.save(self.workspace)

    def update(self, source_id=None):
        if self.demo:
            return {"status": "demo", "message": "演示模式使用虚构缓存，不访问网络"}
        result = source_manager.update_sources(self.workspace, source_id)
        self.save()
        return result

    def edit_nodes(self, ids, changes):
        for node_id in ids:
            source_manager.set_override(self.workspace, node_id, changes)
        self.save()

    def validate(self):
        return validate_workspace(self.workspace)

    def prepare(self):
        target = self.workspace["settings"].get("target", "mihomo")
        home = self.root / "drafts"
        home.mkdir(exist_ok=True)
        destination = Path(tempfile.mkdtemp(prefix="build-", dir=home))
        result = compile_workspace(self.workspace, destination, target)
        result["validation"] = validate_bundle(result["config_path"], self.workspace["settings"].get("core_path") or None, target)
        result["revision"] = self._revision()
        old = self.generation
        result["changes"] = {"previous": old.get("summary", {}) if old else {}, "current": result.get("summary", {}),
                             "content_changed": old is None or old.get("fingerprint") != result.get("fingerprint")}
        self.generation = result
        return result

    def default_output_directory(self):
        root = self.root.resolve()
        frozen = getattr(sys, "frozen", False)
        executable_directory = Path(sys.executable).resolve().parent
        directories = [root, executable_directory] if frozen else [root]
        for directory in directories:
            for project in [directory, *directory.parents][:7]:
                if ((project / "templates" / "rules.json").is_file()
                        and (project / "proxy_config" / "controller.py").is_file()):
                    return project / "output"
        if frozen:
            return executable_directory / "output"
        # Explicit isolated workspaces stay isolated instead of using the source tree.
        return root / "output"

    def export(self, destination=None):
        if not self.generation:
            raise ValueError("generate_first")
        if self.generation.get("revision") != self._revision():
            raise ValueError("configuration_changed_generate_again")
        destination = self.default_output_directory() if destination is None else destination
        return export_bundle(self.generation["config_path"], destination, self.workspace["settings"].get("target", "mihomo"),
                             self.workspace["settings"].get("core_path") or None)

    def commit(self):
        if not self.generation:
            raise ValueError("generate_first")
        if self.generation.get("revision") != self._revision():
            raise ValueError("configuration_changed_generate_again")
        return commit_version(self.generation["config_path"], self.root / "history", self.workspace["settings"].get("target", "mihomo"),
                              self.workspace["settings"].get("core_path") or None)

    def history(self):
        return history_versions(self.root / "history")

    def rollback(self, version_id):
        result = rollback_version(self.root / "history", version_id, self.workspace["settings"].get("core_path") or None,
                                  self.workspace["settings"].get("target", "mihomo"))
        self.generation = {"config_path": result["config_path"], "summary": {"historical_version": version_id},
                           "validation": result["validation"], "warnings": [], "fingerprint": version_id,
                           "revision": self._revision(), "changes": {"restored_history": True}}
        return result
