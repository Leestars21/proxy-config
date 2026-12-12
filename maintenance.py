"""Local configuration snapshots; private manifests are never printed."""
from datetime import datetime
import hashlib
from pathlib import Path
import secrets
import shutil

from sources import save_json


def backup_configuration(root, settings):
    root = Path(root).resolve()
    target = root / "backups" / ("configuration-" + datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3))
    target.mkdir(parents=True)
    manifest = {}
    project_count = 0
    for path in root.rglob("*"):
        relative = path.relative_to(root)
        if relative.parts[0] in {"backups", "runtime"} or path.name == "runtime.lock" or not path.is_file() or path.is_symlink():
            continue
        destination = target / "project" / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, destination)
        expected = hashlib.sha256(path.read_bytes()).hexdigest()
        if hashlib.sha256(destination.read_bytes()).hexdigest() != expected:
            raise ValueError("BACKUP_VERIFICATION_FAILED")
        manifest["project/" + relative.as_posix()] = expected
        project_count += 1
    client_counts = {}
    client_homes = {"flclash": Path(settings["client"]["app_dir"])}
    from verge_client import home_dir
    client_homes["verge"] = home_dir(settings)
    for label, home in client_homes.items():
        count = 0
        paths = list(home.glob("*.yaml")) + list((home / "profiles").rglob("*"))
        for path in paths:
            if not path.is_file() or path.is_symlink():
                continue
            relative = path.relative_to(home)
            destination = target / label / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, destination)
            expected = hashlib.sha256(path.read_bytes()).hexdigest()
            if hashlib.sha256(destination.read_bytes()).hexdigest() != expected:
                raise ValueError("BACKUP_CLIENT_CHANGED_DURING_COPY")
            manifest[label + "/" + relative.as_posix()] = expected
            count += 1
        client_counts[label] = count
    save_json(target / "private-manifest.json", manifest)
    return {"backup": str(target), "project_files": project_count,
            "client_configuration_files": client_counts, "copied_files_verified": True}
