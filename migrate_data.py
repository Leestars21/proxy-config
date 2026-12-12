"""Relocate local data without printing filenames, payloads or credentials."""
from __future__ import annotations

import argparse
import copy
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import sys

import yaml

CODE_ROOT = Path(__file__).resolve().parent
LEGACY_ROOT = Path.home() / '.config' / 'flclash-unified'
DEFAULT_ROOT = CODE_ROOT / 'data'


class MigrationError(Exception):
    """Only fixed error categories are allowed in console output."""


def require(condition: bool, category: str):
    if not condition:
        raise MigrationError(category)


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_file(path: Path) -> str:
    result = hashlib.sha256()
    with path.open('rb') as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b''):
            result.update(block)
    return result.hexdigest()


def reject_reparse(path: Path):
    info = path.lstat()
    require(not path.is_symlink() and not (getattr(info, 'st_file_attributes', 0) &
                getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0)), 'reparse_path_not_supported')


def inventory(root: Path) -> dict[str, str]:
    reject_reparse(root)
    result = {}
    for directory, folders, names in os.walk(root, followlinks=False):
        for name in folders:
            reject_reparse(Path(directory) / name)
        for name in names:
            path = Path(directory) / name
            reject_reparse(path)
            relative = path.relative_to(root).as_posix()
            if relative in {'runtime.lock', 'migration-report.json'}:
                continue
            result[relative] = sha256_file(path)
    return result


@contextmanager
def source_lock(root: Path):
    import msvcrt
    with (root / 'runtime.lock').open('a+b') as handle:
        handle.seek(0)
        handle.write(b'0')
        handle.flush()
        handle.seek(0)
        try:
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            raise MigrationError('another_command_is_running') from None
        try:
            yield
        finally:
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)


def preserved_snapshot(relative: str) -> bool:
    parts = Path(relative).parts
    if len(parts) < 2 or parts[0] != 'backups':
        return False
    if parts[1].startswith('initial-'):
        return True
    return len(parts) > 2 and parts[2] == 'flclash'


def remap_path(value: str, source: Path, destination: Path) -> str:
    for old, new in ((str(source), str(destination)), (source.as_posix(), destination.as_posix())):
        if value.casefold().startswith(old.casefold()):
            suffix = value[len(old):]
            if not suffix or suffix[0] in {'/', '\\'}:
                return new + suffix
    return value


def remap_fields(mapping, fields, source, destination):
    if isinstance(mapping, dict):
        for field in fields:
            if isinstance(mapping.get(field), str):
                mapping[field] = remap_path(mapping[field], source, destination)


def remap_document(relative: str, value, source: Path, destination: Path):
    moved = copy.deepcopy(value)
    if not isinstance(moved, dict):
        return moved
    parts = Path(relative).parts
    name = parts[-1]
    if name == 'settings.json' and (len(parts) == 1 or parts[0] == 'backups'):
        remap_fields(moved, ('base', 'reference_rules', 'reference_profile'), source, destination)
        remap_fields(moved.get('templates'), ('policy', 'rules'), source, destination)
        for item in moved.get('sources', []):
            remap_fields(item, ('path', 'profile_path'), source, destination)
    elif parts[0] in {'state', 'backups'}:
        metadata = {'validated.json': ('config',), 'deployment.json': ('config', 'backup'),
                    'generation.json': ('configuration',), 'restore.json': ('target',)}
        remap_fields(moved, metadata.get(name, ()), source, destination)
    is_config = (relative == 'base.yaml' or relative == '\u591a\u673a\u573a\u7edf\u4e00\u4ee3\u7406.yaml'
                 or parts[0] in {'generated', 'runtime'}
                 or (len(parts) == 3 and parts[0] == 'backups'
                     and parts[1].startswith('apply-') and name == 'profile.yaml'))
    if is_config and Path(relative).suffix.lower() in {'.yaml', '.yml'}:
        for section in ('proxy-providers', 'rule-providers'):
            for provider in (moved.get(section) or {}).values():
                remap_fields(provider, ('path',), source, destination)
    return moved


def relocated_bytes(relative: str, payload: bytes, source: Path, destination: Path) -> bytes:
    extension = Path(relative).suffix.lower()
    if preserved_snapshot(relative) or extension not in {'.json', '.yaml', '.yml', '.txt'}:
        return payload
    text = payload.decode('utf-8-sig')
    if extension == '.txt':
        if relative != 'initial-backup.txt':
            return payload
        moved = remap_path(text.strip(), source, destination)
        if moved == text.strip():
            return payload
    else:
        before = json.loads(text) if extension == '.json' else yaml.safe_load(text)
        after = remap_document(relative, before, source, destination)
        if before == after:
            return payload
        moved = (json.dumps(after, ensure_ascii=False, indent=2) + '\n' if extension == '.json'
                 else yaml.safe_dump(after, allow_unicode=True, sort_keys=False))
        parsed = json.loads(moved) if extension == '.json' else yaml.safe_load(moved)
        require(parsed == after, 'relocation_changed_structure')
    encoding = 'utf-8-sig' if payload.startswith(b'\xef\xbb\xbf') else 'utf-8'
    return moved.encode(encoding)


def path_in_copy(value: str, actual: Path, logical: Path) -> Path:
    path = Path(value)
    if path.is_absolute():
        try:
            return actual / path.relative_to(logical)
        except ValueError:
            return path
    return actual / path


def validate_references(actual: Path, logical: Path) -> dict:
    result = {'json_yaml_files': 0, 'provider_references': 0,
              'initial_backup_valid': False, 'validated_version_valid': False}
    for path in actual.rglob('*'):
        if not path.is_file():
            continue
        relative = path.relative_to(actual).as_posix()
        if preserved_snapshot(relative):
            continue
        extension = path.suffix.lower()
        if extension not in {'.json', '.yaml', '.yml'}:
            continue
        text = path.read_bytes().decode('utf-8-sig')
        data = json.loads(text) if extension == '.json' else yaml.safe_load(text)
        result['json_yaml_files'] += 1
        parts = Path(relative).parts
        active_config = (parts[0] == 'generated' or relative == '\u591a\u673a\u573a\u7edf\u4e00\u4ee3\u7406.yaml'
                         or (len(parts) == 3 and parts[0] == 'backups'
                             and parts[1].startswith('apply-') and parts[2] == 'profile.yaml'))
        if active_config and extension in {'.yaml', '.yml'} and isinstance(data, dict):
            for section in ('proxy-providers', 'rule-providers'):
                for provider in (data.get(section) or {}).values():
                    if not isinstance(provider, dict) or provider.get('type') != 'file':
                        continue
                    location = path_in_copy(str(provider.get('path', '')), actual, logical)
                    require(location.is_file(), 'missing_provider_reference')
                    result['provider_references'] += 1
    settings_path = actual / 'settings.json'
    if settings_path.exists():
        settings = json.loads(settings_path.read_text(encoding='utf-8-sig'))
        if settings.get('base'):
            require(path_in_copy(settings['base'], actual, logical).is_file(), 'missing_base_reference')
    pointer = actual / 'initial-backup.txt'
    if pointer.exists():
        location = path_in_copy(pointer.read_text(encoding='utf-8-sig').strip(), actual, logical)
        require((location / 'original-yaml-hashes.json').is_file(), 'missing_initial_backup_reference')
        result['initial_backup_valid'] = True
    validated = actual / 'state' / 'validated.json'
    if validated.exists():
        state = json.loads(validated.read_text(encoding='utf-8-sig'))
        if state.get('config'):
            require(path_in_copy(state['config'], actual, logical).is_file(), 'missing_validated_version')
            result['validated_version_valid'] = True
    deployment = actual / 'state' / 'deployment.json'
    if deployment.exists():
        state = json.loads(deployment.read_text(encoding='utf-8-sig'))
        for field in ('config', 'backup'):
            if state.get(field):
                require(path_in_copy(state[field], actual, logical).exists(), 'missing_deployment_reference')
    return result


def expected_inventory(source: Path, destination: Path, files: dict) -> tuple[dict, int]:
    expected = {}
    changes = 0
    for relative, original_hash in files.items():
        payload = (source / relative).read_bytes()
        require(sha256_bytes(payload) == original_hash, 'source_changed_during_migration')
        moved = relocated_bytes(relative, payload, source, destination)
        expected[relative] = sha256_bytes(moved)
        changes += moved != payload
    return expected, changes


def delete_verified_backups(source: Path, destination: Path, expected: dict, source_files: dict) -> int:
    backup = source / 'backups'
    if not backup.exists():
        return 0
    resolved = backup.resolve()
    require(resolved == source / 'backups' and resolved.parent == source,
            'unsafe_backup_delete_target')
    require(not destination.is_relative_to(resolved), 'backup_contains_destination')
    reject_reparse(resolved)
    backups = {name: digest for name, digest in source_files.items() if name.startswith('backups/')}
    current = inventory(source)
    require({name: digest for name, digest in current.items() if name.startswith('backups/')} == backups,
            'source_backups_changed')
    for name in backups:
        require(sha256_file(destination / name) == expected[name], 'backup_copy_verification_failed')
    shutil.rmtree(resolved)
    require(not backup.exists(), 'old_backup_delete_incomplete')
    return len(backups)


def migrate(source: Path, destination: Path, delete_old_backups: bool = False,
            check_only: bool = False) -> dict:
    source_input = Path(os.path.abspath(source.expanduser()))
    destination_input = Path(os.path.abspath(destination.expanduser()))
    require(source_input.is_dir(), 'source_directory_missing')
    reject_reparse(source_input)
    if destination_input.exists():
        reject_reparse(destination_input)
    source, destination = source_input.resolve(), destination_input.resolve()
    require(source.is_dir(), 'source_directory_missing')
    require(source != destination and not destination.is_relative_to(source) and
            not source.is_relative_to(destination), 'source_destination_overlap')
    if check_only:
        files = inventory(source)
        expected, changes = expected_inventory(source, destination, files)
        result = {'success': True, 'check_only': True, 'source_files': len(files),
                  'source_bytes': sum((source / name).stat().st_size for name in files),
                  'relocation_files': changes, 'destination_exists': destination.exists(),
                  'backup_files': sum(name.startswith('backups/') for name in files)}
        if destination.exists():
            result['matches_expected_copy'] = inventory(destination) == expected
            result['references'] = validate_references(destination, destination)
        return result
    with source_lock(source):
        files = inventory(source)
        expected, changes = expected_inventory(source, destination, files)
        already_migrated = destination.exists()
        if already_migrated:
            require(inventory(destination) == expected, 'destination_content_differs')
            validation = validate_references(destination, destination)
        else:
            staging = destination.with_name(destination.name + '.migration-pending')
            require(not staging.exists(), 'migration_staging_already_exists')
            destination.parent.mkdir(parents=True, exist_ok=True)
            def ignore_runtime(directory, names):
                return [name for name in names if Path(directory) == source and
                        name in {'runtime.lock', 'migration-report.json'}]
            shutil.copytree(source, staging, ignore=ignore_runtime)
            require(inventory(staging) == files and inventory(source) == files,
                    'byte_copy_verification_failed')
            for relative in files:
                path = staging / relative
                payload = path.read_bytes()
                moved = relocated_bytes(relative, payload, source, destination)
                if moved != payload:
                    path.write_bytes(moved)
            require(inventory(staging) == expected, 'relocated_copy_verification_failed')
            validation = validate_references(staging, destination)
            os.replace(staging, destination)
        require(inventory(destination) == expected, 'final_copy_verification_failed')
        report = {'success': True, 'already_migrated': already_migrated, 'source_files': len(files),
                  'byte_copy_verified': True, 'relocation_files': changes,
                  'relocated_copy_verified': True,
                  'original_snapshot_files_preserved': sum(preserved_snapshot(name) for name in files),
                  'references': validation, 'old_backup_files_deleted': 0,
                  'old_backups_deleted': False, 'legacy_other_files_retained': True}
        if delete_old_backups:
            report['old_backup_files_deleted'] = delete_verified_backups(source, destination, expected, files)
            report['old_backups_deleted'] = not (source / 'backups').exists()
        (destination / 'migration-report.json').write_text(
            json.dumps(report, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
        return report


def main():
    parser = argparse.ArgumentParser(description='Relocate local data; console output is redacted.')
    parser.add_argument('--source', type=Path, default=LEGACY_ROOT)
    parser.add_argument('--destination', type=Path, default=DEFAULT_ROOT)
    parser.add_argument('--delete-old-backups', action='store_true')
    parser.add_argument('--check-only', action='store_true')
    args = parser.parse_args()
    try:
        report = migrate(args.source, args.destination, args.delete_old_backups, args.check_only)
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0
    except Exception as error:
        category = str(error) if isinstance(error, MigrationError) else type(error).__name__
        print(json.dumps({'success': False, 'error_category': category,
                          'details': 'No raw paths, subscription data or exception details were printed.'}))
        return 1


if __name__ == '__main__':
    sys.exit(main())
