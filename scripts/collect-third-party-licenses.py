"""Collect license texts for the locked Windows Rust build and its resources."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import urllib.request
from html.parser import HTMLParser
from pathlib import Path


TARGET = "x86_64-pc-windows-msvc"
EGUI_PACKAGES = {
    "ecolor", "eframe", "egui", "egui-winit", "egui_extras", "egui_glow",
    "emath", "epaint", "epaint_default_fonts",
}
# Published crates omit these workspace-level texts. Pin their upstream commits.
# Tuple: repository, commit, filename, SHA256 of the original bytes.
EGUI_LICENSES = (
    ("emilk/egui", "1669e52a7ccfc3489c1b0999b9ed48894a0b3887", "LICENSE-MIT",
     "95ca92f5f8ea5231f1580b3a2a799e8260af3114b900e1def5355a7f44bcf60c"),
    ("emilk/egui", "1669e52a7ccfc3489c1b0999b9ed48894a0b3887", "LICENSE-APACHE",
     "8173d5c29b4f956d532781d2b86e4e30f83e6b7878dce18c919451d6ba707c90"),
)
UPSTREAM_LICENSES = {
    ("winapi-x86_64-pc-windows-gnu", "0.4.0"): (
        ("retep998/winapi-rs", "9497609ef44cc9bcd16cd2411c0ee6ccaf5483aa", "LICENSE-MIT",
         "5b19674a1db628a475850a131956ed49521b744e3dda8f5a94141f9aba681219"),
        ("retep998/winapi-rs", "9497609ef44cc9bcd16cd2411c0ee6ccaf5483aa", "LICENSE-APACHE",
         "b40930bbcf80744c86c46a12bc9da056641d722716c378f5659b9e555ef833e1"),
    ),
    ("clipboard-win", "5.5.0"): (
        ("DoumanAsh/clipboard-win", "a71229f8eab05000491982a0e6b4b3e66b3e0c6c",
         "LICENSE", "c9bff75738922193e67fa726fa225535870d2aa1059f91452c411736284ad566"),
    ),
    ("gl_generator", "0.14.0"): (
        ("brendanzab/gl-rs", "ea503e8d5fb6d73c6030e6191ce738cd3bf3433e",
         "LICENSE", "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"),
    ),
    ("khronos_api", "3.1.0"): (
        ("brendanzab/gl-rs", "f150967b1c44ae888e6676f93f639ebc82771bdc",
         "LICENSE", "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"),
    ),
    ("profiling", "1.0.18"): (
        ("aclysma/profiling", "8271551172eb6fa4cba47369aedd93790c623df9",
         "LICENSE-MIT", "c8167fdeeed46d3f244d3f85c5bf998ce889343691c32be2c61a8bc4b5c08333"),
        ("aclysma/profiling", "8271551172eb6fa4cba47369aedd93790c623df9",
         "LICENSE-APACHE", "10d30a673cd5e9349bdc02aeb48f14b3386d27d0da32df8f0a555d4aa16aa551"),
    ),
}
FONT_TEXTS = (
    "fonts/Hack-Regular.txt", "fonts/emoji-icon-font-mit-license.txt",
    "fonts/OFL.txt", "fonts/UFL.txt",
)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def run(command: list[str], root: Path) -> str:
    result = subprocess.run(command, cwd=root, capture_output=True, encoding="utf-8")
    if result.returncode:
        # Cargo diagnostics can contain local absolute paths.
        raise ValueError(f"{Path(command[0]).stem}-command-failed")
    return result.stdout


def license_files(directory: Path, package_name: str) -> list[Path]:
    found = []
    for path in directory.rglob("*"):
        if not path.is_file() or path.is_symlink():
            continue
        relative = path.relative_to(directory)
        if package_name == "libsqlite3-sys" and relative.parts[0] == "sqlcipher":
            continue
        if any(re.match(r"^(licen[cs]es?|copying|notice|copyright)([._-]|$)", part, re.I)
               for part in relative.parts):
            found.append(path)
    return sorted(found)


def upstream_texts(package: dict, cache: Path, ca_file: Path | None) -> list[tuple[str, bytes]]:
    name, version = package["name"], package["version"]
    inputs = UPSTREAM_LICENSES.get((name, version), ())
    if name in EGUI_PACKAGES and version == "0.31.1":
        inputs = EGUI_LICENSES
    if not inputs:
        return []
    directory = Path(package["manifest_path"]).parent
    if (name, version) == ("winapi-x86_64-pc-windows-gnu", "0.4.0"):
        # This older crate predates Cargo VCS metadata. Its original manifest
        # matches the x86_64 manifest at the pinned upstream release commit.
        original = (directory / "Cargo.toml.orig").read_bytes()
        if sha256(original) != "d158846cdb1259d606bfbeb050e386484cb18f14db41478568114eddb76ec43e":
            raise ValueError("winapi-gnu-0.4.0:upstream-manifest-mismatch")
        upstream_commit = "9497609ef44cc9bcd16cd2411c0ee6ccaf5483aa"
    else:
        vcs = json.loads((directory / ".cargo_vcs_info.json").read_text(encoding="utf-8"))
        upstream_commit = vcs.get("git", {}).get("sha1")
    result = []
    for repository, commit, filename, expected in inputs:
        if upstream_commit != commit:
            raise ValueError(f"{name}-{version}:upstream-commit-mismatch")
        url = f"https://raw.githubusercontent.com/{repository}/{commit}/{filename}"
        path = cache / f"{expected}.txt"
        if path.exists():
            content = path.read_bytes()
        else:
            request = urllib.request.Request(url, headers={"User-Agent": "proxy-config-license-collector"})
            context = ssl.create_default_context(cafile=str(ca_file)) if ca_file else ssl.create_default_context()
            with urllib.request.urlopen(request, context=context, timeout=30) as response:
                content = response.read(2_000_001)
            if len(content) > 2_000_000:
                raise ValueError(f"{name}-{version}:upstream-license-too-large")
            if sha256(content) != expected:
                raise ValueError(f"{name}-{version}:upstream-license-checksum-mismatch")
            path.write_bytes(content)
        if sha256(content) != expected:
            raise ValueError(f"{name}-{version}:cached-license-checksum-mismatch")
        result.append((url, content))
    return result


class PlainText(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.hidden = False

    def handle_starttag(self, tag: str, attrs: list) -> None:
        if tag in {"style", "script"}:
            self.hidden = True

    def handle_endtag(self, tag: str) -> None:
        if tag in {"style", "script"}:
            self.hidden = False

    def handle_data(self, data: str) -> None:
        if not self.hidden and data.strip():
            self.parts.append(data.strip())


def collect(root: Path, target: str, output: Path, ca_file: Path | None) -> dict:
    cargo = shutil.which("cargo")
    rustc = shutil.which("rustc")
    if not cargo or not rustc:
        raise ValueError("rust-toolchain-not-on-path")
    manifest = ["--manifest-path", str(root / "rust-ui/Cargo.toml"), "--locked"]
    tree = run([cargo, "tree", *manifest, "--target", target, "--edges", "normal,build",
                "--prefix", "none", "--format", "{p}", "--no-dedupe"], root)
    selected = set(re.findall(r"^([\w-]+) v(\S+)", tree, re.M))
    metadata = json.loads(run([cargo, "metadata", *manifest, "--filter-platform", target,
                               "--format-version", "1"], root))
    packages = sorted(
        (package for package in metadata["packages"]
         if (package["name"], package["version"]) in selected
         and package["name"] != "proxy-config"),
        key=lambda package: (package["name"], package["version"]),
    )
    output.parent.mkdir(parents=True, exist_ok=True)
    cache = output.parent / "license-cache"
    cache.mkdir(exist_ok=True)
    blocks: dict[str, str] = {}
    inventory = []
    missing = []
    sqlite_version = None

    def record(source: str, content: bytes) -> dict:
        digest = sha256(content)
        text = content.decode("utf-8-sig").strip()
        if not text:
            raise ValueError("empty-license-text")
        blocks.setdefault(digest, text)
        return {"source": source, "sha256": digest}

    for package in packages:
        name, version = package["name"], package["version"]
        directory = Path(package["manifest_path"]).parent
        files = license_files(directory, name)
        if package.get("license_file"):
            explicit = (directory / package["license_file"]).resolve()
            if not explicit.is_relative_to(directory.resolve()) or not explicit.is_file():
                raise ValueError(f"{name}-{version}:license-file-invalid")
            files.append(explicit)
        if name == "epaint_default_fonts":
            for filename in FONT_TEXTS:
                path = directory / filename
                if not path.is_file():
                    raise ValueError(f"{name}-{version}:font-license-missing")
                files.append(path)
        texts = [
            record(f"crate:{path.relative_to(directory).as_posix()}", path.read_bytes())
            for path in sorted(set(files))
        ]
        for source, content in upstream_texts(package, cache, ca_file):
            texts.append(record(source, content))
        if name == "libsqlite3-sys":
            sqlite_header = directory / "sqlite3/sqlite3.h"
            source = sqlite_header.read_text(encoding="utf-8")
            match = re.search(r'^#define SQLITE_VERSION\s+"([^"]+)"', source, re.M)
            dedication = source[:5000].lower()
            if not match or not ("disclaims copyright" in dedication and "blessing" in dedication):
                raise ValueError("sqlite-bundled-copyright-or-version-missing")
            sqlite_version = match.group(1)
            preamble = source.split("#ifndef", 1)[0]
            texts.append(record("bundled SQLite: sqlite3/sqlite3.h preamble", preamble.encode("utf-8")))
        if not texts or not package.get("license"):
            missing.append(f"{name} {version}")
        inventory.append({
            "name": name, "version": version, "license": package.get("license"),
            "repository": package.get("repository"), "texts": texts,
        })
    if missing:
        raise ValueError("missing-license-text-or-declaration:" + ",".join(missing))

    sysroot = Path(run([rustc, "--print", "sysroot"], root).strip())
    standard_library = sysroot / "share/doc/rust/COPYRIGHT-library.html"
    if not standard_library.is_file():
        raise ValueError("rust-standard-library-copyright-missing")
    standard_html = standard_library.read_bytes()
    parser = PlainText()
    parser.feed(standard_html.decode("utf-8"))
    standard_text = "\n\n".join(parser.parts).encode("utf-8")
    rust_version = run([rustc, "--version"], root).strip()
    standard_record = record("Rust distribution: COPYRIGHT-library.html (rendered plain text)", standard_text)
    lock_hash = sha256((root / "rust-ui/Cargo.lock").read_bytes())
    lines = [
        "Proxy Config: third-party licenses",
        f"Target: {target}", f"Cargo.lock SHA256: {lock_hash}",
        f"Rust toolchain: {rust_version}", f"Windows normal/build dependencies: {len(packages)}",
        "",
        "These components retain their upstream licenses and copyright notices.",
        "The list conservatively includes build-time crates and Rust standard-library",
        "copyright entries for other platforms; their presence does not mean they",
        "are all linked into this Windows executable.",
        "Windows system DLLs and Chinese system fonts are not included in the archive.",
        "License hashes identify the input bytes before removal of a UTF-8 BOM",
        "or surrounding whitespace. The Rust HTML copyright document is rendered",
        "as plain text; both its HTML and rendered-input hashes are provided.",
        "",
    ]
    for package in inventory:
        lines.extend([
            f"{package['name']} {package['version']}",
            f"Declared license: {package['license']}",
            f"Upstream: {package['repository'] or 'crates.io registry'}",
        ])
        for item in package["texts"]:
            lines.append(f"  {item['source']} -> SHA256 {item['sha256']}")
        lines.append("")
    if sqlite_version:
        lines.extend([f"Bundled SQLite: {sqlite_version}; public-domain dedication reproduced below.", ""])
    lines.extend([
        f"Rust standard library: {standard_record['source']} -> SHA256 {standard_record['sha256']}",
        f"Rust original COPYRIGHT-library.html SHA256: {sha256(standard_html)}", "",
    ])
    for digest, text in sorted(blocks.items()):
        lines.extend(["=" * 72, f"Input license bytes SHA256: {digest}", "", text, ""])
    output.write_text("\n".join(lines), encoding="utf-8", newline="\n")
    summary = {
        "target": target, "cargo_lock_sha256": lock_hash, "packages": len(packages),
        "license_texts": len(blocks), "sqlite_version": sqlite_version,
        "font_license_files": list(FONT_TEXTS), "rust_toolchain": rust_version,
        "rust_copyright_html_sha256": sha256(standard_html),
        "output_sha256": sha256(output.read_bytes()), "output_bytes": output.stat().st_size,
        "missing": [],
    }
    # Public metadata only: no cache, manifest or toolchain absolute paths.
    (output.parent / "third-party-license-manifest.json").write_text(
        json.dumps({"summary": summary, "packages": inventory}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("--target", default=TARGET)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--ca-file", type=Path, help="Optional trusted CA bundle for HTTPS verification")
    arguments = parser.parse_args()
    root = arguments.root.resolve()
    output = arguments.output or root / "build/first-release/third-party-licenses.txt"
    ca_file = arguments.ca_file
    if not ca_file and os.environ.get("SSL_CERT_FILE"):
        ca_file = Path(os.environ["SSL_CERT_FILE"])
    try:
        print(json.dumps(collect(root, arguments.target, output.resolve(), ca_file), ensure_ascii=False))
        return 0
    except (OSError, ValueError, UnicodeError, json.JSONDecodeError) as error:
        if isinstance(error, ValueError):
            print(f"License collection failed: {error}", file=sys.stderr)
        else:
            print(f"License collection failed: {type(error).__name__}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
