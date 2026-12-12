"""Check tracked files and local documentation references without network access."""

from __future__ import annotations

import argparse
import re
import subprocess
import unicodedata
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit


PRIVATE_DIRECTORIES = {
    "data", "output", "build", "dist", "release", "reports", "target",
    ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache",
    ".mypy_cache", ".ruff_cache", ".idea", ".vscode", ".codex", ".agents",
    "handoffs", "plans", "prompts", "verification",
}
PRIVATE_SUFFIXES = {
    ".exe", ".dll", ".msi", ".zip", ".7z", ".pyc", ".pyo", ".log",
    ".db", ".sqlite", ".sqlite3", ".pem", ".key", ".pfx", ".p12",
    ".bak", ".tmp",
}


def tracked_files(root: Path) -> list[Path]:
    if (root / ".git").exists():
        result = subprocess.run(
            ["git", "ls-files", "-z", "--cached"], cwd=root,
            capture_output=True, check=True,
        )
        return [root / item.decode("utf-8") for item in result.stdout.split(b"\0") if item]
    return sorted(
        path for path in root.rglob("*")
        if path.is_file() and not any(
            part.lower() in PRIVATE_DIRECTORIES or part == ".git"
            for part in path.relative_to(root).parts[:-1]
        )
    )


def source_only(text: str) -> str:
    """Preserve line numbers while skipping fenced examples and inline code."""
    lines: list[str] = []
    fence: str | None = None
    for line in text.splitlines():
        match = re.match(r"^\s*(`{3,}|~{3,})", line)
        if match:
            marker = match.group(1)[0]
            fence = None if fence == marker else marker
            lines.append("")
        elif fence:
            lines.append("")
        else:
            lines.append(re.sub(r"(`+).*?\1", "", line))
    return "\n".join(lines)


def heading_slug(text: str) -> str:
    text = re.sub(r"<[^>]*>", "", text)
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)
    text = text.lower().strip()
    text = "".join(
        character for character in text
        if character in "-_" or not unicodedata.category(character).startswith(("P", "S"))
    )
    return re.sub(r"\s", "-", text)


class ImageReferences(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.references: list[tuple[int, str]] = []
        self.anchors: set[str] = set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(attrs)
        if attributes.get("id"):
            self.anchors.add(attributes["id"])
        if tag == "a" and attributes.get("name"):
            self.anchors.add(attributes["name"])
        if tag == "a" and attributes.get("href"):
            self.references.append((self.getpos()[0], attributes["href"]))
        if tag in {"img", "source"}:
            if attributes.get("src"):
                self.references.append((self.getpos()[0], attributes["src"]))
            if attributes.get("srcset"):
                for source in attributes["srcset"].split(","):
                    self.references.append((self.getpos()[0], source.strip().split()[0]))


def anchors(path: Path) -> set[str]:
    text = source_only(path.read_text(encoding="utf-8-sig"))
    parser = ImageReferences()
    parser.feed(text)
    result = parser.anchors
    used: dict[str, int] = {}
    for line in text.splitlines():
        match = re.match(r"^ {0,3}#{1,6}\s+(.+?)\s*#*\s*$", line)
        if not match:
            continue
        slug = heading_slug(match.group(1))
        count = used.get(slug, 0)
        result.add(slug if count == 0 else f"{slug}-{count}")
        used[slug] = count + 1
    return result


def documentation_references(path: Path) -> list[tuple[int, str]]:
    text = source_only(path.read_text(encoding="utf-8-sig"))
    references: list[tuple[int, str]] = []
    for number, line in enumerate(text.splitlines(), 1):
        for match in re.finditer(r"!?\[[^\]]*\]\(\s*(<[^>]+>|[^\s)]+)(?:\s+[^)]*)?\)", line):
            references.append((number, match.group(1).strip("<>")))
        definition = re.match(r"^\s*\[[^\]]+\]:\s*(<[^>]+>|\S+)", line)
        if definition:
            references.append((number, definition.group(1).strip("<>")))
    parser = ImageReferences()
    parser.feed(text)
    references.extend(parser.references)
    return references


def check_reference(root: Path, source: Path, reference: str) -> str | None:
    try:
        parsed = urlsplit(reference)
    except ValueError:
        return "invalid-link"
    if parsed.scheme in {"http", "https"}:
        return None if parsed.hostname and not parsed.username and not parsed.password else "invalid-remote-link"
    if parsed.scheme == "mailto":
        return None if "@" in parsed.path else "invalid-mail-link"
    if parsed.scheme or parsed.netloc:
        return "unsupported-link-scheme"
    target = source if not parsed.path else (source.parent / unquote(parsed.path)).resolve()
    if not target.is_relative_to(root):
        return "link-outside-repository"
    if not target.exists():
        return "missing-local-target"
    if parsed.fragment and target.is_file() and target.suffix.lower() == ".md":
        if unquote(parsed.fragment) not in anchors(target):
            return "missing-heading-anchor"
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    arguments = parser.parse_args()
    root = arguments.root.resolve()
    errors: list[tuple[str, int, str]] = []
    files = tracked_files(root)
    documents = 0
    references = 0
    for path in files:
        relative = path.relative_to(root)
        if any(part.lower() in PRIVATE_DIRECTORIES for part in relative.parts[:-1]):
            errors.append((relative.as_posix(), 0, "private-or-generated-directory"))
        if path.suffix.lower() in PRIVATE_SUFFIXES or path.name.lower().startswith(".env"):
            errors.append((relative.as_posix(), 0, "private-or-generated-file"))
        if path.suffix.lower() in {".yaml", ".yml"} and relative.parts[0] not in {".github", "examples"}:
            errors.append((relative.as_posix(), 0, "configuration-outside-examples"))
        if not path.is_file():
            errors.append((relative.as_posix(), 0, "missing-tracked-file"))
            continue
        if path.suffix.lower() != ".md":
            continue
        documents += 1
        try:
            links = documentation_references(path)
            references += len(links)
            for line, reference in links:
                problem = check_reference(root, path, reference)
                if problem:
                    errors.append((relative.as_posix(), line, problem))
        except (UnicodeError, OSError, ValueError):
            errors.append((relative.as_posix(), 0, "unreadable-document"))
    for path, line, kind in errors:
        print(f"{path}:{line}: {kind}")
    print(f"Checked {len(files)} files, {documents} documents, {references} references; {len(errors)} errors.")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
