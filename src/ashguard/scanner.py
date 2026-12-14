"""Repository file discovery (.gitignore-aware) and static rule execution engine."""

from __future__ import annotations

import fnmatch
import os
from pathlib import Path

from ashguard import __version__
from ashguard.models import AuditReport, Finding
from ashguard.rules import (
    detect_ai_stack,
    extract_dependencies,
    run_all_rules,
    scan_binary_artifact,
)

DEFAULT_IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        "dist",
        "build",
        ".tox",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".next",
        ".nuxt",
        "coverage",
        ".eggs",
        "site-packages",
        ".idea",
        ".vscode",
    }
)

SCANNABLE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".js",
        ".ts",
        ".jsx",
        ".tsx",
        ".mjs",
        ".cjs",
        ".json",
        ".yaml",
        ".yml",
        ".toml",
        ".txt",
        ".env",
    }
)

MODEL_ARTIFACT_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".pkl",
        ".pickle",
        ".pt",
        ".pth",
        ".ckpt",
    }
)

ALWAYS_SKIP_BINARY_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".svg",
        ".ico",
        ".pdf",
        ".zip",
        ".tar",
        ".gz",
        ".bz2",
        ".xz",
        ".7z",
        ".whl",
        ".so",
        ".dll",
        ".dylib",
        ".exe",
        ".pyc",
        ".pyo",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".mp3",
        ".mp4",
        ".mov",
        ".wav",
        ".sqlite",
        ".db",
    }
)

MAX_FILE_SIZE_BYTES = 2 * 1024 * 1024  # 2 MiB safety cap for single text file


class GitIgnoreMatcher:
    """Lightweight, zero-dependency .gitignore pattern matcher."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.rules: list[tuple[str, bool, bool]] = []  # (pattern, is_negated, dir_only)
        gitignore_path = root / ".gitignore"
        if gitignore_path.is_file():
            self._load_file(gitignore_path)

    def _load_file(self, path: Path) -> None:
        try:
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            return

        for raw_line in lines:
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            is_negated = False
            if line.startswith("!"):
                is_negated = True
                line = line[1:]
            dir_only = line.endswith("/")
            if dir_only:
                line = line.rstrip("/")
            if not line:
                continue
            self.rules.append((line, is_negated, dir_only))

    def is_ignored(self, path: Path, is_dir: bool = False) -> bool:
        try:
            rel_posix = path.relative_to(self.root).as_posix()
        except ValueError:
            return False

        parts = rel_posix.split("/")
        ignored = False

        for pattern, is_negated, dir_only in self.rules:
            if dir_only and not is_dir:
                # Also ignore files inside an ignored directory pattern
                matched = any(fnmatch.fnmatch(part, pattern.lstrip("/")) for part in parts[:-1])
            else:
                matched = self._match_pattern(rel_posix, parts, pattern)

            if matched:
                ignored = not is_negated

        return ignored

    @staticmethod
    def _match_pattern(rel_posix: str, parts: list[str], pattern: str) -> bool:
        anchored = pattern.startswith("/")
        clean = pattern.lstrip("/")

        if anchored:
            return fnmatch.fnmatch(rel_posix, clean) or rel_posix.startswith(clean + "/")

        if "/" in clean:
            return (
                fnmatch.fnmatch(rel_posix, clean)
                or fnmatch.fnmatch(rel_posix, f"*/{clean}")
                or rel_posix.startswith(clean + "/")
            )

        # Basename or any path segment matches
        return any(fnmatch.fnmatch(part, clean) for part in parts) or fnmatch.fnmatch(
            rel_posix, clean
        )


def is_binary_file(path: Path) -> bool:
    """Return True if the file appears to contain binary (null-byte) data."""
    if path.suffix.lower() in ALWAYS_SKIP_BINARY_EXTENSIONS:
        return True
    try:
        with path.open("rb") as fh:
            chunk = fh.read(8192)
        return b"\x00" in chunk
    except OSError:
        return True


def _is_scannable_text_file(path: Path) -> bool:
    name_lower = path.name.lower()
    suffix_lower = path.suffix.lower()

    # Match .env, .env.local, .env.production, etc.
    if name_lower == ".env" or name_lower.startswith(".env.") or name_lower.endswith(".env"):
        return True

    # Skip Ashguard's own generated artifacts so re-scanning a directory doesn't self-trigger
    if name_lower in {"ashguard-report.html", "ashguard-report.json", "ai_governance_card.md"}:
        return False

    # Requirements files
    if name_lower.startswith("requirements") and suffix_lower == ".txt":
        return True

    if suffix_lower == ".txt":
        return False

    return suffix_lower in SCANNABLE_EXTENSIONS


def discover_files(target: Path) -> tuple[list[Path], list[Path]]:
    """Discover scannable text files and model artifact files respecting .gitignore.

    Returns:
        (text_files, model_artifact_files)
    """
    resolved = target.resolve()
    if resolved.is_file():
        suffix = resolved.suffix.lower()
        if suffix in MODEL_ARTIFACT_EXTENSIONS:
            return [], [resolved]
        if is_binary_file(resolved):
            return [], []
        return [resolved], []

    if not resolved.is_dir():
        raise FileNotFoundError(f"Target path does not exist: {target}")

    matcher = GitIgnoreMatcher(resolved)
    text_files: list[Path] = []
    artifact_files: list[Path] = []

    for root_str, dirnames, filenames in os.walk(resolved):
        root_path = Path(root_str)

        # Prune ignored directories in-place for speed
        kept_dirs: list[str] = []
        for dirname in sorted(dirnames):
            if dirname in DEFAULT_IGNORED_DIRS:
                continue
            dir_path = root_path / dirname
            if matcher.is_ignored(dir_path, is_dir=True):
                continue
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs

        for filename in sorted(filenames):
            file_path = root_path / filename
            if matcher.is_ignored(file_path, is_dir=False):
                continue

            suffix = file_path.suffix.lower()
            if suffix in MODEL_ARTIFACT_EXTENSIONS:
                artifact_files.append(file_path)
                continue

            if not _is_scannable_text_file(file_path):
                continue

            try:
                if file_path.stat().st_size > MAX_FILE_SIZE_BYTES:
                    continue
            except OSError:
                continue

            if is_binary_file(file_path):
                continue

            text_files.append(file_path)

    return text_files, artifact_files


def scan_path(target: str | Path) -> AuditReport:
    """Run all Ashguard static security rules and AI stack discovery on a file or directory."""
    target_path = Path(target)
    resolved_target = target_path.resolve()
    base_dir = resolved_target if resolved_target.is_dir() else resolved_target.parent

    text_files, artifact_files = discover_files(resolved_target)

    findings: list[Finding] = []
    providers: set[str] = set()
    frameworks: set[str] = set()
    dependencies: dict[str, str] = {}

    for file_path in text_files:
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        try:
            rel_path = file_path.relative_to(base_dir).as_posix()
        except ValueError:
            rel_path = file_path.name

        file_findings = run_all_rules(file_path, content, rel_path)
        findings.extend(file_findings)

        file_providers, file_frameworks = detect_ai_stack(file_path, content)
        providers.update(file_providers)
        frameworks.update(file_frameworks)

        file_deps = extract_dependencies(file_path, content)
        dependencies.update(file_deps)

    for artifact_path in artifact_files:
        try:
            rel_path = artifact_path.relative_to(base_dir).as_posix()
        except ValueError:
            rel_path = artifact_path.name
        findings.extend(scan_binary_artifact(artifact_path, rel_path))

    # Deduplicate by (rule_id, file_path, line_number) while preserving richest finding
    deduped: dict[tuple[str, str, int], Finding] = {}
    for finding in findings:
        key = (finding.rule_id, finding.file_path, finding.line_number)
        if key not in deduped:
            deduped[key] = finding

    sorted_findings = sorted(
        deduped.values(),
        key=lambda f: (-f.severity.rank, f.file_path, f.line_number, f.rule_id),
    )

    return AuditReport(
        target_path=str(target_path),
        scanned_files=len(text_files) + len(artifact_files),
        findings=sorted_findings,
        detected_providers=sorted(providers),
        detected_frameworks=sorted(frameworks),
        dependencies=dict(sorted(dependencies.items())),
        tool_version=__version__,
    )
