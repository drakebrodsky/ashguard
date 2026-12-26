"""Repository file discovery (.gitignore-aware), policy evaluation, and static rule execution."""

from __future__ import annotations

import fnmatch
import os
from datetime import date
from pathlib import Path

from ashguard import __version__
from ashguard.config import AshguardConfig, load_config
from ashguard.models import AcceptedFinding, AuditReport, Finding
from ashguard.provenance import PolicyChangeAlert, capture_git_provenance, detect_policy_changes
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

TEST_DIR_NAMES: frozenset[str] = frozenset(
    {"tests", "test", "__tests__", "fixtures", "__mocks__"}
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


def _is_test_path(rel_posix: str, filename: str) -> bool:
    parts = [p.lower() for p in rel_posix.split("/")]
    if any(p in TEST_DIR_NAMES for p in parts[:-1]):
        return True
    lower = filename.lower()
    return (
        lower.startswith("test_")
        or lower.endswith(("_test.py", ".test.js", ".test.ts", ".test.tsx", ".spec.js", ".spec.ts", ".spec.tsx"))
    )


def _matches_exclude_patterns(rel_posix: str, patterns: list[str]) -> bool:
    for pattern in patterns:
        norm = pattern.replace("\\", "/").lstrip("./")
        if fnmatch.fnmatch(rel_posix, norm) or rel_posix.startswith(norm.rstrip("/") + "/"):
            return True
    return False


def _is_scannable_text_file(path: Path) -> bool:
    name_lower = path.name.lower()
    suffix_lower = path.suffix.lower()

    if name_lower == ".env" or name_lower.startswith(".env.") or name_lower.endswith(".env"):
        return True

    if name_lower in {
        "ashguard-report.html",
        "ashguard-report.json",
        "ashguard-report.sarif",
        "ai_governance_card.md",
        ".ashguard.toml",
    }:
        return False

    if name_lower.startswith("requirements") and suffix_lower == ".txt":
        return True

    if suffix_lower == ".txt":
        return False

    return suffix_lower in SCANNABLE_EXTENSIONS


def discover_files(
    target: Path,
    *,
    exclude_tests: bool = False,
    exclude_paths: list[str] | None = None,
) -> tuple[list[Path], list[Path]]:
    """Discover scannable text files and model artifact files respecting .gitignore."""
    resolved = target.resolve()
    extra_excludes = exclude_paths or []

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

        kept_dirs: list[str] = []
        for dirname in sorted(dirnames):
            if dirname in DEFAULT_IGNORED_DIRS:
                continue
            if exclude_tests and dirname.lower() in TEST_DIR_NAMES:
                continue
            dir_path = root_path / dirname
            if matcher.is_ignored(dir_path, is_dir=True):
                continue
            rel_dir = dir_path.relative_to(resolved).as_posix()
            if _matches_exclude_patterns(rel_dir, extra_excludes):
                continue
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs

        for filename in sorted(filenames):
            file_path = root_path / filename
            if matcher.is_ignored(file_path, is_dir=False):
                continue

            rel_posix = file_path.relative_to(resolved).as_posix()
            if exclude_tests and _is_test_path(rel_posix, filename):
                continue
            if _matches_exclude_patterns(rel_posix, extra_excludes):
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


def _apply_policy_exceptions(
    findings: list[Finding],
    config: AshguardConfig,
    as_of_date: date | None = None,
) -> tuple[list[Finding], list[AcceptedFinding], list[dict[str, str]], list[dict[str, str]]]:
    """Evaluate disabled rules and time-bound GRC risk exceptions against findings."""
    disabled = set(config.disabled_rules)
    active_findings: list[Finding] = []
    accepted: list[AcceptedFinding] = []
    expired_records: list[dict[str, str]] = []
    invalid_records: list[dict[str, str]] = []
    seen_expired_keys: set[tuple[str, str, str]] = set()
    seen_invalid_keys: set[tuple[str, str]] = set()

    # Validate configured exceptions up front so even non-matching malformed ones are surfaced
    for exc in config.exceptions:
        if not exc.is_complete():
            inv_key = (exc.rule_id, exc.file_path)
            if inv_key not in seen_invalid_keys:
                seen_invalid_keys.add(inv_key)
                invalid_records.append(
                    {
                        "rule_id": exc.rule_id or "<missing>",
                        "file_path": exc.file_path or "<missing>",
                        "reason": (
                            "Incomplete risk exception: requires rule_id, file_path, owner, "
                            "approver, justification, compensating_control, and valid YYYY-MM-DD expires_on."
                        ),
                    }
                )

    for finding in findings:
        if finding.rule_id.upper() in disabled:
            continue

        matched_exc = next(
            (exc for exc in config.exceptions if exc.matches(finding.rule_id, finding.file_path)),
            None,
        )
        if matched_exc is None:
            active_findings.append(finding)
            continue

        if not matched_exc.is_complete():
            active_findings.append(finding)
            continue

        if matched_exc.is_expired(as_of=as_of_date):
            active_findings.append(finding)
            exp_key = (matched_exc.rule_id, matched_exc.file_path, matched_exc.expires_on)
            if exp_key not in seen_expired_keys:
                seen_expired_keys.add(exp_key)
                expired_records.append(
                    {
                        "rule_id": matched_exc.rule_id,
                        "file_path": matched_exc.file_path,
                        "owner": matched_exc.owner,
                        "approver": matched_exc.approver,
                        "expires_on": matched_exc.expires_on,
                    }
                )
            continue

        accepted.append(
            AcceptedFinding(
                finding=finding,
                owner=matched_exc.owner,
                approver=matched_exc.approver,
                justification=matched_exc.justification,
                compensating_control=matched_exc.compensating_control,
                expires_on=matched_exc.expires_on,
            )
        )

    return active_findings, accepted, expired_records, invalid_records


def scan_path(
    target: str | Path,
    *,
    config: AshguardConfig | None = None,
    config_path: str | Path | None = None,
    exclude_tests: bool = False,
    as_of_date: date | None = None,
    strict_policy: bool = False,
    policy_base_ref: str | None = None,
) -> AuditReport:
    """Run all Ashguard static security rules, stack/model discovery, and policy checks."""
    target_path = Path(target)
    resolved_target = target_path.resolve()
    base_dir = resolved_target if resolved_target.is_dir() else resolved_target.parent

    active_config = config or load_config(
        resolved_target,
        explicit_config=Path(config_path) if config_path is not None else None,
    )
    effective_exclude_tests = exclude_tests or active_config.exclude_tests

    text_files, artifact_files = discover_files(
        resolved_target,
        exclude_tests=effective_exclude_tests,
        exclude_paths=active_config.exclude_paths,
    )

    findings: list[Finding] = []
    providers: set[str] = set()
    frameworks: set[str] = set()
    models: set[str] = set()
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

        findings.extend(run_all_rules(file_path, content, rel_path))

        file_providers, file_frameworks, file_models = detect_ai_stack(file_path, content)
        providers.update(file_providers)
        frameworks.update(file_frameworks)
        models.update(file_models)

        dependencies.update(extract_dependencies(file_path, content))

    for artifact_path in artifact_files:
        try:
            rel_path = artifact_path.relative_to(base_dir).as_posix()
        except ValueError:
            rel_path = artifact_path.name
        findings.extend(scan_binary_artifact(artifact_path, rel_path))

    # Deduplicate by (rule_id, file_path, line_number)
    deduped: dict[tuple[str, str, int], Finding] = {}
    for finding in findings:
        key = (finding.rule_id, finding.file_path, finding.line_number)
        if key not in deduped:
            deduped[key] = finding

    sorted_findings = sorted(
        deduped.values(),
        key=lambda f: (-f.severity.rank, f.file_path, f.line_number, f.rule_id),
    )

    active_findings, accepted_findings, expired_exceptions, invalid_exceptions = (
        _apply_policy_exceptions(sorted_findings, active_config, as_of_date=as_of_date)
    )

    provenance = capture_git_provenance(resolved_target)
    policy_change = (
        detect_policy_changes(
            resolved_target,
            config_path=Path(active_config.config_path) if active_config.config_path else None,
            base_ref=policy_base_ref,
        )
        if strict_policy
        else PolicyChangeAlert()
    )

    return AuditReport(
        target_path=str(target_path),
        scanned_files=len(text_files) + len(artifact_files),
        findings=active_findings,
        detected_providers=sorted(providers),
        detected_frameworks=sorted(frameworks),
        detected_models=sorted(models),
        dependencies=dict(sorted(dependencies.items())),
        accepted_findings=accepted_findings,
        expired_exceptions=expired_exceptions,
        invalid_exceptions=invalid_exceptions,
        provenance=provenance,
        policy_change=policy_change,
        policy_profile=active_config.to_dict(),
        tool_version=__version__,
    )
