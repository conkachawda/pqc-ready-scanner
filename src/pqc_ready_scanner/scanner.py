"""Pattern-based codebase scanner."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from .rules import RULES, Rule

SCANNABLE_SUFFIXES = {
    ".py", ".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs",
    ".json", ".yml", ".yaml", ".toml", ".cfg", ".ini",
}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
MAX_FILE_BYTES = 1_000_000


@dataclass(frozen=True)
class Finding:
    file: str
    line: int
    rule_id: str
    algorithm: str
    severity: str
    quantum_vulnerable: bool
    context: str
    recommendation: str


def scan_text(text: str, filename: str = "<text>", rules: tuple[Rule, ...] = RULES) -> list[Finding]:
    findings: list[Finding] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for rule in rules:
            if rule.pattern.search(line):
                findings.append(
                    Finding(
                        file=filename,
                        line=lineno,
                        rule_id=rule.id,
                        algorithm=rule.algorithm,
                        severity=rule.severity,
                        quantum_vulnerable=rule.quantum_vulnerable,
                        context=line.strip()[:120],
                        recommendation=rule.recommendation,
                    )
                )
    return findings


def iter_scannable_files(root: Path):
    if root.is_file():
        if root.suffix in SCANNABLE_SUFFIXES:
            yield root
        return
    for path in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.is_file() and path.suffix in SCANNABLE_SUFFIXES:
            yield path


def scan_path(root: str | Path) -> list[Finding]:
    root = Path(root)
    if not root.exists():
        raise FileNotFoundError(f"path does not exist: {root}")
    findings: list[Finding] = []
    for path in iter_scannable_files(root):
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        display = str(path.relative_to(root)) if root.is_dir() else path.name
        findings.extend(scan_text(text, filename=display))
    return findings
