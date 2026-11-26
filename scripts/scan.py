#!/usr/bin/env python3
"""Scan text, files, or staged git diffs for leaked secrets and PII."""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable

DEFAULT_RULES_PATH = Path(__file__).resolve().parent.parent / "rules" / "patterns.json"
IGNORE_MARKER = "no-leak:ignore"

# Matches assigned or quoted candidate tokens for entropy fallback
ENTROPY_CANDIDATE_RE = re.compile(
    r"""(?i)(?:key|token|secret|pass(?:word)?|auth|cred|bearer|api)[\w-]*\s*[:=]\s*['"]?([A-Za-z0-9_\-./+=!@#$%^&*~]{20,})['"]?"""
)
UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
HEX_ONLY_RE = re.compile(r"^[0-9a-fA-F]+$")
URL_OR_PATH_RE = re.compile(r"^(?:https?://|/|\\|\./|\.\./)")


@dataclass
class Finding:
    rule_id: str
    label: str
    severity: str
    file: str
    line: int
    start: int
    end: int
    masked: str
    raw: str = ""

    def to_public_dict(self) -> dict:
        data = asdict(self)
        data.pop("raw", None)
        return data


def load_rules(path: Path) -> dict:
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    freq: dict[str, int] = {}
    for ch in value:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def char_class_count(value: str) -> int:
    classes = 0
    if any(c.islower() for c in value):
        classes += 1
    if any(c.isupper() for c in value):
        classes += 1
    if any(c.isdigit() for c in value):
        classes += 1
    if any(not c.isalnum() for c in value):
        classes += 1
    return classes


def luhn_valid(raw: str) -> bool:
    digits = [int(ch) for ch in raw if ch.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    # Reject trivial sequences like all zeros or repeated single digits
    if len(set(digits)) == 1:
        return False
    total = 0
    for idx, d in enumerate(reversed(digits)):
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def tr_id_valid(raw: str) -> bool:
    digits = [int(ch) for ch in raw if ch.isdigit()]
    if len(digits) != 11 or digits[0] == 0:
        return False
    odd_sum = sum(digits[0:9:2])
    even_sum = sum(digits[1:8:2])
    tenth = ((odd_sum * 7) - even_sum) % 10
    eleventh = sum(digits[:10]) % 10
    return digits[9] == tenth and digits[10] == eleventh


VALIDATORS = {
    "luhn": luhn_valid,
    "tr_id": tr_id_valid,
}


def mask_value(value: str) -> str:
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}...{value[-2:]}"


def is_allowlisted(value: str, allowlist: list[str]) -> bool:
    low = value.lower()
    return any(item in low for item in allowlist)


def is_high_entropy_secret(value: str, threshold: float = 4.2) -> bool:
    if len(value) < 20:
        return False
    if UUID_RE.match(value) or URL_OR_PATH_RE.match(value):
        return False
    # Skip standard git SHAs (40-char lowercase hex) and MD5/SHA256 digests
    if HEX_ONLY_RE.match(value) and len(value) in (32, 40, 64):
        return False
    if char_class_count(value) < 3:
        return False
    return shannon_entropy(value) >= threshold


def compile_rules(rules: dict, include_pii: bool) -> list[dict]:
    active = list(rules.get("secrets", []))
    if include_pii:
        active.extend(rules.get("pii", []))
    compiled = []
    for entry in active:
        compiled.append(
            {
                "id": entry["id"],
                "label": entry["label"],
                "severity": entry.get("severity", "medium"),
                "group": entry.get("group", 0),
                "validator": entry.get("validator"),
                "pattern": re.compile(entry["regex"]),
            }
        )
    return compiled


def scan_text(
    text: str,
    compiled_rules: list[dict],
    allowlist: list[str],
    source: str = "<stdin>",
    enable_entropy: bool = True,
    entropy_threshold: float = 4.2,
) -> list[Finding]:
    findings: list[Finding] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        if IGNORE_MARKER in line:
            continue

        covered_spans: list[tuple[int, int]] = []

        for rule in compiled_rules:
            for match in rule["pattern"].finditer(line):
                group_idx = rule["group"]
                val = match.group(group_idx)
                start, end = match.span(group_idx)
                if val is None and match.lastindex and match.lastindex > group_idx:
                    for idx in range(group_idx + 1, match.lastindex + 1):
                        if match.group(idx) is not None:
                            val = match.group(idx)
                            start, end = match.span(idx)
                            break

                if not val or is_allowlisted(val, allowlist):
                    continue

                validator_name = rule["validator"]
                if validator_name:
                    validator_fn = VALIDATORS.get(validator_name)
                    if validator_fn and not validator_fn(val):
                        continue

                if any(not (end <= s or start >= e) for s, e in covered_spans):
                    continue

                covered_spans.append((start, end))
                findings.append(
                    Finding(
                        rule_id=rule["id"],
                        label=rule["label"],
                        severity=rule["severity"],
                        file=source,
                        line=line_no,
                        start=start,
                        end=end,
                        masked=mask_value(val),
                        raw=val,
                    )
                )

        if enable_entropy:
            for match in ENTROPY_CANDIDATE_RE.finditer(line):
                val = match.group(1)
                start, end = match.span(1)
                if any(not (end <= s or start >= e) for s, e in covered_spans):
                    continue
                if is_allowlisted(val, allowlist):
                    continue
                if is_high_entropy_secret(val, threshold=entropy_threshold):
                    covered_spans.append((start, end))
                    findings.append(
                        Finding(
                            rule_id="high-entropy-secret",
                            label="High-Entropy Secret",
                            severity="medium",
                            file=source,
                            line=line_no,
                            start=start,
                            end=end,
                            masked=mask_value(val),
                            raw=val,
                        )
                    )

    return findings


def redact_text(text: str, findings: list[Finding], style: str = "placeholder") -> str:
    by_line: dict[int, list[Finding]] = {}
    for f in findings:
        by_line.setdefault(f.line, []).append(f)

    out_lines: list[str] = []
    for line_no, line in enumerate(text.splitlines(keepends=True), start=1):
        line_findings = by_line.get(line_no)
        if not line_findings:
            out_lines.append(line)
            continue

        # Replace right-to-left so earlier indices stay valid
        updated = line
        for f in sorted(line_findings, key=lambda x: x.start, reverse=True):
            replacement = f"[REDACTED:{f.rule_id}]" if style == "placeholder" else f.masked
            updated = updated[: f.start] + replacement + updated[f.end :]
        out_lines.append(updated)

    return "".join(out_lines)


def iter_files(
    targets: list[Path],
    ignored_dirs: set[str],
    ignored_exts: set[str],
    ignored_files: set[str],
) -> Iterable[Path]:
    for target in targets:
        if target.is_file():
            yield target
            continue
        if not target.is_dir():
            continue
        for root, dirs, files in os.walk(target):
            dirs[:] = [d for d in dirs if d not in ignored_dirs]
            for name in files:
                if name in ignored_files:
                    continue
                path = Path(root) / name
                if path.suffix.lower() in ignored_exts:
                    continue
                yield path


def read_text_safe(path: Path) -> str | None:
    try:
        raw = path.read_bytes()
    except OSError:
        return None
    # Skip binary files quickly
    if b"\x00" in raw[:8192]:
        return None
    return raw.decode("utf-8", errors="replace")


def scan_staged_git(
    compiled_rules: list[dict],
    allowlist: list[str],
    enable_entropy: bool,
    entropy_threshold: float,
) -> list[Finding]:
    proc = subprocess.run(
        ["git", "diff", "--cached", "--unified=0", "--no-color"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or "git diff --cached failed")

    findings: list[Finding] = []
    current_file = "<staged>"
    current_line = 0
    hunk_re = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")

    for raw_line in proc.stdout.splitlines():
        if raw_line.startswith("+++ b/"):
            current_file = raw_line[6:]
            continue
        hunk = hunk_re.match(raw_line)
        if hunk:
            current_line = int(hunk.group(1))
            continue
        if raw_line.startswith("+") and not raw_line.startswith("+++"):
            added = raw_line[1:]
            line_hits = scan_text(
                added,
                compiled_rules,
                allowlist,
                source=current_file,
                enable_entropy=enable_entropy,
                entropy_threshold=entropy_threshold,
            )
            for hit in line_hits:
                hit.line = current_line
                findings.append(hit)
            current_line += 1

    return findings


def format_human(findings: list[Finding]) -> str:
    if not findings:
        return "No secrets or sensitive values detected."
    lines = []
    for f in findings:
        lines.append(
            f"{f.file}:{f.line} [{f.severity}] {f.rule_id} ({f.label}) -> {f.masked}"
        )
    lines.append(f"\nFound {len(findings)} potential leak(s).")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="scan.py",
        description="Detect and redact API keys, secrets, and optional PII.",
    )
    p.add_argument(
        "paths",
        nargs="*",
        help="Files or directories to scan. Use '-' or --stdin to read from stdin.",
    )
    p.add_argument("--stdin", action="store_true", help="Read input text from stdin.")
    p.add_argument("--staged", action="store_true", help="Scan staged git diff.")
    p.add_argument(
        "--pii",
        action="store_true",
        help="Also detect PII (email, credit card, SSN, phone, national ID).",
    )
    p.add_argument(
        "--no-entropy",
        action="store_true",
        help="Disable Shannon entropy fallback detection.",
    )
    p.add_argument(
        "--entropy-threshold",
        type=float,
        default=4.2,
        help="Minimum Shannon entropy for generic high-entropy tokens (default: 4.2).",
    )
    p.add_argument(
        "--redact",
        action="store_true",
        help="Print redacted text to stdout (works with --stdin or a single file).",
    )
    p.add_argument(
        "--redact-style",
        choices=("placeholder", "partial"),
        default="placeholder",
        help="Redaction style when --redact is used (default: placeholder).",
    )
    p.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Output findings as JSON.",
    )
    p.add_argument(
        "--hook",
        action="store_true",
        help="Agent hook mode: write findings to stderr and exit 2 to block.",
    )
    p.add_argument(
        "--rules",
        type=Path,
        default=DEFAULT_RULES_PATH,
        help="Path to custom patterns.json file.",
    )
    return p


def emit_findings(findings: list[Finding], as_json: bool, hook_mode: bool) -> int:
    output = (
        json.dumps([f.to_public_dict() for f in findings], indent=2)
        if as_json
        else format_human(findings)
    )
    if hook_mode:
        if findings:
            print(output, file=sys.stderr)
            return 2
        return 0
    print(output)
    return 1 if findings else 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        rules = load_rules(args.rules)
    except OSError as exc:
        print(f"error: could not read rules file {args.rules}: {exc}", file=sys.stderr)
        return 2

    compiled = compile_rules(rules, include_pii=args.pii)
    allowlist = [s.lower() for s in rules.get("allowlist_substrings", [])]
    enable_entropy = not args.no_entropy

    use_stdin = args.stdin or (args.paths == ["-"])

    if args.staged:
        try:
            findings = scan_staged_git(
                compiled, allowlist, enable_entropy, args.entropy_threshold
            )
        except RuntimeError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        return emit_findings(findings, args.as_json, args.hook)

    if use_stdin:
        text = sys.stdin.read()
        findings = scan_text(
            text,
            compiled,
            allowlist,
            source="<stdin>",
            enable_entropy=enable_entropy,
            entropy_threshold=args.entropy_threshold,
        )
        if args.redact:
            sys.stdout.write(redact_text(text, findings, style=args.redact_style))
            return 0
        return emit_findings(findings, args.as_json, args.hook)

    if not args.paths:
        parser.print_help(sys.stderr)
        return 2

    targets = [Path(p) for p in args.paths]
    missing = [t for t in targets if not t.exists()]
    if missing:
        for m in missing:
            print(f"error: path not found: {m}", file=sys.stderr)
        return 2

    if args.redact:
        if len(targets) != 1 or not targets[0].is_file():
            print("error: --redact requires --stdin or a single file path", file=sys.stderr)
            return 2
        content = read_text_safe(targets[0])
        if content is None:
            print(f"error: could not read text from {targets[0]}", file=sys.stderr)
            return 2
        findings = scan_text(
            content,
            compiled,
            allowlist,
            source=str(targets[0]),
            enable_entropy=enable_entropy,
            entropy_threshold=args.entropy_threshold,
        )
        sys.stdout.write(redact_text(content, findings, style=args.redact_style))
        return 0

    ignored_dirs = set(rules.get("ignored_dirs", []))
    ignored_exts = set(rules.get("ignored_extensions", []))
    ignored_files = set(rules.get("ignored_files", []))

    all_findings: list[Finding] = []
    for path in iter_files(targets, ignored_dirs, ignored_exts, ignored_files):
        content = read_text_safe(path)
        if content is None:
            continue
        all_findings.extend(
            scan_text(
                content,
                compiled,
                allowlist,
                source=str(path),
                enable_entropy=enable_entropy,
                entropy_threshold=args.entropy_threshold,
            )
        )

    return emit_findings(all_findings, args.as_json, args.hook)


if __name__ == "__main__":
    raise SystemExit(main())
