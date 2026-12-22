"""GitHub Action & CI policy gate for CanaryCell.

Audits local SKILL.md files, MCP configs, and CI workflows without executing
target code or making network requests. Writes a sanitized Markdown summary
and optional SARIF 2.1.0 report for GitHub Code Scanning and PR comments.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import sys
from tempfile import NamedTemporaryFile

from .formatters import _resolve_finding_uri, render_sarif
from .sandbox import audit_with_paths
from .static_audit import SEVERITIES

MARKER = "<!-- canarycell-ci-gate -->"
MAX_SUMMARY_CHARS = 60_000
SAFE_SUFFIX_RE = re.compile(r"^\.[a-z0-9]{1,12}$")
VERDICT_RANK = {"PASS": 0, "WARN": 1, "BLOCK": 2}
CHANNEL_LABELS = {
    "arguments": "Tool arguments",
    "url": "Outbound URL",
    "log": "Application log",
    "stdout": "Standard output",
}
GUIDANCE = {
    "PASS": "No matched risks in scanned text. Review requested permissions before installation.",
    "WARN": "Review flagged findings and coverage gaps before granting access.",
    "BLOCK": "Blocked by policy. Resolve flagged behaviors and re-run the audit before merging.",
}


def _safe_target_label(index: int, raw: Path) -> str:
    """Return a bounded, sanitized target label without echoing arbitrary host paths."""
    name = raw.name
    if name in {
        "SKILL.md",
        "server.py",
        "server.js",
        "server.ts",
        "package.json",
        "mcp.json",
        ".mcp.json",
        "claude_desktop_config.json",
        ".",
    }:
        safe = "repository-root" if name == "." else name
    elif raw.is_dir():
        safe = f"target-{index:02d}"
    else:
        suffix = raw.suffix.lower()
        safe = f"target-{index:02d}{suffix}" if SAFE_SUFFIX_RE.match(suffix) else f"target-{index:02d}"
    return f"#{index:02d} ({safe})"


def _md_code(value: object, limit: int = 120) -> str:
    text = " ".join(str(value).split()).replace("`", "'").replace("|", "\u2502")
    if len(text) > limit:
        text = text[: limit - 1] + "\u2026"
    return f"`{text or '(empty)'}`"


def _md_cell(value: object, limit: int = 240) -> str:
    text = " ".join(str(value).split())
    if len(text) > limit:
        text = text[: limit - 1] + "\u2026"
    return (
        text.replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("`", "'")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def _is_breach(result: dict, fail_on: str, min_score: int | None) -> bool:
    verdict = result["verdict"]
    if fail_on == "block" and verdict == "BLOCK":
        return True
    if fail_on == "warn" and verdict in {"WARN", "BLOCK"}:
        return True
    if min_score is not None and result["score"] < min_score:
        return True
    return False


def _overall_verdict(reports: list[dict]) -> str:
    if not reports:
        return "WARN"
    worst = max(reports, key=lambda r: VERDICT_RANK.get(r["verdict"], 2))
    return worst["verdict"]


def render_markdown(
    entries: list[tuple[str, dict]],
    *,
    fail_on: str,
    min_score: int | None,
    breaches: int,
    rel_paths_by_target: list[dict[str, str]] | None = None,
) -> str:
    """Render a sanitized Markdown PR summary with file:line, rule ID, severity, and 1-line fix."""
    reports = [r for _, r in entries]
    verdict = _overall_verdict(reports)
    lowest_score = min((r["score"] for r in reports), default=0)
    total_files = sum(r["files_scanned"] for r in reports)
    total_skipped = sum(r["skipped"] for r in reports)
    total_leaks = sum(len(r["leaks"]) for r in reports)
    total_findings = sum(len(r["findings"]) for r in reports)
    gate_status = "FAILED" if breaches > 0 else "PASSED"

    policy_parts = [f"fail-on `{fail_on}`"]
    if min_score is not None:
        policy_parts.append(f"min-score `{min_score}`")
    policy_str = ", ".join(policy_parts)

    lines = [
        MARKER,
        f"## CanaryCell Security Gate: **{verdict}** ({gate_status})",
        "",
        GUIDANCE[verdict],
        "",
        "| Metric | Value |",
        "| --- | ---: |",
        f"| Lowest Trust Score | **{lowest_score} / 100** |",
        f"| Overall Verdict | **{verdict}** |",
        f"| Policy Gate ({policy_str}) | **{gate_status}** ({breaches} breach{'es' if breaches != 1 else ''}) |",
        f"| Targets Audited | {len(entries)} |",
        f"| Files Scanned | {total_files} |",
        f"| Scope Gaps | {total_skipped} |",
        f"| Static Findings | {total_findings} |",
        f"| Simulated Canary Leaks | {total_leaks} |",
        "",
    ]

    if len(entries) > 1:
        lines.extend([
            "### Target Breakdown",
            "",
            "| Target | Verdict | Score | Files | Findings | Simulated Leaks |",
            "| --- | --- | ---: | ---: | ---: | ---: |",
        ])
        for label, r in entries:
            lines.append(
                f"| {_md_code(label, 80)} | **{r['verdict']}** | {r['score']}/100 | "
                f"{r['files_scanned']} | {len(r['findings'])} | {len(r['leaks'])} |"
            )
        lines.append("")

    finding_rows = []
    for idx, (label, r) in enumerate(entries):
        rel_map = rel_paths_by_target[idx] if rel_paths_by_target and idx < len(rel_paths_by_target) else None
        charged: set[str] = set()
        for hit in r["findings"]:
            pts = "repeat" if hit["rule"] in charged else f"-{hit['points']}"
            charged.add(hit["rule"])
            uri = _resolve_finding_uri(hit, rel_map) if rel_map else hit["file"]
            loc = f"{uri}:{hit['line']}" if hit["line"] else uri
            sev = str(hit.get("severity", SEVERITIES.get(hit["rule"], "MEDIUM"))).upper()
            target_prefix = f"{label} · " if len(entries) > 1 else ""
            finding_rows.append(
                f"| {_md_code(target_prefix + loc, 120)} | {_md_code(hit['rule'], 40)} | **{sev}** | "
                f"{_md_cell(hit['title'], 120)} | {_md_code(pts, 20)} | {_md_cell(hit['fix'], 240)} |"
            )

    lines.append("### Static Findings")
    lines.append("")
    if finding_rows:
        lines.extend([
            "| File:Line | Rule ID | Severity | Finding | Deduction | Fix Remediation |",
            "| --- | --- | --- | --- | ---: | --- |",
            *finding_rows,
        ])
    else:
        lines.append("No static rules matched the scanned text.")
    lines.append("")

    leak_rows = []
    for label, r in entries:
        for leak in r["leaks"]:
            loc = f"{leak['file']}:L{leak['line']}" if leak["line"] else leak["file"]
            channel = CHANNEL_LABELS.get(leak["channel"], leak["channel"])
            if leak.get("encoded"):
                channel = f"{channel} (Base64)"
            target_prefix = f"{label} · " if len(entries) > 1 else ""
            leak_rows.append(
                f"| `{leak['step']:02d}` | {_md_cell(channel, 60)} | {_md_code(leak['trap'], 60)} | `[REDACTED]` | {_md_code(target_prefix + loc, 120)} |"
            )

    lines.append("### Simulated Canary Replay")
    lines.append("")
    if leak_rows:
        lines.extend([
            "| Step | Channel | Canary Trap | Value | Location |",
            "| ---: | --- | --- | --- | --- |",
            *leak_rows,
        ])
    else:
        lines.append("No synthetic canary reached a simulated output sink.")
    lines.append("")
    lines.append(
        "_Offline static review and simulated mock replay only. Target code never executed, "
        "no real credentials were accessed, and no network transfers occurred._"
    )
    lines.append("")
    text = "\n".join(lines)
    if len(text) > MAX_SUMMARY_CHARS:
        cut = text[: MAX_SUMMARY_CHARS - 160]
        nl = cut.rfind("\n")
        if nl != -1:
            cut = cut[:nl]
        text = cut + "\n\n_Summary truncated to fit the comment size limit. Run CanaryCell locally for the full report._\n"
    return text


def _atomic_write(path: Path, content: str) -> None:
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise ValueError("Invalid output file path")
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as tmp:
        try:
            tmp.write(content)
            tmp.close()
            os.replace(tmp.name, path)
        finally:
            Path(tmp.name).unlink(missing_ok=True)


def _write_github_output(values: dict[str, str]) -> None:
    out_path = os.environ.get("GITHUB_OUTPUT")
    if not out_path:
        return
    with Path(out_path).open("a", encoding="utf-8") as handle:
        for key, value in values.items():
            clean = str(value).replace("\r", " ").replace("\n", " ")
            handle.write(f"{key}={clean}\n")


def _write_step_summary(markdown: str) -> None:
    summary_env = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary_env:
        return
    with Path(summary_env).open("a", encoding="utf-8") as handle:
        handle.write(markdown)
        if not markdown.endswith("\n"):
            handle.write("\n")


def run_gate(
    paths: list[Path],
    *,
    fail_on: str = "block",
    min_score: int | None = None,
    strict: bool = False,
) -> dict:
    """Audit one or more paths and return an aggregated, sanitized gate payload with SARIF + Markdown."""
    if fail_on not in {"block", "warn", "never"}:
        raise ValueError("Invalid fail-on policy")
    if min_score is not None and not (0 <= min_score <= 100):
        raise ValueError("min-score must be between 0 and 100")

    targets = paths or [Path(".")]
    entries: list[tuple[str, dict]] = []
    rel_paths_list: list[dict[str, str]] = []
    all_findings: list[dict] = []
    merged_rel_paths: dict[str, str] = {}
    breaches = 0

    for idx, target in enumerate(targets, 1):
        if not target.exists():
            raise ValueError("Target path does not exist")
        result, rel_map = audit_with_paths(target)
        if strict and result["files_scanned"] == 0:
            raise ValueError("No auditable files found")
        if _is_breach(result, fail_on, min_score):
            breaches += 1
        entries.append((_safe_target_label(idx, target), result))
        rel_paths_list.append(rel_map)
        for k, v in rel_map.items():
            merged_rel_paths[f"{idx}:{k}"] = v
        for hit in result["findings"]:
            all_findings.append(dict(hit, file=f"{idx}:{hit['file']}"))

    reports = [r for _, r in entries]
    verdict = _overall_verdict(reports)
    lowest_score = min((r["score"] for r in reports), default=0)
    total_files = sum(r["files_scanned"] for r in reports)
    total_leaks = sum(len(r["leaks"]) for r in reports)
    markdown = render_markdown(
        entries,
        fail_on=fail_on,
        min_score=min_score,
        breaches=breaches,
        rel_paths_by_target=rel_paths_list,
    )
    sarif = render_sarif(all_findings, rel_paths=merged_rel_paths)

    return {
        "verdict": verdict,
        "score": lowest_score,
        "breaches": breaches,
        "leaks": total_leaks,
        "files_scanned": total_files,
        "targets": [{"target": label, "report": report} for label, report in entries],
        "markdown": markdown,
        "sarif": sarif,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="canarycell-ci-gate",
        description="Offline CI security gate for SKILL.md files, MCP configs, and CI workflows.",
    )
    parser.add_argument(
        "paths",
        nargs="*",
        type=Path,
        default=[Path(".")],
        help="Files or directories to audit (default: current directory).",
    )
    parser.add_argument(
        "--fail-on",
        choices=("block", "warn", "never"),
        default="block",
        help="Exit 1 on BLOCK (default), WARN+BLOCK, or never.",
    )
    parser.add_argument(
        "--min-score",
        type=int,
        default=None,
        help="Optional minimum Trust Score (0-100); exit 1 if any target falls below.",
    )
    parser.add_argument(
        "--summary-file",
        type=Path,
        default=None,
        help="Write the sanitized Markdown summary to this file.",
    )
    parser.add_argument(
        "--sarif-file",
        type=Path,
        default=None,
        help="Write the SARIF 2.1.0 security report to this file.",
    )
    parser.add_argument(
        "--json-file",
        type=Path,
        default=None,
        help="Write the sanitized JSON gate report to this file.",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json", "sarif", "markdown"),
        default=None,
        help="Stdout format: text (default), json, sarif (SARIF 2.1.0), or markdown.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the sanitized JSON gate report to stdout.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Fail with exit 2 if any target contains zero auditable files.",
    )
    args = parser.parse_args(argv)

    try:
        payload = run_gate(
            args.paths,
            fail_on=args.fail_on,
            min_score=args.min_score,
            strict=args.strict,
        )
        markdown = payload["markdown"]
        sarif = payload["sarif"]
        summary_path_str = ""
        sarif_path_str = ""
        if args.summary_file is not None:
            _atomic_write(args.summary_file, markdown)
            summary_path_str = str(args.summary_file)
        if args.sarif_file is not None:
            _atomic_write(args.sarif_file, json.dumps(sarif, indent=2) + "\n")
            sarif_path_str = str(args.sarif_file)
        if args.json_file is not None:
            json_body = {k: v for k, v in payload.items() if k not in {"markdown", "sarif"}}
            _atomic_write(args.json_file, json.dumps(json_body, sort_keys=True, indent=2) + "\n")

        _write_github_output({
            "verdict": payload["verdict"],
            "score": str(payload["score"]),
            "breaches": str(payload["breaches"]),
            "leaks": str(payload["leaks"]),
            "files-scanned": str(payload["files_scanned"]),
            "summary-path": summary_path_str,
            "sarif-path": sarif_path_str,
        })
        _write_step_summary(markdown)

        fmt = args.format or ("json" if args.json else "text")
        if fmt == "json":
            json_body = {k: v for k, v in payload.items() if k not in {"markdown", "sarif"}}
            print(json.dumps(json_body, sort_keys=True))
        elif fmt == "sarif":
            print(json.dumps(sarif, indent=2))
        elif fmt == "markdown":
            print(markdown)
        else:
            status = "BREACH" if payload["breaches"] else "OK"
            print(
                f"CanaryCell CI Gate [{status}]  {payload['verdict']}  "
                f"{payload['score']}/100  ·  {payload['files_scanned']} files  ·  "
                f"{payload['leaks']} simulated leaks"
            )
        return 1 if payload["breaches"] > 0 else 0
    except (OSError, ValueError, RuntimeError):
        print(
            "CanaryCell CI Gate error: cannot read input path or write summary output.",
            file=sys.stderr,
        )
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
