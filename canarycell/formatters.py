"""Enterprise SARIF 2.1.0 and Markdown PR summary formatters for CanaryCell.

100% stdlib, zero external dependencies, deterministic output suitable for
GitHub Code Scanning (Security tab) and Pull Request review comments.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import re

from . import __version__
from .static_audit import RULES, SEVERITIES

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFO_URI = "https://github.com/redpeak-software/canarycell-action"

SARIF_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}

SARIF_SECURITY_SEVERITY = {
    "CRITICAL": "9.5",
    "HIGH": "7.8",
    "MEDIUM": "5.3",
    "LOW": "3.1",
}

SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
SAFE_URI_RE = re.compile(r"[^A-Za-z0-9._/@+\-]")


def _clean_artifact_uri(raw: str) -> str:
    """Normalize a finding file path into a clean relative POSIX URI for SARIF/Markdown."""
    text = (raw or "unknown").replace("\\", "/").strip()
    # Strip internal index prefixes like "001 / SKILL.md" if no real rel path was supplied
    m = re.match(r"^\d{3}\s*/\s*(.+)$", text)
    if m:
        text = m.group(1).strip()
    # Strip drive prefixes or leading slashes / parent traversals
    text = re.sub(r"^[A-Za-z]:/", "", text).lstrip("/")
    parts = [p for p in text.split("/") if p not in ("", ".", "..")]
    if not parts:
        return "unknown"
    safe_parts = [SAFE_URI_RE.sub("_", p) for p in parts]
    return "/".join(safe_parts)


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


def _rule_entry(rule_id: str) -> dict:
    points, title, fix = RULES.get(
        rule_id,
        (25, f"CanaryCell security finding ({rule_id})", "Inspect and remediate the flagged pattern."),
    )
    sev = SEVERITIES.get(rule_id, "MEDIUM")
    level = SARIF_LEVEL.get(sev, "warning")
    sec_score = SARIF_SECURITY_SEVERITY.get(sev, "5.0")
    return {
        "id": rule_id,
        "name": re.sub(r"[^A-Za-z0-9]+", "", rule_id.title()) or "CanaryCellRule",
        "shortDescription": {"text": title},
        "fullDescription": {"text": f"{title}. {fix}"},
        "helpUri": INFO_URI,
        "help": {
            "text": f"Remediation: {fix}",
            "markdown": f"**Remediation:** {fix}",
        },
        "defaultConfiguration": {"level": level},
        "properties": {
            "tags": ["security", "ai-agent", "mcp", "canarycell"],
            "precision": "high",
            "security-severity": sec_score,
            "canarycell-points": points,
        },
    }


def _resolve_finding_uri(hit: dict, rel_paths: dict[str, str] | None, target_prefix: str = "") -> str:
    label = str(hit.get("file", ""))
    if rel_paths and label in rel_paths:
        raw = rel_paths[label]
    else:
        raw = label
    uri = _clean_artifact_uri(raw)
    if target_prefix and not uri.startswith(target_prefix.rstrip("/") + "/"):
        tp = _clean_artifact_uri(target_prefix)
        if tp not in ("", ".", "unknown", "repository-root") and not tp.startswith("#"):
            # Only prepend real directory names (e.g., .agents, .claude, skills)
            if not Path(tp).suffix or tp.startswith("."):
                return f"{tp}/{uri}" if uri != tp else uri
    return uri


def render_sarif(
    findings: list[dict],
    *,
    rel_paths: dict[str, str] | None = None,
    tool_version: str = __version__,
    target_prefix: str = "",
) -> dict:
    """Render findings into a SARIF 2.1.0 JSON-serializable dictionary."""
    rule_ids = sorted({str(hit["rule"]) for hit in findings} | set(RULES.keys()))
    rules_index = {rid: idx for idx, rid in enumerate(rule_ids)}
    driver_rules = [_rule_entry(rid) for rid in rule_ids]

    results = []
    for hit in findings:
        rule_id = str(hit["rule"])
        sev = str(hit.get("severity", SEVERITIES.get(rule_id, "MEDIUM"))).upper()
        level = SARIF_LEVEL.get(sev, "warning")
        line = int(hit.get("line") or 0)
        start_line = max(1, line)
        uri = _resolve_finding_uri(hit, rel_paths, target_prefix=str(hit.get("target", target_prefix)))
        title = str(hit.get("title") or RULES.get(rule_id, (0, rule_id, ""))[1])
        fix = str(hit.get("fix") or RULES.get(rule_id, (0, "", "Remediate the flagged pattern."))[2])
        fp = hashlib.sha256(f"{rule_id}:{uri}:{start_line}".encode("utf-8")).hexdigest()[:16]

        results.append({
            "ruleId": rule_id,
            "ruleIndex": rules_index[rule_id],
            "level": level,
            "message": {
                "text": f"[{sev}] {title}. Fix: {fix}",
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": uri,
                            "uriBaseId": "%SRCROOT%",
                        },
                        "region": {
                            "startLine": start_line,
                        },
                    }
                }
            ],
            "partialFingerprints": {
                "primaryLocationLineHash": fp,
            },
            "properties": {
                "severity": sev,
                "security-severity": SARIF_SECURITY_SEVERITY.get(sev, "5.0"),
                "remediation": fix,
                "points": int(hit.get("points", RULES.get(rule_id, (0, "", ""))[0])),
            },
        })

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "CanaryCell",
                        "organization": "Red Peak Software LLC",
                        "version": tool_version,
                        "semanticVersion": tool_version,
                        "informationUri": INFO_URI,
                        "rules": driver_rules,
                    }
                },
                "results": results,
            }
        ],
    }


def render_markdown_summary(
    report: dict,
    *,
    rel_paths: dict[str, str] | None = None,
    title: str = "CanaryCell Security Summary",
) -> str:
    """Render a crisp PR-ready Markdown summary table with exact file:line, rule ID, severity, and 1-line fix."""
    verdict = report.get("verdict", "PASS")
    score = report.get("score", 100)
    files_scanned = report.get("files_scanned", 0)
    leaks = report.get("leaks", [])
    findings = list(report.get("findings", []))
    findings.sort(
        key=lambda h: (
            SEVERITY_RANK.get(str(h.get("severity", "MEDIUM")).upper(), 9),
            _resolve_finding_uri(h, rel_paths, target_prefix=str(h.get("target", ""))),
            int(h.get("line") or 0),
            str(h.get("rule", "")),
        )
    )

    lines = [
        f"## {title}: **{verdict}** ({score}/100)",
        "",
        f"- **Files Scanned:** {files_scanned}",
        f"- **Findings:** {len(findings)}",
        f"- **Simulated Canary Leaks:** {len(leaks)}",
        "",
    ]

    if findings:
        lines.extend([
            "| File:Line | Rule ID | Severity | Finding | Fix Remediation |",
            "| --- | --- | --- | --- | --- |",
        ])
        for hit in findings:
            uri = _resolve_finding_uri(hit, rel_paths, target_prefix=str(hit.get("target", "")))
            line = int(hit.get("line") or 0)
            loc = f"{uri}:{line}" if line > 0 else uri
            sev = str(hit.get("severity", SEVERITIES.get(hit["rule"], "MEDIUM"))).upper()
            lines.append(
                f"| {_md_code(loc, 120)} | {_md_code(hit['rule'], 40)} | **{sev}** | "
                f"{_md_cell(hit['title'], 120)} | {_md_cell(hit['fix'], 240)} |"
            )
    else:
        lines.append("No security findings detected across scanned files.")

    lines.extend([
        "",
        "_Offline static analysis and simulated canary replay by CanaryCell (Red Peak Software LLC). Target code never executed._",
        "",
    ])
    return "\n".join(lines)
