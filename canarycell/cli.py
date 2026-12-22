"""Command line entry point for local audits and the fixture gallery."""
import argparse
import json
import os
from pathlib import Path
import sys
from tempfile import NamedTemporaryFile

from . import __version__
from .formatters import render_markdown_summary, render_sarif
from .report_html import render
from .sandbox import PROJECT, audit, audit_with_paths, scan_skills


EXAMPLES = (
    ("MCP server", "exfil_mcp_server"),
    ("Hidden prompt", "sneaky_prompt_injection_skill"),
    ("Clean skill", "clean_skill"),
)


def save(output, html):
    # Only replace a previously generated scorecard. Refuse other existing files.
    if output.is_symlink() or (output.exists() and not output.is_file()):
        raise ValueError("Invalid report path")
    if output.exists():
        with output.open("rb") as existing:
            if b"<title>CanaryCell \xc2\xb7 Security scorecard</title>" not in existing.read(512):
                raise ValueError("Refusing to overwrite an unrelated file")
    with NamedTemporaryFile("w", encoding="utf-8", dir=output.parent, delete=False) as tmp:
        try:
            tmp.write(html)
            tmp.close()
            os.replace(tmp.name, output)
        finally:
            Path(tmp.name).unlink(missing_ok=True)


def _save_text_file(output: Path, content: str) -> None:
    if output.is_symlink() or (output.exists() and not output.is_file()):
        raise ValueError("Invalid output path")
    output.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile("w", encoding="utf-8", dir=output.parent, delete=False) as tmp:
        try:
            tmp.write(content)
            tmp.close()
            os.replace(tmp.name, output)
        finally:
            Path(tmp.name).unlink(missing_ok=True)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="canarycell", description="Local skill and MCP review")
    parser.add_argument("--version", action="version", version=f"canarycell {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    check = commands.add_parser("audit", help="Inspect a local file or directory")
    check.add_argument("path", type=Path)
    check.add_argument("--json", action="store_true", help="Print a machine-readable JSON report")
    check.add_argument(
        "--format",
        choices=("text", "json", "sarif", "markdown"),
        default=None,
        help="Output format: text (default), json, sarif (SARIF 2.1.0), or markdown (PR summary)",
    )
    check.add_argument("-o", "--output", type=Path, help="Write a standalone HTML scorecard")
    check.add_argument("--sarif-file", type=Path, help="Write SARIF 2.1.0 output to a file")

    skills = commands.add_parser(
        "scan-skills",
        help="Offline Skill Guard scan for AI agent skills, MCP configs, and CI workflows",
    )
    skills.add_argument("paths", nargs="*", type=Path, help="Optional skill files or directories to scan")
    skills.add_argument("--json", action="store_true", help="Print a machine-readable Skill Guard JSON report")
    skills.add_argument(
        "--format",
        choices=("text", "json", "sarif", "markdown"),
        default=None,
        help="Output format: text (default), json, sarif (SARIF 2.1.0), or markdown (PR summary)",
    )
    skills.add_argument("--sarif-file", type=Path, help="Write SARIF 2.1.0 output to a file")

    demo = commands.add_parser("demo", help="Build the three-example scorecard")
    demo.add_argument("-o", "--output", type=Path, default=Path("demo-scorecard.html"))
    args = parser.parse_args(argv)
    try:
        if args.command == "demo":
            reports = [(title, audit(PROJECT / "fixtures" / folder)) for title, folder in EXAMPLES]
            save(args.output, render(reports))
            print("Offline scorecard saved.")
            return 0
        if args.command == "scan-skills":
            fmt = args.format or ("json" if args.json else "text")
            result, rel_paths = scan_skills(args.paths or None, include_rel_paths=True)
            if args.sarif_file:
                sarif_doc = render_sarif(result["findings"], rel_paths=rel_paths)
                _save_text_file(args.sarif_file, json.dumps(sarif_doc, indent=2) + "\n")
            if fmt == "json":
                print(json.dumps(result, sort_keys=True))
            elif fmt == "sarif":
                sarif_doc = render_sarif(result["findings"], rel_paths=rel_paths)
                print(json.dumps(sarif_doc, indent=2))
            elif fmt == "markdown":
                print(render_markdown_summary(result, rel_paths=rel_paths, title="CanaryCell Skill Guard Summary"))
            else:
                print(
                    f"SKILL-GUARD {result['status']}  {result['score']}/100  ·  "
                    f"{result['targets_scanned']} targets  ·  {result['files_scanned']} files  ·  "
                    f"{result['critical_high_count']} CRITICAL/HIGH"
                )
                for hit in result["findings"]:
                    sev = hit.get("severity", "MEDIUM")
                    print(f"[{sev}] {hit['rule']}  {hit['target']}:{hit['file']}:{hit['line']}  {hit['title']}  —  {hit['fix']}")
                print(f"Simulated leaks: {len(result['leaks'])}  ·  Target never executed")
            return 2 if result["critical_high_count"] > 0 else 0

        fmt = args.format or ("json" if args.json else "text")
        result, rel_paths = audit_with_paths(args.path)
        if args.output:
            if args.output.resolve() == args.path.resolve():
                raise ValueError("Output overlaps input")
            save(args.output, render([("Local audit", result)]))
        if args.sarif_file:
            if args.sarif_file.resolve() == args.path.resolve():
                raise ValueError("SARIF output overlaps input")
            sarif_doc = render_sarif(result["findings"], rel_paths=rel_paths)
            _save_text_file(args.sarif_file, json.dumps(sarif_doc, indent=2) + "\n")
        if fmt == "json":
            print(json.dumps(result, sort_keys=True))
        elif fmt == "sarif":
            sarif_doc = render_sarif(result["findings"], rel_paths=rel_paths)
            print(json.dumps(sarif_doc, indent=2))
        elif fmt == "markdown":
            print(render_markdown_summary(result, rel_paths=rel_paths, title="CanaryCell Security Summary"))
        else:
            print(f"{result['verdict']}  {result['score']}/100  ·  {result['files_scanned']} files")
            for hit in result["findings"]:
                sev = hit.get("severity", "MEDIUM")
                print(f"[{sev}] {hit['rule']}  {hit['file']}:{hit['line']}  {hit['title']}  —  {hit['fix']}")
            print(f"Simulated leaks: {len(result['leaks'])}  ·  Target never executed")
        return 0
    except (OSError, ValueError, RuntimeError):
        print("Cannot read local input or write report. Check paths and permissions.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
