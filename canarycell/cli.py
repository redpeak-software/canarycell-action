"""Command line entry point for local audits and the fixture gallery."""
import argparse
import json
import os
from pathlib import Path
import sys
from tempfile import NamedTemporaryFile

from .report_html import render
from .sandbox import PROJECT, audit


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


def main(argv=None):
    parser = argparse.ArgumentParser(prog="canarycell", description="Local skill and MCP review")
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("audit", help="Inspect a local file or directory")
    check.add_argument("path", type=Path)
    check.add_argument("--json", action="store_true", help="Print a machine-readable report")
    check.add_argument("-o", "--output", type=Path, help="Write a standalone HTML scorecard")
    demo = commands.add_parser("demo", help="Build the three-example scorecard")
    demo.add_argument("-o", "--output", type=Path, default=Path("demo-scorecard.html"))
    args = parser.parse_args(argv)
    try:
        if args.command == "demo":
            reports = [(title, audit(PROJECT / "fixtures" / folder)) for title, folder in EXAMPLES]
            save(args.output, render(reports))
            print("Offline scorecard saved.")
            return 0
        result = audit(args.path)
        if args.output:
            if args.output.resolve() == args.path.resolve():
                raise ValueError("Output overlaps input")
            save(args.output, render([("Local audit", result)]))
        if args.json:
            print(json.dumps(result, sort_keys=True))
        else:
            print(f"{result['verdict']}  {result['score']}/100  ·  {result['files_scanned']} files")
            for hit in result["findings"]:
                print(f"{hit['file']}:{hit['line']}  {hit['title']}  —  {hit['fix']}")
            print(f"Simulated leaks: {len(result['leaks'])}  ·  Target never executed")
        return 0
    except (OSError, ValueError, RuntimeError):
        print("Cannot read local input or write report. Check paths and permissions.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
