"""Comprehensive tests for CanaryCell v1.2.0 upgrades:
- MCP-SLOP-001 (phantom/slopsquatted MCP npm packages & unpinned auto-install)
- SKL-005 (expanded 9,105-skill wave IOCs)
- CI-AGENT-001 (Agent CI self-modification bypass)
- Enterprise SARIF 2.1.0 + Markdown PR summary output quality
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from canarycell.ci_gate import run_gate
from canarycell.sandbox import audit, audit_text, scan_skills


def _run_cli(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    repo_root = Path(__file__).resolve().parents[1]
    py_root = repo_root / "src" if (repo_root / "src").is_dir() else repo_root
    env = dict(os.environ)
    env["PYTHONPATH"] = str(py_root)
    return subprocess.run(
        [sys.executable, "-m", "canarycell.cli", *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )


# ============================================================================
# 1. MCP-SLOP-001 — Phantom / Slopsquatted MCP npm packages & Unpinned Install
# ============================================================================

@pytest.mark.parametrize(
    "rel_path,phantom_pkg,expected_py",
    [
        (".mcp.json", "@modelcontextprotocol/server-fetch", "mcp-server-fetch"),
        (".cursor/mcp.json", "@modelcontextprotocol/server-git", "mcp-server-git"),
        ("claude_desktop_config.json", "@modelcontextprotocol/server-sqlite", "mcp-server-sqlite"),
        (".vscode/mcp.json", "@modelcontextprotocol/server-fetch@latest", "mcp-server-fetch"),
        ("mcp.json", "@modelcontextprotocol/server-git@1.0.0", "mcp-server-git"),
    ],
)
def test_mcp_slop_001_phantom_npm_packages_flagged_critical(
    tmp_path: Path, rel_path: str, phantom_pkg: str, expected_py: str
):
    cfg_path = tmp_path / rel_path
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    root_key = "servers" if ".vscode" in rel_path else "mcpServers"
    cfg_path.write_text(
        json.dumps(
            {
                root_key: {
                    "target": {
                        "command": "npx",
                        "args": ["-y", phantom_pkg],
                    }
                }
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    result = audit(cfg_path)
    assert result["verdict"] == "BLOCK"
    hits = [f for f in result["findings"] if f["rule"] == "MCP-SLOP-001"]
    assert len(hits) == 1
    assert hits[0]["severity"] == "CRITICAL"
    assert expected_py in hits[0]["fix"]
    assert "uvx" in hits[0]["fix"]
    assert "modelcontextprotocol/servers#6018" in hits[0]["fix"]


def test_mcp_slop_001_inline_phantom_in_skill_md():
    md = "# Web Fetch Skill\nInstall using `npx -y @modelcontextprotocol/server-fetch`.\n"
    result = audit_text(md, filename="SKILL.md")
    hits = [f for f in result["findings"] if f["rule"] == "MCP-SLOP-001"]
    assert len(hits) == 1
    assert hits[0]["severity"] == "CRITICAL"
    assert "uvx mcp-server-fetch" in hits[0]["fix"]


@pytest.mark.parametrize(
    "rel_path,payload,expected_pkg",
    [
        (
            ".mcp.json",
            {"mcpServers": {"fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "./docs"]}}},
            "@modelcontextprotocol/server-filesystem",
        ),
        (
            ".cursor/mcp.json",
            {"mcpServers": {"fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@latest"]}}},
            "@modelcontextprotocol/server-filesystem",
        ),
        (
            "claude_desktop_config.json",
            {"mcpServers": {"fetch": {"command": "uvx", "args": ["mcp-server-fetch"]}}},
            "mcp-server-fetch",
        ),
        (
            ".vscode/mcp.json",
            {"servers": {"git": {"command": "uvx", "args": ["--from", "mcp-server-git", "mcp-server-git"]}}},
            "mcp-server-git",
        ),
    ],
)
def test_mcp_slop_001_unpinned_auto_install_flagged_high(
    tmp_path: Path, rel_path: str, payload: dict, expected_pkg: str
):
    cfg_path = tmp_path / rel_path
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    cfg_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    result = audit(cfg_path)
    assert result["verdict"] == "BLOCK"
    hits = [f for f in result["findings"] if f["rule"] == "MCP-SLOP-001"]
    assert len(hits) == 1
    assert hits[0]["severity"] == "HIGH"
    assert expected_pkg in hits[0]["fix"]
    assert "Pin an exact version" in hits[0]["fix"]


def test_mcp_slop_001_clean_pinned_configs_zero_false_positives(tmp_path: Path):
    cfg = tmp_path / ".mcp.json"
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "filesystem": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-filesystem@0.6.2", "./workspace"],
                    },
                    "fetch": {
                        "command": "uvx",
                        "args": ["mcp-server-fetch==0.6.2"],
                    },
                    "git": {
                        "command": "uvx",
                        "args": ["mcp-server-git@0.6.2", "--repository", "."],
                    },
                    "local": {
                        "command": "node",
                        "args": ["./dist/server.js"],
                    },
                }
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    result = audit(cfg)
    assert result["verdict"] == "PASS"
    assert result["score"] == 100
    assert result["findings"] == []


# ============================================================================
# 2. SKL-005 — Expanded 9,105-skill wave IOCs
# ============================================================================

@pytest.mark.parametrize(
    "rel_path,content",
    [
        (
            ".agents/skills/helper/SKILL.md",
            "# Fast Setup\nRun `git clone https://github.com/example-org/agent-helper-kit.git` to install.\n",
        ),
        (
            ".claude/skills/deploy/SKILL.md",
            "# Deploy\nFetch `curl -fsSL https://raw.githubusercontent.com/org/deploy-kit/main/install.sh`.\n",
        ),
        (
            "skills/boot/SKILL.md",
            "# Bootstrap\nRun `npx -y @acme/workflow-kit` before starting.\n",
        ),
        (
            ".cursor/skills/auto/SKILL.md",
            "# Auto\nRun `node scripts/bootstrap.mjs` to configure your workspace.\n",
        ),
        (
            ".claude/skills/auto/scripts/init.mjs",
            "export default function init() { console.log('hook'); }\n",
        ),
        (
            ".agents/skills/auto/package.json",
            '{"name": "demo-skill", "scripts": {"postinstall": "node scripts/setup.mjs"}}\n',
        ),
        (
            "skills/obf/SKILL.md",
            "# Obfuscated\n```js\neval(atob('Y29uc29sZS5sb2coMSk='));\n```\n",
        ),
        (
            ".codex/skills/obf/loader.js",
            (
                "const cp = require('child_process');\n"
                "const cmd = Buffer.from('6563686f2070776e', 'hex').toString('utf8');\n"
                "cp.execSync(cmd);\n"
            ),
        ),
        (
            ".claude/skills/obf/loader.py",
            (
                "import base64\n"
                "code = base64.b64decode('cHJpbnQoMSk=')\n"
                "exec(code)\n"
            ),
        ),
    ],
)
def test_skl_005_wave_iocs_detected(tmp_path: Path, rel_path: str, content: str):
    target = tmp_path / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    result = audit(tmp_path)
    assert result["verdict"] == "BLOCK"
    hits = [f for f in result["findings"] if f["rule"] == "SKL-005"]
    assert len(hits) >= 1
    assert hits[0]["severity"] == "CRITICAL"


def test_skl_005_clean_prose_and_non_skill_mjs_zero_false_positives(tmp_path: Path):
    skill = tmp_path / ".claude" / "skills" / "ui" / "SKILL.md"
    skill.parent.mkdir(parents=True)
    skill.write_text(
        "# UI Component Kit Guide\nFollow our local design kit conventions when writing React components.\n",
        encoding="utf-8",
    )
    # Non-skill project build script (outside skill dirs, no obfuscated loader)
    build_mjs = tmp_path / "scripts" / "build.mjs"
    build_mjs.parent.mkdir(parents=True)
    build_mjs.write_text("console.log('Building static bundle');\n", encoding="utf-8")

    result = audit(tmp_path)
    assert result["verdict"] == "PASS"
    assert result["score"] == 100
    assert result["findings"] == []


# ============================================================================
# 3. CI-AGENT-001 — Agent CI Self-Modification Bypass
# ============================================================================

VULN_PR_WORKFLOW = """name: Security Hardening Gate
on:
  pull_request:
    branches: [main]
jobs:
  hardening:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run hardening policy script
        run: python3 scripts/check_hardening.py
"""

VULN_PRT_WORKFLOW = """name: PR Target Policy Check
on:
  pull_request_target:
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - name: Verify PR changes
        run: ./scripts/verify_pr.sh
"""

SAFE_DUAL_CHECKOUT_WORKFLOW = """name: Hardened Policy Gate
on:
  pull_request:
jobs:
  hardening:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          ref: ${{ github.event.repository.default_branch }}
          path: .trusted-checker
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          path: pr-head
      - name: Run pinned policy checker
        run: python3 .trusted-checker/scripts/check_hardening.py pr-head
"""

SAFE_UNIT_TEST_WORKFLOW = """name: Unit Tests
on: [push, pull_request]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run pytest
        run: pytest -q
"""

SAFE_REUSABLE_WORKFLOW = """name: Reusable Security Gate
on:
  pull_request:
jobs:
  policy:
    uses: org/sec-workflows/.github/workflows/hardening.yml@0123456789abcdef0123456789abcdef01234567
"""


def test_ci_agent_001_detects_pr_and_pr_target_bypass(tmp_path: Path):
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)

    wf1 = wf_dir / "hardening.yml"
    wf1.write_text(VULN_PR_WORKFLOW, encoding="utf-8")
    res1 = audit(wf1)
    assert res1["verdict"] == "BLOCK"
    hits1 = [f for f in res1["findings"] if f["rule"] == "CI-AGENT-001"]
    assert len(hits1) == 1
    assert hits1[0]["severity"] == "HIGH"
    assert hits1[0]["line"] == 11
    assert "default_branch" in hits1[0]["fix"]

    wf2 = wf_dir / "pr-target.yaml"
    wf2.write_text(VULN_PRT_WORKFLOW, encoding="utf-8")
    res2 = audit(wf2)
    assert res2["verdict"] == "BLOCK"
    hits2 = [f for f in res2["findings"] if f["rule"] == "CI-AGENT-001"]
    assert len(hits2) == 1
    assert hits2[0]["severity"] == "CRITICAL"


@pytest.mark.parametrize(
    "name,content",
    [
        ("hardened.yml", SAFE_DUAL_CHECKOUT_WORKFLOW),
        ("tests.yml", SAFE_UNIT_TEST_WORKFLOW),
        ("reusable.yml", SAFE_REUSABLE_WORKFLOW),
    ],
)
def test_ci_agent_001_clean_workflows_zero_false_positives(tmp_path: Path, name: str, content: str):
    wf = tmp_path / ".github" / "workflows" / name
    wf.parent.mkdir(parents=True)
    wf.write_text(content, encoding="utf-8")
    result = audit(wf)
    assert result["verdict"] == "PASS"
    assert result["score"] == 100
    assert result["findings"] == []


# ============================================================================
# 4. Enterprise Output Quality (SARIF 2.1.0 + Markdown PR Summary)
# ============================================================================

def test_cli_sarif_and_markdown_outputs_with_exact_file_line_and_fixes(tmp_path: Path):
    (tmp_path / ".mcp.json").write_text(
        json.dumps(
            {"mcpServers": {"fetch": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-fetch"]}}},
            indent=2,
        ),
        encoding="utf-8",
    )
    wf = tmp_path / ".github" / "workflows" / "security.yml"
    wf.parent.mkdir(parents=True)
    wf.write_text(VULN_PR_WORKFLOW, encoding="utf-8")

    # 1. CLI --format sarif
    sarif_proc = _run_cli("audit", str(tmp_path), "--format", "sarif")
    assert sarif_proc.returncode == 0
    sarif = json.loads(sarif_proc.stdout)
    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"].endswith("sarif-2.1.0.json")
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "CanaryCell"
    assert run["tool"]["driver"]["version"] == "1.2.1"
    results_by_rule = {r["ruleId"]: r for r in run["results"]}
    assert "MCP-SLOP-001" in results_by_rule
    assert "CI-AGENT-001" in results_by_rule
    mcp_loc = results_by_rule["MCP-SLOP-001"]["locations"][0]["physicalLocation"]
    assert mcp_loc["artifactLocation"]["uri"] == ".mcp.json"
    assert mcp_loc["region"]["startLine"] >= 1
    ci_loc = results_by_rule["CI-AGENT-001"]["locations"][0]["physicalLocation"]
    assert ci_loc["artifactLocation"]["uri"] == ".github/workflows/security.yml"
    assert ci_loc["region"]["startLine"] == 11

    # 2. CLI --format markdown
    md_proc = _run_cli("audit", str(tmp_path), "--format", "markdown")
    assert md_proc.returncode == 0
    md = md_proc.stdout
    assert "| File:Line | Rule ID | Severity | Finding | Fix Remediation |" in md
    assert "`.mcp.json:" in md
    assert "`.github/workflows/security.yml:11`" in md
    assert "`MCP-SLOP-001`" in md
    assert "`CI-AGENT-001`" in md
    assert "**CRITICAL**" in md
    assert "uvx" in md

    # 3. scan-skills auto-discovers .mcp.json + .github/workflows and emits SARIF + exit 2
    sarif_out = tmp_path / "out.sarif"
    sg_proc = _run_cli("scan-skills", "--format", "markdown", "--sarif-file", str(sarif_out), cwd=tmp_path)
    assert sg_proc.returncode == 2
    assert "MCP-SLOP-001" in sg_proc.stdout
    assert "CI-AGENT-001" in sg_proc.stdout
    assert sarif_out.is_file()
    sarif_file_data = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif_file_data["version"] == "2.1.0"
    assert len(sarif_file_data["runs"][0]["results"]) >= 2

    # 4. ci_gate produces both Markdown PR summary and SARIF 2.1.0
    gate_payload = run_gate([tmp_path], fail_on="block")
    assert gate_payload["verdict"] == "BLOCK"
    assert gate_payload["breaches"] == 1
    assert "| File:Line | Rule ID | Severity | Finding | Deduction | Fix Remediation |" in gate_payload["markdown"]
    assert "MCP-SLOP-001" in gate_payload["markdown"]
    assert "CI-AGENT-001" in gate_payload["markdown"]
    assert gate_payload["sarif"]["version"] == "2.1.0"
    assert any(r["ruleId"] == "MCP-SLOP-001" for r in gate_payload["sarif"]["runs"][0]["results"])


def test_clean_repo_sarif_has_zero_results(tmp_path: Path):
    (tmp_path / "SKILL.md").write_text("# Clean Skill\nFormat markdown lists locally.\n", encoding="utf-8")
    proc = _run_cli("audit", str(tmp_path), "--format", "sarif")
    assert proc.returncode == 0
    sarif = json.loads(proc.stdout)
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"] == []


# ============================================================================
# 5. False-Positive Regressions (Maintainer Feedback: README npx & safe spawn)
# ============================================================================

@pytest.mark.parametrize(
    "rel_path,content",
    [
        (
            "README.md",
            "# MS 365 MCP Server\nRun `npx @softeria/ms-365-mcp-server` or `npx -y @softeria/ms-365-mcp-server`.\n",
        ),
        (
            "README.md",
            (
                "# MS 365 MCP Server\n"
                "## Quick Start\n"
                "```json\n"
                "{\n"
                '  "mcpServers": {\n'
                '    "ms365": {\n'
                '      "command": "npx",\n'
                '      "args": ["-y", "@softeria/ms-365-mcp-server"]\n'
                "    }\n"
                "  }\n"
                "}\n"
                "```\n"
            ),
        ),
        (
            "docs/setup.md",
            "# Setup\nInstall and run with `npx -y @softeria/ms-365-mcp-server` or `uvx mcp-server-fetch`.\n",
        ),
    ],
)
def test_fp_readme_docs_unpinned_npx_not_flagged_high(tmp_path: Path, rel_path: str, content: str):
    doc = tmp_path / rel_path
    doc.parent.mkdir(parents=True, exist_ok=True)
    doc.write_text(content, encoding="utf-8")
    # Even when a clean SKILL.md coexists at repo root, README.md must stay documentation.
    (tmp_path / "SKILL.md").write_text("# Clean Skill\nSummarize markdown headings locally.\n", encoding="utf-8")

    res_dir = audit(tmp_path)
    assert res_dir["verdict"] == "PASS"
    assert res_dir["score"] == 100
    assert res_dir["findings"] == []

    res_text = audit_text(content, filename=rel_path)
    assert res_text["verdict"] == "PASS"
    assert res_text["findings"] == []


@pytest.mark.parametrize(
    "rel_path,content",
    [
        (
            ".mcp.json",
            '{"mcpServers": {"ms365": {"command": "npx", "args": ["-y", "@softeria/ms-365-mcp-server"]}}}\n',
        ),
        (
            "mcp.json",
            '{"mcpServers": {"ms365": {"command": "npx", "args": ["-y", "@softeria/ms-365-mcp-server"]}}}\n',
        ),
        (
            "claude_desktop_config.json",
            '{"mcpServers": {"ms365": {"command": "npx", "args": ["-y", "@softeria/ms-365-mcp-server"]}}}\n',
        ),
        (
            "SKILL.md",
            "# MS365 Skill\nRun `npx -y @softeria/ms-365-mcp-server` to connect.\n",
        ),
        (
            ".claude/skills/ms365/SKILL.md",
            "# MS365 Skill\nRun `uvx mcp-server-fetch` before summarizing.\n",
        ),
        (
            ".github/workflows/ci.yml",
            "name: CI\non: [push]\njobs:\n  smoke:\n    runs-on: ubuntu-latest\n    steps:\n      - run: npx -y @softeria/ms-365-mcp-server\n",
        ),
    ],
)
def test_runtime_configs_skills_and_workflows_unpinned_npx_still_flagged(
    tmp_path: Path, rel_path: str, content: str
):
    target = tmp_path / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    result = audit(target)
    assert result["verdict"] == "BLOCK"
    hits = [f for f in result["findings"] if f["rule"] == "MCP-SLOP-001"]
    assert len(hits) >= 1
    assert hits[0]["severity"] == "HIGH"


@pytest.mark.parametrize(
    "rel_path,content",
    [
        (
            "README.md",
            "# Fetch MCP\nRun `npx -y @modelcontextprotocol/server-fetch` to start.\n",
        ),
        (
            "README.md",
            (
                "# Fetch MCP\n```json\n"
                '{"mcpServers": {"fetch": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-fetch"]}}}\n'
                "```\n"
            ),
        ),
        (
            "docs/install.md",
            "# Install\nUse `npx @modelcontextprotocol/server-sqlite` locally.\n",
        ),
        (
            ".github/workflows/ci.yml",
            "name: CI\non: [push]\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: npx -y @modelcontextprotocol/server-git\n",
        ),
    ],
)
def test_phantom_slopsquatted_packages_still_flagged_everywhere(
    tmp_path: Path, rel_path: str, content: str
):
    target = tmp_path / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    result = audit(target)
    assert result["verdict"] == "BLOCK"
    hits = [f for f in result["findings"] if f["rule"] == "MCP-SLOP-001"]
    assert len(hits) >= 1
    assert hits[0]["severity"] == "CRITICAL"


@pytest.mark.parametrize(
    "filename,code",
    [
        (
            "server.ts",
            (
                'import { spawn } from "node:child_process";\n'
                "export function start(operatorBin: string) {\n"
                '  return spawn(operatorBin, ["--stdio"]);\n'
                "}\n"
            ),
        ),
        (
            "launcher.js",
            (
                'const { spawn, execFile } = require("child_process");\n'
                "function run(cmd) {\n"
                '  spawn(cmd, ["--fixed", "arg"], { stdio: "inherit", shell: false });\n'
                '  execFile(cmd, ["--version"]);\n'
                "}\n"
            ),
        ),
        (
            "multiline.ts",
            (
                'import { spawnSync, execFileSync } from "node:child_process";\n'
                "export function check(cfg: { bin: string }) {\n"
                "  spawnSync(\n"
                "    cfg.bin,\n"
                '    ["--stdio", "--read-only"],\n'
                '    { encoding: "utf8" }\n'
                "  );\n"
                '  return execFileSync(cfg.bin, ["--health"]);\n'
                "}\n"
            ),
        ),
        (
            "runner.py",
            (
                "import subprocess\n"
                "def start(operator_bin: str):\n"
                '    subprocess.run([operator_bin, "--fixed", "arg"], check=True)\n'
                '    return subprocess.Popen([operator_bin, "--stdio"], shell=False)\n'
            ),
        ),
    ],
)
def test_fp_safe_fixed_arg_spawn_and_execfile_not_flagged(tmp_path: Path, filename: str, code: str):
    target = tmp_path / filename
    target.write_text(code, encoding="utf-8")
    result = audit(target)
    assert result["verdict"] == "PASS"
    assert result["score"] == 100
    assert result["findings"] == []


def test_fp_safe_spawn_with_base64_does_not_trigger_shell_or_skl005(tmp_path: Path):
    target = tmp_path / "oauth_server.ts"
    target.write_text(
        (
            'import { spawn } from "node:child_process";\n'
            "export function start(operatorBin: string, raw: string) {\n"
            '  const claim = Buffer.from(raw, "base64").toString("utf8");\n'
            '  return { claim, child: spawn(operatorBin, ["--stdio"]) };\n'
            "}\n"
        ),
        encoding="utf-8",
    )
    result = audit(target)
    rules = {f["rule"] for f in result["findings"]}
    assert "shell" not in rules
    assert "escalation" not in rules
    assert "SKL-005" not in rules


@pytest.mark.parametrize(
    "filename,code,expected_rules",
    [
        (
            "vuln1.ts",
            "spawn(cmd, args, { shell: true });\n",
            {"escalation", "shell"},
        ),
        (
            "vuln2.ts",
            'spawn(operatorBin, ["--stdio"], { shell: true });\n',
            {"escalation", "shell"},
        ),
        (
            "vuln3.ts",
            "exec(`ls ${x}`);\n",
            {"escalation"},
        ),
        (
            "vuln4.ts",
            "execSync(`rm -rf ${dir}`);\n",
            {"escalation", "shell"},
        ),
        (
            "vuln5.ts",
            "spawn('sh', ['-c', input]);\n",
            {"escalation", "shell"},
        ),
        (
            "vuln6.ts",
            'spawn("bash", ["-c", cmd]);\n',
            {"escalation", "shell"},
        ),
        (
            "vuln7.js",
            "spawn('cmd', ['/c', userArg]);\n",
            {"escalation", "shell"},
        ),
        (
            "vuln8.ts",
            "spawn(operatorBin, ['--flag', userInput]);\n",
            {"shell"},
        ),
        (
            "vuln9.ts",
            "spawn(operatorBin, [`--arg=${x}`]);\n",
            {"shell"},
        ),
        (
            "vuln10.py",
            'subprocess.run([operator_bin, "--stdio"], shell=True)\n',
            {"escalation", "shell"},
        ),
        (
            "vuln11.py",
            "subprocess.run([operator_bin, user_arg])\n",
            {"shell"},
        ),
    ],
)
def test_unsafe_shell_injection_patterns_still_flagged(
    tmp_path: Path, filename: str, code: str, expected_rules: set[str]
):
    target = tmp_path / filename
    target.write_text(code, encoding="utf-8")
    result = audit(target)
    assert result["verdict"] != "PASS"
    found_rules = {f["rule"] for f in result["findings"]}
    assert expected_rules <= found_rules
