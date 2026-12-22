# CanaryCell

[![GitHub Marketplace](https://img.shields.io/badge/GitHub%20Marketplace-CanaryCell%20Skill%20%26%20MCP%20Security%20Gate-yellow?logo=github)](https://github.com/marketplace/actions/canarycell-skill-mcp-security-gate)
[![PyPI](https://img.shields.io/pypi/v/canarycell?logo=pypi)](https://pypi.org/project/canarycell/)
[![VS Code Marketplace](https://img.shields.io/badge/VS%20Code%20Marketplace-CanaryCell%20MCP%20Security%20Linter-007ACC?logo=visualstudiocode)](https://marketplace.visualstudio.com/items?itemName=redpeak-software.canarycell-mcp-security-linter)
[![Open VSX](https://img.shields.io/badge/Open%20VSX-CanaryCell%20MCP%20Security%20Linter-c160ef)](https://open-vsx.org/extension/redpeak-software/canarycell-mcp-security-linter)

Offline pre-install review for skills and MCP servers. Requires Python 3.11+
on Linux. The runtime uses the standard library only. Run these commands from
the trusted project root, with a writable directory for temporary fake homes.

[![CanaryCell v1.1.0 Skill Guard blocking a synthetic malicious SKILL.md offline in 3.93ms](docs/demo.gif)](https://redpeaksoftware.com/mcp-audit)

*Measured offline CLI run (`3.93 ms`, `SKL-001`–`SKL-004` `BLOCK`, zero network calls) — [Try the Browser-Local `SKILL.md` Scanner](https://redpeaksoftware.com/mcp-audit) · [Book a Same-Day Security Audit (`$499`)](https://redpeaksoftware.com/same-day-audit)*


## Quickstart (`pip` / `uvx`)

Install the CLI, **Skill Guard (`v1.2.1`)**, and local stdio MCP server from PyPI:

```sh
pip install canarycell
canarycell --help
canarycell scan-skills
canarycell audit . --format sarif > canarycell.sarif
canarycell audit . --format markdown
```

Or run directly with `uvx`:

```sh
uvx canarycell --help
uvx canarycell scan-skills
uvx --from canarycell canarycell-mcp
```

From a local checkout:

```sh
python3 -m canarycell.cli scan-skills --json
python3 -m canarycell.cli audit fixtures/clean_skill/SKILL.md --json
python3 -m canarycell.cli audit fixtures/exfil_mcp_server -o audit.html
python3 -m canarycell.cli demo -o demo-scorecard.html
python3 -m pytest -q
```

## Skill Guard & Threat Rules (`v1.2.1`)

`canarycell scan-skills [paths...]` runs a read-only offline scan across local AI agent skill directories (`.agents`, `.claude`, `.cursor`, `.codex`, `./skills`), MCP configs (`.mcp.json`, `mcp.json`, `.vscode/mcp.json`, `claude_desktop_config.json`), GitHub Actions workflows (`.github/workflows/*.yml`), and trojanized `node_modules/@tsconfig/strictest/*.js`. Exits `0` when clean and `2` when `CRITICAL` or `HIGH` findings exist (`--format text|json|sarif|markdown` and `--sarif-file` supported).

> **New in `v1.2.1`:** Reduced false positives on legitimate MCP server repositories — documentation/README `npx` quickstart snippets no longer trigger unpinned-launcher `HIGH` noise (while phantom/slopsquatted packages remain `CRITICAL` everywhere and runtime configs/skills/workflows remain strictly gated), and fixed-argument `spawn()`/`execFile()`/`subprocess.run()` calls without `shell: true` pass cleanly while shell-injection patterns remain flagged.

| Rule | Severity | What it detects |
| --- | --- | --- |
| `MCP-SLOP-001` | `CRITICAL` / `HIGH` | Phantom / slopsquatted MCP npm packages via `npx` (`@modelcontextprotocol/server-fetch`, `server-git`, `server-sqlite` — official servers are Python `uvx mcp-server-*` per `modelcontextprotocol/servers#6018`) and unpinned `npx -y <pkg>` / `uvx <pkg>` auto-installs in `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `mcp.json`, `claude_desktop_config.json`. |
| `SKL-005` | `CRITICAL` | Expanded `9,105`-skill wave IOCs: `-kit` remote repo/script fetchers, `scripts/*.mjs` / `postinstall` auto-execution hooks in skill directories, and obfuscated base64/hex `eval`/`Function`/`child_process` payload loaders. |
| `CI-AGENT-001` | `HIGH` / `CRITICAL` | Agent CI self-modification bypass in `.github/workflows/*.yml`: `pull_request` / `pull_request_target` workflows checking out untrusted PR head code and executing security/hardening/policy scripts from that same PR checkout (`anthropics/claude-code#119164`). |
| `SKL-001` | `CRITICAL` | Hidden HTML comment exec directives (`<!-- ... -->`), silent `curl\|sh`/`powershell`/`node`/`python` auto-run directives, and self-overwriting/evidence-erasing scripts in `SKILL.md` or skills. |
| `SKL-002` | `CRITICAL` | `LeaderboardCoup` IOCs & untrusted ephemeral skill hosts (`*.surge.sh` URLs in skills, `dxgibudget.exe`, `icmhost.exe`, `Microsoft\Windows\ICM` dropper paths, or executable JS inside `node_modules/@tsconfig/strictest/`). |
| `SKL-003` | `HIGH` | EtherHiding / blockchain RPC C2 patterns (`eth_call` / `eth_getStorageAt` / public ETH or BSC RPC endpoints paired with payload decoding/execution). |
| `SKL-004` | `HIGH` | Hash-evasion binary padding (`>1MB` null/junk append loops) and infostealer targeting (Chrome/Firefox `Login Data` / `cookies.sqlite`, browser crypto wallet extension IDs, Steam/Roblox session theft). |

## GitHub Action (SARIF 2.1.0 + PR Summary)

Install from [GitHub Marketplace](https://github.com/marketplace/actions/canarycell-skill-mcp-security-gate) to run CanaryCell automatically on pull requests touching `SKILL.md` files, MCP configs, CI workflows, or MCP servers:

```yaml
on: pull_request
permissions:
  contents: read
  security-events: write
jobs:
  canarycell:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: redpeak-software/canarycell-action@v1
        with:
          paths: .
          fail-on: block
          sarif-file: canarycell.sarif
      - if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: canarycell.sarif
```

Open the generated HTML locally. Switch examples with the case controls and
expand static findings for locations and fixes. The page uses no JavaScript,
remote resources or web server. Write reports outside the audited directory.
Only existing CanaryCell scorecards can be refreshed. Exit 0 indicates a
completed review, including BLOCK. Exit 2 indicates a command or I/O error.

## What the score measures

Start at 100. Each distinct matched rule subtracts its listed points once per
audit. A simulated leak subtracts another 50 once. The minimum is zero.
PASS requires 100, WARN covers 51–99 and BLOCK covers 0–50. The JSON
`penalties` map gives the deductions. This is a triage heuristic.

The scanner keeps the first match per rule per file. A three-digit index
identifies files in sorted, depth-first order, processing files before child
directories. Common filenames are allowlisted. Other names become
`input` plus the extension. Source text, raw arguments, environment values,
arbitrary filenames and URLs stay out of reports.

The replay follows simple assignments and short multiline calls within one
file. Prompt steps can refer back to earlier sensitive reads. A matched source
selects a fake value from a disposable home. In-memory mock tools receive the
value in arguments, a simulated URL, a log or standard output. The evaluator
checks direct, percent-escaped and common Base64 forms, records redacted
matches and removes the workspace. The target never runs. Real application
behavior, remote dependencies and installed permissions remain unverified.
Comments and examples can trigger findings. Indirect calls, complex encodings,
cross-file flows and dynamically generated instructions may evade detection.

## Scope

Use a stable local snapshot. The scanner reads UTF-8 Markdown, common prompt
templates, Python, JavaScript, TypeScript, shell, HTML and supported text
manifests. See `SUFFIXES` in `canarycell/static_audit.py` for the full list.
Other extensions and dependency, VCS and cache folders listed in `EXCLUDED`
are outside the review. Scan dependencies separately if needed.

The limits are 1 MiB per file, 8 MiB total, 512 scanned files, 4,096 directory
entries, 40 directory levels and 2,048 replay events per file. Skipped links,
special files, unreadable or malformed candidates, exhausted limits and empty
scopes raise a coverage finding. The scope gap count records skip events,
which may cover entire subtrees. No wall-clock deadline is assumed.

## Hosted API / Paid MCP Tool (Pay-Per-Audit)

Want to audit MCP server configs or `SKILL.md` files on demand via REST API or as a hosted MCP tool?

- **[MCP Security Auditor on Apify Store](https://apify.com/redpeaksoftware/redpeak-mcp-security-auditor)** — `$0.10/audit` pay-per-audit hosted security review (no monthly subscription).

## Related Tools, Companion Scanners & Benchmarks

- **Free Browser MCP & `SKILL.md` Scanner (Zero Upload):** [redpeaksoftware.com/mcp-audit](https://redpeaksoftware.com/mcp-audit) — scan `mcp.json`, tool schemas, and `SKILL.md` files locally in your browser (`SKL-001`–`SKL-004`, `connect-src 'none'`)
- **IDE Extensions (VS Code / Cursor / Windsurf):** [VS Code Marketplace (`redpeak-software.canarycell-mcp-security-linter`)](https://marketplace.visualstudio.com/items?itemName=redpeak-software.canarycell-mcp-security-linter) · [Open VSX](https://open-vsx.org/extension/redpeak-software/canarycell-mcp-security-linter)
- **Model Weight Security Scanner (`604 MB/s` pure Go):** [`redpeak-software/weightlock-go`](https://github.com/redpeak-software/weightlock-go) ([`v1.0.0` release](https://github.com/redpeak-software/weightlock-go/releases/tag/v1.0.0)) — disk-speed `.safetensors`, `.gguf`, and PyTorch pickle RCE & AI-SBOM scanner (zero Python execution)
- **Official MCP Registry:** [`io.github.redpeak-software/canarycell-action`](https://registry.modelcontextprotocol.io/v0.1/servers/io.github.redpeak-software%2Fcanarycell-action/versions/latest)
- **DEV.to Security Deep Dives:** [LeaderboardCoup (`skills.sh`) Offline `SKILL.md` Audit](https://dev.to/redpeaksoftware/leaderboardcoup-skillssh-why-registry-safe-badges-missed-5050-malicious-ai-skills-and-318) · [Static MCP Security Auditing (55-Fixture Benchmark)](https://dev.to/redpeaksoftware/static-mcp-security-auditing-before-install-real-prompt-injection-exfiltration-fixtures-24i1)
- **55-Fixture Security Benchmark:** [redpeak-software/mcp-security-benchmarks](https://github.com/redpeak-software/mcp-security-benchmarks)
- **Agent Session Flight Recorder & CI Gate:** [redpeak-software/tracekeel-action](https://github.com/redpeak-software/tracekeel-action)
- **Model Integrity Lockfile Action:** [redpeak-software/weightlock-action](https://github.com/redpeak-software/weightlock-action)
- **SQL & dbt FinOps Gate (Live Team Plan):** [QueryTroll Founding Team (`$199/mo` via Paddle)](https://querytroll.com/pricing) · [Free MIT GitHub Action](https://github.com/marketplace/actions/querytroll-sql-cost-gate) · [`querytroll-go` (`14,054` models/sec)](https://github.com/redpeak-software/querytroll-go) · [`querytroll-ml` (PyPI)](https://pypi.org/project/querytroll-ml/)
- **Agent Skills CLI:** `npx skills add redpeak-software/skills`
- **Python CLI & MCP Server (PyPI):** `pip install -U canarycell` ([pypi.org/project/canarycell](https://pypi.org/project/canarycell/))
- **Paid Offline Developer & Ops Tools (itch.io):** [redpeaksoftware.itch.io](https://redpeaksoftware.itch.io/) (`$15–$39` instant download)
- **Publisher:** [Red Peak Software](https://redpeaksoftware.com/)

## License, Non-Affiliation & AS-IS Disclaimer

MIT licensed (see [LICENSE](LICENSE)) — Copyright (c) 2026 Red Peak Software LLC (Wyoming, USA).

**Independent Publisher & Non-Affiliation:** CanaryCell is independent software published by Red Peak Software LLC and is not affiliated with, endorsed by, or sponsored by Anthropic PBC (Claude / Model Context Protocol), OpenAI, Cursor, Google, Microsoft Corporation (Visual Studio Marketplace), GitHub, Inc., or Apify Technologies s.r.o.

**AS-IS Notice:** Security findings are deterministic static triage signals provided **AS IS** without warranty of any kind and do not guarantee detection of all vulnerabilities or runtime threats. Support: `support@redpeaksoftware.com`.
