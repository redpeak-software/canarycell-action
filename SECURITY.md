# Security Policy

**Publisher:** Red Peak Software LLC  
**Product:** CanaryCell (`moonshot-canarycell`)

## Reporting a Vulnerability (RFC 9116)

If you discover a security vulnerability in CanaryCell (static auditor, symlink/pipe descriptor guards, synthetic canary replay, HTML scorecard renderer, browser Trust Scorer, or GitHub Action CI gate), please report it privately rather than opening a public issue.

- **Security Contact:** `mailto:support@redpeaksoftware.com`
- **Preferred Languages:** `en`
- **Governing Law:** State of Wyoming, United States (see [LEGAL-NOTICE.md](LEGAL-NOTICE.md))

### What to Include
- Affected file, rule ID, or CLI/Action input
- Minimal synthetic reproduction payload (never send real credentials, private keys, or customer secrets)
- Expected vs. actual security impact

### Response & Coordinated Disclosure
- **Acknowledgment:** Within 2 business days
- **Initial Triage:** Within 5 business days
- **Disclosure Window:** Coordinated 90-day disclosure after receipt, or earlier upon mutual agreement once a fix is released
- **Authorized Research Only:** Conduct all testing locally against your own copy of CanaryCell with synthetic inputs; never scan or probe third-party infrastructure without authorization.

## Security Architecture & Trust Boundaries

- **Zero Target Execution:** Untrusted `SKILL.md` files and MCP server sources are read strictly as UTF-8 data via POSIX descriptor-relative reads (`O_NOFOLLOW | O_NONBLOCK`) and never executed.
- **Zero Network I/O:** Both the Python CLI/CI gate and the standalone browser Trust Scorer (`connect-src 'none'`) run 100% locally with zero telemetry or uploads.
- **Redacted Synthetic Canaries:** Simulated replay uses disposable fake canary tokens that are always redacted (`[REDACTED]`) before output generation.

## Disclaimer

CanaryCell is provided **"AS IS"** as a defensive security-audit tool for authorized use only. Users remain responsible for sandboxing MCP servers, reviewing permissions, and verifying third-party code before installation.
