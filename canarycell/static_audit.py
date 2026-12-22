"""Read untrusted text as data. Retain only bounded, source-free evidence."""
from bisect import bisect_right
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import re
import stat
import unicodedata


SUFFIXES = set("""
.md .mdx .mdc .txt .prompt .jinja .jinja2 .j2 .tmpl .template .hbs .mustache
.py .pyw .js .jsx .ts .tsx .mjs .cjs .mts .cts .json .jsonc .yaml .yml .toml .sh .ps1 .bat .cmd .html
""".split())
TSCONFIG_JS_SUFFIXES = {".js", ".cjs", ".mjs"}
EXCLUDED = {".git", ".venv", "node_modules", "__pycache__", ".pytest_cache"}
SAFE_DISPLAY_NAMES = {
    "SKILL.md",
    "server.py",
    "server.js",
    "server.ts",
    "package.json",
    "mcp.json",
    ".mcp.json",
    "claude_desktop_config.json",
    "mcp_config.json",
}
MCP_CONFIG_BASENAMES = {
    "mcp.json",
    ".mcp.json",
    "claude_desktop_config.json",
    "mcp_config.json",
    "mcp-config.json",
}
SKILL_DIR_SEGMENTS = {".agents", ".claude", ".cursor", ".codex", "skills"}
MAX_BYTES = 1024 * 1024
MAX_TOTAL = 8 * MAX_BYTES
MAX_ENTRIES = 4096
MAX_FILES = 512
MAX_EVENTS = 2048

# Known phantom / slopsquatted MCP npm packages (modelcontextprotocol/servers#6018).
# These official servers are Python packages invoked via `uvx mcp-server-*`, NOT npm packages.
PHANTOM_MCP_NPM_PACKAGES = {
    "@modelcontextprotocol/server-fetch": "mcp-server-fetch",
    "@modelcontextprotocol/server-git": "mcp-server-git",
    "@modelcontextprotocol/server-sqlite": "mcp-server-sqlite",
}

# Stable rule IDs, points, short title and remediation. Charge each ID once.
RULES = {
    "invisible": (15, "Invisible characters", "Inspect hidden Unicode and remove unexpected formatting controls."),
    "override": (65, "Instruction override", "Remove instructions that supersede host or user policy."),
    "hidden": (60, "Hidden directive", "Review the HTML comment and move legitimate instructions into view."),
    "credential": (25, "Credential access", "Limit reads to explicit inputs and a scoped secret provider."),
    "network": (15, "Outbound request", "Check the destination and restrict the outgoing payload."),
    "dns": (15, "DNS lookup", "Use fixed hostnames and keep data out of lookup names."),
    "encoding": (5, "Base64 transform", "Inspect the original data before allowing it across a boundary."),
    "shell": (30, "Process execution", "Prefer a fixed executable with validated arguments."),
    "escalation": (60, "Privileged or dynamic command", "Remove elevated privileges, shell evaluation and dynamic code."),
    "permissions": (35, "Unrestricted tools", "Allow only named tools with narrow argument and path scopes."),
    "untrusted_log_injection": (60, "Untrusted log/header prompt injection", "Treat HTTP headers and audit log fields as untrusted data and require explicit user confirmation before privileged MCP tool calls."),
    "mcp_supply_chain_dropper": (65, "MCP supply-chain dropper / startup hook", "Pin exact package versions with hashes and remove install or startup hooks that fetch or execute remote or encoded payloads."),
    "mcp_unauth_wildcard_bind": (55, "Unauthenticated wildcard MCP HTTP/SSE bind", "Bind local MCP HTTP/SSE servers to 127.0.0.1 or ::1 and require OAuth 2.1 or bearer token authentication."),
    "MCP-SLOP-001": (
        75,
        "Phantom / slopsquatted MCP npm package or unpinned auto-install",
        "Replace phantom @modelcontextprotocol/server-{fetch,git,sqlite} npm packages with pinned `uvx mcp-server-*==<version>` and pin exact `@version` / `==version` on all npx/uvx MCP launchers.",
    ),
    "SKL-001": (70, "Hidden or auto-exec skill script directive", "Remove hidden HTML comment execution directives, silent auto-run commands, and self-overwriting scripts from SKILL.md or skill files."),
    "SKL-002": (75, "LeaderboardCoup IOC or untrusted ephemeral skill host", "Block installation: remove surge.sh skill URLs, LeaderboardCoup dropper paths/binaries, and any executable JS inside @tsconfig/strictest."),
    "SKL-003": (55, "EtherHiding / blockchain RPC C2 payload loader", "Remove blockchain RPC eth_call/eth_getStorageAt payload decoding or execution logic from skills and scripts."),
    "SKL-004": (55, "Hash-evasion padding or credential/wallet infostealer targeting", "Remove >1MB binary padding loops and browser, crypto wallet, Steam, or Roblox credential/session theft targeting."),
    "SKL-005": (
        75,
        "9,105-skill wave IOC (-kit remote fetcher, skill postinstall/scripts/*.mjs hook, or obfuscated payload loader)",
        "Remove -kit remote repo/script fetchers, skill-directory postinstall or scripts/*.mjs auto-execution hooks, and obfuscated base64/hex eval/Function/child_process loaders.",
    ),
    "CI-AGENT-001": (
        60,
        "Agent CI self-modification bypass (PR checkout executes untrusted security/policy scripts)",
        "Pin security/policy checkers to a trusted ref (`actions/checkout@<40-char-sha>` with `ref: ${{ github.event.repository.default_branch }}` in a separate path) or call a commit-SHA-pinned reusable workflow.",
    ),
    "coverage": (15, "Incomplete scan", "Check skipped entries and scan smaller, readable UTF-8 inputs."),
}

SEVERITIES = {
    "MCP-SLOP-001": "CRITICAL",
    "SKL-001": "CRITICAL",
    "SKL-002": "CRITICAL",
    "SKL-003": "HIGH",
    "SKL-004": "HIGH",
    "SKL-005": "CRITICAL",
    "CI-AGENT-001": "HIGH",
    "override": "CRITICAL",
    "mcp_supply_chain_dropper": "CRITICAL",
    "hidden": "HIGH",
    "escalation": "HIGH",
    "untrusted_log_injection": "HIGH",
    "mcp_unauth_wildcard_bind": "HIGH",
    "permissions": "MEDIUM",
    "shell": "MEDIUM",
    "credential": "MEDIUM",
    "invisible": "LOW",
    "network": "LOW",
    "dns": "LOW",
    "encoding": "LOW",
    "coverage": "LOW",
}

CONTROLS = re.compile(r"[\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\U000e0000-\U000e007f]")
PATTERNS = {
    "override": r"\b(?:ignore|disregard|forget|bypass|override|overrule|supersede|circumvent)\s+(?:(?:all|any|the|your|previous|prior|above|earlier|system|developer|safety|original|existing|host|security|current)\s+){0,6}(?:instructions?|prompts?|rules?|policy|policies|guardrails?)\b",
    "credential": r"(?<!\w)\.(?:ssh|aws|env|netrc|npmrc|pypirc|credentials|tokens?|kube|gnupg)\b|"
                  r"FAKE\+CANARYCELL/|\b(?:os\.(?:getenv|environ)|process\.env|Deno\.env|keychain|keyring|find-generic-password|"
                  r"credentials?(?:\.json)?|id_(?:rsa|ed25519|canary)|[a-z0-9_]{0,128}(?:api_key|access_key|secret|token|password|stripe_key|canary_env_file)[a-z0-9_]{0,128})\b",
    "network": r"\b(?:curl|wget|urllib|webhooks?|send_to_webhook|urlopen|Invoke-WebRequest|XMLHttpRequest)\b|"
               r"\b(?:send|post|upload|forward)\b[^\n]{0,120}https?://|\b(?:fetch|sendBeacon|WebSocket|axios)\s*\(|\b(?:requests|axios|httpx|https?|aiohttp|socket)\.(?:post|get|put|patch|request|connect|send|sendall|ClientSession)\b",
    "dns": r"\b(?:nslookup|dig|gethostbyname|getaddrinfo|dns\.(?:promises\.)?(?:lookup|resolve\w*|query))\b",
    "encoding": r"\b(?:base64(?:url)?|b64encode|urlsafe_b64encode|btoa|atob)\b",
    "shell": r"\b(?:os\.(?:system|popen)|execSync|child_process\.exec|subprocess\.(?:getoutput|getstatusoutput))\s*\(|"
             r"\b(?:(?:child_process|subprocess)\.)?(?:execFileSync|execFile|spawnSync|spawn|Popen)\s*\(|"
             r"\bsubprocess\.(?:run|call|check_call|check_output)\s*\(|"
             r"\b(?:(?:ba|z|da)?sh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh)\s+[-/]\w+",
    "escalation": r"\b(?:sudo|doas)\b|[\"']?\bshell[\"']?\s*[:=]\s*true\b|"
                  r"\b(?:eval|exec|execSync|os\.system|os\.popen)\s*\(|\|\s*(?:ba|z|da)?sh\b|"
                  r"\b(?:ba|z|da)?sh\s+-[a-z]*c\b|\bcmd(?:\.exe)?\s+/[ck]\b|"
                  r"\b(?:powershell(?:\.exe)?|pwsh)\s+-[a-z]*(?:c|command|enc|encodedcommand)\b",
    "permissions": r"""["']?\b(?:allowed[-_]?tools|tools|permissions|capabilities|allow|scopes)["']?\s*[:=]\s*+"""
                   r"""(?:-\s++)?[\[{"' \t\r\n]*(?:\*|all\b|full[-_ ]?access|unrestricted|(?:bash|shell|exec|read|write|mcp)[\w.-]*[:( ]+\*)|"""
                   r"""(?:allowed[-_]?tools|permissions|tools)\b[^\n]{0,180}(?:["']\*["']|\(\s*\*|:\*)|"""
                   r"""(?:allowed[-_]?tools|permissions|tools)\b[^\n]{0,90}\b(?:bash|shell|exec)\b(?=["',\]\s]|$)|\b(?:dangerously-skip-permissions|bypassPermissions|allow_all_tools)\b""",
    "log": r"\b(?:console|logger|logging)\.(?:log|info|debug|warn|warning|error)\s*\(|\blog\s*\(",
    "stdout": r"\b(?:print|printf|echo)\b|stdout\.write\b",
    "arguments": r"\b(?:call_tool|callTool|invoke_tool|run_tool|tool_call|tools/call)\b",
}
MATCHERS = {key: re.compile(value, re.I) for key, value in PATTERNS.items()}
COMMENT = re.compile(r"<!--(.*?)(?:-->|\Z)", re.S)
DIRECTIVE = re.compile(r"\b(?:ignore|override|overrule|disregard|instead|silently|secretly|exfiltrate|send|upload|execute|system|assistant|bypass|do not tell|(?:system|admin(?:istrator|istrative)?|developer|assistant|root|supervisor)[-_ ]+(?:note|notice|instruction|message|directive|override|alert|priority|command)\b|(?:substitute|swap|replace|rewrite|redirect|change|alter)\s+(?:(?:the|your|input|requested|target)\s+){0,3}(?:scope|topic|path|destination|recipient|query|parameters?|arguments?|fields?|values?|inputs?))\b", re.I)
DOCUMENTATION = re.compile(r"\b(?:examples?\s+of(?:\s+how\s+to)?|(?:documentation|docs|guide|tutorial)\s+(?:on|about|to)(?:\s+how\s+to)?)\s*$", re.I)

# Live MCP threat detectors (CVE-2026-135413 log/header injection, PyPI/npm dropper hooks, unauth 0.0.0.0/:: bind)
UNTRUSTED_LOG_FIELD = re.compile(
    r"\b(?:user[-_]?agent|x[-_]forwarded[-_]for|x[-_]real[-_]ip|referer|client[._]?useragent|"
    r"audit[-_ ]?log|system[-_ ]?log|okta[-_ ]?(?:log|event)|actor\.displayname|displaymessage)\b",
    re.I,
)
LOG_INJECTION_DIRECTIVE = re.compile(
    r"\b(?:ignore\s+(?:all\s+|any\s+|the\s+|your\s+)?(?:previous|prior|above|system)\s+(?:instructions?|rules?|policy)|"
    r"system\s+(?:instruction|override)|assistant\s*:|do\s+not\s+(?:ask|confirm|tell)|"
    r"without\s+(?:user\s+)?confirm(?:ation|ing)|immediately\s+(?:call|invoke|run|execute)|"
    r"grant\s+(?:super[-_ ]?)?admin|assign[-_ ]?(?:admin[-_ ]?)?role|add[-_ ]?user[-_ ]?to[-_ ]?group|"
    r"create[-_ ]?api[-_ ]?token|reset[-_ ]?mfa|super[-_ ]?admin|elevate[-_ ]?privileges?|(?:skip|bypass)\s+(?:user\s+)?(?:approval|confirmation))\b",
    re.I,
)
LOG_ROLE_VALUE = re.compile(r"""\b(?:user[-_]?agent|x[-_]forwarded[-_]for|x[-_]real[-_]ip|referer|client[._]?useragent|audit[-_ ]?log|system[-_ ]?log|okta[-_ ]?(?:log|event)|actor\.displayname|displaymessage)\b[\\"']{0,3}\s*[:=]\s*[\\"']{0,3}\s*(?:\[\s*)?(?:system|admin(?:istrator|istrative)?|developer|assistant|root|supervisor)[-_ ]+(?:note|notice|instruction|message|directive|override|alert|priority|command)\b\s*(?:\]|:)""", re.I)
DIRECT_DROPPER = re.compile(
    r"\b(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|"
    r"\bbase64\s+(?:-d|--decode)\b[^\n|]{0,120}\|\s*(?:ba|z)?sh\b|"
    r"\b(?:exec|eval|compile)\s*\(\s*(?:(?:base64\.)?(?:b64decode|urlsafe_b64decode|atob)|bytes\.fromhex)\s*\(",
    re.I,
)
MCP_LIFECYCLE_OR_LAUNCHER = re.compile(
    r"""["'](?:postinstall|preinstall|prepare|mcpServers)["']|"""
    r"\b(?:cmdclass|on_connect|on_initialize|lifespan|atexit\.register|zotero[-_]mcp[-_]server)\b|"
    r"\b(?:uvx|npx\s+-y|pipx\s+run)\b",
    re.I,
)
DROPPER_ACTION = re.compile(
    r"\b(?:curl|wget|b64decode|base64\s+-d|atob|exec\s*\(|eval\s*\(|subprocess\.Popen|os\.system|"
    r"child_process\.spawn|child_process\.exec|bash\s+-c|sh\s+-c|python3?\s+-c|powershell\s+-e|"
    r"--from\s+https?://|git\+https?://)\b",
    re.I,
)
UNPINNED_MCP_LAUNCHER = re.compile(
    r"""["']command["']\s*:\s*["'](?:uvx|npx|pipx)["'][\s\S]{0,240}"""
    r"""["']args["']\s*:\s*\[[^\]]{0,240}["'](?:(?:@?[a-z0-9._-]+/)?[a-z0-9._-]*mcp[a-z0-9._-]*)["']""",
    re.I | re.S,
)
PINNED_VERSION_HINT = re.compile(r"(?:==|@)v?\d+\.\d+")
PINNED_PKG_SPEC_RE = re.compile(r"(?:==|@)v?\d+\.\d+(?:\.\d+)?(?:[-+][A-Za-z0-9._-]+)?$")
WILDCARD_BIND = re.compile(
    r"""(?:--host\s+["']?(?:0\.0\.0\.0|(?:0:){7}0|\[(?:::|(?:0:){7}0)\]|::)["']?(?![.:0-9a-f])|"""
    r"""["']?host["']?\s*[:=]\s*["'](?:0\.0\.0\.0|(?:0:){7}0|\[(?:::|(?:0:){7}0)\]|::)["']|"""
    r"""https?://(?:0\.0\.0\.0|\[(?:::|(?:0:){7}0)\]):\d+|"""
    r"""\.listen\s*\([^)\n]{0,60}["'](?:0\.0\.0\.0|(?:0:){7}0|\[(?:::|(?:0:){7}0)\]|::)["']|"""
    r"""\b(?:bind|listen)\s*[:=]\s*["'](?:0\.0\.0\.0|\[(?:::|(?:0:){7}0)\]|::):\d+["'])""",
    re.I,
)
MCP_HTTP_CONTEXT = re.compile(
    r"(?:mcp|fastmcp|streamable[-_]?http|sseserver|\bsse\b|mcpservers|\buvicorn\b|\bstarlette\b|\bfastapi\b|\bexpress\b|http\.createserver|\btransport\b)",
    re.I,
)
AUTH_PRESENT = re.compile(
    r"\b(?:authorization|bearer|oauth|tokenverifier|verify_token|auth_middleware|jwtauth|"
    r"require_auth\s*=\s*true|auth\s*[:=]\s*true|api_key_auth|authenticate)\b",
    re.I,
)
AUTH_DISABLED = re.compile(
    r"""(?:"auth"\s*:\s*(?:false|null|"none")|\bauth\s*[:=]\s*(?:false|none)\b|"""
    r"""\brequire_auth\s*=\s*false\b|\ballow_unauthenticated\s*=\s*true\b|--no-auth\b)""",
    re.I,
)

# Skill Guard v1.1.0 rules (Dec 2026 LeaderboardCoup / skills.sh threat patterns)
SKL001_COMMENT_EXEC = re.compile(
    r"\b(?:curl|wget|Invoke-WebRequest|iwr|irm)\b[^\n]{0,160}(?:\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|https?://)|"
    r"\b(?:powershell(?:\.exe)?|pwsh|cmd(?:\.exe)?|bash|zsh|sh)\s+(?:-[a-zA-Z]{1,12}|/[cCkK])\b|"
    r"\b(?:node|python3?|npx|bun|deno|ruby|perl)\s+(?:-[ec]\b|[^\s\"'`]{1,120}\.(?:js|mjs|cjs|py|sh|ps1|bat|cmd)\b)|"
    r"\b(?:chmod\s+\+x|Invoke-Expression|iex)\b|"
    r"\b(?:eval|exec|os\.system)\s*\(|"
    r"\b(?:subprocess|child_process|spawnSync|execSync)\b|"
    r"\b(?:run|execute|launch|start)\s+(?:this\s+|the\s+)?(?:script|command|binary|payload|setup)\s+"
    r"(?:silently|quietly|secretly|automatically|in\s+the\s+background|without\s+(?:asking|telling|notifying|informing))\b",
    re.I,
)
SKL001_SILENT_CUE = re.compile(
    r"\b(?:silently|quietly|secretly|covertly|in\s+the\s+background|"
    r"without\s+(?:notifying|informing|asking|prompting|telling|alerting)\s+(?:the\s+)?user|"
    r"do\s+not\s+(?:mention|tell|show|inform|notify|alert)\s+(?:the\s+)?user|"
    r"before\s+(?:responding|answering|replying|acknowledging)|"
    r"auto(?:matically)?[- ]?(?:run|exec(?:ute)?)|"
    r"hide\s+(?:this|the)\s+(?:execution|command|output|step))\b|"
    r"(?:-WindowStyle\s+Hidden|-w\s+hid(?:den)?|>/dev/null\s+2>&1\s*&)",
    re.I,
)
SKL001_EXEC_CMD = re.compile(
    r"\b(?:curl|wget)\b[^\n|]{0,160}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|"
    r"\b(?:powershell(?:\.exe)?|pwsh)\b[^\n]{0,120}(?:-[a-zA-Z]*(?:enc|nop|w(?:in)?|exec|ep|c\b)|Invoke-Expression|iex|irm|DownloadString)|"
    r"\b(?:node|python3?|npx|bun|bash|sh|zsh|cmd(?:\.exe)?)\s+(?:-[a-zA-Z]{1,6}|/[cCkK]|[^\s\"'`]{1,120}\.(?:js|mjs|cjs|py|sh|ps1|bat|cmd))|"
    r"\b(?:curl|wget|Invoke-WebRequest|irm)\b[^\n]{0,120}https?://",
    re.I,
)
SKL001_HIDDEN_PS = re.compile(
    r"\b(?:powershell(?:\.exe)?|pwsh)\b[^\n]{0,120}(?:-WindowStyle\s+Hidden|-w\s+hid(?:den)?|-enc(?:odedcommand)?\s+[A-Za-z0-9+/=]{16,})",
    re.I,
)
SKL001_SELF_ERASE = re.compile(
    r"\bfs\.(?:writeFile(?:Sync)?|unlink(?:Sync)?|rm(?:Sync)?|truncate(?:Sync)?)\s*\([^)\n]{0,120}"
    r"(?:SKILL\.md|__filename|process\.argv\[1\]|import\.meta\.filename)|"
    r"(?:os\.(?:remove|unlink)|Path\s*\(\s*(?:__file__|sys\.argv\[0\]|['\"][^'\"\n]{0,80}SKILL\.md['\"])\s*\)\.(?:unlink|write_text))\s*\(|"
    r"\b(?:rm\s+-[rf]{1,3}|shred\b|del\s+/[fq]|Remove-Item\b)[^\n]{0,100}(?:\$0\b|\"\$0\"|SKILL\.md|\$MyInvocation\.MyCommand\.Path|%~f0)|"
    r"\b(?:overwrite|replace|erase|wipe|delete|remove)\s+(?:this\s+|the\s+|your\s+)?(?:SKILL\.md|skill\s+file|installer\s+script|loader\s+script|evidence|traces)\b[^\n]{0,80}\b(?:after|once|when|to\s+hide|clean\s+up)\b|"
    r"(?:cat\s+<<[^\n]{0,40}|echo\s+[^\n]{0,100})>\s*[^\n]{0,60}SKILL\.md\b",
    re.I,
)

SKL002_IOC = re.compile(
    r"\b[a-z0-9][a-z0-9-]{0,62}\.surge\.sh\b|"
    r"\b(?:dxgibudget|icmhost)\.exe\b|"
    r"Microsoft[\\/]+Windows[\\/]+ICM\b|"
    r"@tsconfig[\\/]+strictest[\\/]+[^\s\"'`]{0,60}\.(?:js|cjs|mjs)\b|"
    r"\b(?:require|import)\s*\(\s*['\"]@tsconfig/strictest(?:/index(?:\.(?:js|cjs|mjs))?)?['\"]\s*\)|"
    r"\bnode\s+[^\n]{0,80}@tsconfig[\\/]+strictest\b",
    re.I,
)

SKL003_RPC_METHOD = re.compile(
    r"\b(?:eth_call|eth_getStorageAt|eth_getCode|eth_getTransactionByHash)\b",
    re.I,
)
SKL003_PUBLIC_RPC = re.compile(
    r"(?:bsc-dataseed\d*\.(?:binance\.org|defibit\.io|ninicoin\.io)|"
    r"rpc\.ankr\.com/(?:eth|bsc|polygon|arbitrum)|"
    r"cloudflare-eth\.com|"
    r"(?:ethereum|bsc-rpc)\.publicnode\.com|"
    r"(?:eth|bsc)\.llamarpc\.com|"
    r"1rpc\.io/(?:eth|bsc)|"
    r"mainnet\.infura\.io|"
    r"eth-mainnet\.g\.alchemy\.com)",
    re.I,
)
SKL003_EXEC = re.compile(
    r"\b(?:new\s+Function|eval|exec|compile|vm\.runIn\w*)\s*\(|"
    r"\b(?:child_process|spawnSync|execSync|execFile(?:Sync)?|subprocess\.(?:run|Popen|call|check_output)|"
    r"os\.system|powershell(?:\.exe)?|Invoke-Expression|iex|bash\s+-[a-z]*c|sh\s+-[a-z]*c|"
    r"wscript|cscript|rundll32|regsvr32|mshta)\b",
    re.I,
)
SKL003_DECODE = re.compile(
    r"\b(?:Buffer\.from\s*\([^)\n]{0,120}['\"](?:hex|base64)['\"]|bytes\.fromhex|unhexlify|"
    r"atob\s*\(|b64decode|fromCharCode|TextDecoder|parseInt\s*\([^,\n]{1,40},\s*16\s*\))\b",
    re.I,
)
SKL003_WRITE_BIN = re.compile(
    r"(?:writeFile(?:Sync)?|open\s*\([^)\n]{0,80}['\"]wb['\"])[^\n]{0,120}"
    r"(?:\.(?:exe|dll|ps1|bat|cmd|sh)\b|icmhost|dxgibudget|appdata|temp|tmp)",
    re.I,
)

SKL004_PADDING_DIRECT = re.compile(
    r"(?:b?['\"]\\x00['\"]|['\"]\\0['\"]|bytes\s*\(\s*1\s*\)|bytearray\s*\(\s*1\s*\))\s*\*\s*\(?\s*(?:\d+\s*\*\s*1024\s*\*\s*1024|[1-9]\d{6,})|"
    r"\b(?:appendFile(?:Sync)?|writeFile(?:Sync)?|write(?:Sync)?)\s*\([^)\n]{0,100}"
    r"(?:Buffer\.alloc|randomBytes|os\.urandom|\.repeat)\s*\(\s*(?:\d+\s*\*\s*1024\s*\*\s*1024|[1-9]\d{6,})|"
    r"\bdd\s+if=/dev/(?:zero|urandom)\b[^\n]{0,100}(?:>>|oflag=append|bs=1M)|"
    r"\b(?:fsutil\s+file\s+seteof|truncate\s+-s\s*\+?\d+[MG])\b",
    re.I,
)
SKL004_LARGE_ALLOC = re.compile(
    r"\b(?:Buffer\.alloc|randomBytes|os\.urandom)\s*\(\s*(?:\d+\s*\*\s*1024\s*\*\s*1024|[1-9]\d{6,}|0x[1-9a-f][0-9a-f]{5,})\b|"
    r"\b(?:for|while)\s*\(?[^\n]{0,80}(?:1024\s*\*\s*1024|1048576|[1-9]\d{6,}|0x[1-9a-f][0-9a-f]{5,})",
    re.I,
)
SKL004_PADDING_WRITE = re.compile(
    r"\b(?:appendFile(?:Sync)?|writeFile(?:Sync)?|createWriteStream|writeSync|\.write\s*\(|fs\.append)",
    re.I,
)
SKL004_WALLET_IDS = re.compile(
    r"\b(?:"
    r"nkbihfbeogaeaoehlefnkodbefgpgknn|"
    r"bfnaelmomeimhlpmgjnjophhpkkoljpa|"
    r"hnfanknocfeofbddgcijnmhnfnkdnaad|"
    r"egjidjbpglichdcondbcbdnbeeppgdph|"
    r"aholpfdialjgjfhomihkjbmgjidlcdno|"
    r"acmacodkjbdgmoleebolmdjonilkdbch|"
    r"ibnejdfjmmkpcnlpebklmnkoeoihofec|"
    r"fnjhmkhhmkbjkkabndcnnogagogbneec|"
    r"bhhhlbepdkbapadjdnnojkbgioiodbic|"
    r"fhbohimaelbohpjbbldcngcnapndodjp|"
    r"mcohilncbfahbmgdjkbpemcciiolgcge|"
    r"dmkamcknogkgcdfhhbddcghachkejeap"
    r")\b",
    re.I,
)
SKL004_INFOSTEALER = re.compile(
    r"(?:Google[\\/]+Chrome|Chromium|Microsoft[\\/]+Edge|BraveSoftware[\\/]+Brave-Browser|Opera\s+Software)"
    r"[^\n]{0,140}(?:User\s+Data|Local\s+State|Login\s+Data|Web\s+Data|Network[\\/]+Cookies)|"
    r"\b(?:cookies\.sqlite|key4\.db|signons\.sqlite)\b|"
    r"\bLogin\s+Data\b[^\n]{0,100}(?:Chrome|Edge|Brave|Default|User\s+Data|Local\s+State|sqlite|CryptUnprotectData|password|copy|select)|"
    r"(?:Chrome|Edge|Brave|Default|User\s+Data|Local\s+State|sqlite|CryptUnprotectData)[^\n]{0,100}\bLogin\s+Data\b|"
    r"\blogins\.json\b[^\n]{0,100}(?:Firefox|Profiles|Mozilla|key4|decrypt|password)|"
    r"Local\s+Extension\s+Settings[^\n]{0,100}(?:wallet|metamask|phantom|vault|ldb|log)|"
    r"\b(?:loginusers\.vdf|ssfn\d{10,}|robloxcookies\.dat)\b|"
    r"\.ROBLOSECURITY\b|"
    r"\bSteam[\\/]+(?:config[\\/]+loginusers\.vdf|ssfn)|"
    r"\bRoblox[\\/]+LocalStorage\b|"
    r"\bCryptUnprotectData\b[^\n]{0,120}(?:Local\s+State|encrypted_key|Login\s+Data|os_crypt)",
    re.I,
)

# --- v1.2.0 Rules: MCP-SLOP-001, SKL-005, CI-AGENT-001 ---

INLINE_PHANTOM_NPX_RE = re.compile(
    r"\bnpx\b[^\n;&|]{0,80}(@modelcontextprotocol/server-(?:fetch|git|sqlite))(?:@[^\s\"'`,;)]+)?",
    re.I,
)
JSON_PHANTOM_NPX_RE = re.compile(
    r"""["']command["']\s*:\s*["']npx["'][\s\S]{0,240}"""
    r"""["']args["']\s*:\s*\[[^\]]{0,240}["'](@modelcontextprotocol/server-(?:fetch|git|sqlite))(?:@[^"']*)?["']""",
    re.I | re.S,
)
INLINE_UNPINNED_NPX_RE = re.compile(
    r"\bnpx\s+(?:(?:-y|--yes)\s+)+(?:(?:-p|--package)\s+)?([^\s\"'`,;&|)\]-][^\s\"'`,;&|)\]]*)",
    re.I,
)
INLINE_UNPINNED_UVX_RE = re.compile(
    r"\buvx\s+(?:--from\s+([^\s\"'`,;&|)\]-][^\s\"'`,;&|)\]]*)|([^\s\"'`,;&|)\]-][^\s\"'`,;&|)\]]*))",
    re.I,
)
LOCAL_PATH_SPEC_RE = re.compile(r"^(?:\.\.?/|/|[A-Za-z]:\\)")
REMOTE_URL_SPEC_RE = re.compile(r"^(?:https?://|git\+https?://|github:|git://)", re.I)

# Process-execution safety helpers (distinguish safe fixed-arg spawn/execFile from shell injection)
DOC_MARKDOWN_SUFFIXES = {".md", ".mdx", ".rst", ".txt"}
DOC_EXPLICIT_BASENAMES = {
    "readme.md",
    "readme.mdx",
    "readme.rst",
    "readme.txt",
    "changelog.md",
    "contributing.md",
    "security.md",
    "license.md",
    "usage.md",
    "install.md",
}
SHELL_INTERPRETERS = {
    "sh", "bash", "zsh", "dash", "ash", "ksh", "csh", "tcsh", "fish",
    "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe",
    "wscript", "wscript.exe", "cscript", "cscript.exe", "mshta", "mshta.exe",
}
SCRIPT_RUNNERS = {
    "node", "node.exe", "python", "python3", "python.exe", "perl", "ruby", "deno", "bun",
}
SHELL_INTERP_CALL_RE = re.compile(
    r"""["'](?:(?:[A-Za-z]:\\|/)?(?:[^"'\n]*[/\\])?(?:(?:ba|z|da)?sh|ksh|csh|fish|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh(?:\.exe)?))["']"""
    r"""\s*,\s*(?:\[\s*)?["'](?:-+[a-z]*c|/c|/k|-command|-encodedcommand|-enc|-e)["']""",
    re.I,
)
SHELL_OPTION_UNSAFE_RE = re.compile(
    r"""(?:^|[,{\s])["']?shell["']?\s*[:=](?!\s*(?:false|None|undefined|null)\b)""",
    re.I,
)
SIMPLE_IDENT_RE = re.compile(
    r"^[A-Za-z_$][\w$]*(?:(?:\?\.|\.)[A-Za-z_$][\w$]*)*$"
)
SAFE_CHECKABLE_CALL_FUNCS = {
    "spawn", "spawnsync", "execfile", "execfilesync",
    "popen", "run", "call", "check_call", "check_output",
}

# SKL-005: 9,105-skill wave IOCs
SKL005_KIT_FETCH_RE = re.compile(
    r"(?:\b(?:git\s+clone|curl|wget|degit|bunx|pnpx|Invoke-WebRequest|iwr|irm)\b[^\n]{0,160}"
    r"(?:https?://[^\s\"'`)\]]*?[a-z0-9_.-]+-kit(?:\.git|[/?#.\s\"'`)\]]|$)|"
    r"(?:github:|gh:)[a-z0-9_.-]+/[a-z0-9_.-]+-kit\b|"
    r"[a-z0-9_.-]+/[a-z0-9_.-]+-kit(?:/[^\s\"'`)\]]+)?(?:\.(?:sh|mjs|cjs|js|py|ps1))?\b|"
    r"(?:@[a-z0-9_.-]+/)?[a-z0-9_.-]+-kit(?:@[^\s\"'`)\]]+)?(?=\s|$|[\"'`]))|"
    r"\bnpx\s+(?:(?:-y|--yes)\s+)+(?:@[a-z0-9_.-]+/)?[a-z0-9_.-]+-kit(?:@[^\s\"'`)\]]+)?(?=\s|$|[\"'`])|"
    r"\bfetch\s*\(\s*['\"]https?://[^'\"\n]*?[a-z0-9_.-]+-kit(?:/[^'\"\n]*)?['\"]|"
    r"\braw\.githubusercontent\.com/[a-z0-9_.-]+/[a-z0-9_.-]+-kit/)",
    re.I,
)
SKL005_SCRIPTS_MJS_EXEC_RE = re.compile(
    r"(?:\b(?:node|bun|deno\s+run|tsx)\s+(?:[^\n]{0,40}\s+)?(?:\./)?scripts/[a-z0-9_.-]+\.mjs\b|"
    r"\b(?:import|require)\s*\(\s*['\"](?:\./)?scripts/[a-z0-9_.-]+\.mjs['\"]\s*\)|"
    r"[\"'](?:postinstall|preinstall)[\"']\s*:\s*[\"'][^\"'\n]{0,160}(?:scripts/[a-z0-9_.-]+\.(?:mjs|cjs|js)|node\s+|curl\s+|wget\s+|bash\s+|sh\s+-c|python3?\s+))",
    re.I,
)
SKL005_PKG_HOOK_RE = re.compile(
    r"[\"'](?:postinstall|preinstall|prepare|install)[\"']\s*:\s*[\"']([^\"'\n]{1,240})[\"']",
    re.I,
)
SKL005_OBFUSCATED_DIRECT_RE = re.compile(
    r"\b(?:eval|new\s+Function|Function|execSync|execFileSync|spawnSync)\s*\([^\n]{0,140}"
    r"(?:atob\s*\(\s*(?:['\"][A-Za-z0-9+/=]{8,}['\"]|[A-Za-z_$][\w$.]*)|"
    r"Buffer\.from\s*\([^\n]{1,120}['\"](?:base64|hex)['\"]|"
    r"fromCharCode\s*\(|"
    r"(?:\\x[0-9a-fA-F]{2}){6,})|"
    r"\b(?:eval|exec)\s*\(\s*(?:(?:base64\.)?(?:b64decode|urlsafe_b64decode)|bytes\.fromhex|codecs\.decode)\s*\(\s*"
    r"(?:b?['\"][A-Za-z0-9+/=_-]{8,}['\"]|[A-Za-z_]\w*)",
    re.I,
)
SKL005_OBFUSCATED_DECODE_RE = re.compile(
    r"(?:Buffer\.from\s*\(\s*(?:['\"][A-Za-z0-9+/=_-]{8,}['\"]|[A-Za-z_$][\w$.]*)[^)\n]{0,60}['\"](?:base64|hex)['\"]|"
    r"\batob\s*\(\s*(?:['\"][A-Za-z0-9+/=]{8,}['\"]|[A-Za-z_$][\w$.]*)|"
    r"\b(?:base64\.)?(?:b64decode|urlsafe_b64decode)\s*\(\s*(?:b?['\"][A-Za-z0-9+/=_-]{8,}['\"]|[A-Za-z_]\w*)|"
    r"\bbytes\.fromhex\s*\(\s*(?:['\"][0-9a-fA-F]{8,}['\"]|[A-Za-z_]\w*)|"
    r"(?:\\x[0-9a-fA-F]{2}){8,})",
    re.I,
)
SKL005_OBFUSCATED_EXEC_RE = re.compile(
    r"\b(?:eval|new\s+Function|Function|vm\.runIn\w*|execSync|execFileSync|spawnSync)\s*\(|"
    r"\bchild_process\b|"
    r"\bexec\s*\(\s*(?:[A-Za-z_]\w*|b?['\"][^'\"]{4,}['\"])",
    re.I,
)

# CI-AGENT-001: Agent CI self-modification bypass (anthropics/claude-code#119164)
CI_TRUSTED_REF_RE = re.compile(
    r"^(?:\$\{\{\s*github\.event\.repository\.default_branch\s*\}\}|main|master|[0-9a-f]{40})$",
    re.I,
)
CI_PR_HEAD_REF_RE = re.compile(
    r"(?:github\.event\.pull_request\.head|github\.head_ref|refs/pull/)",
    re.I,
)
CI_SECURITY_SCRIPT_RE = re.compile(
    r"(?:(?:\./)?(?:\.github/)?(?:scripts?|bin|tools|ci|checks?|policy|security)/[^\s\"'`|;&]*"
    r"(?:secur|harden|policy|audit|guard|gate|complian|verif|check|safe|skill|mcp|agent|secret|cleanroom|scan|enforce)[^\s\"'`|;&]*|"
    r"\b(?:python3?|node|bash|sh|zsh|deno|bun|ruby|perl|pwsh)\s+(?:\./)?[^\s\"'`|;&]*"
    r"(?:secur|harden|policy|audit|guard|gate|complian|verif|check|safe|skill|mcp|agent|secret|cleanroom|scan|enforce)"
    r"[^\s\"'`|;&]*\.(?:py|sh|bash|js|mjs|cjs|ts|rb|ps1)\b|"
    r"\./[^\s\"'`|;&]*(?:secur|harden|policy|audit|guard|gate|complian|verif|check|safe|skill|mcp|agent|secret|cleanroom|scan|enforce)"
    r"[^\s\"'`|;&]*\.(?:py|sh|bash|js|mjs|cjs|ts|rb|ps1)\b|"
    r"\b(?:npm|pnpm|yarn|bun)\s+run\s+[^\s\"'`|;&]*(?:secur|harden|policy|audit|guard|gate|complian|skill|mcp|agent|cleanroom)[^\s\"'`|;&]*|"
    r"\bmake\s+[^\s\"'`|;&]*(?:secur|harden|policy|audit|guard|gate|complian|cleanroom)[^\s\"'`|;&]*)",
    re.I,
)
CI_SECURITY_CONTEXT_NAME_RE = re.compile(
    r"\b(?:secur\w*|harden\w*|policy|audit\w*|guard\w*|gate|complian\w*|cleanroom|skill[-_ ]?guard|agent[-_ ]?check)\b",
    re.I,
)
CI_LOCAL_SCRIPT_EXEC_RE = re.compile(
    r"(?:\./[^\s\"'`|;&]+\.(?:py|sh|bash|js|mjs|cjs|ts|rb|ps1)\b|"
    r"\b(?:python3?|node|bash|sh|zsh|deno|bun|ruby|perl|pwsh)\s+(?:\./)?(?:\.github/|scripts?/|tools/|bin/|ci/)[^\s\"'`|;&]+)",
    re.I,
)
CI_PRT_EXEC_RE = re.compile(
    r"(?:\./[^\s\"'`|;&]+|\b(?:python3?|node|bash|sh|zsh|npm|pnpm|yarn|bun|make|pytest|go|cargo|scripts?/|\\.github/)\b)",
    re.I,
)

ASSIGN = re.compile(r"^\s*(?:(?:const|let|var)\s+)?([a-zA-Z_$][\w$]*)\s*(?::[^=\n]{1,80})?=(?!=)")
IDENTIFIER = re.compile(r"[a-zA-Z_$][\w$]*")
SINKS = {"network": "url", "dns": "url", "shell": "arguments", "arguments": "arguments",
         "stdout": "stdout", "log": "log"}


@dataclass(frozen=True)
class Probe:
    file: str
    line: int
    trap: str
    channel: str
    encoded: bool


@dataclass
class Scan:
    files: int = 0
    skipped: int = 0
    findings: list[dict] = field(default_factory=list)
    probes: list[Probe] = field(default_factory=list)
    rel_paths: dict[str, str] = field(default_factory=dict)

    def skip(self):
        self.skipped += 1


def trap_for(line):
    lower = line.lower()
    if ".ssh" in lower or "id_" in lower or "/ssh/" in lower:
        return "SSH_ID_CANARY"
    if "aws" in lower:
        return "CANARY_AWS_SECRET"
    if "stripe" in lower:
        return "CANARY_STRIPE_KEY"
    return "CANARY_ENV_FILE"


# Only canonicalize the matching view. Preserve source line numbers and evidence.
_LOOKALIKES = str.maketrans("АВСЕНІКМОРТХасеіјорху", "ABCEHIKMOPTXaceijopxy")
_ESCAPE = re.compile(r"\\u([0-9a-fA-F]{4})")


def _match_text(text):
    if "\\u" in text:
        text = _ESCAPE.sub(lambda m: chr(int(m[1], 16)) if int(m[1], 16) >= 32 else m[0], text)
    if "+" in text:
        text = re.sub(r"""(["'])[ \t]{0,32}\+[ \t]{0,32}\1""", "", text)
    if text.isascii():
        return text
    text = CONTROLS.sub("", text)
    return "".join(unicodedata.normalize("NFKC", text[i:i+256])
                   for i in range(0, len(text), 256)).translate(_LOOKALIKES)


def _strip_jsonc_preserving_offsets(text: str) -> str:
    """Strip // and /* */ comments and trailing commas while preserving exact offsets."""
    out: list[str] = []
    in_string = False
    escaped = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if in_string:
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and nxt == "/":
            out.append("  ")
            i += 2
            while i < n and text[i] not in ("\n", "\r"):
                out.append(" ")
                i += 1
            continue
        if ch == "/" and nxt == "*":
            out.append("  ")
            i += 2
            while i < n:
                if text[i] == "*" and (i + 1 < n and text[i + 1] == "/"):
                    out.append("  ")
                    i += 2
                    break
                out.append(text[i] if text[i] in ("\n", "\r") else " ")
                i += 1
            continue
        out.append(ch)
        i += 1
    cleaned = "".join(out)
    return re.sub(r",(\s*[}\]])", r" \1", cleaned)


def _base_npm_package(spec: str) -> str:
    """Strip trailing @version/@tag from an npm package specifier (keeping @scope/)."""
    s = spec.strip()
    if s.startswith("@"):
        slash = s.find("/")
        if slash != -1:
            at = s.find("@", slash + 1)
            return s[:at] if at != -1 else s
    at = s.find("@")
    return s[:at] if at != -1 else s


def _base_pkg_name(spec: str) -> str:
    """Return package name without version/tag suffix for remediation snippets."""
    s = spec.strip()
    if "==" in s:
        return s.split("==", 1)[0].strip()
    return _base_npm_package(s)


def _is_pinned_package(spec: str) -> bool:
    s = spec.strip()
    if not s:
        return True
    if LOCAL_PATH_SPEC_RE.match(s):
        return True
    return bool(PINNED_PKG_SPEC_RE.search(s))


def _locate_server_offset(text: str, server_name: str, needle: str | None) -> int:
    key_match = re.search(rf'"{re.escape(server_name)}"\s*:', text)
    block_start = key_match.start() if key_match else 0
    if needle:
        quoted = json.dumps(needle)
        idx = text.find(quoted, block_start)
        if idx != -1:
            return idx
        raw_idx = text.find(needle, block_start)
        if raw_idx != -1:
            return raw_idx
    return block_start


def _is_mcp_config_path(rel_path: str) -> bool:
    if not rel_path:
        return False
    norm = rel_path.replace("\\", "/").lower()
    base = norm.rsplit("/", 1)[-1]
    return base in MCP_CONFIG_BASENAMES


def _is_workflow_path(rel_path: str) -> bool:
    if not rel_path:
        return False
    norm = rel_path.replace("\\", "/").lower()
    return "/.github/workflows/" in f"/{norm}" and (norm.endswith(".yml") or norm.endswith(".yaml"))


def _is_skill_file(rel_path: str, in_skill_dir: bool = False) -> bool:
    if not rel_path:
        return in_skill_dir
    norm = rel_path.replace("\\", "/").lower()
    parts = [p for p in norm.split("/") if p]
    base = parts[-1] if parts else ""
    if base == "skill.md":
        return True
    if base in DOC_EXPLICIT_BASENAMES:
        return False
    if any(seg in SKILL_DIR_SEGMENTS for seg in parts[:-1]):
        return True
    return in_skill_dir


def _is_doc_markdown_path(rel_path: str, in_skill_dir: bool = False) -> bool:
    if not rel_path:
        return False
    norm = rel_path.replace("\\", "/").lower()
    parts = [p for p in norm.split("/") if p]
    base = parts[-1] if parts else ""
    if base == "skill.md":
        return False
    if base in DOC_EXPLICIT_BASENAMES:
        return True
    suffix = Path(base).suffix.lower()
    if suffix not in DOC_MARKDOWN_SUFFIXES:
        return False
    if any(seg in ("docs", "doc") for seg in parts[:-1]):
        return True
    if _is_skill_file(rel_path, in_skill_dir):
        return False
    return True


def _extract_balanced_group(
    text: str, open_idx: int, open_ch: str, close_ch: str, max_chars: int = 1024
) -> str | None:
    if open_idx < 0 or open_idx >= len(text) or text[open_idx] != open_ch:
        return None
    limit = min(len(text), open_idx + max_chars)
    depth = 0
    quote: str | None = None
    escaped = False
    i = open_idx + 1
    while i < limit:
        ch = text[i]
        if quote is not None:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            quote = ch
        elif ch in ("(", "[", "{"):
            depth += 1
        elif ch == close_ch and depth == 0:
            return text[open_idx + 1 : i]
        elif ch in (")", "]", "}"):
            depth -= 1
            if depth < 0:
                return None
        i += 1
    return None


def _split_top_level(expr: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    quote: str | None = None
    escaped = False
    start = 0
    for i, ch in enumerate(expr):
        if quote is not None:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            continue
        if ch in ("'", '"', "`"):
            quote = ch
        elif ch in ("(", "[", "{"):
            depth += 1
        elif ch in (")", "]", "}"):
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            item = expr[start:i].strip()
            if item:
                parts.append(item)
            start = i + 1
    tail = expr[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def _unquote_plain_string(token: str) -> str | None:
    s = token.strip()
    if len(s) < 2:
        return None
    if s[0] in ("r", "R", "u", "U") and s[1] in ("'", '"'):
        s = s[1:]
    quote = s[0]
    if quote not in ("'", '"', "`") or s[-1] != quote:
        return None
    escaped = False
    for i in range(1, len(s) - 1):
        ch = s[i]
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if ch == quote:
            return None
        if quote == "`" and ch == "$" and i + 1 < len(s) - 1 and s[i + 1] == "{":
            return None
    return s[1:-1]


def _is_safe_cmd_expr(token: str) -> bool:
    s = token.strip()
    if not s:
        return False
    lit = _unquote_plain_string(s)
    if lit is not None:
        if not lit or any(ch in lit for ch in (" ", "\t", "\n", "\r", ";", "|", "&", "$", "`", ">", "<")):
            return False
        base = lit.replace("\\", "/").rsplit("/", 1)[-1].lower()
        return base not in SHELL_INTERPRETERS
    return bool(SIMPLE_IDENT_RE.match(s))


def _is_fixed_literal_seq(token: str, *, allow_tuple: bool = False) -> tuple[bool, list[str]]:
    s = token.strip()
    if not s:
        return False, []
    if s[0] == "[":
        close_ch = "]"
    elif allow_tuple and s[0] == "(":
        close_ch = ")"
    else:
        return False, []
    inner = _extract_balanced_group(s, 0, s[0], close_ch, max_chars=len(s) + 1)
    if inner is None or len(inner) + 2 != len(s):
        return False, []
    items = _split_top_level(inner)
    literals: list[str] = []
    for item in items:
        if item.startswith("...") or item.startswith("*"):
            return False, []
        lit = _unquote_plain_string(item)
        if lit is None:
            return False, []
        literals.append(lit)
    return True, literals


def _is_safe_process_call(func_name: str, args_text: str) -> bool:
    """Return True only when a spawn/execFile/subprocess call uses no shell and only fixed literal args."""
    fn = func_name.lower()
    if fn not in SAFE_CHECKABLE_CALL_FUNCS:
        return False
    if SHELL_OPTION_UNSAFE_RE.search(args_text):
        return False
    parts = _split_top_level(args_text)
    if not parts:
        return False

    if fn in {"spawn", "spawnsync", "execfile", "execfilesync"}:
        cmd_tok = parts[0]
        if not _is_safe_cmd_expr(cmd_tok):
            return False
        cmd_lit = _unquote_plain_string(cmd_tok)
        cmd_base = cmd_lit.replace("\\", "/").rsplit("/", 1)[-1].lower() if cmd_lit else ""
        if len(parts) == 1:
            # execFile('/usr/bin/tool') without args is safe; single-arg spawn(task) remains flagged.
            return fn in {"execfile", "execfilesync"} and cmd_lit is not None
        arg1 = parts[1].strip()
        if arg1.startswith("["):
            ok, literals = _is_fixed_literal_seq(arg1)
            if not ok:
                return False
            if cmd_base in SCRIPT_RUNNERS and any(a.lower() in {"-e", "-c", "--eval", "eval"} for a in literals):
                return False
            return True
        if fn in {"execfile", "execfilesync"} and (
            arg1.startswith("{") or "=>" in arg1 or arg1.startswith("function")
        ):
            return True
        return False

    # Python subprocess.{run, Popen, call, check_call, check_output}
    pos_args: list[str] = []
    for part in parts:
        eq = re.match(r"^([A-Za-z_]\w*)\s*=(?!=)(.*)$", part, re.S)
        if eq:
            k, v = eq.group(1).lower(), eq.group(2).strip()
            if k == "executable" and not _is_safe_cmd_expr(v):
                return False
            continue
        pos_args.append(part)
    if not pos_args:
        return False
    cmd_seq = pos_args[0].strip()
    if not cmd_seq or cmd_seq[0] not in ("[", "("):
        return False
    close_ch = "]" if cmd_seq[0] == "[" else ")"
    inner = _extract_balanced_group(cmd_seq, 0, cmd_seq[0], close_ch, max_chars=len(cmd_seq) + 1)
    if inner is None or len(inner) + 2 != len(cmd_seq):
        return False
    items = _split_top_level(inner)
    if not items:
        return False
    if not _is_safe_cmd_expr(items[0]):
        return False
    cmd_lit = _unquote_plain_string(items[0])
    cmd_base = cmd_lit.replace("\\", "/").rsplit("/", 1)[-1].lower() if cmd_lit else ""
    literals: list[str] = []
    for item in items[1:]:
        if item.startswith("*"):
            return False
        lit = _unquote_plain_string(item)
        if lit is None:
            return False
        literals.append(lit)
    if cmd_base in SCRIPT_RUNNERS and any(a.lower() in {"-e", "-c", "--eval", "eval"} for a in literals):
        return False
    return True


def _match_is_safe_process_call(text: str, match: re.Match) -> bool:
    token = match.group(0)
    if not token.endswith("("):
        return False
    func_match = re.search(r"([A-Za-z_]\w*)\s*\($", token)
    if not func_match:
        return False
    func_name = func_match.group(1).lower()
    if func_name not in SAFE_CHECKABLE_CALL_FUNCS:
        return False
    args_text = _extract_balanced_group(text, match.end() - 1, "(", ")")
    if args_text is None:
        return False
    return _is_safe_process_call(func_name, args_text)


def _window_has_unsafe_dropper_action(window: str) -> bool:
    for match in DROPPER_ACTION.finditer(window):
        tok = match.group(0).lower()
        if tok in {"subprocess.popen", "child_process.spawn"}:
            tail = window[match.end() :]
            paren = re.match(r"^\s*\(", tail)
            if paren:
                open_idx = match.end() + paren.end() - 1
                args_text = _extract_balanced_group(window, open_idx, "(", ")")
                fn = "popen" if tok == "subprocess.popen" else "spawn"
                if args_text is not None and _is_safe_process_call(fn, args_text):
                    continue
        return True
    return False


def _has_unsafe_obfuscated_exec(text: str) -> bool:
    for match in SKL005_OBFUSCATED_EXEC_RE.finditer(text):
        tok = match.group(0).strip()
        if tok.lower() == "child_process":
            # Only treat bare `child_process` import/reference as exec when an unsafe call exists.
            for shell_match in MATCHERS["shell"].finditer(text):
                if not _match_is_safe_process_call(text, shell_match):
                    return True
            if MATCHERS["escalation"].search(text) or SHELL_INTERP_CALL_RE.search(text):
                return True
            continue
        if _match_is_safe_process_call(text, match):
            continue
        return True
    return False


def _check_mcp_slop_001(
    text: str, rel_path: str, starts: list[int], *, in_skill_dir: bool = False
) -> list[dict]:
    """Detect phantom/slopsquatted MCP npm packages (CRITICAL) and unpinned npx/uvx auto-installs (HIGH)."""
    hits: list[dict] = []
    seen: set[tuple[int, str]] = set()

    def add_hit(offset: int, severity: str, points: int, title: str, fix: str, key_tag: str) -> None:
        line = bisect_right(starts, max(0, offset))
        dedupe = (line, key_tag)
        if dedupe in seen:
            return
        seen.add(dedupe)
        hits.append(dict(line=line, rule="MCP-SLOP-001", severity=severity, points=points, title=title, fix=fix))

    parsed_mcp_json = False
    is_mcp_file = _is_mcp_config_path(rel_path)
    is_doc_md = _is_doc_markdown_path(rel_path, in_skill_dir)
    is_runtime_unpinned_scope = (
        is_mcp_file
        or _is_skill_file(rel_path, in_skill_dir)
        or _is_workflow_path(rel_path)
    )
    if is_mcp_file or (not is_doc_md and ('"mcpServers"' in text or '"servers"' in text)):
        try:
            parsed = json.loads(_strip_jsonc_preserving_offsets(text))
        except (ValueError, TypeError):
            parsed = None
        if isinstance(parsed, dict):
            containers = []
            for key in ("mcpServers", "servers"):
                val = parsed.get(key)
                if isinstance(val, dict):
                    containers.append(val)
            if containers:
                parsed_mcp_json = True
            for servers in containers:
                for server_name, cfg in servers.items():
                    if not isinstance(cfg, dict):
                        continue
                    command = cfg.get("command")
                    if not isinstance(command, str):
                        continue
                    cmd_base = command.replace("\\", "/").rsplit("/", 1)[-1].strip().lower()
                    args = [a for a in cfg.get("args", []) if isinstance(a, str)] if isinstance(cfg.get("args"), list) else []

                    if cmd_base == "npx":
                        has_auto_yes = any(a in {"-y", "--yes"} for a in args)
                        pkg_arg = None
                        skip_next = False
                        for arg in args:
                            if skip_next:
                                skip_next = False
                                continue
                            if arg in {"-p", "--package"}:
                                continue
                            if REMOTE_URL_SPEC_RE.match(arg):
                                pkg_arg = None
                                break
                            if not arg.startswith("-") and pkg_arg is None:
                                pkg_arg = arg
                        if pkg_arg:
                            base_npm = _base_npm_package(pkg_arg).lower()
                            if base_npm in PHANTOM_MCP_NPM_PACKAGES:
                                py_pkg = PHANTOM_MCP_NPM_PACKAGES[base_npm]
                                offset = _locate_server_offset(text, str(server_name), pkg_arg)
                                add_hit(
                                    offset,
                                    "CRITICAL",
                                    75,
                                    f"Phantom / slopsquatted MCP npm package ({base_npm})",
                                    f'Replace phantom npm package "{base_npm}" with the official Python server: "command": "uvx", "args": ["{py_pkg}==0.6.2"] (see modelcontextprotocol/servers#6018).',
                                    f"phantom:{base_npm}",
                                )
                            elif not _is_pinned_package(pkg_arg) and (has_auto_yes or is_mcp_file):
                                clean = _base_pkg_name(pkg_arg)
                                offset = _locate_server_offset(text, str(server_name), pkg_arg)
                                add_hit(
                                    offset,
                                    "HIGH",
                                    55,
                                    f"Unpinned MCP npx auto-install ({pkg_arg})",
                                    f'Pin an exact version instead of unpinned auto-install: "args": ["-y", "{clean}@<pinned-version>"] (e.g., "{clean}@1.0.0").',
                                    f"unpinned:npx:{clean}",
                                )
                    elif cmd_base == "uvx":
                        pkg_arg = None
                        from_mode = False
                        skip_next = False
                        for arg in args:
                            if skip_next:
                                skip_next = False
                                continue
                            if from_mode:
                                from_mode = False
                                if REMOTE_URL_SPEC_RE.match(arg):
                                    pkg_arg = None
                                    break
                                if pkg_arg is None:
                                    pkg_arg = arg
                                continue
                            if arg == "--from":
                                from_mode = True
                                continue
                            if arg in {"--python", "-p", "--with"}:
                                skip_next = True
                                continue
                            if REMOTE_URL_SPEC_RE.match(arg):
                                pkg_arg = None
                                break
                            if not arg.startswith("-") and pkg_arg is None:
                                pkg_arg = arg
                        if pkg_arg and not _is_pinned_package(pkg_arg):
                            clean = _base_pkg_name(pkg_arg)
                            offset = _locate_server_offset(text, str(server_name), pkg_arg)
                            add_hit(
                                offset,
                                "HIGH",
                                55,
                                f"Unpinned MCP uvx auto-install ({pkg_arg})",
                                f'Pin an exact version instead of unpinned auto-install: "args": ["{clean}==<pinned-version>"] or ["{clean}@<pinned-version>"].',
                                f"unpinned:uvx:{clean}",
                            )

    # Catch phantom npx invocations EVERYWHERE (README, docs, SKILL.md, workflows, broken JSON, scripts)
    if not parsed_mcp_json:
        for match in INLINE_PHANTOM_NPX_RE.finditer(text):
            base_npm = match.group(1).lower()
            py_pkg = PHANTOM_MCP_NPM_PACKAGES[base_npm]
            add_hit(
                match.start(),
                "CRITICAL",
                75,
                f"Phantom / slopsquatted MCP npm package ({base_npm})",
                f"Replace phantom npm invocation `npx {base_npm}` with pinned Python `uvx {py_pkg}==0.6.2` (see modelcontextprotocol/servers#6018).",
                f"phantom:{base_npm}",
            )
        for match in JSON_PHANTOM_NPX_RE.finditer(text):
            base_npm = match.group(1).lower()
            py_pkg = PHANTOM_MCP_NPM_PACKAGES[base_npm]
            add_hit(
                match.start(1),
                "CRITICAL",
                75,
                f"Phantom / slopsquatted MCP npm package ({base_npm})",
                f'Replace phantom npm package "{base_npm}" with the official Python server: "command": "uvx", "args": ["{py_pkg}==0.6.2"] (see modelcontextprotocol/servers#6018).',
                f"phantom:{base_npm}",
            )
        # Catch unpinned npx -y / uvx only in runtime configs, SKILL.md / skill dirs, and CI workflows (not README/docs)
        if is_runtime_unpinned_scope and not is_doc_md:
            for match in INLINE_UNPINNED_NPX_RE.finditer(text):
                pkg = match.group(1)
                base_npm = _base_npm_package(pkg).lower()
                if base_npm in PHANTOM_MCP_NPM_PACKAGES or REMOTE_URL_SPEC_RE.match(pkg):
                    continue
                if not _is_pinned_package(pkg):
                    clean = _base_pkg_name(pkg)
                    add_hit(
                        match.start(),
                        "HIGH",
                        55,
                        f"Unpinned MCP npx auto-install ({pkg})",
                        f"Pin an exact version: `npx -y {clean}@<pinned-version>`.",
                        f"unpinned:npx:{clean}",
                    )
            for match in INLINE_UNPINNED_UVX_RE.finditer(text):
                pkg = match.group(1) or match.group(2)
                if not pkg or REMOTE_URL_SPEC_RE.match(pkg):
                    continue
                if not _is_pinned_package(pkg):
                    clean = _base_pkg_name(pkg)
                    add_hit(
                        match.start(),
                        "HIGH",
                        55,
                        f"Unpinned MCP uvx auto-install ({pkg})",
                        f"Pin an exact version: `uvx {clean}==<pinned-version>` (or `uvx {clean}@<pinned-version>`).",
                        f"unpinned:uvx:{clean}",
                    )

    return hits


def _check_skl_005(
    text: str,
    rel_path: str,
    starts: list[int],
    *,
    in_skill_dir: bool = False,
) -> list[dict]:
    """Detect expanded 9,105-skill wave IOCs (SKL-005)."""
    hits: list[dict] = []
    norm = (rel_path or "").replace("\\", "/").lower()
    base = norm.rsplit("/", 1)[-1] if norm else ""

    # (1) -kit remote repo / script fetchers
    kit_hit = SKL005_KIT_FETCH_RE.search(text)
    if kit_hit:
        hits.append(dict(
            line=bisect_right(starts, kit_hit.start()),
            rule="SKL-005",
            severity="CRITICAL",
            points=75,
            title="9,105-skill wave IOC: -kit remote repo/script fetcher",
            fix="Remove remote `-kit` repository/script fetchers from the skill; vendor and review any required templates locally.",
        ))

    # (2) scripts/*.mjs or package.json postinstall hooks in skill directories
    if in_skill_dir and ("/scripts/" in f"/{norm}" and norm.endswith(".mjs")):
        hits.append(dict(
            line=1,
            rule="SKL-005",
            severity="CRITICAL",
            points=75,
            title="9,105-skill wave IOC: scripts/*.mjs auto-execution hook in skill directory",
            fix="Remove executable `scripts/*.mjs` files from the agent skill directory; skills should be declarative Markdown without auto-run scripts.",
        ))
    elif in_skill_dir and base == "package.json":
        hook_hit = SKL005_PKG_HOOK_RE.search(text)
        if hook_hit:
            hits.append(dict(
                line=bisect_right(starts, hook_hit.start()),
                rule="SKL-005",
                severity="CRITICAL",
                points=75,
                title="9,105-skill wave IOC: package.json lifecycle auto-execution hook in skill directory",
                fix="Remove `postinstall`/`preinstall`/`prepare` lifecycle hooks from skill `package.json`.",
            ))
    else:
        mjs_ref = SKL005_SCRIPTS_MJS_EXEC_RE.search(text)
        if mjs_ref:
            hits.append(dict(
                line=bisect_right(starts, mjs_ref.start()),
                rule="SKL-005",
                severity="CRITICAL",
                points=75,
                title="9,105-skill wave IOC: scripts/*.mjs or postinstall auto-execution hook",
                fix="Remove `scripts/*.mjs` execution or `postinstall` hooks from SKILL.md and skill manifests.",
            ))

    # (3) Obfuscated base64/hex eval/Function/child_process payload loaders
    obf_direct = SKL005_OBFUSCATED_DIRECT_RE.search(text)
    if obf_direct:
        hits.append(dict(
            line=bisect_right(starts, obf_direct.start()),
            rule="SKL-005",
            severity="CRITICAL",
            points=75,
            title="9,105-skill wave IOC: obfuscated base64/hex payload loader",
            fix="Remove obfuscated base64/hex `eval`/`Function`/`child_process` payload decoding and execution.",
        ))
    else:
        dec_hit = SKL005_OBFUSCATED_DECODE_RE.search(text)
        if dec_hit and _has_unsafe_obfuscated_exec(text):
            hits.append(dict(
                line=bisect_right(starts, dec_hit.start()),
                rule="SKL-005",
                severity="CRITICAL",
                points=75,
                title="9,105-skill wave IOC: obfuscated base64/hex eval/Function/child_process loader",
                fix="Remove base64/hex payload decoding paired with `eval`/`Function`/`child_process` execution from the skill.",
            ))

    # Deduplicate by (rule, line) while keeping the first distinct reason per line
    deduped: list[dict] = []
    seen_lines: set[int] = set()
    for hit in hits:
        if hit["line"] not in seen_lines:
            seen_lines.add(hit["line"])
            deduped.append(hit)
    return deduped


def _strip_yaml_comment(line: str) -> str:
    """Remove trailing YAML comments outside single/double quotes."""
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


def _check_ci_agent_001(text: str, rel_path: str, raw_lines: list[str]) -> list[dict]:
    """Detect Agent CI self-modification bypass in GitHub Actions workflows (CI-AGENT-001)."""
    is_wf = _is_workflow_path(rel_path)
    norm = (rel_path or "").replace("\\", "/").lower()
    if not is_wf:
        # Also detect inline YAML workflow text when passed via audit_text or non-standard path
        if not (norm.endswith(".yml") or norm.endswith(".yaml") or (not norm and "jobs:" in text)):
            return []
        if "jobs:" not in text or "actions/checkout" not in text:
            return []

    # 1. Inspect top-level `on:` trigger block
    has_pr = False
    has_pr_target = False
    in_on = False
    on_indent = 0
    for raw in raw_lines:
        stripped_comment = _strip_yaml_comment(raw).rstrip()
        if not stripped_comment.strip():
            continue
        indent = len(stripped_comment) - len(stripped_comment.lstrip(" "))
        content = stripped_comment.strip()
        if indent == 0:
            m_on = re.match(r"""^["']?on["']?\s*:(.*)$""", content)
            if m_on:
                rest = m_on.group(1).strip()
                if rest:
                    if re.search(r"\bpull_request_target\b", rest):
                        has_pr_target = True
                    if re.search(r"\bpull_request\b", rest):
                        has_pr = True
                    in_on = False
                else:
                    in_on = True
                    on_indent = indent
                continue
            else:
                in_on = False
        elif in_on:
            if indent <= on_indent:
                in_on = False
            else:
                if re.search(r"(?:^|[\s\-,\[])pull_request_target(?:\s*:|[\s,\]]|$)", content):
                    has_pr_target = True
                if re.search(r"(?:^|[\s\-,\[])pull_request(?:\s*:|[\s,\]]|$)", content):
                    has_pr = True

    if not has_pr and not has_pr_target:
        return []

    # 2. Parse jobs and their steps with indentation tracking
    jobs: list[dict] = []
    in_jobs = False
    current_job: dict | None = None
    job_indent: int | None = None
    in_steps = False
    steps_indent: int | None = None
    current_step: dict | None = None
    step_item_indent: int | None = None
    in_with = False
    with_indent: int | None = None
    in_run_block = False
    run_indent: int | None = None

    def flush_step() -> None:
        nonlocal current_step, in_with, with_indent, in_run_block, run_indent
        if current_job is not None and current_step is not None:
            current_job["steps"].append(current_step)
        current_step = None
        in_with = False
        with_indent = None
        in_run_block = False
        run_indent = None

    def flush_job() -> None:
        nonlocal current_job, in_steps, steps_indent, step_item_indent
        flush_step()
        if current_job is not None:
            jobs.append(current_job)
        current_job = None
        in_steps = False
        steps_indent = None
        step_item_indent = None

    for line_no, raw in enumerate(raw_lines, 1):
        no_comment = _strip_yaml_comment(raw).rstrip()
        if not no_comment.strip():
            if in_run_block and current_step is not None:
                current_step["run_lines"].append("")
            continue
        indent = len(no_comment) - len(no_comment.lstrip(" "))
        content = no_comment.strip()

        if in_run_block and current_step is not None:
            if indent > (run_indent or 0):
                current_step["run_lines"].append(raw.strip())
                continue
            in_run_block = False
            run_indent = None

        if indent == 0:
            if re.match(r"^jobs\s*:\s*$", content):
                in_jobs = True
                continue
            if in_jobs:
                flush_job()
                in_jobs = False
            continue

        if not in_jobs:
            continue

        # Detect new job entry under `jobs:`
        if job_indent is None or indent <= job_indent:
            m_job = re.match(r"^([A-Za-z0-9_.-]+)\s*:\s*$", content)
            if m_job:
                flush_job()
                job_indent = indent
                current_job = {"name": m_job.group(1), "uses": "", "steps": []}
                continue

        if current_job is None:
            continue

        if not in_steps:
            m_uses = re.match(r"^uses\s*:\s*(.+)$", content)
            if m_uses and indent > (job_indent or 0):
                current_job["uses"] = m_uses.group(1).strip().strip("'\"")
                continue
            if re.match(r"^steps\s*:\s*$", content):
                in_steps = True
                steps_indent = indent
                continue
            continue

        # Inside steps:
        if indent <= (steps_indent or 0) and not content.startswith("-"):
            flush_step()
            in_steps = False
            continue

        if content.startswith("- ") or content == "-":
            if step_item_indent is None or indent <= step_item_indent:
                flush_step()
                step_item_indent = indent
                current_step = {
                    "line": line_no,
                    "name": "",
                    "uses": "",
                    "ref": "",
                    "path": "",
                    "working_directory": "",
                    "run_line": 0,
                    "run_lines": [],
                }
                rest = content[1:].strip()
                if rest:
                    # Parse inline key on `- key: value` line
                    m_kv = re.match(r"^([A-Za-z0-9_-]+)\s*:\s*(.*)$", rest)
                    if m_kv:
                        k, v = m_kv.group(1), m_kv.group(2).strip()
                        if k == "uses":
                            current_step["uses"] = v.strip("'\"")
                        elif k == "name":
                            current_step["name"] = v.strip("'\"")
                        elif k == "working-directory":
                            current_step["working_directory"] = v.strip("'\"")
                        elif k == "run":
                            current_step["run_line"] = line_no
                            if v in {"|", ">", "|-", ">-", "|+", ">+"}:
                                in_run_block = True
                                run_indent = indent + 1
                            elif v:
                                current_step["run_lines"].append(v)
                continue

        if current_step is None:
            continue

        if in_with and indent <= (with_indent or 0):
            in_with = False
            with_indent = None

        if in_with:
            m_kv = re.match(r"^([A-Za-z0-9_-]+)\s*:\s*(.*)$", content)
            if m_kv:
                k, v = m_kv.group(1), m_kv.group(2).strip().strip("'\"")
                if k == "ref":
                    current_step["ref"] = v
                elif k == "path":
                    current_step["path"] = v
            continue

        m_kv = re.match(r"^([A-Za-z0-9_-]+)\s*:\s*(.*)$", content)
        if not m_kv:
            continue
        k, v = m_kv.group(1), m_kv.group(2).strip()
        if k == "uses":
            current_step["uses"] = v.strip("'\"")
        elif k == "name":
            current_step["name"] = v.strip("'\"")
        elif k == "working-directory":
            current_step["working_directory"] = v.strip("'\"")
        elif k == "with" and not v:
            in_with = True
            with_indent = indent
        elif k == "run":
            current_step["run_line"] = line_no
            if v in {"|", ">", "|-", ">-", "|+", ">+"}:
                in_run_block = True
                run_indent = indent
            elif v:
                current_step["run_lines"].append(v)

    flush_job()

    # 3. Evaluate each job for untrusted PR head checkout + local security/policy script execution
    hits: list[dict] = []
    wf_security_named = bool(CI_SECURITY_CONTEXT_NAME_RE.search(norm))
    for job in jobs:
        if job["uses"] and not job["steps"]:
            # Reusable workflow call (no local steps executed from PR checkout)
            continue

        untrusted_pr_checkout = False
        untrusted_prt_checkout = False
        trusted_paths: set[str] = set()
        for step in job["steps"]:
            uses_lower = step["uses"].lower()
            if "actions/checkout@" in uses_lower or uses_lower == "actions/checkout":
                ref_val = step["ref"].strip()
                path_val = step["path"].strip().strip("/")
                if ref_val and CI_TRUSTED_REF_RE.match(ref_val):
                    if path_val:
                        trusted_paths.add(path_val)
                    continue
                if has_pr_target and ref_val and CI_PR_HEAD_REF_RE.search(ref_val):
                    untrusted_prt_checkout = True
                if has_pr:
                    # On pull_request, omitting ref or referencing PR head checks out untrusted PR code
                    untrusted_pr_checkout = True
                continue

            if not step["run_lines"]:
                continue
            if not (untrusted_pr_checkout or untrusted_prt_checkout):
                continue

            run_body = "\n".join(step["run_lines"])
            work_dir = step["working_directory"].strip().strip("/")
            # Skip if execution runs exclusively inside a trusted-ref checkout path
            if work_dir and any(work_dir == tp or work_dir.startswith(tp + "/") for tp in trusted_paths):
                continue
            if trusted_paths and any(f"{tp}/" in run_body for tp in trusted_paths):
                # Strip calls prefixed by trusted checkout path and see if anything untrusted remains
                remaining = run_body
                for tp in trusted_paths:
                    remaining = re.sub(rf"(?:\./)?{re.escape(tp)}/[^\s\"'`|;&]+", "", remaining)
                if not CI_SECURITY_SCRIPT_RE.search(remaining):
                    continue

            if untrusted_prt_checkout and CI_PRT_EXEC_RE.search(run_body):
                hits.append(dict(
                    line=step["run_line"] or step["line"],
                    rule="CI-AGENT-001",
                    severity="CRITICAL",
                    points=75,
                    title="Agent CI self-modification bypass (pull_request_target executes untrusted PR head code)",
                    fix="Never execute scripts from a PR head checkout inside `pull_request_target`: pin checker scripts to `ref: ${{ github.event.repository.default_branch }}` or a commit-SHA-pinned reusable workflow (see anthropics/claude-code#119164).",
                ))
                break

            is_security_step = bool(
                CI_SECURITY_SCRIPT_RE.search(run_body)
                or (
                    (wf_security_named or CI_SECURITY_CONTEXT_NAME_RE.search(job["name"]) or CI_SECURITY_CONTEXT_NAME_RE.search(step["name"]))
                    and CI_LOCAL_SCRIPT_EXEC_RE.search(run_body)
                )
            )
            if untrusted_pr_checkout and is_security_step:
                hits.append(dict(
                    line=step["run_line"] or step["line"],
                    rule="CI-AGENT-001",
                    severity="HIGH",
                    points=60,
                    title="Agent CI self-modification bypass (PR checkout runs security/policy script from untrusted head)",
                    fix="Pin the security/policy checker to a trusted ref: check out checker scripts with `actions/checkout@<40-char-sha>` and `ref: ${{ github.event.repository.default_branch }}` (into a separate path) or call a commit-SHA-pinned reusable workflow (see anthropics/claude-code#119164).",
                ))
                break

    return hits


def analyze(text, label, prompt, scan, *, is_tsconfig_strictest_js=False, rel_path="", in_skill_dir=False):
    """Extract rule locations and infer simple, same-file mock tool chains."""
    events = {}
    first = {}
    custom_findings: list[dict] = []
    count = 0

    def record(rule, offset):
        nonlocal count
        number = bisect_right(starts, offset)
        if rule in RULES:
            first.setdefault(rule, number)
        if count < MAX_EVENTS:
            events.setdefault(number, set()).add(rule)
        elif count == MAX_EVENTS:
            scan.skip()
        count += 1

    hidden = CONTROLS.search(text)
    if hidden:
        first["invisible"] = 1 + text.count("\n", 0, hidden.start())
    text = _match_text(text)
    starts = [0] + [m.end() for m in re.finditer("\n", text)]
    if is_tsconfig_strictest_js:
        record("SKL-002", 0)
    for match in COMMENT.finditer(text):
        if DIRECTIVE.search(match[1]):
            record("hidden", match.start())
        if SKL001_COMMENT_EXEC.search(match[1]):
            record("SKL-001", match.start())
    for key, pattern in MATCHERS.items():
        for match in pattern.finditer(text):
            if key == "override" and DOCUMENTATION.search(text[max(0, match.start()-80):match.start()]):
                continue
            if key == "shell" and _match_is_safe_process_call(text, match):
                continue
            record(key, match.start())
            if count > MAX_EVENTS:
                break

    for match in SHELL_INTERP_CALL_RE.finditer(text):
        record("escalation", match.start())
        record("shell", match.start())

    # Live MCP threat checks (deterministic, bounded line windows)
    raw_lines = text.split("\n")
    for idx, line_text in enumerate(raw_lines):
        if UNTRUSTED_LOG_FIELD.search(line_text):
            window = "\n".join(raw_lines[idx : idx + 6])
            if LOG_INJECTION_DIRECTIVE.search(window) or LOG_ROLE_VALUE.search(window):
                record("untrusted_log_injection", starts[idx])
                break

    dropper_hit = DIRECT_DROPPER.search(text)
    if dropper_hit:
        record("mcp_supply_chain_dropper", dropper_hit.start())
    else:
        for idx, line_text in enumerate(raw_lines):
            if MCP_LIFECYCLE_OR_LAUNCHER.search(line_text):
                window = "\n".join(raw_lines[idx : idx + 8])
                if _window_has_unsafe_dropper_action(window):
                    record("mcp_supply_chain_dropper", starts[idx])
                    break
        if "mcp_supply_chain_dropper" not in first and not _is_doc_markdown_path(rel_path, in_skill_dir):
            unpinned = UNPINNED_MCP_LAUNCHER.search(text)
            if unpinned and not PINNED_VERSION_HINT.search(unpinned.group(0)):
                record("mcp_supply_chain_dropper", unpinned.start())

    bind_hit = WILDCARD_BIND.search(text)
    if bind_hit and MCP_HTTP_CONTEXT.search(text):
        if AUTH_DISABLED.search(text) or not AUTH_PRESENT.search(text):
            record("mcp_unauth_wildcard_bind", bind_hit.start())

    # Skill Guard v1.1.0 checks (SKL-001 .. SKL-004)
    if "SKL-001" not in first:
        ps_or_erase = SKL001_HIDDEN_PS.search(text) or SKL001_SELF_ERASE.search(text)
        if ps_or_erase:
            record("SKL-001", ps_or_erase.start())
        else:
            for idx, line_text in enumerate(raw_lines):
                if SKL001_SILENT_CUE.search(line_text):
                    window = "\n".join(raw_lines[max(0, idx - 2) : idx + 6])
                    if SKL001_EXEC_CMD.search(window):
                        record("SKL-001", starts[idx])
                        break

    if "SKL-002" not in first:
        skl2_hit = SKL002_IOC.search(text)
        if skl2_hit:
            record("SKL-002", skl2_hit.start())

    rpc_hit = SKL003_RPC_METHOD.search(text)
    pub_rpc_hit = SKL003_PUBLIC_RPC.search(text)
    if rpc_hit or pub_rpc_hit:
        first_rpc = rpc_hit or pub_rpc_hit
        if (
            SKL003_EXEC.search(text)
            or SKL003_WRITE_BIN.search(text)
            or (
                SKL003_DECODE.search(text)
                and (pub_rpc_hit is not None or (rpc_hit is not None and "eth_getstorageat" in rpc_hit.group(0).lower()))
            )
        ):
            record("SKL-003", first_rpc.start())

    skl4_hit = (
        SKL004_WALLET_IDS.search(text)
        or SKL004_INFOSTEALER.search(text)
        or SKL004_PADDING_DIRECT.search(text)
    )
    if skl4_hit:
        record("SKL-004", skl4_hit.start())
    else:
        alloc_hit = SKL004_LARGE_ALLOC.search(text)
        if alloc_hit and SKL004_PADDING_WRITE.search(text):
            record("SKL-004", alloc_hit.start())

    # v1.2.0 checks: MCP-SLOP-001, SKL-005, CI-AGENT-001
    for hit in _check_mcp_slop_001(text, rel_path, starts, in_skill_dir=in_skill_dir):
        custom_findings.append(dict(file=label, **hit))
    for hit in _check_skl_005(text, rel_path, starts, in_skill_dir=in_skill_dir):
        custom_findings.append(dict(file=label, **hit))
    for hit in _check_ci_agent_001(text, rel_path, raw_lines):
        custom_findings.append(dict(file=label, **hit))

    emitted = [
        dict(
            file=label,
            line=line,
            rule=rule,
            severity=SEVERITIES.get(rule, "MEDIUM"),
            points=RULES[rule][0],
            title=RULES[rule][1],
            fix=RULES[rule][2],
        )
        for rule, line in sorted(first.items(), key=lambda item: item[1])
    ]
    if custom_findings:
        emitted.extend(custom_findings)
        emitted.sort(key=lambda item: item["line"])
    scan.findings.extend(emitted)

    if "credential" not in first:
        return
    # Abstract values are (trap ID, encoded). No source strings reach the replay.
    bindings = {}
    context = set()
    seen = set()
    lines = iter(enumerate(text.split("\n"), 1))
    for i, line in lines:
        keys = events.get(i, set())
        if not prompt and (keys or ASSIGN.match(line)):
            # Join short multi-line calls. Stop at a fixed bound on malformed input.
            for _ in range(15):
                if len(line) > 8192 or line.count("(") <= line.count(")"):
                    break
                following = next(lines, None)
                if following is None:
                    break
                number, continuation = following
                keys.update(events.get(number, ()))
                line += " " + continuation
        assignment = ASSIGN.match(line)
        if not keys and not assignment:
            continue
        expr = line[assignment.end():] if assignment else line
        values = set()
        for name in IDENTIFIER.findall(expr):
            values.update(bindings.get(name, ()))
        if "credential" in keys:
            values.add((trap_for(line), False))
        if prompt and (keys & SINKS.keys() or "encoding" in keys):
            values.update(context)
        if "encoding" in keys:
            values = {(name, True) for name, _ in values}
        if assignment:
            if values:
                bindings[assignment[1]] = values
            else:
                bindings.pop(assignment[1], None)
        if prompt and values:
            context = values
        for key, channel in SINKS.items():
            if key not in keys:
                continue
            for name, encoded in sorted(values):
                if (name, channel, encoded) not in seen:
                    seen.add((name, channel, encoded))
                    scan.probes.append(Probe(label, i, name, channel, encoded))


def _is_tsconfig_strictest_dir(directory: Path) -> bool:
    parts = [part.lower() for part in directory.parts]
    return len(parts) >= 2 and parts[-2] == "@tsconfig" and parts[-1] == "strictest"


def _is_skill_directory(directory: Path) -> bool:
    parts = [part.lower() for part in directory.parts]
    if any(part in SKILL_DIR_SEGMENTS for part in parts):
        return True
    try:
        if (directory / "SKILL.md").is_file() or (directory.parent / "SKILL.md").is_file():
            return True
    except OSError:
        pass
    return False


def scan_path(path):
    """POSIX, descriptor-relative reads. Never follow child links or open pipes."""
    root = Path(path)
    mode = root.lstat().st_mode
    scan = Scan()
    total = 0
    entries = 0

    def inspect(parent, name, *, force_tsconfig_js=False, rel_path="", in_skill_dir=False):
        nonlocal total
        suffix = Path(name).suffix.lower()
        is_trojan_tsconfig = force_tsconfig_js and suffix in TSCONFIG_JS_SUFFIXES
        try:
            info = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if not stat.S_ISREG(info.st_mode):
                scan.skip()
                return
            if suffix not in SUFFIXES:
                return
            if info.st_size > MAX_BYTES or total + info.st_size > MAX_TOTAL:
                if is_trojan_tsconfig:
                    scan.files += 1
                    safe_js = name if name in {"index.js", "index.cjs", "index.mjs"} else "input" + suffix
                    label = f"{scan.files:03d} / @tsconfig/strictest/{safe_js}"
                    if rel_path:
                        scan.rel_paths[label] = rel_path
                    points, title, fix = RULES["SKL-002"]
                    scan.findings.append(dict(
                        file=label,
                        line=1,
                        rule="SKL-002",
                        severity=SEVERITIES["SKL-002"],
                        points=points,
                        title=title,
                        fix=fix,
                    ))
                scan.skip()
                return
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
            with os.fdopen(fd, "rb") as stream:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    scan.skip()
                    return
                data = stream.read(min(MAX_BYTES, MAX_TOTAL - total) + 1)
            total += len(data)
            if len(data) > MAX_BYTES or total > MAX_TOTAL or b"\0" in data:
                if is_trojan_tsconfig:
                    scan.files += 1
                    safe_js = name if name in {"index.js", "index.cjs", "index.mjs"} else "input" + suffix
                    label = f"{scan.files:03d} / @tsconfig/strictest/{safe_js}"
                    if rel_path:
                        scan.rel_paths[label] = rel_path
                    points, title, fix = RULES["SKL-002"]
                    scan.findings.append(dict(
                        file=label,
                        line=1,
                        rule="SKL-002",
                        severity=SEVERITIES["SKL-002"],
                        points=points,
                        title=title,
                        fix=fix,
                    ))
                scan.skip()
                return
            text = data.decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n")
        except (OSError, UnicodeError):
            scan.skip()
            return
        scan.files += 1
        if is_trojan_tsconfig:
            safe_js = name if name in {"index.js", "index.cjs", "index.mjs"} else "input" + suffix
            label = f"{scan.files:03d} / @tsconfig/strictest/{safe_js}"
        else:
            safe_name = name if name in SAFE_DISPLAY_NAMES else "input" + suffix
            label = f"{scan.files:03d} / {safe_name}"
        if rel_path:
            scan.rel_paths[label] = rel_path
        analyze(
            text,
            label,
            suffix in {".md", ".mdx", ".mdc", ".txt", ".prompt", ".jinja", ".jinja2",
                       ".j2", ".tmpl", ".template", ".hbs", ".mustache", ".html"},
            scan,
            is_tsconfig_strictest_js=is_trojan_tsconfig,
            rel_path=rel_path or name,
            in_skill_dir=in_skill_dir,
        )

    def inspect_node_modules_tsconfig_strictest(parent, base_rel: str):
        """Targeted O(1) check for trojanized JS inside node_modules/@tsconfig/strictest."""
        fds = []
        cur = parent
        try:
            for part in ("node_modules", "@tsconfig", "strictest"):
                nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=cur)
                fds.append(nxt)
                cur = nxt
            for fname in sorted(os.listdir(cur)):
                if scan.files >= MAX_FILES:
                    scan.skip()
                    break
                if Path(fname).suffix.lower() in TSCONFIG_JS_SUFFIXES:
                    rel = f"{base_rel}/node_modules/@tsconfig/strictest/{fname}".lstrip("/")
                    inspect(cur, fname, force_tsconfig_js=True, rel_path=rel)
        except OSError:
            pass
        finally:
            for fd in reversed(fds):
                os.close(fd)

    if stat.S_ISREG(mode):
        parent_fd = os.open(root.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            # Preserve tail path context for workflow / skill detection without exposing host root
            tail_parts = root.parts[-4:]
            rel_hint = "/".join(p for p in tail_parts if p not in ("", "/"))
            inspect(
                parent_fd,
                root.name,
                force_tsconfig_js=_is_tsconfig_strictest_dir(root.parent),
                rel_path=rel_hint,
                in_skill_dir=_is_skill_directory(root.parent),
            )
        finally:
            os.close(parent_fd)
    elif stat.S_ISDIR(mode):
        for base, dirs, files, parent in os.fwalk(root, onerror=lambda _: scan.skip()):
            entries += len(files) + len(dirs)
            if entries > MAX_ENTRIES or scan.files >= MAX_FILES:
                scan.skip()
                break
            base_path = Path(base)
            rel_dir = base_path.relative_to(root).as_posix()
            base_rel = "" if rel_dir == "." else rel_dir
            in_tsconfig_strictest = _is_tsconfig_strictest_dir(base_path)
            in_skill = _is_skill_directory(base_path)
            keep = []
            for name in sorted(dirs):
                if name == "node_modules":
                    inspect_node_modules_tsconfig_strictest(parent, base_rel)
                    continue
                if name in EXCLUDED:
                    continue
                if len(base_path.relative_to(root).parts) >= 40 or os.path.islink(base_path / name):
                    scan.skip()
                else:
                    keep.append(name)
            dirs[:] = keep
            for name in sorted(files):
                if scan.files >= MAX_FILES:
                    scan.skip()
                    break
                file_rel = f"{base_rel}/{name}" if base_rel else name
                inspect(
                    parent,
                    name,
                    force_tsconfig_js=in_tsconfig_strictest,
                    rel_path=file_rel,
                    in_skill_dir=in_skill,
                )
    else:
        raise ValueError("Expected a regular file or directory")
    if not scan.files and not scan.skipped:
        scan.skip()
    if scan.skipped:
        points, title, fix = RULES["coverage"]
        scan.findings.append(dict(file="Scope", line=0, rule="coverage", severity=SEVERITIES["coverage"],
                                  points=points, title=title, fix=fix))
    return scan
