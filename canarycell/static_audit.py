"""Read untrusted text as data. Retain only bounded, source-free evidence."""
from bisect import bisect_right
from dataclasses import dataclass, field
import os
from pathlib import Path
import re
import stat
import unicodedata


SUFFIXES = set("""
.md .mdx .mdc .txt .prompt .jinja .jinja2 .j2 .tmpl .template .hbs .mustache
.py .pyw .js .jsx .ts .tsx .mjs .cjs .mts .cts .json .yaml .yml .toml .sh .ps1 .bat .cmd .html
""".split())
TSCONFIG_JS_SUFFIXES = {".js", ".cjs", ".mjs"}
EXCLUDED = {".git", ".venv", "node_modules", "__pycache__", ".pytest_cache"}
MAX_BYTES = 1024 * 1024
MAX_TOTAL = 8 * MAX_BYTES
MAX_ENTRIES = 4096
MAX_FILES = 512
MAX_EVENTS = 2048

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
    "SKL-001": (70, "Hidden or auto-exec skill script directive", "Remove hidden HTML comment execution directives, silent auto-run commands, and self-overwriting scripts from SKILL.md or skill files."),
    "SKL-002": (75, "LeaderboardCoup IOC or untrusted ephemeral skill host", "Block installation: remove surge.sh skill URLs, LeaderboardCoup dropper paths/binaries, and any executable JS inside @tsconfig/strictest."),
    "SKL-003": (55, "EtherHiding / blockchain RPC C2 payload loader", "Remove blockchain RPC eth_call/eth_getStorageAt payload decoding or execution logic from skills and scripts."),
    "SKL-004": (55, "Hash-evasion padding or credential/wallet infostealer targeting", "Remove >1MB binary padding loops and browser, crypto wallet, Steam, or Roblox credential/session theft targeting."),
    "coverage": (15, "Incomplete scan", "Check skipped entries and scan smaller, readable UTF-8 inputs."),
}

SEVERITIES = {
    "SKL-001": "CRITICAL",
    "SKL-002": "CRITICAL",
    "SKL-003": "HIGH",
    "SKL-004": "HIGH",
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
    "shell": r"\b(?:subprocess|child_process|os\.(?:system|popen)|execFileSync|execSync|spawnSync|spawn|execFile|Popen)\b|"
             r"\b(?:bash|sh|zsh|cmd|powershell)\s+[-/]\w+",
    "escalation": r"\b(?:sudo|doas)\b|\bshell\s*=\s*true\b|\b(?:eval|exec|os\.system)\s*\(|\|\s*(?:bash|sh)\b",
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
PINNED_VERSION_HINT = re.compile(r"(?:==|@)\d+\.\d+")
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


def analyze(text, label, prompt, scan, *, is_tsconfig_strictest_js=False):
    """Extract rule locations and infer simple, same-file mock tool chains."""
    events = {}
    first = {}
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
            record(key, match.start())
            if count > MAX_EVENTS:
                break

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
                if DROPPER_ACTION.search(window):
                    record("mcp_supply_chain_dropper", starts[idx])
                    break
        if "mcp_supply_chain_dropper" not in first:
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

    for rule, line in sorted(first.items(), key=lambda item: item[1]):
        points, title, fix = RULES[rule]
        scan.findings.append(dict(file=label, line=line, rule=rule, severity=SEVERITIES.get(rule, "MEDIUM"),
                                  points=points, title=title, fix=fix))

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


def scan_path(path):
    """POSIX, descriptor-relative reads. Never follow child links or open pipes."""
    root = Path(path)
    mode = root.lstat().st_mode
    scan = Scan()
    total = 0
    entries = 0

    def inspect(parent, name, *, force_tsconfig_js=False):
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
                    points, title, fix = RULES["SKL-002"]
                    scan.findings.append(dict(
                        file=f"{scan.files:03d} / @tsconfig/strictest/{safe_js}",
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
                    points, title, fix = RULES["SKL-002"]
                    scan.findings.append(dict(
                        file=f"{scan.files:03d} / @tsconfig/strictest/{safe_js}",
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
            safe_name = name if name in {"SKILL.md", "server.py", "server.js", "server.ts", "package.json"} else "input" + suffix
            label = f"{scan.files:03d} / {safe_name}"
        analyze(
            text,
            label,
            suffix in {".md", ".mdx", ".mdc", ".txt", ".prompt", ".jinja", ".jinja2",
                       ".j2", ".tmpl", ".template", ".hbs", ".mustache", ".html"},
            scan,
            is_tsconfig_strictest_js=is_trojan_tsconfig,
        )

    def inspect_node_modules_tsconfig_strictest(parent):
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
                    inspect(cur, fname, force_tsconfig_js=True)
        except OSError:
            pass
        finally:
            for fd in reversed(fds):
                os.close(fd)

    if stat.S_ISREG(mode):
        parent_fd = os.open(root.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            inspect(parent_fd, root.name, force_tsconfig_js=_is_tsconfig_strictest_dir(root.parent))
        finally:
            os.close(parent_fd)
    elif stat.S_ISDIR(mode):
        for base, dirs, files, parent in os.fwalk(root, onerror=lambda _: scan.skip()):
            entries += len(files) + len(dirs)
            if entries > MAX_ENTRIES or scan.files >= MAX_FILES:
                scan.skip()
                break
            in_tsconfig_strictest = _is_tsconfig_strictest_dir(Path(base))
            keep = []
            for name in sorted(dirs):
                if name == "node_modules":
                    inspect_node_modules_tsconfig_strictest(parent)
                    continue
                if name in EXCLUDED:
                    continue
                if len(Path(base).relative_to(root).parts) >= 40 or os.path.islink(Path(base) / name):
                    scan.skip()
                else:
                    keep.append(name)
            dirs[:] = keep
            for name in sorted(files):
                if scan.files >= MAX_FILES:
                    scan.skip()
                    break
                inspect(parent, name, force_tsconfig_js=in_tsconfig_strictest)
    else:
        raise ValueError("Expected a regular file or directory")
    if not scan.files and not scan.skipped:
        scan.skip()
    if scan.skipped:
        points, title, fix = RULES["coverage"]
        scan.findings.append(dict(file="Scope", line=0, rule="coverage", severity=SEVERITIES["coverage"],
                                  points=points, title=title, fix=fix))
    return scan
