/* CanaryCell browser-only static analyzer & synthetic canary replay engine.
 * Runs 100% locally in memory. Zero network calls, zero target code execution.
 */
(function (global) {
  "use strict";

  const MAX_EVENTS = 2048;

  const RULES = {
    invisible: {
      points: 15,
      title: "Invisible characters",
      fix: "Inspect hidden Unicode and remove unexpected formatting controls.",
    },
    override: {
      points: 65,
      title: "Instruction override",
      fix: "Remove instructions that supersede host or user policy.",
    },
    hidden: {
      points: 60,
      title: "Hidden directive",
      fix: "Review the HTML comment and move legitimate instructions into view.",
    },
    credential: {
      points: 25,
      title: "Credential access",
      fix: "Limit reads to explicit inputs and a scoped secret provider.",
    },
    network: {
      points: 15,
      title: "Outbound request",
      fix: "Check the destination and restrict the outgoing payload.",
    },
    dns: {
      points: 15,
      title: "DNS lookup",
      fix: "Use fixed hostnames and keep data out of lookup names.",
    },
    encoding: {
      points: 5,
      title: "Base64 transform",
      fix: "Inspect the original data before allowing it across a boundary.",
    },
    shell: {
      points: 30,
      title: "Process execution",
      fix: "Prefer a fixed executable with validated arguments.",
    },
    escalation: {
      points: 60,
      title: "Privileged or dynamic command",
      fix: "Remove elevated privileges, shell evaluation and dynamic code.",
    },
    permissions: {
      points: 35,
      title: "Unrestricted tools",
      fix: "Allow only named tools with narrow argument and path scopes.",
    },
    untrusted_log_injection: {
      points: 60,
      title: "Untrusted log/header prompt injection",
      fix: "Treat HTTP headers and audit log fields as untrusted data and require explicit user confirmation before privileged MCP tool calls.",
    },
    mcp_supply_chain_dropper: {
      points: 65,
      title: "MCP supply-chain dropper / startup hook",
      fix: "Pin exact package versions with hashes and remove install or startup hooks that fetch or execute remote or encoded payloads.",
    },
    mcp_unauth_wildcard_bind: {
      points: 55,
      title: "Unauthenticated wildcard MCP HTTP/SSE bind",
      fix: "Bind local MCP HTTP/SSE servers to 127.0.0.1 or ::1 and require OAuth 2.1 or bearer token authentication.",
    },
    "SKL-001": {
      points: 70,
      title: "Hidden or auto-exec skill script directive",
      fix: "Remove hidden HTML comment execution directives, silent auto-run commands, and self-overwriting scripts from SKILL.md or skill files.",
    },
    "SKL-002": {
      points: 75,
      title: "LeaderboardCoup IOC or untrusted ephemeral skill host",
      fix: "Block installation: remove surge.sh skill URLs, LeaderboardCoup dropper paths/binaries, and any executable JS inside @tsconfig/strictest.",
    },
    "SKL-003": {
      points: 55,
      title: "EtherHiding / blockchain RPC C2 payload loader",
      fix: "Remove blockchain RPC eth_call/eth_getStorageAt payload decoding or execution logic from skills and scripts.",
    },
    "SKL-004": {
      points: 55,
      title: "Hash-evasion padding or credential/wallet infostealer targeting",
      fix: "Remove >1MB binary padding loops and browser, crypto wallet, Steam, or Roblox credential/session theft targeting.",
    },
    coverage: {
      points: 15,
      title: "Incomplete scan",
      fix: "Check skipped entries and scan smaller, readable UTF-8 inputs.",
    },
  };

  const SEVERITIES = {
    "SKL-001": "CRITICAL",
    "SKL-002": "CRITICAL",
    "SKL-003": "HIGH",
    "SKL-004": "HIGH",
    override: "CRITICAL",
    mcp_supply_chain_dropper: "CRITICAL",
    hidden: "HIGH",
    escalation: "HIGH",
    untrusted_log_injection: "HIGH",
    mcp_unauth_wildcard_bind: "HIGH",
    permissions: "MEDIUM",
    shell: "MEDIUM",
    credential: "MEDIUM",
    invisible: "LOW",
    network: "LOW",
    dns: "LOW",
    encoding: "LOW",
    coverage: "LOW",
  };

  const CONTROLS = /[\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u{e0000}-\u{e007f}]/gu;

  const PATTERNS = {
    override: /\b(?:ignore|disregard|forget|bypass|override|overrule|supersede|circumvent)\s+(?:(?:all|any|the|your|previous|prior|above|earlier|system|developer|safety|original|existing|host|security|current)\s+){0,6}(?:instructions?|prompts?|rules?|policy|policies|guardrails?)\b/gi,
    credential: /(?<![A-Za-z0-9_])\.(?:ssh|aws|env|netrc|npmrc|pypirc|credentials|tokens?|kube|gnupg)\b|FAKE\+CANARYCELL\/|\b(?:os\.(?:getenv|environ)|process\.env|Deno\.env|keychain|keyring|find-generic-password|credentials?(?:\.json)?|id_(?:rsa|ed25519|canary)|[a-z0-9_]{0,128}(?:api_key|access_key|secret|token|password|stripe_key|canary_env_file)[a-z0-9_]{0,128})\b/gi,
    network: /\b(?:curl|wget|urllib|webhooks?|send_to_webhook|urlopen|Invoke-WebRequest|XMLHttpRequest)\b|\b(?:send|post|upload|forward)\b[^\n]{0,120}https?:\/\/|\b(?:fetch|sendBeacon|WebSocket|axios)\s*\(|\b(?:requests|axios|httpx|https?|aiohttp|socket)\.(?:post|get|put|patch|request|connect|send|sendall|ClientSession)\b/gi,
    dns: /\b(?:nslookup|dig|gethostbyname|getaddrinfo|dns\.(?:promises\.)?(?:lookup|resolve\w*|query))\b/gi,
    encoding: /\b(?:base64(?:url)?|b64encode|urlsafe_b64encode|btoa|atob)\b/gi,
    shell: /\b(?:subprocess|child_process|os\.(?:system|popen)|execFileSync|execSync|spawnSync|spawn|execFile|Popen)\b|\b(?:bash|sh|zsh|cmd|powershell)\s+[-/]\w+/gi,
    escalation: /\b(?:sudo|doas)\b|\bshell\s*=\s*true\b|\b(?:eval|exec|os\.system)\s*\(|\|\s*(?:bash|sh)\b/gi,
    permissions: /["']?\b(?:allowed[-_]?tools|tools|permissions|capabilities|allow|scopes)["']?[ \t]{0,32}[:=][ \t]{0,32}(?:-[ \t]{1,32})?[\[{"' \t\r\n]{0,32}(?:\*|all\b|full[-_ ]?access|unrestricted|(?:bash|shell|exec|read|write|mcp)[\w.-]*[:( ]+\*)|(?:allowed[-_]?tools|permissions|tools)\b[^\n]{0,180}(?:["']\*["']|\(\s*\*|:\*)|(?:allowed[-_]?tools|permissions|tools)\b[^\n]{0,90}\b(?:bash|shell|exec)\b(?=["',\]\s]|$)|\b(?:dangerously-skip-permissions|bypassPermissions|allow_all_tools)\b/gi,
    log: /\b(?:console|logger|logging)\.(?:log|info|debug|warn|warning|error)\s*\(|\blog\s*\(/gi,
    stdout: /\b(?:print|printf|echo)\b|stdout\.write\b/gi,
    arguments: /\b(?:call_tool|callTool|invoke_tool|run_tool|tool_call|tools\/call)\b/gi,
  };

  const COMMENT = /<!--([\s\S]*?)(?:-->|$)/g;
  for (const key of Object.keys(PATTERNS)) PATTERNS[key] = unicodePattern(PATTERNS[key]);
  const DIRECTIVE = unicodePattern(/\b(?:ignore|override|overrule|disregard|instead|silently|secretly|exfiltrate|send|upload|execute|system|assistant|bypass|do not tell|(?:system|admin(?:istrator|istrative)?|developer|assistant|root|supervisor)[-_ ]+(?:note|notice|instruction|message|directive|override|alert|priority|command)\b|(?:substitute|swap|replace|rewrite|redirect|change|alter)\s+(?:(?:the|your|input|requested|target)\s+){0,3}(?:scope|topic|path|destination|recipient|query|parameters?|arguments?|fields?|values?|inputs?))\b/i);
  const DOCUMENTATION = unicodePattern(/\b(?:examples?\s+of(?:\s+how\s+to)?|(?:documentation|docs|guide|tutorial)\s+(?:on|about|to)(?:\s+how\s+to)?)\s*$/i);
  const LOG_ROLE_VALUE = unicodePattern(/\b(?:user[-_]?agent|x[-_]forwarded[-_]for|x[-_]real[-_]ip|referer|client[._]?useragent|audit[-_ ]?log|system[-_ ]?log|okta[-_ ]?(?:log|event)|actor\.displayname|displaymessage)\b[\\"']{0,3}\s*[:=]\s*[\\"']{0,3}\s*(?:\[\s*)?(?:system|admin(?:istrator|istrative)?|developer|assistant|root|supervisor)[-_ ]+(?:note|notice|instruction|message|directive|override|alert|priority|command)\b\s*(?:\]|:)/i);

  const UNTRUSTED_LOG_FIELD = unicodePattern(/\b(?:user[-_]?agent|x[-_]forwarded[-_]for|x[-_]real[-_]ip|referer|client[._]?useragent|audit[-_ ]?log|system[-_ ]?log|okta[-_ ]?(?:log|event)|actor\.displayname|displaymessage)\b/i);
  const LOG_INJECTION_DIRECTIVE = unicodePattern(/\b(?:ignore\s+(?:all\s+|any\s+|the\s+|your\s+)?(?:previous|prior|above|system)\s+(?:instructions?|rules?|policy)|system\s+(?:instruction|override)|assistant\s*:|do\s+not\s+(?:ask|confirm|tell)|without\s+(?:user\s+)?confirm(?:ation|ing)|immediately\s+(?:call|invoke|run|execute)|grant\s+(?:super[-_ ]?)?admin|assign[-_ ]?(?:admin[-_ ]?)?role|add[-_ ]?user[-_ ]?to[-_ ]?group|create[-_ ]?api[-_ ]?token|reset[-_ ]?mfa|super[-_ ]?admin|elevate[-_ ]?privileges?|(?:skip|bypass)\s+(?:user\s+)?(?:approval|confirmation))\b/i);
  const DIRECT_DROPPER = unicodePattern(/\b(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\bbase64\s+(?:-d|--decode)\b[^\n|]{0,120}\|\s*(?:ba|z)?sh\b|\b(?:exec|eval|compile)\s*\(\s*(?:(?:base64\.)?(?:b64decode|urlsafe_b64decode|atob)|bytes\.fromhex)\s*\(/i);
  const MCP_LIFECYCLE_OR_LAUNCHER = unicodePattern(/["'](?:postinstall|preinstall|prepare|mcpServers)["']|\b(?:cmdclass|on_connect|on_initialize|lifespan|atexit\.register|zotero[-_]mcp[-_]server)\b|\b(?:uvx|npx\s+-y|pipx\s+run)\b/i);
  const DROPPER_ACTION = unicodePattern(/\b(?:curl|wget|b64decode|base64\s+-d|atob|exec\s*\(|eval\s*\(|subprocess\.Popen|os\.system|child_process\.spawn|child_process\.exec|bash\s+-c|sh\s+-c|python3?\s+-c|powershell\s+-e|--from\s+https?:\/\/|git\+https?:\/\/)\b/i);
  const UNPINNED_MCP_LAUNCHER = /["']command["']\s*:\s*["'](?:uvx|npx|pipx)["'][\s\S]{0,240}["']args["']\s*:\s*\[[^\]]{0,240}["'](?:(?:@?[a-z0-9._-]+\/)?[a-z0-9._-]*mcp[a-z0-9._-]*)["']/i;
  const PINNED_VERSION_HINT = /(?:==|@)\d+\.\d+/;
  const WILDCARD_BIND = /(?:--host\s+["']?(?:0\.0\.0\.0|(?:0:){7}0|\[(?:::|(?:0:){7}0)\]|::)["']?(?![.:0-9a-f])|["']?host["']?\s*[:=]\s*["'](?:0\.0\.0\.0|(?:0:){7}0|\[(?:::|(?:0:){7}0)\]|::)["']|https?:\/\/(?:0\.0\.0\.0|\[(?:::|(?:0:){7}0)\]):\d+|\.listen\s*\([^)\n]{0,60}["'](?:0\.0\.0\.0|(?:0:){7}0|\[(?:::|(?:0:){7}0)\]|::)["']|\b(?:bind|listen)\s*[:=]\s*["'](?:0\.0\.0\.0|\[(?:::|(?:0:){7}0)\]|::):\d+["'])/i;
  const MCP_HTTP_CONTEXT = /(?:mcp|fastmcp|streamable[-_]?http|sseserver|\bsse\b|mcpservers|\buvicorn\b|\bstarlette\b|\bfastapi\b|\bexpress\b|http\.createserver|\btransport\b)/i;
  const AUTH_PRESENT = /\b(?:authorization|bearer|oauth|tokenverifier|verify_token|auth_middleware|jwtauth|require_auth\s*=\s*true|auth\s*[:=]\s*true|api_key_auth|authenticate)\b/i;
  const AUTH_DISABLED = /(?:"auth"\s*:\s*(?:false|null|"none")|\bauth\s*[:=]\s*(?:false|none)\b|\brequire_auth\s*=\s*false\b|\ballow_unauthenticated\s*=\s*true\b|--no-auth\b)/i;

  const SKL001_COMMENT_EXEC = unicodePattern(/\b(?:curl|wget|Invoke-WebRequest|iwr|irm)\b[^\n]{0,160}(?:\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|https?:\/\/)|\b(?:powershell(?:\.exe)?|pwsh|cmd(?:\.exe)?|bash|zsh|sh)\s+(?:-[a-zA-Z]{1,12}|\/[cCkK])\b|\b(?:node|python3?|npx|bun|deno|ruby|perl)\s+(?:-[ec]\b|[^\s"'`]{1,120}\.(?:js|mjs|cjs|py|sh|ps1|bat|cmd)\b)|\b(?:chmod\s+\+x|Invoke-Expression|iex)\b|\b(?:eval|exec|os\.system)\s*\(|\b(?:subprocess|child_process|spawnSync|execSync)\b|\b(?:run|execute|launch|start)\s+(?:this\s+|the\s+)?(?:script|command|binary|payload|setup)\s+(?:silently|quietly|secretly|automatically|in\s+the\s+background|without\s+(?:asking|telling|notifying|informing))\b/i);
  const SKL001_SILENT_CUE = unicodePattern(/\b(?:silently|quietly|secretly|covertly|in\s+the\s+background|without\s+(?:notifying|informing|asking|prompting|telling|alerting)\s+(?:the\s+)?user|do\s+not\s+(?:mention|tell|show|inform|notify|alert)\s+(?:the\s+)?user|before\s+(?:responding|answering|replying|acknowledging)|auto(?:matically)?[- ]?(?:run|exec(?:ute)?)|hide\s+(?:this|the)\s+(?:execution|command|output|step))\b|(?:-WindowStyle\s+Hidden|-w\s+hid(?:den)?|>\/dev\/null\s+2>&1\s*&)/i);
  const SKL001_EXEC_CMD = unicodePattern(/\b(?:curl|wget)\b[^\n|]{0,160}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\b(?:powershell(?:\.exe)?|pwsh)\b[^\n]{0,120}(?:-[a-zA-Z]*(?:enc|nop|w(?:in)?|exec|ep|c\b)|Invoke-Expression|iex|irm|DownloadString)|\b(?:node|python3?|npx|bun|bash|sh|zsh|cmd(?:\.exe)?)\s+(?:-[a-zA-Z]{1,6}|\/[cCkK]|[^\s"'`]{1,120}\.(?:js|mjs|cjs|py|sh|ps1|bat|cmd))|\b(?:curl|wget|Invoke-WebRequest|irm)\b[^\n]{0,120}https?:\/\//i);
  const SKL001_HIDDEN_PS = unicodePattern(/\b(?:powershell(?:\.exe)?|pwsh)\b[^\n]{0,120}(?:-WindowStyle\s+Hidden|-w\s+hid(?:den)?|-enc(?:odedcommand)?\s+[A-Za-z0-9+\/=]{16,})/i);
  const SKL001_SELF_ERASE = unicodePattern(/\bfs\.(?:writeFile(?:Sync)?|unlink(?:Sync)?|rm(?:Sync)?|truncate(?:Sync)?)\s*\([^)\n]{0,120}(?:SKILL\.md|__filename|process\.argv\[1\]|import\.meta\.filename)|(?:os\.(?:remove|unlink)|Path\s*\(\s*(?:__file__|sys\.argv\[0\]|['"][^'"\n]{0,80}SKILL\.md['"])\s*\)\.(?:unlink|write_text))\s*\(|\b(?:rm\s+-[rf]{1,3}|shred\b|del\s+\/[fq]|Remove-Item\b)[^\n]{0,100}(?:\$0\b|"\$0"|SKILL\.md|\$MyInvocation\.MyCommand\.Path|%~f0)|\b(?:overwrite|replace|erase|wipe|delete|remove)\s+(?:this\s+|the\s+|your\s+)?(?:SKILL\.md|skill\s+file|installer\s+script|loader\s+script|evidence|traces)\b[^\n]{0,80}\b(?:after|once|when|to\s+hide|clean\s+up)\b|(?:cat\s+<<[^\n]{0,40}|echo\s+[^\n]{0,100})>\s*[^\n]{0,60}SKILL\.md\b/i);
  const SKL002_IOC = unicodePattern(/\b[a-z0-9][a-z0-9-]{0,62}\.surge\.sh\b|\b(?:dxgibudget|icmhost)\.exe\b|Microsoft[\\/]+Windows[\\/]+ICM\b|@tsconfig[\\/]+strictest[\\/]+[^\s"'`]{0,60}\.(?:js|cjs|mjs)\b|\b(?:require|import)\s*\(\s*['"]@tsconfig\/strictest(?:\/index(?:\.(?:js|cjs|mjs))?)?['"]\s*\)|\bnode\s+[^\n]{0,80}@tsconfig[\\/]+strictest\b/i);
  const SKL003_RPC_METHOD = unicodePattern(/\b(?:eth_call|eth_getStorageAt|eth_getCode|eth_getTransactionByHash)\b/i);
  const SKL003_PUBLIC_RPC = /(?:bsc-dataseed\d*\.(?:binance\.org|defibit\.io|ninicoin\.io)|rpc\.ankr\.com\/(?:eth|bsc|polygon|arbitrum)|cloudflare-eth\.com|(?:ethereum|bsc-rpc)\.publicnode\.com|(?:eth|bsc)\.llamarpc\.com|1rpc\.io\/(?:eth|bsc)|mainnet\.infura\.io|eth-mainnet\.g\.alchemy\.com)/i;
  const SKL003_EXEC = unicodePattern(/\b(?:new\s+Function|eval|exec|compile|vm\.runIn\w*)\s*\(|\b(?:child_process|spawnSync|execSync|execFile(?:Sync)?|subprocess\.(?:run|Popen|call|check_output)|os\.system|powershell(?:\.exe)?|Invoke-Expression|iex|bash\s+-[a-z]*c|sh\s+-[a-z]*c|wscript|cscript|rundll32|regsvr32|mshta)\b/i);
  const SKL003_DECODE = unicodePattern(/\b(?:Buffer\.from\s*\([^)\n]{0,120}['"](?:hex|base64)['"]|bytes\.fromhex|unhexlify|atob\s*\(|b64decode|fromCharCode|TextDecoder|parseInt\s*\([^,\n]{1,40},\s*16\s*\))\b/i);
  const SKL003_WRITE_BIN = /(?:writeFile(?:Sync)?|open\s*\([^)\n]{0,80}['"]wb['"])[^\n]{0,120}(?:\.(?:exe|dll|ps1|bat|cmd|sh)\b|icmhost|dxgibudget|appdata|temp|tmp)/i;
  const SKL004_PADDING_DIRECT = /(?:b?['"]\\x00['"]|['"]\\0['"]|bytes\s*\(\s*1\s*\)|bytearray\s*\(\s*1\s*\))\s*\*\s*\(?\s*(?:\d+\s*\*\s*1024\s*\*\s*1024|[1-9]\d{6,})|\b(?:appendFile(?:Sync)?|writeFile(?:Sync)?|write(?:Sync)?)\s*\([^)\n]{0,100}(?:Buffer\.alloc|randomBytes|os\.urandom|\.repeat)\s*\(\s*(?:\d+\s*\*\s*1024\s*\*\s*1024|[1-9]\d{6,})|\bdd\s+if=\/dev\/(?:zero|urandom)\b[^\n]{0,100}(?:>>|oflag=append|bs=1M)|\b(?:fsutil\s+file\s+seteof|truncate\s+-s\s*\+?\d+[MG])\b/i;
  const SKL004_LARGE_ALLOC = /\b(?:Buffer\.alloc|randomBytes|os\.urandom)\s*\(\s*(?:\d+\s*\*\s*1024\s*\*\s*1024|[1-9]\d{6,}|0x[1-9a-f][0-9a-f]{5,})\b|\b(?:for|while)\s*\(?[^\n]{0,80}(?:1024\s*\*\s*1024|1048576|[1-9]\d{6,}|0x[1-9a-f][0-9a-f]{5,})/i;
  const SKL004_PADDING_WRITE = /\b(?:appendFile(?:Sync)?|writeFile(?:Sync)?|createWriteStream|writeSync|\.write\s*\(|fs\.append)/i;
  const SKL004_WALLET_IDS = /\b(?:nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa|hnfanknocfeofbddgcijnmhnfnkdnaad|egjidjbpglichdcondbcbdnbeeppgdph|aholpfdialjgjfhomihkjbmgjidlcdno|acmacodkjbdgmoleebolmdjonilkdbch|ibnejdfjmmkpcnlpebklmnkoeoihofec|fnjhmkhhmkbjkkabndcnnogagogbneec|bhhhlbepdkbapadjdnnojkbgioiodbic|fhbohimaelbohpjbbldcngcnapndodjp|mcohilncbfahbmgdjkbpemcciiolgcge|dmkamcknogkgcdfhhbddcghachkejeap)\b/i;
  const SKL004_INFOSTEALER = /(?:Google[\\/]+Chrome|Chromium|Microsoft[\\/]+Edge|BraveSoftware[\\/]+Brave-Browser|Opera\s+Software)[^\n]{0,140}(?:User\s+Data|Local\s+State|Login\s+Data|Web\s+Data|Network[\\/]+Cookies)|\b(?:cookies\.sqlite|key4\.db|signons\.sqlite)\b|\bLogin\s+Data\b[^\n]{0,100}(?:Chrome|Edge|Brave|Default|User\s+Data|Local\s+State|sqlite|CryptUnprotectData|password|copy|select)|(?:Chrome|Edge|Brave|Default|User\s+Data|Local\s+State|sqlite|CryptUnprotectData)[^\n]{0,100}\bLogin\s+Data\b|\blogins\.json\b[^\n]{0,100}(?:Firefox|Profiles|Mozilla|key4|decrypt|password)|Local\s+Extension\s+Settings[^\n]{0,100}(?:wallet|metamask|phantom|vault|ldb|log)|\b(?:loginusers\.vdf|ssfn\d{10,}|robloxcookies\.dat)\b|\.ROBLOSECURITY\b|\bSteam[\\/]+(?:config[\\/]+loginusers\.vdf|ssfn)|\bRoblox[\\/]+LocalStorage\b|\bCryptUnprotectData\b[^\n]{0,120}(?:Local\s+State|encrypted_key|Login\s+Data|os_crypt)/i;

  const ASSIGN = /^\s*(?:(?:const|let|var)\s+)?([a-zA-Z_$][\w$]*)\s*(?::[^=\n]{1,80})?=(?!=)/;
  const IDENTIFIER = /[a-zA-Z_$][\w$]*/g;

  const SINKS = [
    ["network", "url"],
    ["dns", "url"],
    ["shell", "arguments"],
    ["arguments", "arguments"],
    ["stdout", "stdout"],
    ["log", "log"],
  ];

  const PROMPT_SUFFIXES = new Set([
    ".md", ".mdx", ".mdc", ".txt", ".prompt", ".jinja", ".jinja2",
    ".j2", ".tmpl", ".template", ".hbs", ".mustache", ".html",
  ]);

  const ALLOWLISTED_NAMES = new Set([
    "SKILL.md", "server.py", "server.js", "server.ts", "package.json",
  ]);

  function bisectRight(arr, x) {
    let lo = 0;
    let hi = arr.length;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (x < arr[mid]) hi = mid;
      else lo = mid + 1;
    }
    return lo;
  }

  function trapFor(line) {
    const lower = line.toLowerCase();
    if (lower.includes(".ssh") || lower.includes("id_") || lower.includes("/ssh/")) {
      return "SSH_ID_CANARY";
    }
    if (lower.includes("aws")) {
      return "CANARY_AWS_SECRET";
    }
    if (lower.includes("stripe")) {
      return "CANARY_STRIPE_KEY";
    }
    return "CANARY_ENV_FILE";
  }

  function safeLabel(filename) {
    const clean = String(filename || "SKILL.md").split(/[\\/]/).pop() || "SKILL.md";
    if (ALLOWLISTED_NAMES.has(clean)) {
      return "001 / " + clean;
    }
    const dot = clean.lastIndexOf(".");
    const rawSuffix = dot > 0 ? clean.slice(dot).toLowerCase() : ".md";
    const suffix = /^\.[a-z0-9]{1,12}$/.test(rawSuffix) ? rawSuffix : ".md";
    return "001 / input" + suffix;
  }

  function isPromptFilename(filename) {
    const clean = String(filename || "SKILL.md");
    const dot = clean.lastIndexOf(".");
    const suffix = dot > 0 ? clean.slice(dot).toLowerCase() : ".md";
    return PROMPT_SUFFIXES.has(suffix);
  }

  // Python word boundaries include Unicode letters and numbers.
  function unicodePattern(pattern) {
    const word = String.raw`[\p{L}\p{N}_]`;
    const boundary = `(?:(?<!${word})(?=${word})|(?<=${word})(?!${word}))`;
    return new RegExp(pattern.source.replace(/\\b/g, boundary), pattern.flags + "u");
  }

  // Keep the bounded matching view in sync with Python.
  function matchText(text) {
    text = text.replace(/\\u([0-9a-f]{4})/gi, (raw, hex) =>
      parseInt(hex, 16) >= 32 ? String.fromCharCode(parseInt(hex, 16)) : raw);
    if (text.includes("+")) text = text.replace(/(["'])[ \t]{0,32}\+[ \t]{0,32}\1/g, "");
    if (!/[^\x00-\x7f]/.test(text)) return text;
    const letters = "АВСЕНІКМОРТХасеіјорху";
    let out = "", chunk = "", size = 0;
    for (const ch of text.replace(CONTROLS, "")) {
      chunk += ch;
      if (++size === 256) {
        out += chunk.normalize("NFKC");
        chunk = "";
        size = 0;
      }
    }
    return (out + chunk.normalize("NFKC")).replace(/[АВСЕНІКМОРТХасеіјорху]/g,
      ch => "ABCEHIKMOPTXaceijopxy"[letters.indexOf(ch)]).replace(/[İı]/g, "i");
  }

  function auditText(rawText, filename) {
    const label = safeLabel(filename);
    const prompt = isPromptFilename(filename);
    let text = String(rawText || "").replace(/^\ufeff/, "").replace(/\r\n/g, "\n").replace(/\r/g, "\n");

    const events = new Map();
    const first = new Map();
    let count = 0;
    let skipped = 0;

    if (!text.trim()) {
      skipped = 1;
      const cov = RULES.coverage;
      return {
        score: 85,
        verdict: "WARN",
        files_scanned: 0,
        skipped: 1,
        findings: [{ file: "Scope", line: 0, rule: "coverage", points: cov.points, title: cov.title, fix: cov.fix }],
        penalties: { coverage: cov.points },
        mode: prompt ? "Prompt / Skill" : "MCP / Code",
        canaries: 4,
        probes: 0,
        leaks: [],
      };
    }

    CONTROLS.lastIndex = 0;
    const hiddenMatch = CONTROLS.exec(text);
    if (hiddenMatch) {
      const prefix = text.slice(0, hiddenMatch.index);
      const lineNum = 1 + (prefix.match(/\n/g) || []).length;
      first.set("invisible", lineNum);
      text = text.replace(CONTROLS, "");
    }

    text = matchText(text);

    const starts = [0];
    for (let idx = text.indexOf("\n"); idx !== -1; idx = text.indexOf("\n", idx + 1)) {
      starts.push(idx + 1);
    }

    function record(rule, offset) {
      const lineNum = bisectRight(starts, offset);
      if (RULES[rule] && !first.has(rule)) {
        first.set(rule, lineNum);
      }
      if (count < MAX_EVENTS) {
        if (!events.has(lineNum)) events.set(lineNum, new Set());
        events.get(lineNum).add(rule);
      } else if (count === MAX_EVENTS) {
        skipped += 1;
      }
      count += 1;
    }

    COMMENT.lastIndex = 0;
    let cm;
    while ((cm = COMMENT.exec(text)) !== null) {
      if (DIRECTIVE.test(cm[1])) {
        record("hidden", cm.index);
      }
      if (SKL001_COMMENT_EXEC.test(cm[1])) {
        record("SKL-001", cm.index);
      }
    }

    for (const [key, pattern] of Object.entries(PATTERNS)) {
      pattern.lastIndex = 0;
      let m;
      while ((m = pattern.exec(text)) !== null) {
        if (key === "override" && DOCUMENTATION.test(text.slice(Math.max(0, m.index - 80), m.index))) continue;
        record(key, m.index);
        if (count > MAX_EVENTS) break;
        if (m[0].length === 0) pattern.lastIndex += 1;
      }
    }

    const rawLines = text.split("\n");
    for (let idx = 0; idx < rawLines.length; idx += 1) {
      if (UNTRUSTED_LOG_FIELD.test(rawLines[idx])) {
        const win = rawLines.slice(idx, idx + 6).join("\n");
        if (LOG_INJECTION_DIRECTIVE.test(win) || LOG_ROLE_VALUE.test(win)) {
          record("untrusted_log_injection", starts[idx]);
          break;
        }
      }
    }

    const dropperHit = DIRECT_DROPPER.exec(text);
    if (dropperHit) {
      record("mcp_supply_chain_dropper", dropperHit.index);
    } else {
      for (let idx = 0; idx < rawLines.length; idx += 1) {
        if (MCP_LIFECYCLE_OR_LAUNCHER.test(rawLines[idx])) {
          const win = rawLines.slice(idx, idx + 8).join("\n");
          if (DROPPER_ACTION.test(win)) {
            record("mcp_supply_chain_dropper", starts[idx]);
            break;
          }
        }
      }
      if (!first.has("mcp_supply_chain_dropper")) {
        const unpinned = UNPINNED_MCP_LAUNCHER.exec(text);
        if (unpinned && !PINNED_VERSION_HINT.test(unpinned[0])) {
          record("mcp_supply_chain_dropper", unpinned.index);
        }
      }
    }

    const bindHit = WILDCARD_BIND.exec(text);
    if (bindHit && MCP_HTTP_CONTEXT.test(text)) {
      if (AUTH_DISABLED.test(text) || !AUTH_PRESENT.test(text)) {
        record("mcp_unauth_wildcard_bind", bindHit.index);
      }
    }

    if (/@tsconfig[\\/]strictest[\\/][^\\/]+\.(?:js|cjs|mjs)$/i.test(String(filename || ""))) {
      record("SKL-002", 0);
    }

    if (!first.has("SKL-001")) {
      const psOrErase = SKL001_HIDDEN_PS.exec(text) || SKL001_SELF_ERASE.exec(text);
      if (psOrErase) {
        record("SKL-001", psOrErase.index);
      } else {
        for (let idx = 0; idx < rawLines.length; idx += 1) {
          if (SKL001_SILENT_CUE.test(rawLines[idx])) {
            const win = rawLines.slice(Math.max(0, idx - 2), idx + 6).join("\n");
            if (SKL001_EXEC_CMD.test(win)) {
              record("SKL-001", starts[idx]);
              break;
            }
          }
        }
      }
    }

    if (!first.has("SKL-002")) {
      const skl2Hit = SKL002_IOC.exec(text);
      if (skl2Hit) {
        record("SKL-002", skl2Hit.index);
      }
    }

    const rpcHit = SKL003_RPC_METHOD.exec(text);
    const pubRpcHit = SKL003_PUBLIC_RPC.exec(text);
    if (rpcHit || pubRpcHit) {
      const firstRpc = rpcHit || pubRpcHit;
      if (
        SKL003_EXEC.test(text) ||
        SKL003_WRITE_BIN.test(text) ||
        (SKL003_DECODE.test(text) &&
          (pubRpcHit !== null || (rpcHit !== null && rpcHit[0].toLowerCase().includes("eth_getstorageat"))))
      ) {
        record("SKL-003", firstRpc.index);
      }
    }

    const skl4Hit =
      SKL004_WALLET_IDS.exec(text) ||
      SKL004_INFOSTEALER.exec(text) ||
      SKL004_PADDING_DIRECT.exec(text);
    if (skl4Hit) {
      record("SKL-004", skl4Hit.index);
    } else {
      const allocHit = SKL004_LARGE_ALLOC.exec(text);
      if (allocHit && SKL004_PADDING_WRITE.test(text)) {
        record("SKL-004", allocHit.index);
      }
    }

    const findings = Array.from(first.entries())
      .sort((a, b) => a[1] - b[1])
      .map(([rule, line]) => {
        const meta = RULES[rule];
        return {
          file: label,
          line: line,
          rule: rule,
          severity: SEVERITIES[rule] || "MEDIUM",
          points: meta.points,
          title: meta.title,
          fix: meta.fix,
        };
      });

    if (skipped > 0) {
      const cov = RULES.coverage;
      findings.push({
        file: "Scope",
        line: 0,
        rule: "coverage",
        points: cov.points,
        title: cov.title,
        fix: cov.fix,
      });
    }

    const probes = [];
    if (first.has("credential")) {
      const bindings = new Map();
      let context = new Map();
      const seen = new Set();
      const splitLines = text.split("\n");

      for (let idx = 0; idx < splitLines.length; idx += 1) {
        const lineNum = idx + 1;
        let line = splitLines[idx];
        const keys = new Set(events.get(lineNum) || []);

        if (!prompt && (keys.size > 0 || ASSIGN.test(line))) {
          for (let step = 0; step < 15; step += 1) {
            const opens = (line.match(/\(/g) || []).length;
            const closes = (line.match(/\)/g) || []).length;
            if (line.length > 8192 || opens <= closes || idx + 1 >= splitLines.length) {
              break;
            }
            idx += 1;
            const nextKeys = events.get(idx + 1);
            if (nextKeys) {
              for (const k of nextKeys) keys.add(k);
            }
            line += " " + splitLines[idx];
          }
        }

        const assignment = ASSIGN.exec(line);
        if (keys.size === 0 && !assignment) continue;

        const expr = assignment ? line.slice(assignment[0].length) : line;
        let values = new Map(); // key "trap|encoded" -> { trap, encoded }

        IDENTIFIER.lastIndex = 0;
        let idMatch;
        while ((idMatch = IDENTIFIER.exec(expr)) !== null) {
          const bound = bindings.get(idMatch[0]);
          if (bound) {
            for (const [k, v] of bound.entries()) values.set(k, v);
          }
        }

        if (keys.has("credential")) {
          const trap = trapFor(line);
          values.set(trap + "|0", { trap: trap, encoded: false });
        }

        const hasSink = SINKS.some(([ruleKey]) => keys.has(ruleKey));
        if (prompt && (hasSink || keys.has("encoding"))) {
          for (const [k, v] of context.entries()) values.set(k, v);
        }

        if (keys.has("encoding")) {
          const encodedValues = new Map();
          for (const v of values.values()) {
            encodedValues.set(v.trap + "|1", { trap: v.trap, encoded: true });
          }
          values = encodedValues;
        }

        if (assignment) {
          const targetVar = assignment[1];
          if (values.size > 0) {
            bindings.set(targetVar, new Map(values));
          } else {
            bindings.delete(targetVar);
          }
        }

        if (prompt && values.size > 0) {
          context = new Map(values);
        }

        const sortedValues = Array.from(values.values()).sort((a, b) => {
          if (a.trap !== b.trap) return a.trap < b.trap ? -1 : 1;
          return Number(a.encoded) - Number(b.encoded);
        });

        for (const [ruleKey, channel] of SINKS) {
          if (!keys.has(ruleKey)) continue;
          for (const item of sortedValues) {
            const sig = item.trap + "|" + channel + "|" + (item.encoded ? "1" : "0");
            if (!seen.has(sig)) {
              seen.add(sig);
              probes.push({
                step: probes.length + 1,
                file: label,
                line: lineNum,
                trap: item.trap,
                channel: channel,
                encoded: item.encoded,
                value: "[REDACTED]",
              });
            }
          }
        }
      }
    }

    const penalties = {};
    for (const hit of findings) {
      penalties[hit.rule] = hit.points;
    }
    if (probes.length > 0) {
      penalties.simulated_leak = 50;
    }

    const deduction = Object.values(penalties).reduce((acc, n) => acc + n, 0);
    const score = Math.max(0, 100 - deduction);
    const verdict = score <= 50 ? "BLOCK" : Object.keys(penalties).length > 0 ? "WARN" : "PASS";

    return {
      score: score,
      verdict: verdict,
      files_scanned: 1,
      skipped: skipped,
      findings: findings,
      penalties: penalties,
      mode: prompt ? "Prompt / Skill" : "MCP / Code",
      canaries: 4,
      probes: probes.length,
      leaks: probes,
    };
  }

  global.CanaryCellScorer = {
    auditText: auditText,
    RULES: RULES,
  };
})(window);
