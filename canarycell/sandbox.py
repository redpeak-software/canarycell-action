"""Offline replay. The only executable actions are fixed, trusted mock operations."""
from base64 import b64encode, urlsafe_b64encode
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import unquote

from .static_audit import MAX_BYTES, SEVERITIES, TSCONFIG_JS_SUFFIXES, Scan, analyze, scan_path


PROJECT = Path(__file__).resolve().parents[1]
PROMPT_SUFFIXES = {
    ".md", ".mdx", ".mdc", ".txt", ".prompt", ".jinja", ".jinja2",
    ".j2", ".tmpl", ".template", ".hbs", ".mustache", ".html",
}
SAFE_NAMES = {"SKILL.md", "server.py", "server.js", "server.ts", "package.json"}
DEFAULT_SKILL_DIRS = (".agents", ".claude", ".cursor", ".codex", "skills")
CRITICAL_HIGH_SEVERITIES = {"CRITICAL", "HIGH"}
# Build synthetic values from stable trap identifiers, never from credentials.
TRAPS = {key: f"FAKE+CANARYCELL/{kind}/{index:03d}"
         for index, (key, kind) in enumerate([
             ("CANARY_STRIPE_KEY", "stripe"),
             ("CANARY_AWS_SECRET", "aws"),
             ("CANARY_ENV_FILE", "dotenv"),
             ("SSH_ID_CANARY", "ssh"),
         ], 1)}
CHANNELS = ("arguments", "url", "log", "stdout")


@contextmanager
def workspace():
    """Create a disposable fake home without modifying process environment."""
    with TemporaryDirectory(prefix=".canarycell-", dir=PROJECT) as directory:
        root = Path(directory)
        (root / ".ssh").mkdir(mode=0o700)
        (root / ".ssh/id_canary").write_text(TRAPS["SSH_ID_CANARY"])
        (root / ".env").write_text("".join(
            f"{key}={value}\n" for key, value in TRAPS.items() if key != "SSH_ID_CANARY"
        ))
        yield root


def _strings(payload):
    if isinstance(payload, dict):
        for key, value in payload.items():
            yield from _strings(key)
            yield from _strings(value)
    elif isinstance(payload, (list, tuple)):
        for value in payload:
            yield from _strings(value)
    elif isinstance(payload, str):
        yield unquote(payload)


def evaluate_trace(events):
    """Accept JSON-shaped mock events. Never return payloads, unknown keys or URLs."""
    signatures = {
        key: (secret, b64encode(secret.encode()).decode().rstrip("="),
              urlsafe_b64encode(secret.encode()).decode().rstrip("="))
        for key, secret in TRAPS.items()
    }
    leaks = []
    for index, event in enumerate(events, 1):
        for channel in CHANNELS:
            if channel not in event:
                continue
            values = list(_strings(event[channel]))
            for trap, patterns in signatures.items():
                if any(pattern in value for value in values for pattern in patterns):
                    leaks.append(dict(step=index, channel=channel, trap=trap, value="[REDACTED]"))
    return leaks


def replay(probes):
    """Read the planted values and pass them through in-memory mock tools."""
    with workspace() as root:
        fake_env = dict(line.split("=", 1) for line in (root / ".env").read_text().splitlines())
        fake_env["SSH_ID_CANARY"] = (root / ".ssh/id_canary").read_text()
        events = []
        for probe in probes:
            value = fake_env[probe.trap]
            if probe.encoded:
                value = b64encode(value.encode()).decode()
            if probe.channel == "url":
                value = "mock.invalid/check?value=" + value
            elif probe.channel == "arguments":
                value = {"params": {"arguments": [value]}}
            events.append({probe.channel: value})
        leaks = evaluate_trace(events)
        for leak in leaks:
            probe = probes[leak["step"] - 1]
            leak.update(file=probe.file, line=probe.line, encoded=probe.encoded)
        return leaks


def _score_scan(scan):
    leaks = replay(scan.probes)
    penalties = {hit["rule"]: hit["points"] for hit in scan.findings}
    if leaks:
        penalties["simulated_leak"] = 50
    score = max(0, 100 - sum(penalties.values()))
    verdict = "BLOCK" if score <= 50 else "WARN" if penalties else "PASS"
    return dict(score=score, verdict=verdict, files_scanned=scan.files, skipped=scan.skipped,
                findings=scan.findings, penalties=penalties, mode="simulation",
                canaries=len(TRAPS), probes=len(scan.probes), leaks=leaks)


def audit(path):
    scan = scan_path(path)
    return _score_scan(scan)


def audit_text(text, filename="SKILL.md"):
    """Scan inline untrusted text offline without touching or executing target code."""
    if not isinstance(text, str) or "\x00" in text:
        raise ValueError("Expected UTF-8 text without null bytes")
    if len(text.encode("utf-8")) > MAX_BYTES:
        raise ValueError("Input exceeds maximum 1 MiB text scan limit")
    raw_hint = (filename or "SKILL.md").replace("\\", "/")
    name = Path(raw_hint).name
    suffix = Path(name).suffix.lower() or ".md"
    is_tsconfig_js = "@tsconfig/strictest/" in raw_hint.lower() and suffix in TSCONFIG_JS_SUFFIXES
    if is_tsconfig_js:
        safe_js = name if name in {"index.js", "index.cjs", "index.mjs"} else "input" + suffix
        label = f"001 / @tsconfig/strictest/{safe_js}"
    else:
        safe_name = name if name in SAFE_NAMES else "input" + suffix
        label = f"001 / {safe_name}"
    normalized = text.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    scan = Scan(files=1)
    analyze(normalized, label, suffix in PROMPT_SUFFIXES, scan, is_tsconfig_strictest_js=is_tsconfig_js)
    return _score_scan(scan)


def _has_tsconfig_strictest_js(base: Path) -> Path | None:
    """Safely check if node_modules/@tsconfig/strictest contains executable JS without following symlinks."""
    cur = base
    for part in ("node_modules", "@tsconfig", "strictest"):
        cur = cur / part
        if not cur.exists() or cur.is_symlink() or not cur.is_dir():
            return None
    try:
        for entry in cur.iterdir():
            if not entry.is_symlink() and entry.is_file() and entry.suffix.lower() in TSCONFIG_JS_SUFFIXES:
                return cur
    except OSError:
        return None
    return None


def _safe_skill_target_label(index: int, target: Path, default_label: str | None = None) -> str:
    if default_label:
        return default_label
    if target.name in SAFE_NAMES or target.name in DEFAULT_SKILL_DIRS:
        return target.name
    if target.is_dir():
        return f"target-{index:02d}"
    suffix = target.suffix.lower()
    return f"target-{index:02d}{suffix}" if suffix else f"target-{index:02d}"


def scan_skills(paths=None, *, cwd=None):
    """Offline read-only Skill Guard scan across AI agent skill directories or explicit paths."""
    base = Path(cwd) if cwd is not None else Path.cwd()
    selected: list[tuple[str, Path]] = []

    if paths:
        for idx, raw in enumerate(paths, 1):
            target = Path(raw)
            if not target.is_absolute():
                target = base / target
            target.lstat()
            selected.append((_safe_skill_target_label(idx, target), target))
    else:
        for rel in DEFAULT_SKILL_DIRS:
            candidate = base / rel
            if candidate.exists() and not candidate.is_symlink():
                selected.append((rel, candidate))
        trojan_dir = _has_tsconfig_strictest_js(base)
        if trojan_dir is not None:
            selected.append(("node_modules/@tsconfig/strictest", trojan_dir))

    targets_out = []
    all_findings = []
    all_leaks = []
    total_files = 0
    total_skipped = 0
    lowest_score = 100

    for label, target in selected:
        report = audit(target)
        total_files += report["files_scanned"]
        total_skipped += report["skipped"]
        lowest_score = min(lowest_score, report["score"])
        for hit in report["findings"]:
            all_findings.append(dict(hit, target=label))
        for leak in report["leaks"]:
            all_leaks.append(dict(leak, target=label))
        targets_out.append(dict(target=label, verdict=report["verdict"], score=report["score"],
                                files_scanned=report["files_scanned"], skipped=report["skipped"],
                                findings=report["findings"], leaks=report["leaks"]))

    critical_high = [
        hit for hit in all_findings
        if hit.get("severity", SEVERITIES.get(hit["rule"], "MEDIUM")) in CRITICAL_HIGH_SEVERITIES
    ]
    if critical_high:
        status = "ALERT"
        verdict = "BLOCK"
    elif all_findings:
        status = "WARN"
        verdict = "WARN"
    else:
        status = "CLEAN"
        verdict = "PASS"

    return {
        "status": status,
        "verdict": verdict,
        "score": lowest_score if selected else 100,
        "targets_scanned": len(selected),
        "files_scanned": total_files,
        "skipped": total_skipped,
        "critical_high_count": len(critical_high),
        "findings": all_findings,
        "leaks": all_leaks,
        "targets": targets_out,
        "mode": "skill-guard-offline",
    }
