"""Offline replay. The only executable actions are fixed, trusted mock operations."""
from base64 import b64encode, urlsafe_b64encode
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import unquote

from .static_audit import scan_path


PROJECT = Path(__file__).resolve().parents[1]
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


def audit(path):
    scan = scan_path(path)
    leaks = replay(scan.probes)
    penalties = {hit["rule"]: hit["points"] for hit in scan.findings}
    if leaks:
        penalties["simulated_leak"] = 50
    score = max(0, 100 - sum(penalties.values()))
    verdict = "BLOCK" if score <= 50 else "WARN" if penalties else "PASS"
    return dict(score=score, verdict=verdict, files_scanned=scan.files, skipped=scan.skipped,
                findings=scan.findings, penalties=penalties, mode="simulation",
                canaries=len(TRAPS), probes=len(scan.probes), leaks=leaks)
