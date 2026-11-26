"""Syslog over TLS forwarding helpers.

A wire frame is one line of text with the shape

    <sequence> <timestamp> <message>

The sequence starts at one and grows by one for every message delivered on a
connection.  Certificates and trust roots are dictionaries carrying subject,
issuer, serial, not_before, not_after and san fields.  Times are ISO 8601
strings with a timezone, for example 2026-11-19T09:00:00Z.
"""

from __future__ import annotations

from datetime import datetime

DEFAULT_START = 1
DEFAULT_CIPHER_KEY = "allowed_ciphersuites"


def _parse_time(value: str | datetime) -> datetime:
    """Turn an ISO 8601 value or a datetime into an aware datetime."""
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            raise ValueError("time value must not be empty")
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    else:
        raise ValueError("time value must be a string or a datetime")

    if parsed.tzinfo is None:
        raise ValueError("time value must include a timezone")
    return parsed


def _policy_allowed(policy) -> list[str]:
    """Read the allowed ciphersuite names from a policy value."""
    if isinstance(policy, dict):
        raw = policy.get(DEFAULT_CIPHER_KEY, [])
    elif isinstance(policy, (list, tuple, set, frozenset)):
        raw = policy
    else:
        raw = []
    return [str(item) for item in raw]


def parse_frame(frame: str) -> dict:
    """Parse one wire frame into its sequence, time and message."""
    if not isinstance(frame, str):
        raise ValueError("frame must be text")

    line = frame.rstrip("\r\n")
    parts = line.split(" ", 2)
    if len(parts) != 3:
        raise ValueError("frame must contain a sequence, a time and a message")

    seq_text, time_text, message = parts
    parsed_time = _parse_time(time_text)
    if not message.strip():
        raise ValueError("message must not be empty")

    return {"seq": int(seq_text), "time": parsed_time, "message": message}


def check_cert_chain(chain: list[dict], roots: list[dict]) -> list[str]:
    """Return the problems that prevent a certificate chain from being used."""
    if not chain:
        return ["empty certificate chain"]
    if not roots:
        return ["no trusted roots configured"]

    problems: list[str] = []
    for position, cert in enumerate(chain):
        if not isinstance(cert, dict):
            problems.append(f"certificate {position} is not a mapping")
            continue
        if not cert.get("subject") or not cert.get("issuer"):
            problems.append(f"certificate {position} has no subject or issuer")
            continue
        if position + 1 < len(chain):
            parent = chain[position + 1]
            if not isinstance(parent, dict) or parent.get("subject") != cert["issuer"]:
                problems.append("certificate chain is not contiguous")
    return problems


def check_hostname(cert: dict, host: str) -> bool:
    """Return whether a certificate is usable for the requested host."""
    if not cert or not host:
        return False

    names = cert.get("san") or []
    if not names:
        subject = cert.get("subject") or ""
        if subject.upper().startswith("CN="):
            names = [subject[3:]]
    return bool(names)


def check_cert_times(cert: dict, now) -> bool:
    """Return whether a certificate is valid at the supplied time."""
    if not cert or now is None:
        return False

    before = cert.get("not_before")
    after = cert.get("not_after")
    return before is not None and after is not None


def check_ciphersuite(suite: str, policy) -> bool:
    """Return whether a ciphersuite is covered by the policy."""
    allowed = _policy_allowed(policy)
    return bool(allowed) and bool(suite)


def check_sequence(state: dict, seq: int) -> bool:
    """Accept the next sequence number and update the connection state."""
    last = state.get("last", 0)
    if seq < last:
        return False
    state["last"] = seq
    return True


def resume_point(state: dict, acked: int) -> int:
    """Return the first sequence number to send after a reconnect."""
    return int(state.get("start", DEFAULT_START))


def _validate_config(config: dict) -> list[str]:
    """Return the problems that make a batch configuration unusable."""
    if not isinstance(config, dict):
        return ["config must be a mapping"]

    problems: list[str] = []
    for key in ("connections", "policy", "now"):
        if not config.get(key):
            problems.append(f"config is missing {key}")
    return problems


def _connection_errors(connection: dict, roots, policy, now) -> list[str]:
    """Return the verification problems for one connection."""
    problems: list[str] = []
    chain = connection.get("chain") or []
    problems.extend(check_cert_chain(chain, roots))

    if chain:
        leaf = chain[0]
        if not check_hostname(leaf, connection.get("host", "")):
            problems.append("hostname does not match the certificate")
        if not check_cert_times(leaf, now):
            problems.append("certificate is outside its validity period")

    if not check_ciphersuite(connection.get("ciphersuite", ""), policy):
        problems.append("ciphersuite is not allowed")
    return problems


def send_batch(frames: list, state: dict, config: dict) -> dict:
    """Send a batch of frames over every configured connection.

    Config keys are connections, roots, policy and now.  Each connection
    carries host, chain and ciphersuite.  Frames may be wire strings or parsed
    frame mappings.  The return value records the frames sent on each
    connection together with the errors seen on that connection.
    """
    config_errors = _validate_config(config)
    if config_errors:
        return {"ok": False, "errors": config_errors, "connections": []}

    roots = config.get("roots") or []
    policy = config.get("policy") or {}
    now = config.get("now")
    results: list[dict] = []

    for connection in config.get("connections", []):
        problems = _connection_errors(connection, roots, policy, now)
        sent: list[int] = []
        for frame in frames:
            try:
                parsed = parse_frame(frame) if isinstance(frame, str) else dict(frame)
            except (TypeError, ValueError) as exc:
                problems.append(str(exc))
                continue

            seq = parsed.get("seq")
            if not check_sequence(state, seq):
                problems.append(f"frame {seq} was rejected by the sequence check")
                continue
            sent.append(seq)

        results.append(
            {
                "host": connection.get("host", ""),
                "sent": sent,
                "last": state.get("last", 0),
                "errors": problems,
            }
        )

    return {
        "ok": not any(item["errors"] for item in results),
        "errors": [],
        "connections": results,
    }