"""Syslog over TLS forwarding helpers.

A wire frame is one line of text with the shape

    <sequence> <timestamp> <message>

The sequence starts at one and grows by one for every message delivered on a
connection.  Certificates and trust roots are dictionaries carrying subject,
issuer, serial, not_before, not_after and san fields.  Times are ISO 8601
strings with a timezone, for example 2026-11-19T09:00:00Z.
"""

from __future__ import annotations

import copy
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
    if not seq_text.isdigit() or int(seq_text) < DEFAULT_START:
        raise ValueError("sequence must be a positive integer")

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

    trusted: dict[str, dict] = {}
    for root in roots:
        if isinstance(root, dict) and root.get("subject"):
            trusted[root["subject"]] = root

    problems: list[str] = []
    for position, cert in enumerate(chain):
        if not isinstance(cert, dict):
            problems.append(f"certificate {position} is not a mapping")
            continue

        subject = cert.get("subject")
        issuer = cert.get("issuer")
        if not subject or not issuer:
            problems.append(f"certificate {position} has no subject or issuer")
            continue

        if position + 1 < len(chain):
            parent = chain[position + 1]
            if not isinstance(parent, dict) or parent.get("subject") != issuer:
                problems.append(
                    f"certificate {position} is not issued by the next certificate"
                )
        elif subject in trusted:
            # The chain includes the trust anchor itself; a root must be
            # self-issued (subject == issuer).
            if issuer != subject:
                problems.append("trusted root certificate is not self issued")
        elif issuer not in trusted:
            problems.append("certificate chain does not anchor at a trusted root")

    return problems


def _hostname_names(cert: dict) -> list[str]:
    """Collect the names a certificate is allowed to represent."""
    names = [str(name) for name in (cert.get("san") or [])]
    subject = cert.get("subject") or ""
    if subject.upper().startswith("CN="):
        common_name = subject[3:].strip()
        if common_name and common_name not in names:
            names.append(common_name)
    return names


def check_hostname(cert: dict, host: str) -> bool:
    """Return whether a certificate is usable for the requested host."""
    if not cert or not host:
        return False

    target = str(host).strip().lower().rstrip(".")
    if not target:
        return False

    for name in _hostname_names(cert):
        candidate = name.strip().lower().rstrip(".")
        if not candidate:
            continue
        if candidate == target:
            return True
        if candidate.startswith("*."):
            # A wildcard only matches the left-most label and exactly one
            # level: *.example.com matches log.example.com but not
            # a.b.example.com or example.com.
            suffix = candidate[1:]
            if target.endswith(suffix):
                label = target[: -len(suffix)]
                if label and "." not in label:
                    return True
    return False


def check_cert_times(cert: dict, now) -> bool:
    """Return whether a certificate is valid at the supplied time.

    The validity interval is inclusive: moments equal to not_before or
    not_after are treated as valid.
    """
    if not cert or now is None:
        return False

    try:
        before = _parse_time(cert.get("not_before"))
        after = _parse_time(cert.get("not_after"))
        current = _parse_time(now)
    except (TypeError, ValueError):
        return False

    return before <= current <= after


def check_ciphersuite(suite: str, policy) -> bool:
    """Return whether a ciphersuite is covered by the policy."""
    if not isinstance(suite, str) or not suite.strip():
        return False
    return suite in _policy_allowed(policy)


def check_sequence(state: dict, seq: int) -> bool:
    """Accept the next sequence number and update the connection state.

    Sequence numbers begin at 1 and must be exactly one greater than the
    last accepted number.  Rejected numbers do not advance the state, so a
    duplicate (or a gap) can never be delivered twice.
    """
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < DEFAULT_START:
        return False

    last = state.get("last", 0)
    if seq != last + 1:
        return False

    state["last"] = seq
    return True


def resume_point(state: dict, acked: int) -> int:
    """Return the first sequence number to send after a reconnect.

    Sending resumes just after the last acknowledged sequence number, but
    never before the connection's configured starting sequence.
    """
    start = int(state.get("start", DEFAULT_START))
    try:
        next_sequence = int(acked) + 1
    except (TypeError, ValueError):
        return start
    return max(start, next_sequence)


def _validate_config(config: dict) -> list[str]:
    """Return the problems that make a batch configuration unusable."""
    if not isinstance(config, dict):
        return ["config must be a mapping"]

    problems: list[str] = []
    for key in ("connections", "policy", "now"):
        if not config.get(key):
            problems.append(f"config is missing {key}")
    if not config.get("roots"):
        problems.append("config is missing roots")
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

    Every connection is verified independently and gets its own copy of the
    sequence state, so activity on one connection cannot advance or replay
    another connection's sequence.  A connection that fails verification
    transmits no frames at all.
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
        if problems:
            results.append(
                {
                    "host": connection.get("host", ""),
                    "sent": [],
                    "last": state.get("last", 0),
                    "errors": problems,
                }
            )
            continue

        connection_state = copy.deepcopy(state)
        sent: list[int] = []
        for frame in frames:
            try:
                parsed = parse_frame(frame) if isinstance(frame, str) else dict(frame)
            except (TypeError, ValueError) as exc:
                problems.append(str(exc))
                continue

            seq = parsed.get("seq")
            if not check_sequence(connection_state, seq):
                problems.append(f"frame {seq} was rejected by the sequence check")
                continue
            sent.append(seq)

        results.append(
            {
                "host": connection.get("host", ""),
                "sent": sent,
                "last": connection_state.get("last", 0),
                "errors": problems,
            }
        )

    return {
        "ok": not any(item["errors"] for item in results),
        "errors": [],
        "connections": results,
    }
