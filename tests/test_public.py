"""Public tests for the syslog over TLS forwarding helpers."""

import pytest

from syslogtls import (
    check_cert_chain,
    check_hostname,
    check_sequence,
    parse_frame,
    send_batch,
)

ALLOWED = "TLS_AES_256_GCM_SHA384"
NOW = "2026-11-19T12:00:00Z"

ROOT = {
    "subject": "CN=Public Root CA",
    "issuer": "CN=Public Root CA",
    "serial": "1",
    "not_before": "2026-01-01T00:00:00Z",
    "not_after": "2027-01-01T00:00:00Z",
    "san": [],
}


def _leaf(host: str, issuer: str = ROOT["subject"]) -> dict:
    return {
        "subject": "CN=" + host,
        "issuer": issuer,
        "serial": "2",
        "not_before": "2026-01-01T00:00:00Z",
        "not_after": "2027-01-01T00:00:00Z",
        "san": [host],
    }


def _frame(seq: int) -> dict:
    return {
        "seq": seq,
        "time": "2026-11-19T11:00:00Z",
        "message": "audit event " + str(seq),
    }


def _config(hosts: list[str]) -> dict:
    return {
        "connections": [
            {
                "host": host,
                "chain": [_leaf(host)],
                "ciphersuite": ALLOWED,
            }
            for host in hosts
        ],
        "roots": [ROOT],
        "policy": {"allowed_ciphersuites": [ALLOWED]},
        "now": NOW,
    }


def test_parse_frame_reads_fields_and_rejects_bad_sequences():
    parsed = parse_frame("7 2026-11-19T09:00:00Z login accepted")
    assert parsed["seq"] == 7
    assert parsed["time"].isoformat() == "2026-11-19T09:00:00+00:00"
    assert parsed["message"] == "login accepted"

    for bad in (
        "0 2026-11-19T09:00:00Z login accepted",
        "-2 2026-11-19T09:00:00Z login accepted",
        "abc 2026-11-19T09:00:00Z login accepted",
    ):
        with pytest.raises(ValueError):
            parse_frame(bad)


def test_cert_chain_requires_a_trusted_anchor():
    assert check_cert_chain([_leaf("log.example.com")], [ROOT]) == []

    rogue = _leaf("log.example.com", issuer="CN=Rogue Root CA")
    assert check_cert_chain([rogue], [ROOT])


def test_hostname_mismatch_is_rejected():
    cert = _leaf("log.example.com")
    assert check_hostname(cert, "log.example.com") is True
    assert check_hostname(cert, "audit.example.com") is False


def test_sequence_duplicate_is_rejected():
    state = {"last": 2}

    assert check_sequence(state, 3) is True
    assert check_sequence(state, 3) is False


def test_two_connections_keep_independent_sequences():
    config = _config(["alpha.example.com", "beta.example.com"])
    frames = [_frame(1), _frame(2), _frame(3)]

    result = send_batch(frames, {"last": 0}, config)

    assert [item["sent"] for item in result["connections"]] == [
        [1, 2, 3],
        [1, 2, 3],
    ]