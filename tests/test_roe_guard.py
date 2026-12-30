"""Unit & security tests for roe_guard.py and ROE/SARIF schemas (P06 + P04 AC-3)."""

import datetime as dt
import json
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import yaml
from jsonschema import Draft202012Validator

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from security_suite import roe_guard


def _future_iso(hours: int = 24) -> str:
    return (dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=hours)).isoformat()


def _past_iso(hours: int = 2) -> str:
    return (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=hours)).isoformat()


def _make_signed_manifest(tmp_path: Path, manifest: dict, namespace: str = "cra-roe") -> tuple[Path, Path]:
    key = tmp_path / "approver_key"
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
        check=True,
    )
    pub = key.with_suffix(".pub").read_text(encoding="utf-8").strip()
    allowed = tmp_path / "allowed_signers"
    allowed.write_text(f"{manifest['approver']} {pub}\n", encoding="utf-8")

    manifest_path = tmp_path / "roe.yaml"
    sig_path = tmp_path / "roe.yaml.sig"
    manifest["signature_path"] = str(sig_path)
    manifest_bytes = yaml.safe_dump(manifest).encode("utf-8")
    manifest_path.write_bytes(manifest_bytes)

    subprocess.run(
        ["ssh-keygen", "-Y", "sign", "-f", str(key), "-n", namespace, str(manifest_path)],
        check=True,
    )
    # ssh-keygen -Y sign writes <manifest_path>.sig automatically
    return manifest_path, allowed


def _base_prod_manifest() -> dict:
    return {
        "env": "production",
        "approver": "sec-lead@example.com",
        "target_allowlist": ["app.example.com"],
        "excluded_paths": ["/admin", "/logout"],
        "allowed_http_methods": ["GET", "HEAD", "OPTIONS"],
        "max_rps": 5,
        "blocked_payload_classes": [
            "time_based_sleep",
            "state_changing_write",
            "brute_force",
            "file_upload",
            "oob_ssrf",
            "dos_fuzz",
        ],
        "expiry_timestamp": _future_iso(),
        "signature_path": "roe.yaml.sig",
    }


def test_roe_schema_rejects_prod_post_missing_sig_and_wildcard() -> None:
    bad_post = _base_prod_manifest()
    bad_post["allowed_http_methods"] = ["GET", "POST"]
    assert roe_guard.validate_roe_schema(bad_post)

    missing_sig = _base_prod_manifest()
    del missing_sig["signature_path"]
    assert roe_guard.validate_roe_schema(missing_sig)

    wildcard = _base_prod_manifest()
    wildcard["target_allowlist"] = ["*.example.com"]
    assert roe_guard.validate_roe_schema(wildcard)

    valid = _base_prod_manifest()
    assert roe_guard.validate_roe_schema(valid) == []


def test_verify_manifest_rejects_expired_symlink_and_bad_sig(tmp_path: Path) -> None:
    valid = _base_prod_manifest()
    manifest_path, allowed = _make_signed_manifest(tmp_path, valid)
    loaded, roe_ref = roe_guard.verify_roe_manifest(manifest_path, allowed, "cra-roe")
    assert loaded["env"] == "production"
    assert roe_ref.startswith("roe.yaml#")

    # Wrong namespace fails
    with pytest.raises(roe_guard.ROEError):
        roe_guard.verify_roe_manifest(manifest_path, allowed, "wrong-ns")

    # Symlink manifest fails
    link_path = tmp_path / "roe_link.yaml"
    link_path.symlink_to(manifest_path)
    with pytest.raises(roe_guard.ROEError):
        roe_guard.verify_roe_manifest(link_path, allowed, "cra-roe")

    # Expired manifest fails
    exp_dir = tmp_path / "exp"
    exp_dir.mkdir()
    expired = _base_prod_manifest()
    expired["expiry_timestamp"] = _past_iso()
    exp_path, exp_allowed = _make_signed_manifest(exp_dir, expired)
    with pytest.raises(roe_guard.ROEError):
        roe_guard.verify_roe_manifest(exp_path, exp_allowed, "cra-roe")


def test_proxy_blocks_scope_redirect_metadata_ips_methods_payloads_and_redacts_audit(tmp_path: Path) -> None:
    manifest = _base_prod_manifest()
    audit_log = tmp_path / "audit.jsonl"
    replay_out = tmp_path / "staging_replay.sarif"
    store = roe_guard.AuditAndReplayStore(audit_log, replay_out, "roe.yaml#abc", "production", "web-api")
    policy = roe_guard.ROEPolicy(manifest, "roe.yaml#abc", store)

    # Alternate metadata IP encodings
    for bad_host in ("169.254.169.254", "2852039166", "0xa9fea9fe", "0251.0376.0251.0376", "::ffff:169.254.169.254"):
        with pytest.raises(roe_guard.ROEError):
            roe_guard.resolve_and_validate_host(bad_host, 80, "production")

    # Out of scope
    st, reason, _ = policy.evaluate_request("GET", "http://evil.example.org/api", {})
    assert st == 403 and reason == "out_of_scope_host"

    # Disallowed method and override header
    st, reason, _ = policy.evaluate_request("POST", "http://app.example.com/api", {})
    assert st == 403 and reason == "disallowed_http_method"
    st, reason, _ = policy.evaluate_request("GET", "http://app.example.com/api", {"X-HTTP-Method-Override": "DELETE"})
    assert st == 403 and reason == "disallowed_http_method"

    # Excluded path with traversal encoding
    st, reason, _ = policy.evaluate_request("GET", "http://app.example.com/foo/%2e%2e/admin/users", {})
    assert st == 403 and reason == "excluded_path"

    # Blocked payload class
    st, reason, _ = policy.evaluate_request("GET", "http://app.example.com/search?q=1+AND+sleep(5)", {})
    assert st == 403 and reason.startswith("blocked_payload:")

    # Redaction check + SARIF replay schema validation
    store.log_event(
        {
            "action": "blocked",
            "status": 403,
            "reason": "test",
            "url": roe_guard.redact_url("http://app.example.com/api?token=SECRET123"),
            "headers": roe_guard.redact_headers({"Authorization": "Bearer TOPSECRET", "Cookie": "sid=xyz"}),
        }
    )
    audit_text = audit_log.read_text(encoding="utf-8")
    assert "TOPSECRET" not in audit_text
    assert "SECRET123" not in audit_text
    assert "sid=xyz" not in audit_text

    store.append_replay("out_of_scope_host", "GET", "http://evil.example.org/api")
    sarif = json.loads(replay_out.read_text(encoding="utf-8"))
    ext = sarif["runs"][0]["results"][0]["properties"]["cra_security"]
    schema = json.loads(roe_guard.SARIF_SCHEMA_PATH.read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(ext)


def test_proxy_blocks_prod_https_connect_without_mitm_ca(tmp_path: Path) -> None:
    manifest = _base_prod_manifest()
    store = roe_guard.AuditAndReplayStore(tmp_path / "a.jsonl", tmp_path / "r.sarif", "roe.yaml#1", "production", "web-api")
    policy = roe_guard.ROEPolicy(manifest, "roe.yaml#1", store, mitm_enabled=False)
    st, reason, _ = policy.evaluate_request("CONNECT", "app.example.com:443", {})
    assert st == 403 and reason == "https_connect_blocked_no_mitm_ca"


def test_proxy_rate_limit_429(tmp_path: Path) -> None:
    manifest = _base_prod_manifest()
    manifest["max_rps"] = 1
    store = roe_guard.AuditAndReplayStore(tmp_path / "a.jsonl", tmp_path / "r.sarif", "roe.yaml#1", "production", "web-api")
    policy = roe_guard.ROEPolicy(manifest, "roe.yaml#1", store)
    assert policy.bucket.allow() is True
    st, reason, _ = policy.evaluate_request("GET", "http://app.example.com/ok", {})
    assert st == 429 and reason == "rate_limit_exceeded"


def test_proxy_honors_kill_switch_env_and_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    manifest = _base_prod_manifest()
    kill_file = tmp_path / "roe.kill"
    store = roe_guard.AuditAndReplayStore(tmp_path / "a.jsonl", tmp_path / "r.sarif", "roe.yaml#1", "production", "web-api")
    policy = roe_guard.ROEPolicy(manifest, "roe.yaml#1", store, kill_file=kill_file)

    monkeypatch.setenv("ROE_KILL_SWITCH", "1")
    st, reason, _ = policy.evaluate_request("GET", "http://app.example.com/ok", {})
    assert st == 503 and reason == "kill_switch_active"

    monkeypatch.delenv("ROE_KILL_SWITCH", raising=False)
    kill_file.write_text("stop", encoding="utf-8")
    st, reason, _ = policy.evaluate_request("GET", "http://app.example.com/ok", {})
    assert st == 503 and reason == "kill_switch_active"


def test_check_cmd_blocks_nmap_and_bypass_flags_in_production(monkeypatch: pytest.MonkeyPatch) -> None:
    manifest = _base_prod_manifest()
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)

    ok, msg = roe_guard.check_cmd(manifest, "nmap", ["-sV", "app.example.com"])
    assert ok is False and "nmap" in msg

    ok, _ = roe_guard.check_cmd(manifest, "nuclei", ["-tags", "tcp,http"])
    assert ok is False

    ok, _ = roe_guard.check_cmd(manifest, "nuclei", ["-config", "/tmp/evil.yaml"])
    assert ok is False

    ok, _ = roe_guard.check_cmd(manifest, "nuclei", ["-u", "https://app.example.com", "-tags", "http"])
    assert ok is True

    # Double-dash bypass flags and attached port flag are blocked
    ok, _ = roe_guard.check_cmd(manifest, "nuclei", ["--proxy", "http://127.0.0.1:8080"])
    assert ok is False
    ok, _ = roe_guard.check_cmd(manifest, "nuclei", ["--tags", "tcp"])
    assert ok is False
    ok, _ = roe_guard.check_cmd(manifest, "nuclei", ["-p8080"])
    assert ok is False

    monkeypatch.setenv("NO_PROXY", "*")
    ok, _ = roe_guard.check_cmd(manifest, "nuclei", ["-u", "https://app.example.com"])
    assert ok is False


def test_proxy_case_insensitive_headers_encoded_payload_and_hash_chain(tmp_path: Path) -> None:
    manifest = _base_prod_manifest()
    audit_log = tmp_path / "audit_chain.jsonl"
    replay_out = tmp_path / "replay_chain.sarif"
    store = roe_guard.AuditAndReplayStore(audit_log, replay_out, "roe.yaml#chain", "production", "web-api")
    policy = roe_guard.ROEPolicy(manifest, "roe.yaml#chain", store)

    # Lowercase method-override header MUST still be blocked
    st, reason, _ = policy.evaluate_request("GET", "http://app.example.com/api", {"x-http-method-override": "DELETE"})
    assert st == 403 and reason == "disallowed_http_method"

    # Lowercase content-type header MUST still be blocked
    st, reason, _ = policy.evaluate_request("GET", "http://app.example.com/upload", {"content-type": "multipart/form-data; boundary=abc"})
    assert st == 403 and reason == "blocked_payload:file_upload"

    # Percent-encoded payload MUST still be blocked
    st, reason, _ = policy.evaluate_request("GET", "http://app.example.com/search?q=1+AND+sleep%285%29", {})
    assert st == 403 and reason == "blocked_payload:time_based_sleep"

    # Backslash traversal normalization
    st, reason, _ = policy.evaluate_request("GET", "http://app.example.com/foo\\..\\admin/users", {})
    assert st == 403 and reason == "excluded_path"

    # IPv6 CONNECT authority parses cleanly and is rejected when out of scope
    st, reason, _ = policy.evaluate_request("CONNECT", "[::1]:443", {})
    assert st == 403 and reason == "https_connect_blocked_no_mitm_ca"

    # Audit log hash chain links consecutive entries
    store.log_event({"action": "blocked", "status": 403, "reason": "r1"})
    store.log_event({"action": "blocked", "status": 403, "reason": "r2"})
    lines = [json.loads(line) for line in audit_log.read_text(encoding="utf-8").splitlines()]
    assert len(lines) == 2
    assert lines[0]["prev_entry_sha256"] == "0" * 64
    assert lines[1]["prev_entry_sha256"] == lines[0]["entry_sha256"]


@pytest.mark.parametrize("surface", ["cloud-iac", "cicd-supply-chain", "network-ot", "binary-dynamic"])
def test_new_surfaces_preserve_production_blocks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, surface: str
) -> None:
    manifest = _base_prod_manifest()
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)

    replay_out = tmp_path / f"{surface}_replay.sarif"
    store = roe_guard.AuditAndReplayStore(tmp_path / f"{surface}_audit.jsonl", replay_out, "roe.yaml#1", "production", surface)
    store.append_replay("disallowed_non_http_probe", "GET", "http://app.example.com/probe")
    sarif = json.loads(replay_out.read_text(encoding="utf-8"))
    ext = sarif["runs"][0]["results"][0]["properties"]["cra_security"]
    assert ext["surface"] == surface
    schema = json.loads(roe_guard.SARIF_SCHEMA_PATH.read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(ext)

    ok, msg = roe_guard.check_cmd(manifest, "nmap", ["-sV", "app.example.com"])
    assert ok is False and "nmap" in msg

    ok, _ = roe_guard.check_cmd(manifest, "nuclei", ["-tags", "network,mqtt"])
    assert ok is False
