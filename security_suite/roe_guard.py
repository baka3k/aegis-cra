#!/usr/bin/env python3
"""Deterministic Rules of Engagement (ROE) verifier, loopback policy proxy, and command guard."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import http.client
import ipaddress
import json
import os
import posixpath
import re
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml
from jsonschema import Draft202012Validator

ROOT_DIR = Path(__file__).resolve().parent.parent
ROE_SCHEMA_PATH = ROOT_DIR / "schemas" / "roe_manifest.schema.json"
SARIF_SCHEMA_PATH = ROOT_DIR / "schemas" / "cra_security_sarif.schema.json"

MAX_BODY_BYTES = 10 * 1024 * 1024  # 10 MiB
MAX_REPLAY_ENTRIES = 10000
MAX_CONCURRENT_CONNS = 64
CONNECT_TIMEOUT_S = 5.0
IDLE_TIMEOUT_S = 15.0

METADATA_NETWORKS = (
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fe80::/10"),
)

REDACTED_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "proxy-cookie",
    "x-api-key",
    "x-auth-token",
    "x-access-token",
    "x-session-token",
    "x-csrf-token",
}

SENSITIVE_SINGLETON_HEADERS = {"host", "content-length", "transfer-encoding"}

REDIRECT_STATUSES = {301, 302, 303, 307, 308}

BLOCKED_PAYLOAD_PATTERNS: Dict[str, List[re.Pattern[str]]] = {
    "time_based_sleep": [
        re.compile(r"\b(sleep|pg_sleep|waitfor\s+delay|benchmark)\s*\(", re.IGNORECASE),
    ],
    "state_changing_write": [
        re.compile(r"\b(insert\s+into|update\s+\w+\s+set|delete\s+from|drop\s+table|truncate\s+table)\b", re.IGNORECASE),
    ],
    "brute_force": [
        re.compile(r"(hydra|medusa|patator|clusterbomb|pitchfork)", re.IGNORECASE),
    ],
    "file_upload": [
        re.compile(r"multipart/form-data", re.IGNORECASE),
        re.compile(r"content-disposition\s*:\s*form-data.*filename=", re.IGNORECASE),
    ],
    "oob_ssrf": [
        re.compile(r"(interact\.sh|oast\.pro|oast\.live|oast\.site|oast\.online|burpcollaborator\.net|dnslog\.cn)", re.IGNORECASE),
    ],
    "dos_fuzz": [
        re.compile(r"(slowloris|loic|hoic|wrk|siege)", re.IGNORECASE),
    ],
}

FORBIDDEN_NUCLEI_TAGS = {"tcp", "network", "dns", "ssl", "javascript", "code", "file"}
FORBIDDEN_CMD_FLAGS = {
    "-config",
    "-proxy",
    "-http-proxy",
    "-p",
    "-interactsh-server",
    "-o",
    "-output",
    "-l",
    "-list",
}


class ROEError(Exception):
    """Raised when ROE verification or policy checks fail."""


def _require_regular_non_symlink(path: Path, label: str) -> None:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise ROEError(f"{label} missing or unreadable: {path} ({exc})") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ROEError(f"{label} must be a regular non-symlink file: {path}")


def _parse_iso_utc(value: str) -> dt.datetime:
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    parsed = dt.datetime.fromisoformat(raw)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def is_manifest_expired(manifest: Dict[str, Any], now: Optional[dt.datetime] = None) -> bool:
    ts = now or dt.datetime.now(dt.timezone.utc)
    try:
        exp = _parse_iso_utc(str(manifest["expiry_timestamp"]))
    except Exception:
        return True
    return ts >= exp


def validate_roe_schema(manifest: Dict[str, Any], schema_path: Path = ROE_SCHEMA_PATH) -> List[str]:
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema)
    return [err.message for err in validator.iter_errors(manifest)]


def verify_roe_manifest(
    manifest_path: Path,
    allowed_signers_path: Path,
    namespace: str,
    schema_path: Path = ROE_SCHEMA_PATH,
) -> Tuple[Dict[str, Any], str]:
    """Verify non-symlink regular files, JSON schema, expiry, and OpenSSH detached signature."""
    _require_regular_non_symlink(manifest_path, "manifest")
    _require_regular_non_symlink(allowed_signers_path, "allowed_signers")

    raw_bytes = manifest_path.read_bytes()
    manifest_sha = hashlib.sha256(raw_bytes).hexdigest()

    try:
        manifest = yaml.safe_load(raw_bytes.decode("utf-8"))
    except Exception as exc:
        raise ROEError(f"Failed to parse ROE manifest: {exc}") from exc
    if not isinstance(manifest, dict):
        raise ROEError("ROE manifest must be a YAML/JSON object")

    errors = validate_roe_schema(manifest, schema_path=schema_path)
    if errors:
        raise ROEError(f"ROE manifest schema validation failed: {'; '.join(errors)}")

    if is_manifest_expired(manifest):
        raise ROEError(f"ROE manifest expired at {manifest.get('expiry_timestamp')}")

    sig_path = Path(str(manifest["signature_path"]))
    if not sig_path.is_absolute():
        sig_path = (manifest_path.parent / sig_path).resolve(strict=False)
    _require_regular_non_symlink(sig_path, "signature_path")

    cmd = [
        "ssh-keygen",
        "-Y",
        "verify",
        "-f",
        str(allowed_signers_path),
        "-I",
        str(manifest["approver"]),
        "-n",
        namespace,
        "-s",
        str(sig_path),
    ]
    try:
        proc = subprocess.run(
            cmd,
            input=raw_bytes,
            capture_output=True,
            timeout=10,
            check=False,
        )
    except Exception as exc:
        raise ROEError(f"ssh-keygen signature verification failed to run: {exc}") from exc

    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or b"").decode("utf-8", errors="ignore").strip()
        raise ROEError(f"OpenSSH signature verification failed: {detail}")

    return manifest, f"{manifest_path.name}#{manifest_sha}"


def _parse_ip_literal(host: str) -> Optional[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Parse standard, IPv4-mapped IPv6, decimal, hex, and octal IPv4 host literals."""
    h = host.strip().strip("[]")
    try:
        ip = ipaddress.ip_address(h)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
        return ip
    except ValueError:
        pass
    # Alternate IPv4 encodings (e.g., decimal 2852039166, hex 0xa9fea9fe, octal 0251.0376.0251.0376)
    try:
        packed = socket.inet_aton(h)
        return ipaddress.IPv4Address(packed)
    except OSError:
        return None


def _is_metadata_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return any(ip in net for net in METADATA_NETWORKS)


def resolve_and_validate_host(
    host: str,
    port: int,
    env: str,
    allow_private_upstream: bool = False,
) -> str:
    """Resolve host ONCE, validate EVERY IP against policy, and return the pinned IP string."""
    if env == "production" and allow_private_upstream:
        raise ROEError("allow_private_upstream is forbidden in production")

    literal = _parse_ip_literal(host)
    candidates: List[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    if literal is not None:
        candidates.append(literal)
    else:
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise ROEError(f"DNS resolution failed for {host}: {exc}") from exc
        for info in infos:
            addr = info[4][0]
            ip = ipaddress.ip_address(addr)
            if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
                ip = ip.ipv4_mapped
            candidates.append(ip)

    if not candidates:
        raise ROEError(f"No IP addresses resolved for {host}")

    for ip in candidates:
        if _is_metadata_ip(ip):
            raise ROEError(f"Blocked metadata/link-local IP: {ip}")
        if env == "production" and not ip.is_global:
            raise ROEError(f"Blocked non-global IP in production: {ip}")
        if env != "production" and not allow_private_upstream and not ip.is_global:
            raise ROEError(f"Blocked non-global IP: {ip}")

    return str(candidates[0])


def normalize_url_path(raw_path: str) -> str:
    """Iteratively percent-decode and normalize path to prevent traversal bypasses."""
    path = raw_path.split("?", 1)[0].split("#", 1)[0] or "/"
    prev = None
    for _ in range(3):
        decoded = urllib.parse.unquote(path)
        if decoded == prev:
            break
        prev = decoded
        path = decoded
    # Normalize Windows-style backslashes and strip semicolon path parameters
    path = path.replace("\\", "/")
    segments = [seg.split(";", 1)[0] for seg in path.split("/")]
    path = "/".join(segments)
    if not path.startswith("/"):
        path = "/" + path
    norm = posixpath.normpath(path)
    if not norm.startswith("/"):
        norm = "/" + norm
    return norm


def _decode_for_inspection(raw_value: str, rounds: int = 3) -> str:
    val = raw_value
    prev = None
    for _ in range(rounds):
        decoded = urllib.parse.unquote_plus(val)
        if decoded == prev:
            break
        prev = decoded
        val = decoded
    return val


def _lower_headers(headers: Dict[str, str]) -> Dict[str, str]:
    return {k.lower(): v for k, v in headers.items()}


def host_matches_allowlist(host: str, port: int, allowlist: List[str]) -> bool:
    h_low = host.lower().strip("[]")
    hp = f"{h_low}:{port}"
    for entry in allowlist:
        e_low = entry.lower()
        if e_low == h_low or e_low == hp:
            return True
    return False


def path_is_excluded(norm_path: str, excluded_paths: List[str]) -> bool:
    for ex in excluded_paths:
        ex_norm = normalize_url_path(ex)
        if norm_path == ex_norm or norm_path.startswith(ex_norm.rstrip("/") + "/"):
            return True
    return False


def detect_blocked_payload(
    text: str,
    blocked_classes: List[str],
) -> Optional[str]:
    for cls in blocked_classes:
        for pat in BLOCKED_PAYLOAD_PATTERNS.get(cls, []):
            if pat.search(text):
                return cls
    return None


def redact_url(raw_url: str) -> str:
    parsed = urllib.parse.urlsplit(raw_url)
    host = parsed.hostname or ""
    if parsed.port:
        host = f"{host}:{parsed.port}"
    query = "<REDACTED>" if parsed.query else ""
    return urllib.parse.urlunsplit((parsed.scheme, host, parsed.path, query, ""))


def redact_headers(headers: Dict[str, str]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for k, v in headers.items():
        if k.lower() in REDACTED_HEADERS:
            out[k] = "<REDACTED>"
        else:
            out[k] = v
    return out


class TokenBucket:
    """Thread-safe token bucket rate limiter enforcing max_rps."""

    def __init__(self, rps: float) -> None:
        self.rps = max(float(rps), 0.1)
        self.capacity = max(1.0, self.rps)
        self.tokens = self.capacity
        self.last = time.monotonic()
        self._lock = threading.Lock()

    def allow(self) -> bool:
        with self._lock:
            now = time.monotonic()
            elapsed = max(0.0, now - self.last)
            self.last = now
            self.tokens = min(self.capacity, self.tokens + elapsed * self.rps)
            if self.tokens >= 1.0:
                self.tokens -= 1.0
                return True
            return False


class AuditAndReplayStore:
    """Thread-safe append-only SHA-256 JSONL audit logger and atomic staging_replay.sarif writer."""

    def __init__(self, audit_log: Path, replay_out: Path, roe_ref: str, env: str, surface: str) -> None:
        self.audit_log = audit_log
        self.replay_out = replay_out
        self.roe_ref = roe_ref
        self.env = env
        self.surface = surface
        self._lock = threading.Lock()
        self._prev_sha256 = "0" * 64
        self._replay_results: List[Dict[str, Any]] = []
        self.audit_log.parent.mkdir(parents=True, exist_ok=True)
        self.replay_out.parent.mkdir(parents=True, exist_ok=True)

    def log_event(self, event: Dict[str, Any]) -> None:
        with self._lock:
            record = {
                "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(),
                "roe_ref": self.roe_ref,
                "prev_entry_sha256": self._prev_sha256,
                **event,
            }
            line = json.dumps(record, sort_keys=True, ensure_ascii=False)
            digest = hashlib.sha256(line.encode("utf-8")).hexdigest()
            record["entry_sha256"] = digest
            self._prev_sha256 = digest
            final_line = json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n"
            with self.audit_log.open("a", encoding="utf-8") as fh:
                fh.write(final_line)
                fh.flush()

    def append_replay(self, reason: str, method: str, safe_url: str) -> None:
        with self._lock:
            if len(self._replay_results) >= MAX_REPLAY_ENTRIES:
                return
            fk = hashlib.sha256(f"{safe_url}|{method}|{reason}".encode("utf-8")).hexdigest()
            tid = hashlib.sha256(f"roe_guard|{reason}|{safe_url}".encode("utf-8")).hexdigest()
            result = {
                "ruleId": f"roe_guard/{reason}",
                "level": "warning",
                "message": {"text": f"Blocked in {self.env}: {method} {safe_url} ({reason})"},
                "properties": {
                    "cra_security": {
                        "finding_key": fk,
                        "tool_instance_id": tid,
                        "detected_by": ["roe_guard"],
                        "environment": self.env,
                        "surface": self.surface,
                        "surface_mode": "pentest",
                        "status": "blocked_pending_replay",
                        "cwe_ids": [],
                        "cve_ids": [],
                        "affected_component_purl": None,
                        "affected_component_cpe": None,
                        "roe_ref": self.roe_ref,
                        "remediation_ref": [],
                        "evidence": {"reason": reason, "method": method, "url": safe_url},
                        "cra_mappings": [],
                        "kb_snapshot": {
                            "vuln_db_updated_at": None,
                            "frameworks_updated_at": None,
                            "vuln_db_stale": False,
                            "frameworks_stale": False,
                            "mcp_offline": True,
                        },
                    }
                },
            }
            self._replay_results.append(result)
            sarif = {
                "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {"driver": {"name": "roe_guard", "version": "0.1.0"}},
                        "results": self._replay_results,
                    }
                ],
            }
            fd, tmp_name = tempfile.mkstemp(dir=str(self.replay_out.parent), prefix=".replay.", suffix=".tmp")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    json.dump(sarif, fh, indent=2, ensure_ascii=False)
                os.replace(tmp_name, self.replay_out)
            except Exception:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
                raise


class ROEPolicy:
    """Evaluates HTTP requests against a verified ROE manifest."""

    def __init__(
        self,
        manifest: Dict[str, Any],
        roe_ref: str,
        store: AuditAndReplayStore,
        kill_file: Optional[Path] = None,
        allow_private_upstream: bool = False,
        mitm_enabled: bool = False,
    ) -> None:
        if manifest["env"] == "production" and allow_private_upstream:
            raise ROEError("--allow-private-upstream is forbidden in production")
        if kill_file is not None and not kill_file.is_absolute():
            raise ROEError("--kill-file must be an absolute path")
        self.manifest = manifest
        self.env = str(manifest["env"])
        self.roe_ref = roe_ref
        self.store = store
        self.kill_file = kill_file
        self.allow_private_upstream = allow_private_upstream
        self.mitm_enabled = mitm_enabled
        self.bucket = TokenBucket(float(manifest["max_rps"]))

    def kill_switch_active(self) -> bool:
        if os.environ.get("ROE_KILL_SWITCH") == "1":
            return True
        if self.kill_file is not None and self.kill_file.exists():
            return True
        return False

    def evaluate_request(
        self,
        method: str,
        raw_url: str,
        headers: Dict[str, str],
        body: bytes = b"",
    ) -> Tuple[int, str, Optional[str]]:
        """Return (http_status, reason, pinned_ip). status == 200 means allowed."""
        if self.kill_switch_active():
            return 503, "kill_switch_active", None

        if is_manifest_expired(self.manifest):
            return 403, "roe_expired", None

        if not self.bucket.allow():
            return 429, "rate_limit_exceeded", None

        hdrs = _lower_headers(headers)
        method_up = method.upper()
        if method_up == "CONNECT":
            if self.env == "production" and not self.mitm_enabled:
                return 403, "https_connect_blocked_no_mitm_ca", None
            try:
                authority = urllib.parse.urlsplit(f"//{raw_url}")
                host = authority.hostname or ""
                port = authority.port if authority.port is not None else 443
            except ValueError:
                return 403, "out_of_scope_host", None
            if not host or not host_matches_allowlist(host, port, self.manifest["target_allowlist"]):
                return 403, "out_of_scope_host", None
            try:
                pinned_ip = resolve_and_validate_host(host, port, self.env, self.allow_private_upstream)
            except ROEError:
                return 403, "blocked_ip", None
            return 200, "allowed", pinned_ip

        parsed = urllib.parse.urlsplit(raw_url)
        host = parsed.hostname or hdrs.get("host", "").split(":", 1)[0]
        scheme = (parsed.scheme or "http").lower()
        try:
            port = parsed.port or (443 if scheme == "https" else 80)
        except ValueError:
            return 403, "out_of_scope_host", None

        if not host or not host_matches_allowlist(host, port, self.manifest["target_allowlist"]):
            return 403, "out_of_scope_host", None

        allowed_methods = [m.upper() for m in self.manifest["allowed_http_methods"]]
        override = (hdrs.get("x-http-method-override") or hdrs.get("x-method-override") or "").upper()
        if method_up not in allowed_methods or (override and override not in allowed_methods):
            return 403, "disallowed_http_method", None

        norm_path = normalize_url_path(parsed.path or "/")
        if path_is_excluded(norm_path, self.manifest["excluded_paths"]):
            return 403, "excluded_path", None

        # Payload class inspection across decoded URL, query, content-type/headers, and full bounded body
        decoded_url = _decode_for_inspection(raw_url)
        inspect_blob = "\n".join(
            [
                raw_url,
                decoded_url,
                hdrs.get("content-type", ""),
                hdrs.get("content-disposition", ""),
                body[:MAX_BODY_BYTES].decode("utf-8", errors="ignore"),
            ]
        )
        blocked_cls = detect_blocked_payload(inspect_blob, self.manifest["blocked_payload_classes"])
        if blocked_cls is not None:
            return 403, f"blocked_payload:{blocked_cls}", None

        try:
            pinned_ip = resolve_and_validate_host(host, port, self.env, self.allow_private_upstream)
        except ROEError:
            return 403, "blocked_ip", None

        return 200, "allowed", pinned_ip


class ROEProxyServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: Tuple[str, int], policy: ROEPolicy) -> None:
        self.policy = policy
        self.conn_sem = threading.Semaphore(MAX_CONCURRENT_CONNS)
        super().__init__(server_address, ROEProxyHandler)


class ROEProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_error_json(self, status: int, reason: str) -> None:
        payload = json.dumps({"error": reason, "status": status}).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)

    def _audit_and_reject(
        self,
        status: int,
        reason: str,
        method: str,
        raw_url: str,
        headers_dict: Dict[str, str],
        body: bytes = b"",
    ) -> None:
        safe_url = redact_url(raw_url)
        try:
            self.server.policy.store.log_event(
                {
                    "action": "blocked",
                    "status": status,
                    "reason": reason,
                    "method": method,
                    "url": safe_url,
                    "headers": redact_headers(headers_dict),
                    "body_sha256": hashlib.sha256(body).hexdigest() if body else None,
                }
            )
            if status == 403:
                self.server.policy.store.append_replay(reason, method, safe_url)
        except Exception:
            self._send_error_json(503, "audit_write_failed")
            return
        self._send_error_json(status, reason)

    def _handle_any(self) -> None:
        if not self.server.conn_sem.acquire(blocking=False):
            self._send_error_json(503, "too_many_connections")
            return
        try:
            self.connection.settimeout(IDLE_TIMEOUT_S)
            seen_singletons: set[str] = set()
            headers_dict: Dict[str, str] = {}
            for k, v in self.headers.items():
                kl = k.lower()
                if kl in SENSITIVE_SINGLETON_HEADERS:
                    if kl in seen_singletons:
                        self._send_error_json(400, f"duplicate_header:{kl}")
                        return
                    seen_singletons.add(kl)
                headers_dict[kl] = v

            if "transfer-encoding" in headers_dict:
                self._send_error_json(501, "transfer_encoding_not_supported")
                return

            length_raw = headers_dict.get("content-length")
            body = b""
            if length_raw is not None:
                try:
                    length = int(length_raw)
                except ValueError:
                    self._send_error_json(400, "invalid_content_length")
                    return
                if length < 0:
                    self._send_error_json(400, "invalid_content_length")
                    return
                if length > MAX_BODY_BYTES:
                    self._send_error_json(413, "body_too_large")
                    return
                body = self.rfile.read(length) if length > 0 else b""

            status, reason, pinned_ip = self.server.policy.evaluate_request(
                self.command, self.path, headers_dict, body
            )
            if status != 200 or pinned_ip is None:
                self._audit_and_reject(status, reason, self.command, self.path, headers_dict, body)
                return

            if self.command.upper() == "CONNECT":
                self._send_error_json(403, "connect_not_implemented_without_mitm")
                return

            parsed = urllib.parse.urlsplit(self.path)
            host = parsed.hostname or headers_dict.get("host", "").split(":", 1)[0]
            scheme = (parsed.scheme or "http").lower()
            port = parsed.port or (443 if scheme == "https" else 80)
            target_path = parsed.path or "/"
            if parsed.query:
                target_path = f"{target_path}?{parsed.query}"

            fwd_headers = {
                k: v
                for k, v in headers_dict.items()
                if k.lower() not in ("proxy-connection", "proxy-authorization", "connection", "transfer-encoding", "host")
            }
            fwd_headers["Host"] = parsed.netloc or host

            sock = socket.create_connection((pinned_ip, port), timeout=CONNECT_TIMEOUT_S)
            sock.settimeout(IDLE_TIMEOUT_S)
            if scheme == "https":
                ctx = ssl.create_default_context()
                sock = ctx.wrap_socket(sock, server_hostname=host)

            conn = http.client.HTTPConnection(host, port, timeout=IDLE_TIMEOUT_S)
            conn.sock = sock
            try:
                conn.request(self.command, target_path, body=body or None, headers=fwd_headers)
                resp = conn.getresponse()
                resp_body = resp.read(MAX_BODY_BYTES + 1)
                if len(resp_body) > MAX_BODY_BYTES:
                    self._send_error_json(502, "upstream_response_too_large")
                    return

                if resp.status in REDIRECT_STATUSES:
                    loc = resp.getheader("Location")
                    if loc:
                        abs_loc = urllib.parse.urljoin(self.path, loc)
                        loc_status, loc_reason, _ = self.server.policy.evaluate_request(
                            "GET", abs_loc, {}, b""
                        )
                        if loc_status != 200:
                            self._audit_and_reject(
                                403,
                                f"redirect_blocked:{loc_reason}",
                                self.command,
                                abs_loc,
                                headers_dict,
                                b"",
                            )
                            return

                safe_url = redact_url(self.path)
                self.server.policy.store.log_event(
                    {
                        "action": "allowed",
                        "status": resp.status,
                        "method": self.command,
                        "url": safe_url,
                        "headers": redact_headers(headers_dict),
                    }
                )
                self.send_response(resp.status, resp.reason)
                for hk, hv in resp.getheaders():
                    if hk.lower() in ("transfer-encoding", "connection", "content-length"):
                        continue
                    self.send_header(hk, hv)
                self.send_header("Content-Length", str(len(resp_body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(resp_body)
            finally:
                conn.close()
        except Exception:
            try:
                self._send_error_json(503, "proxy_fail_closed")
            except Exception:
                pass
        finally:
            self.server.conn_sem.release()

    def do_GET(self) -> None:
        self._handle_any()

    def do_HEAD(self) -> None:
        self._handle_any()

    def do_OPTIONS(self) -> None:
        self._handle_any()

    def do_POST(self) -> None:
        self._handle_any()

    def do_PUT(self) -> None:
        self._handle_any()

    def do_PATCH(self) -> None:
        self._handle_any()

    def do_DELETE(self) -> None:
        self._handle_any()

    def do_CONNECT(self) -> None:
        self._handle_any()


def check_cmd(manifest: Dict[str, Any], tool: str, args: List[str]) -> Tuple[bool, str]:
    """Validate non-LLM CLI tool execution against ROE rules."""
    env = str(manifest["env"])
    tool_low = tool.lower()
    if os.environ.get("NO_PROXY") or os.environ.get("no_proxy"):
        return False, "NO_PROXY env override is forbidden"

    if tool_low == "nmap":
        if env == "production":
            return False, "nmap is forbidden in production (no HTTP proxy support)"
        return True, "allowed_in_staging"

    if tool_low not in ("nuclei", "zap", "ffuf"):
        return False, f"Unsupported tool: {tool}"

    if env == "production":
        i = 0
        while i < len(args):
            tok = args[i]
            tok_low = tok.lower()
            base_flag = tok_low.split("=", 1)[0]
            # Normalize double-dash flags (--proxy -> -proxy) for uniform checking
            norm_flag = base_flag[1:] if base_flag.startswith("--") else base_flag
            if norm_flag in FORBIDDEN_CMD_FLAGS:
                return False, f"Forbidden bypass flag in production: {tok}"
            # Reject attached short bypass flags (e.g., -p8080, -oout.txt)
            if re.match(r"^-p\d+$", base_flag) or re.match(r"^-o[./~]", base_flag):
                return False, f"Forbidden bypass flag in production: {tok}"
            if tool_low == "nuclei" and norm_flag in ("-tags", "-type", "-pt", "-protocol"):
                val = tok.split("=", 1)[1] if "=" in tok else (args[i + 1] if i + 1 < len(args) else "")
                parts = {p.strip().lower() for p in val.split(",") if p.strip()}
                bad = parts & FORBIDDEN_NUCLEI_TAGS
                if bad:
                    return False, f"Forbidden non-HTTP nuclei protocol tag(s) in production: {sorted(bad)}"
            i += 1
    return True, "allowed"


def main() -> None:
    parser = argparse.ArgumentParser(description="ROE Guard: verifier, loopback proxy, and command guard")
    sub = parser.add_subparsers(dest="command", required=True)

    for name in ("verify", "proxy", "check-cmd"):
        sp = sub.add_parser(name)
        sp.add_argument("--manifest", type=Path, required=True)
        sp.add_argument("--allowed-signers", type=Path, required=True)
        sp.add_argument("--namespace", default="cra-roe")
        if name == "proxy":
            sp.add_argument("--listen", default="127.0.0.1:8899")
            sp.add_argument("--audit-log", type=Path, default=Path(".run/roe_audit.jsonl"))
            sp.add_argument("--replay-out", type=Path, default=Path(".run/staging_replay.sarif"))
            sp.add_argument("--kill-file", type=Path, default=None)
            sp.add_argument(
                "--surface",
                default="web-api",
                choices=[
                    "web-api",
                    "mobile",
                    "firmware-iot",
                    "cloud-iac",
                    "cicd-supply-chain",
                    "network-ot",
                    "binary-dynamic",
                ],
            )
            sp.add_argument("--allow-private-upstream", action="store_true")
            sp.add_argument("--mitm-ca", type=Path, default=None)
            sp.add_argument("--mitm-key", type=Path, default=None)
        elif name == "check-cmd":
            sp.add_argument("--tool", required=True, choices=["nmap", "nuclei", "zap", "ffuf"])
            sp.add_argument("tool_args", nargs=argparse.REMAINDER)

    args = parser.parse_args()
    try:
        manifest, roe_ref = verify_roe_manifest(args.manifest, args.allowed_signers, args.namespace)
    except ROEError as exc:
        print(f"ROE VERIFICATION FAILED: {exc}", file=sys.stderr)
        sys.exit(4)

    if args.command == "verify":
        print(json.dumps({"verified": True, "roe_ref": roe_ref, "env": manifest["env"]}))
        return

    if args.command == "check-cmd":
        t_args = list(args.tool_args)
        if t_args and t_args[0] == "--":
            t_args = t_args[1:]
        ok, msg = check_cmd(manifest, args.tool, t_args)
        print(json.dumps({"allowed": ok, "reason": msg, "tool": args.tool, "env": manifest["env"]}))
        sys.exit(0 if ok else 4)

    host, _, port_str = args.listen.partition(":")
    if host.strip().lower() not in ("127.0.0.1", "localhost", "::1"):
        try:
            ip_obj = ipaddress.ip_address(host.strip().strip("[]"))
            if not ip_obj.is_loopback:
                print(f"ROE POLICY ERROR: proxy must bind to a loopback address, got {host}", file=sys.stderr)
                sys.exit(4)
        except ValueError:
            print(f"ROE POLICY ERROR: proxy must bind to a loopback address, got {host}", file=sys.stderr)
            sys.exit(4)
    port = int(port_str) if port_str else 8899
    store = AuditAndReplayStore(args.audit_log, args.replay_out, roe_ref, manifest["env"], args.surface)
    try:
        policy = ROEPolicy(
            manifest,
            roe_ref,
            store,
            kill_file=args.kill_file,
            allow_private_upstream=args.allow_private_upstream,
            mitm_enabled=bool(args.mitm_ca and args.mitm_key),
        )
    except ROEError as exc:
        print(f"ROE POLICY ERROR: {exc}", file=sys.stderr)
        sys.exit(4)

    server = ROEProxyServer((host, port), policy)
    print(f"[roe_guard] Listening on http://{host}:{port} (env={manifest['env']}, roe_ref={roe_ref})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
