#!/usr/bin/env python3
"""Local CertChain PQ prototype backend (Python stdlib HTTP + SQLite)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from datetime import date, datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote, unquote, urlparse

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa


ROOT = Path(__file__).resolve().parent
DATA_DIR = ROOT / "data"
DB_PATH = DATA_DIR / "certchain.sqlite3"
KEY_PATH = DATA_DIR / "mldsa65-seed.bin"
HTML_PATH = ROOT / "CertChain.html"
HOST = os.environ.get("CERTCHAIN_HOST", "127.0.0.1")
PORT = int(os.environ.get("CERTCHAIN_PORT", "8000"))
ADMIN_USER = os.environ.get("CERTCHAIN_ADMIN_USER", "admin")
ADMIN_PASSWORD = os.environ.get("CERTCHAIN_ADMIN_PASSWORD", "1234")
SIGNING_CONTEXT = b"CertChain PQ certificate v1"
KEY_LOCK = threading.Lock()
PRIVATE_KEY = None


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def canonical_json(value: dict) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def get_private_key():
    global PRIVATE_KEY
    if PRIVATE_KEY is not None:
        return PRIVATE_KEY
    with KEY_LOCK:
        if PRIVATE_KEY is not None:
            return PRIVATE_KEY
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        if KEY_PATH.exists():
            seed = KEY_PATH.read_bytes()
            if len(seed) != 32:
                raise RuntimeError(f"Signing key at {KEY_PATH} must contain exactly 32 bytes")
            PRIVATE_KEY = mldsa.MLDSA65PrivateKey.from_seed_bytes(seed)
        else:
            PRIVATE_KEY = mldsa.MLDSA65PrivateKey.generate()
            seed = PRIVATE_KEY.private_bytes_raw()
            fd = os.open(KEY_PATH, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as key_file:
                key_file.write(seed)
        return PRIVATE_KEY


def connect_db() -> sqlite3.Connection:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DB_PATH, timeout=15)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


@contextmanager
def database():
    connection = connect_db()
    try:
        with connection:
            yield connection
    finally:
        connection.close()


def initialize_db() -> None:
    with database() as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS certificates (
                row_id INTEGER PRIMARY KEY AUTOINCREMENT,
                certificate_id TEXT NOT NULL UNIQUE,
                student_name TEXT NOT NULL,
                qualification TEXT NOT NULL,
                issuer TEXT NOT NULL,
                issue_date TEXT NOT NULL,
                payload TEXT NOT NULL,
                signature TEXT NOT NULL,
                previous_hash TEXT NOT NULL,
                transaction_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)
        db.execute("CREATE INDEX IF NOT EXISTS idx_certificates_id ON certificates(certificate_id)")


def issue_certificate(student_name: str, qualification: str, issuer: str, issue_date: str) -> dict:
    certificate_id = f"CC-{date.today().year}-{uuid.uuid4().hex[:6].upper()}"
    issued_at = utc_now()
    payload_obj = {
        "certificate_id": certificate_id,
        "student_name": student_name,
        "qualification": qualification,
        "issuer": issuer,
        "issue_date": issue_date,
        "issued_at": issued_at,
        "algorithm": "ML-DSA-65",
    }
    payload = canonical_json(payload_obj)
    payload_bytes = payload.encode("utf-8")
    signature_bytes = get_private_key().sign(payload_bytes, context=SIGNING_CONTEXT)
    signature = base64.b64encode(signature_bytes).decode("ascii")

    with database() as db:
        db.execute("BEGIN IMMEDIATE")
        previous = db.execute("SELECT transaction_hash FROM certificates ORDER BY row_id DESC LIMIT 1").fetchone()
        previous_hash = previous["transaction_hash"] if previous else "0" * 64
        transaction_hash = hashlib.sha256(
            bytes.fromhex(previous_hash) + payload_bytes + signature_bytes
        ).hexdigest()
        db.execute("""
            INSERT INTO certificates
            (certificate_id, student_name, qualification, issuer, issue_date,
             payload, signature, previous_hash, transaction_hash, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            certificate_id, student_name, qualification, issuer, issue_date,
            payload, signature, previous_hash, transaction_hash, issued_at,
        ))
    return {
        **payload_obj,
        "signature": signature,
        "previous_hash": previous_hash,
        "transaction_hash": transaction_hash,
    }


def verify_certificate(certificate_id: str) -> dict | None:
    certificate_id = certificate_id.upper()
    with database() as db:
        row = db.execute("SELECT * FROM certificates WHERE certificate_id = ?", (certificate_id,)).fetchone()
        if row is None:
            return None
        payload_bytes = row["payload"].encode("utf-8")
        try:
            signature_bytes = base64.b64decode(row["signature"], validate=True)
            get_private_key().public_key().verify(signature_bytes, payload_bytes, context=SIGNING_CONTEXT)
            signature_valid = True
        except (InvalidSignature, ValueError):
            signature_valid = False

        rows = db.execute("SELECT * FROM certificates ORDER BY row_id").fetchall()
        ledger_valid = True
        expected_previous = "0" * 64
        target_row_seen = False
        for entry in rows:
            try:
                entry_signature = base64.b64decode(entry["signature"], validate=True)
                expected_hash = hashlib.sha256(
                    bytes.fromhex(expected_previous)
                    + entry["payload"].encode("utf-8")
                    + entry_signature
                ).hexdigest()
            except (ValueError, TypeError):
                ledger_valid = False
                break
            if entry["previous_hash"] != expected_previous or entry["transaction_hash"] != expected_hash:
                ledger_valid = False
                break
            expected_previous = expected_hash
            if entry["certificate_id"] == certificate_id:
                target_row_seen = True
                break

    try:
        payload_obj = json.loads(row["payload"])
    except json.JSONDecodeError:
        payload_obj = {}
        signature_valid = False
    valid = signature_valid and ledger_valid and target_row_seen
    return {
        "valid": valid,
        "signature_valid": signature_valid,
        "ledger_valid": ledger_valid and target_row_seen,
        "algorithm": "ML-DSA-65",
        "certificate": payload_obj if valid else None,
        "certificate_id": certificate_id,
        "transaction_hash": row["transaction_hash"],
        "verification_url": f"/verify/{quote(certificate_id)}",
    }


def list_certificates() -> list[dict]:
    with database() as db:
        rows = db.execute("""
            SELECT certificate_id, student_name, qualification, issuer, issue_date,
                   created_at, transaction_hash
            FROM certificates ORDER BY row_id DESC
        """).fetchall()
    return [dict(row) for row in rows]


def seed_examples() -> None:
    with database() as db:
        count = db.execute("SELECT COUNT(*) AS count FROM certificates").fetchone()["count"]
    if count:
        return
    issue_certificate("Alex Morgan", "Bachelor of Computer Science", "Northstar University", "2025-05-15")
    issue_certificate("Sam Taylor", "Bachelor of Information Technology", "Northstar University", "2025-05-22")


class CertChainHandler(BaseHTTPRequestHandler):
    server_version = "CertChainPrototype/1.0"

    def log_message(self, format: str, *args) -> None:
        print("%s - %s" % (self.address_string(), format % args))

    def send_json(self, status: int, value: dict | list, headers: dict[str, str] | None = None) -> None:
        data = json.dumps(value, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        for name, content in (headers or {}).items():
            self.send_header(name, content)
        self.end_headers()
        self.wfile.write(data)

    def send_html(self) -> None:
        data = HTML_PATH.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def admin_authorized(self) -> bool:
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Basic "):
            return False
        try:
            supplied = base64.b64decode(auth[6:], validate=True).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return False
        expected = f"{ADMIN_USER}:{ADMIN_PASSWORD}"
        return hmac.compare_digest(supplied, expected)

    def require_admin(self) -> bool:
        if self.admin_authorized():
            return True
        self.send_json(401, {"error": "Sign in to the issuer portal."}, {
            "WWW-Authenticate": 'Basic realm="CertChain Issuer"',
        })
        return False

    def read_json(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0 or length > 64_000:
            raise ValueError("Request must contain a JSON body under 64 KB.")
        raw = self.rfile.read(length)
        value = json.loads(raw.decode("utf-8"))
        if not isinstance(value, dict):
            raise ValueError("Request body must be a JSON object.")
        return value

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/" or re.fullmatch(r"/verify/CC-\d{4}-[A-F0-9]{6}", path, re.I):
            self.send_html()
            return
        if path == "/api/health":
            self.send_json(200, {"ok": True, "algorithm": "ML-DSA-65", "database": "SQLite"})
            return
        if path == "/api/public-key":
            public_key = get_private_key().public_key().public_bytes_raw()
            self.send_json(200, {
                "algorithm": "ML-DSA-65",
                "public_key": base64.b64encode(public_key).decode("ascii"),
            })
            return
        match = re.fullmatch(r"/api/verify/([^/]+)", path)
        if match:
            cert_id = unquote(match.group(1))
            result = verify_certificate(cert_id)
            if result is None:
                self.send_json(404, {"valid": False, "error": "Certificate not found.", "certificate_id": cert_id})
            else:
                self.send_json(200, result)
            return
        if path == "/api/certificates":
            if not self.require_admin():
                return
            self.send_json(200, {"certificates": list_certificates()})
            return
        if path == "/api/qr":
            cert_id = (parse_qs_value(parsed.query, "id") or "").upper()
            if verify_certificate(cert_id) is None:
                self.send_json(404, {"error": "Certificate not found."})
                return
            try:
                import qrcode
                from io import BytesIO
                import base64 as b64

                host = self.headers.get("Host", f"127.0.0.1:{PORT}")
                scheme = "https" if self.headers.get("X-Forwarded-Proto") == "https" else "http"
                url = f"{scheme}://{host}/verify/{quote(cert_id)}"
                image = qrcode.make(url)
                output = BytesIO()
                image.save(output, format="PNG")
                data = output.getvalue()
                self.send_response(200)
                self.send_header("Content-Type", "image/png")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(data)
            except ImportError:
                self.send_json(501, {"error": "QR image support is not installed. Install requirements.txt."})
            return
        self.send_json(404, {"error": "Not found."})

    def do_POST(self) -> None:
        if urlparse(self.path).path != "/api/certificates":
            self.send_json(404, {"error": "Not found."})
            return
        if not self.require_admin():
            return
        try:
            data = self.read_json()
        except (ValueError, json.JSONDecodeError, UnicodeDecodeError) as error:
            self.send_json(400, {"error": str(error) or "Invalid JSON."})
            return
        fields = {}
        for name in ("student_name", "qualification", "issuer", "issue_date"):
            fields[name] = str(data.get(name, "")).strip()
        if not fields["issue_date"]:
            fields["issue_date"] = date.today().isoformat()
        missing = [name for name, value in fields.items() if not value]
        if missing:
            self.send_json(400, {"error": "Fill in all certificate fields."})
            return
        if any(len(value) > 180 for value in fields.values()):
            self.send_json(400, {"error": "Certificate fields must be 180 characters or fewer."})
            return
        try:
            result = issue_certificate(**fields)
        except sqlite3.IntegrityError:
            self.send_json(503, {"error": "Could not create a unique certificate ID. Please try again."})
            return
        result["verification_url"] = f"/verify/{quote(result['certificate_id'])}"
        result["qr_url"] = f"/api/qr?id={quote(result['certificate_id'])}"
        self.send_json(201, result)


def parse_qs_value(query: str, name: str) -> str | None:
    from urllib.parse import parse_qs
    values = parse_qs(query).get(name)
    return values[0] if values else None


def main() -> None:
    initialize_db()
    get_private_key()
    seed_examples()
    server = ThreadingHTTPServer((HOST, PORT), CertChainHandler)
    print(f"CertChain PQ is running at http://{HOST}:{PORT}")
    print(f"Demo issuer username: {ADMIN_USER}")
    if ADMIN_PASSWORD == "1234":
        print("Using the demo password. Set CERTCHAIN_ADMIN_PASSWORD before exposing this server to a network.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping CertChain PQ.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
