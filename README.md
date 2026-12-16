# CertChain PQ prototype

This folder now contains a small Python backend for the certificate website. It stores certificates in SQLite, signs issuance records with ML-DSA-65, links records in a local hash ledger, and verifies both the signature and the ledger entry.

## Run locally

From this folder, install the dependencies and start the server:

```sh
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python app.py
```

Open <http://127.0.0.1:8000>. The database and signing key are created in `data/` on first run. Two sample certificates are added to a new database. Their IDs look like `CC-2026-ABC123`; use the exact IDs shown by the verification page.

The local issuer demo credentials are `admin` / `1234`. Set a different password before making the server reachable to other machines:

```sh
CERTCHAIN_ADMIN_PASSWORD='choose-a-password' python app.py
```

To open the site from a phone on the same Wi-Fi, start the backend with `CERTCHAIN_HOST=0.0.0.0`, then use the computer's LAN address in the phone browser. QR codes use the host name that opened the site.

## API

- `GET /api/health` — backend status and configured signature algorithm.
- `GET /api/verify/{certificate_id}` — verify a certificate signature and its hash-ledger path.
- `GET /api/public-key` — return the ML-DSA-65 public key.
- `GET /api/certificates` — list issued records (HTTP Basic issuer authentication).
- `POST /api/certificates` — issue a certificate (HTTP Basic issuer authentication).
- `GET /api/qr?id={certificate_id}` — return a PNG QR code linking to its verification page.

The default account and local SQLite ledger are for a classroom prototype. They are not production identity management or a distributed blockchain.
