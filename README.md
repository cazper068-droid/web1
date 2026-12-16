# CertChain PQ prototype

CertChain has a static GitHub Pages mode and an optional local Python backend.

## GitHub Pages

Use `index.html` as the site's homepage. Put the contents of this folder at the root of a GitHub repository, push them, then enable GitHub Pages for that repository in its Settings. GitHub Pages cannot run `app.py`, so the site switches to browser-only demo mode automatically.

In browser-only mode, new records are saved in that browser's local storage. A generated QR link includes the record data so it can be opened on another device. The page checks a SHA-256 demo digest, which detects accidental edits but does not prove who issued the certificate. Do not put real student information into GitHub Pages demo records; anyone with the QR link can read the included details.

The QR image is generated in the browser using the qrcode JavaScript package from jsDelivr. If that script cannot load, the verification link still works.

## Optional local backend

The Python backend stores records in SQLite, signs issuance data with ML-DSA-65, links records in a local hash ledger, and verifies both the signature and the ledger path.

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
