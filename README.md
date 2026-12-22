# Dead Man's Switch

A small Flask web app for the Secure Software Development course. A user writes a **sealed message**
(stored encrypted) and picks a **trusted contact**. They must **check in** with a code from an
authenticator app (TOTP) before their timer runs out. If they miss the deadline, the release sweep
"sends" the contact a signed, expiring link to the message (written to `instance/outbox.txt`;
nothing is really emailed). Invented data only; run it on localhost only.

## Run it

Python 3.11+ (tested on 3.13).

```bash
python -m venv venv
source venv/bin/activate            # Windows: venv\Scripts\activate
pip install -r requirements.txt
python tools/gen_env.py             # creates .env with fresh SECRET_KEY and FERNET_KEY
flask --app run init-db             # creates the database and the test accounts
python run.py                       # http://localhost:5000  (debug is always off)
```

Run the tests: `python -m pytest -v` (80 tests).

## Test accounts (invented)

| Username | Password | Role | TOTP secret (add to an authenticator app) |
|---|---|---|---|
| admin | `Admin!Pass2026` | admin | `JBSWY3DPEHPK3PXPADMINAAAAAAAAAAA` |
| alice | `Alice!Pass2026` | user | `JBSWY3DPEHPK3PXPALICEAAAAAAAAAAA` |
| bob | `Bob!Pass2026xx` | user | `JBSWY3DPEHPK3PXPBOBAAAAAAAAAAAAA` |

No phone handy? `python tools/totp_now.py alice` prints alice's current 6-digit code.
New accounts you register get a random secret and a QR code to scan.

## Routes

| Route | Method | Who | What |
|---|---|---|---|
| `/` | GET | anyone | start page |
| `/register` | GET, POST | anyone | create account (then TOTP setup) |
| `/setup-2fa` | GET, POST | registering user | scan QR, confirm first code |
| `/login` | GET, POST | anyone | password step (rate limited) |
| `/login/2fa` | GET, POST | after password | TOTP step (rate limited) |
| `/logout` | POST | user | clears the session |
| `/dashboard` | GET | user | own switch status, deadline |
| `/message` | GET, POST | user | write the sealed message (encrypted) |
| `/contact` | GET, POST | user | trusted contact and check-in interval (needs a fresh TOTP code) |
| `/checkin` | POST | user | reset the timer with a fresh TOTP code |
| `/admin/` | GET | admin | status of all switches (no message content) |
| `/admin/sweep` | POST | admin | release overdue switches |
| `/release/<token>` | GET | trusted contact | read a released message |

## Course controls: where they are

- **Allowlist validation**: `dms/validation.py`, used in every POST route.
- **Parameterized queries**: all SQL in `dms/*.py` uses `?` placeholders.
- **Debug off, one error page**: `dms/config.py` (`DEBUG=False`), `run.py`, `dms/__init__.py` error handlers, `templates/error.html`.
- **Safe logging**: `dms/security.py` `audit()`; strips CR/LF, never logs passwords, codes or messages. Log file: `instance/app.log`.
- **Secrets in .env**: `SECRET_KEY`, `FERNET_KEY`; the app refuses to start without them.
- **Encrypted field**: sealed message (and TOTP secret), Fernet, `dms/crypto.py`.
- **Hashed passwords**: Werkzeug scrypt, `dms/auth.py`.
- **Secure session and logout**: HttpOnly + SameSite=Lax cookie, 30 min lifetime, new session on login, POST-only logout. Logout bumps a per-user `session_epoch`, so copies of the old cookie stop working too.
- **Step-up check**: changing the trusted contact or interval needs a fresh TOTP code, so a stolen session cannot redirect the message.
- **Own data only**: every query in `dms/switch.py` is scoped by the session's user id; no route takes a switch id.

## Run with Docker

The image uses a pinned slim Python base (`python:3.13.18-slim-trixie`) and runs as a non-root
user (UID 10001). Flask listens on `0.0.0.0:5000` inside the container. Secrets are never baked
into the image: `.dockerignore` keeps `.env`, `.git` and `venv` out, and the values are passed in at run time.

```bash
python tools/gen_env.py                                   # creates .env (values without quotes)
docker build -t myapp:v1 .
docker run -p 5000:5000 --env-file .env myapp:v1          # http://localhost:5000
docker run --rm myapp:v1 ls -a                            # check: no .env in the image
```

On first start the container creates the SQLite database with the test accounts in `instance/`.
To get a TOTP code from a running container: `docker exec <container> python tools/totp_now.py alice`.

## Run on Kubernetes (Docker Desktop)

Turn on Kubernetes in Docker Desktop (Settings > Kubernetes), build the image as shown above, then:

```bash
kubectl create secret generic myapp-env --from-env-file=.env
kubectl apply -f deployment.yaml -f service.yaml
kubectl get pods                                          # 2 pods, both READY 1/1
kubectl port-forward service/myapp 5000:5000              # http://localhost:5000
```

- `deployment.yaml`: 2 replicas of `myapp:v1` (fixed tag, `imagePullPolicy: IfNotPresent`), env
  from the `myapp-env` Secret, readiness and liveness probes on `/`, non-root.
- `service.yaml`: ClusterIP service `myapp` on port 5000.

Self-healing demo: `kubectl delete pod <one-pod-name>` in one terminal and `kubectl get pods -w`
in another. The Deployment starts a replacement straight away.

Each pod has its own SQLite file, so this setup is for the demo only (it does not share data between replicas).

Clean up: `kubectl delete -f service.yaml -f deployment.yaml && kubectl delete secret myapp-env`
