# Deployment and smoke checks

## Render

Create a Render Blueprint from this repository or create a Python Web Service using the same settings. Choose the branch that contains the release.

| Setting | Value |
| --- | --- |
| Runtime | Python 3.12.14 from `.python-version` |
| Build | `python -m pip install -r requirements.txt` |
| Start | `python -m app` |
| Health check | `/api/v1/health` |
| Interface and port | `0.0.0.0` and the platform's `PORT` value |
| Model mode | Offline Demo Model |

Render supplies `PORT`. A local run can set it with `PORT=3300 python -m app`. The demo requires no account, model key, or database. Linux installation was tested in a fresh Python 3.12.14 virtual environment using binary wheels.

## Environment variables

- `PORT` selects the HTTP port, with 3000 as the local default.
- `PROMPTSHIELD_SIGNING_KEY_FILE` selects a protected, persistent private key file. Unset uses an ephemeral key per process. Invalid configuration stops startup.
- `PROMPTSHIELD_POLICY_OVERRIDES` optionally sets valid startup policy thresholds and blocked privacy categories. Security Lab's fixed benchmark always uses the published default Balanced policy.
- `PROMPTSHIELD_LEARNING_DIR` selects a private ShieldLearn state directory. Use a protected persistent volume to retain approved snapshots across replacements. See [ShieldLearn](ADAPTIVE_INTELLIGENCE.md#operator-workflow).
- `PROMPTSHIELD_SECRET_PREFIXES` optionally identifies additional application-specific secret prefixes.
- `PROMPTSHIELD_PREVIEW_PARENT` enables one exact development embedding origin when specified. Leave it unset for production iframe protection.

## Persistent ShieldProof key

Generate and store an Ed25519 PKCS#8 key outside the checkout. [Key generation and verifier trust](SHIELDPROOF.md#deployment-key)

For Render, upload the private PEM securely as a Secret File named `shieldproof-private.pem`. If the mounted file already meets the ownership and permission requirements, set `PROMPTSHIELD_SIGNING_KEY_FILE=/etc/secrets/shieldproof-private.pem` and use the default start command. If the mount grants broader permissions, set the Web Service start command to:

```sh
umask 077 && key_dir=$(mktemp -d) && install -m 600 /etc/secrets/shieldproof-private.pem "$key_dir/key.pem" && exec env PROMPTSHIELD_SIGNING_KEY_FILE="$key_dir/key.pem" python -m app
```

This copies the same persistent secret into a fresh private directory on each boot. Share only the public key. Keep a trusted copy of previous public keys for offline verification after rotation. With the default ephemeral setup, save the current public PEM before restarting if earlier receipts will need verification.

## Smoke checks

1. Request `/api/v1/health` and confirm status `ok` and upstream model `Demo Model`.
2. Open `/`, `/console#gateway`, `/console#lab`, and `/docs`. Confirm the stylesheet, fonts, and scripts load.
3. Execute a fictional request, export its receipt, and verify it in ShieldProof.
4. If using a persistent key, restart the service and check that the original receipt verifies and the public fingerprint is identical.
5. For a public service, terminate TLS at the host or reverse proxy. The app limits request size, concurrency, and inspection requests per process. Use a gateway quota if you need per-user or distributed rate limits.
