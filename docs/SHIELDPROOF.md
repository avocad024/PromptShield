# ShieldProof receipts

ShieldProof signs a firewall execution record with Ed25519. Each receipt describes the policy and ruleset versions, assessed risk, matched rule IDs, evidence offsets, privacy categories, enforcement decisions, actual upstream calls, timed execution stages, and any structured failure code. It carries neither submitted content nor the model response. No receipt is issued by scanner or privacy-only requests.

The [firewall endpoint](../app/main.py) signs after the gateway finishes. It attaches a receipt to allowed, redacted, held, blocked, and traced failure results. If signing fails, the gateway withholds any reply and returns `receipt_signing_failed`. The adapter may already have been invoked by that point.

## Export and verification

1. Run a request in **Firewall Gateway** and choose **Download signed receipt**.
2. In **ShieldProof**, load the JSON file or paste the receipt. **Verify receipt** checks it against this deployment's current public key. The same page exports the public key as PEM. After a successful verification, use **Modify a copy** and verify again to demonstrate a signature failure. **Restore original** returns to the verified JSON.
3. To check a receipt independently, obtain the original signer’s public key through a trusted channel and run the offline verifier.

```sh
.venv/bin/python -m scripts.verify_receipt receipt.json --public-key trusted-public-key.pem
```

The CLI exits with status 0 for a verified signature, 1 for an invalid signature or different key, and 2 for a malformed receipt or unusable key. A key obtained alongside an untrusted receipt is not a trusted identity. Confirm the key’s fingerprint through a separate channel before trusting its claims.

- `POST /api/v1/firewall` returns the new `receipt` property alongside the existing result.
- `GET /api/v1/shieldproof/public-key` returns the current public key in SubjectPublicKeyInfo PEM and its signing metadata.
- `POST /api/v1/shieldproof/verify` accepts the receipt JSON directly. A well-formed receipt returns a `verified`, `invalid_signature`, or `key_mismatch` status. Unsupported or ambiguous JSON returns HTTP 422. The verification body limit is 512 KiB.

## Canonical signing format v1

The [typed schema](../app/receipt_schemas.py) defines all required fields. The JSON envelope is `{"payload":{...},"signature":"..."}`. Each key identifier is `ed25519:<hex>` and the fingerprint is `sha256:<hex>`. The hex part is the full lowercase SHA-256 digest of the raw 32-byte Ed25519 public key.

The exact message passed to Ed25519 is the ASCII line `PromptShield ShieldProof receipt v1` followed by one line-feed byte and the following bytes:

1. Serialize only `payload` as JSON, including every field and explicit `null` values. Sort object keys lexicographically in ascending order at every level. Preserve array order.
2. Use UTF-8 without a byte-order mark. Use separators `,` and `:` with no spaces and no trailing newline. Quote strings with JSON escaping and preserve code points. The v1 schema restricts the signed strings to ASCII identifiers, enums, and fixed field names.
3. Use unsigned base-10 JSON integers with no leading zeros. Fractions, exponent notation, negative zero, NaN, infinity, and numeric strings are invalid for numeric fields. Measurements are integer microseconds converted from the gateway's millisecond timings. Unexecuted stages carry `null` durations.
4. Format the request timestamp as UTC `YYYY-MM-DDTHH:MM:SS.ffffffZ` with exactly six fractional digits. Request and receipt identifiers are canonical lowercase UUIDv4 strings.

The [reference implementation](../app/services/shieldproof.py) uses Python's `json.dumps` with `sort_keys=True`, `separators=(",", ":")`, `ensure_ascii=False`, and `allow_nan=False`. The 64-byte Ed25519 signature is encoded as 86 base64url characters with no padding and canonical unused bits. The verifier rejects duplicate properties at any depth, unexpected or missing fields, unsupported versions or algorithms, and invalid signatures. Whitespace and object property order in the exported envelope may change without invalidating its signature.

## Canonical signing format v2

A firewall execution with a published ShieldLearn snapshot uses schema version `2`. The signing prefix is `PromptShield ShieldProof receipt v2` followed by one line-feed byte. The rest of the canonical encoding follows v1. The v2 payload adds `adaptive_version`, nullable `inbound_adaptive_evidence` and `outbound_adaptive_evidence`, and the Boolean `adaptive_unavailable`. Each adaptive finding signs its approved-example identifier, baseline risk score, and integer similarity basis points. The original v1 encoding and validation remain supported.

## Deployment key

With `PROMPTSHIELD_SIGNING_KEY_FILE` unset, each process generates a temporary key in memory. It changes on restart. Save that process's trusted public key to verify earlier receipts offline.

To provision a persistent key, generate an unencrypted Ed25519 PKCS#8 PEM in a private directory outside the checkout. Import the private file into your deployment's secret manager or protected key storage. Use a stable copy across workers of the same deployment.

```sh
key_dir=$(mktemp -d)
(umask 077; openssl genpkey -algorithm ED25519 -out "$key_dir/shieldproof-private.pem")
openssl pkey -in "$key_dir/shieldproof-private.pem" -pubout -out "$key_dir/shieldproof-public.pem"
PROMPTSHIELD_SIGNING_KEY_FILE="$key_dir/shieldproof-private.pem" .venv/bin/python -m app
```

The configured file must be readable by the process, owned by the service account or root, and inaccessible to group and other users. Use mode `0600` or `0400`. Invalid, empty, insecure, missing, or non-Ed25519 key configuration fails startup explicitly. Keep the private file outside the checkout and frontend assets. Keep trusted copies of earlier public keys when rotating. The browser verifier uses the current key, while the offline verifier accepts a separately trusted public key from any signing period.

## What verification establishes

A valid signature authenticates the canonical receipt under the specified public key. It does not independently prove that the service was uncompromised, that its heuristic decision was correct, or that its clock was accurate. It neither checks freshness nor links a receipt to the exact prompt or response text. Treat old receipts and live request IDs according to your own audit policy.
