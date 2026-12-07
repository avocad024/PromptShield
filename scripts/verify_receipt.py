"""Verify a ShieldProof receipt offline against a separately trusted Ed25519 public key."""
import argparse
from pathlib import Path

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from app.receipt_schemas import MAX_RECEIPT_BYTES
from app.services.shieldproof import MAX_KEY_BYTES, parse_receipt, verify_receipt


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipt", type=Path)
    parser.add_argument("--public-key", type=Path, required=True, help="Trusted Ed25519 public key in PEM format.")
    args = parser.parse_args()

    try:
        with args.public_key.open("rb") as source:
            pem = source.read(MAX_KEY_BYTES + 1)
        if len(pem) > MAX_KEY_BYTES:
            raise ValueError
        key = load_pem_public_key(pem)
        if not isinstance(key, Ed25519PublicKey):
            raise ValueError
    except (OSError, ValueError, TypeError, UnsupportedAlgorithm):
        parser.exit(2, "Could not load a trusted Ed25519 public key.\n")

    try:
        with args.receipt.open("rb") as source:
            receipt = parse_receipt(source.read(MAX_RECEIPT_BYTES + 1))
    except (OSError, ValueError):
        parser.exit(2, "Could not read a supported ShieldProof receipt.\n")

    result = verify_receipt(receipt, key)
    if not result.valid:
        parser.exit(1, f"Verification failed: {result.status}.\n")
    print(f"Verified ShieldProof receipt {result.receipt_id}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
