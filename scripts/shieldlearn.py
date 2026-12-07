"""Operator-only ShieldLearn management from the service account's shell."""
import argparse
from datetime import UTC, datetime
import os
from pathlib import Path
import sqlite3
import sys

from app.engines.learning import MAX_SAMPLE_LENGTH, eligible_features
from app.engines.privacy import PrivacyEngine
from app.services.learning_store import LearningStore


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir", type=Path, default=Path(os.getenv("PROMPTSHIELD_LEARNING_DIR", ".shieldlearn")))
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("status")
    commands.add_parser("candidates")
    approve = commands.add_parser("approve", help="Read one independently verified example from stdin.")
    approve.add_argument("label", choices=("threat", "benign"))
    approve.add_argument("--candidate", help="Require that the stdin example matches this quarantined feature ID.")
    rollback = commands.add_parser("rollback")
    rollback.add_argument("version", type=int)
    args = parser.parse_args()
    store = LearningStore(args.state_dir)
    try:
        if args.command == "status":
            snapshot = store.snapshots()
            print(f"sl-{snapshot.version} · {len(snapshot.examples)} verified examples")
        elif args.command == "candidates":
            for identifier, created in store.candidates():
                print(identifier, datetime.fromtimestamp(created, UTC).isoformat())
        elif args.command == "approve":
            text = sys.stdin.read(MAX_SAMPLE_LENGTH + 2).rstrip("\r\n")
            configured = os.getenv("PROMPTSHIELD_SECRET_PREFIXES", "")
            privacy = PrivacyEngine(tuple(configured.split(",")) if configured else ())
            vector = eligible_features(text, privacy)
            if args.candidate:
                if args.label != "threat" or store.candidate_id(vector) != args.candidate:
                    raise ValueError("The verified example does not match a quarantined threat candidate.")
                if args.candidate not in {identifier for identifier, _ in store.candidates()}:
                    raise ValueError("The candidate is no longer in quarantine.")
            snapshot = store.activate(((args.label == "threat", vector),))
            print(f"Activated sl-{snapshot.version} with {len(snapshot.examples)} verified examples.")
        else:
            snapshot = store.activate(rollback=args.version)
            print(f"Restored the requested examples as sl-{snapshot.version}.")
    except ValueError as error:
        parser.exit(1, f"ShieldLearn update rejected: {error}\n")
    except (OSError, sqlite3.Error):
        parser.exit(1, "Could not access protected ShieldLearn state.\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
