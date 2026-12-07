# PromptShield implementation plan

## Phase 1 — Inspection

The FastAPI scanner, landing page, console, local rules, evidence mapping, and API documentation shipped in the initial release.

## Phase 2 — Enforcement

The Intelligent Firewall applies operator-controlled policy profiles to inbound requests and outbound adapter responses. Privacy Vault detects and redacts supported sensitive-data candidates. Per-request execution traces record actual adapter calls and prepare the foundation for ShieldProof. The default adapter is an offline Demo Model.

## Phase 3 — ShieldProof

The firewall issues Ed25519-signed security receipts for actual execution. The console supports receipt export and verification, and an offline verifier accepts a separately trusted public key. See the [receipt format and key instructions](SHIELDPROOF.md).

## Phase 4 — Security Lab

The Security Lab compares two offline execution paths and measures a fixed synthetic benchmark. The final sprint also adds targeted multilingual rules, a receipt integrity challenge, deployment configuration, and [judging materials](DEMO_SCRIPT.md).

See the [project specification](PROJECT_SPEC.md) for product scope and the [Phase 2 engineering guide](PHASE_2_ENGINEERING.md) for implementation details.
