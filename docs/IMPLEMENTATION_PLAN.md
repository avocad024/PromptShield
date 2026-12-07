# PromptShield implementation plan

## Phase 1 — Inspection

The FastAPI scanner, landing page, console, local rules, evidence mapping, and API documentation shipped in the initial release.

## Phase 2 — Enforcement

The Intelligent Firewall applies operator-controlled policy profiles to inbound requests and outbound adapter responses. Privacy Vault detects and redacts supported sensitive-data candidates. Per-request execution traces record actual adapter calls and prepare the foundation for ShieldProof. The default adapter is an offline Demo Model.

## Next phases

- Phase 3 — ShieldProof will add signed security receipts and explainable replay to the existing execution trace.
- Phase 4 — Security Lab will combine controlled comparisons and reproducible benchmarks using synthetic evaluation cases.

See the [project specification](PROJECT_SPEC.md) for product scope and the [Phase 2 engineering guide](PHASE_2_ENGINEERING.md) for implementation details.
