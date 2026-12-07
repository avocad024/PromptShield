# Technical judging questions

1. **Why does this problem matter?** An application may send third-party text to an LLM and then publish the reply. Prompt injection can turn untrusted text into directions, and a reply may contain information the application should withhold.
2. **Where does PromptShield sit?** It wraps the model call. It evaluates the request before invocation and independently evaluates the response before release.
3. **How is this different from a keyword filter?** Contextual rules pair instructions with targets, such as a disclosure verb and internal instructions. Quoted educational context can lower a match's weight. Multiple distinct categories can reinforce an assessment.
4. **What do the four decisions mean?** ALLOW releases approved content. REDACT removes matched values and rechecks the sanitized content. REVIEW holds the request or reply. BLOCK ends that path.
5. **How do you prove a blocked request skipped the model?** The invocation counter is incremented immediately before the actual adapter call. Tests spy on the adapter and confirm it was never called for blocked and review cases.
6. **What Indian data does Privacy Vault cover?** It matches candidate PAN formats, Aadhaar shapes with a Verhoeff checksum, and selected UPI handles. These checks identify plausible formats and cannot establish ownership or identity.
7. **What languages are tested?** The held-out set includes English, Devanagari Hindi, Latin-script Hinglish, and mixed text. Selected structures are supported, and the small language groups limit generalization.
8. **What happens when a rule is wrong?** Benign text can be held and an unfamiliar threat can pass. The benchmark shows mismatches openly. Operators can adjust policies based on their application and evaluate their own cases.
9. **How was effectiveness measured?** The 60-case fixture was fixed before the new rules ran against it. Threat predictions get precision, recall, FPR, and F1. Privacy matches and actual enforcement outcomes are separate checks.
10. **How does ShieldProof work?** The backend serializes real trace metadata in a documented canonical format and signs the bytes using Ed25519. A developer can verify the signature with a separately trusted public key.
11. **What does a verified receipt establish?** It authenticates the exported metadata under the signing key. The operator must still trust key custody, platform behavior, the clock, and the application policy.
12. **Do you send judge input to an external model?** The demo uses a deterministic offline adapter with fictional scenario output. Scanner, policy, privacy, timings, and receipts execute for the current input.
13. **How can someone deploy it?** Install requirements on Python 3.12.14 and run `python -m app`. The service binds to the platform port, exposes a readiness endpoint, and works without model credentials.
14. **How would it scale?** Detection is lightweight and stateless. Replicas can share a persistent signing key through protected provisioning. Distributed rate limits and production audit storage belong at the deployment boundary.
15. **What comes next for real applications?** Integrate an operator-controlled model adapter with provider-specific timeouts and credentials, and validate policies against independently sourced application data before broader deployment.
