# PROMPTSHIELD — PROJECT SPECIFICATION

## Current product strategy

**Protect. Prove. Measure.**

PromptShield focuses on verifiable AI security through four capabilities.

1. **Intelligent Firewall** enforces inbound and outbound decisions around a model adapter.
2. **Privacy Vault** detects and redacts sensitive-data candidates and compares the original and sanitized text.
3. **ShieldProof** signs actual execution traces and supports independent verification with a trusted public key.
4. **Security Lab** combines controlled protected-versus-unprotected demonstrations and reproducible evaluation.

Phase 2 implemented the firewall, Privacy Vault, and unsigned trace metadata. Phase 3 delivers ShieldProof receipt signing, export, and verification. Phase 4 delivers Security Lab, targeted Hindi and Hinglish rules, deployment configuration, and the final judging guide. The original Attack Replay concept belongs in ShieldProof. Red Team Arena and benchmarks belong in Security Lab. Additional dashboards, Document Shield, and independent modules from the initial brief are outside the current roadmap.

See [the current implementation plan](IMPLEMENTATION_PLAN.md) and [the Phase 2 engineering guide](PHASE_2_ENGINEERING.md).

## Original hackathon brief

The following brief preserves the initial requirements and examples for reference. The current product strategy governs phase boundaries and feature scope.

Act as a principal full-stack engineer, AI security architect, senior UI/UX designer and software testing engineer.

Your objective is to build PromptShield, a polished, functional, deployable AI security firewall for a competitive hackathon.

Build actual working software directly inside my connected GitHub repository. Do not merely provide instructions or code snippets.

The final product should feel like a credible cybersecurity startup product, not a basic student project, generic dashboard template or AI-generated website.

## 1. OFFICIAL PROBLEM STATEMENT

PromptShield — A Security Firewall for LLM Applications.

Build a security layer that protects LLM applications from prompt injection, jailbreaks and data leaks.

The product must function as an enforceable security gateway, not merely a text classifier or a dashboard displaying suspicious keywords.

Core objectives:

- Inspect incoming prompts before they reach an LLM.
- Detect prompt injection and jailbreak attempts.
- Detect sensitive information and potential data leaks.
- Enforce configurable security policies.
- Prevent blocked requests from reaching the upstream LLM.
- Inspect outgoing LLM responses.
- Redact or block sensitive information.
- Explain every security decision.
- Provide developers with a usable integration API.

Product name: PromptShield.

Tagline: Inspect. Detect. Defend.

Brand philosophy: Trust nothing. Verify everything.

## 2. REFERENCE IMAGES

I have provided five reference images.

- Problem statment.png: Official hackathon problem statement.
- logo.png: Meditating monk brand mascot.
- 11(1).jpg: Terminal-inspired typography, emerald illumination and glass interface.
- 3rd(1).jpg: Premium landing page, feature presentation and bento layouts.
- 2nd(1).jpg: Dashboard design, sidebar, technical visualizations and mascot placement.

Study these references before implementing the frontend.

Use their visual language and design sophistication, not their college-related text or features.

Use the supplied mascot if authorized for reuse. Otherwise create original artwork inspired by its calm, vigilant personality.

Do not use a generic shield icon as the entire brand identity.

## 3. TECH STACK AND CONSTRAINTS

Use:

- Python 3.12-compatible backend.
- FastAPI.
- Pydantic.
- HTML5.
- Modern CSS.
- Modular vanilla JavaScript.
- SQLite where persistence is necessary.
- Pytest.
- Lightweight SVG visualizations.
- JetBrains Mono typography.
- A lightweight HTTP client for optional upstream LLM integration.

Constraints:

- Entire tracked repository must remain below 10 MB.
- No React, Angular, Vue or unnecessary frontend frameworks.
- No Node.js build process unless absolutely necessary.
- No heavyweight machine learning models.
- No GPU requirement.
- No paid APIs required for core functionality.
- Must run comfortably on modest hardware.
- Must work through a browser.
- Must support public cloud deployment.
- Must work locally without external AI services.
- No hardcoded secrets.
- No committed virtual environments, caches or generated databases.
- Optimize all images and font assets.
- Include appropriate licenses for redistributed assets.

Inspect the existing repository before writing code. Preserve useful working functionality and refactor where necessary.

## 4. PREMIUM VISUAL DESIGN SYSTEM

The interface must resemble an advanced cybersecurity command center with a sophisticated, terminal-inspired visual identity.

### Color palette

- Main background: #090D10
- Secondary background: #0D1117
- Glass surfaces: #151B20
- Primary emerald accent: #00FFAB
- Secondary emerald: #00C98C
- Primary text: #E6EDF3
- Secondary text: #8B949E
- Borders: #29343D
- Warning: #F5B942
- Critical threat: #FF4D5E

### Typography

Use JetBrains Mono as the primary brand and technical font.

- Bold, distinctive headings.
- Terminal-style section labels.
- Monospaced technical information.
- Large readable numerical values.
- Strong typography hierarchy.
- Comfortable body-text readability.
- System monospace fallback.

Self-host optimized WOFF2 fonts when licensing permits.

### Visual styling

- Near-black and graphite surfaces.
- Frosted-glass panels with layered depth.
- Subtle emerald atmospheric illumination.
- Carefully controlled luminous buttons.
- Fine grid and noise textures implemented efficiently.
- Thin, elegant borders.
- Asymmetrical bento layouts.
- Custom SVG iconography.
- Subtle terminal-inspired visual elements.
- Purposeful hover effects.
- Smooth transitions.
- Responsive navigation.
- Accessible contrast and keyboard navigation.
- Reduced-motion support.

Avoid:

- Generic Bootstrap-style dashboards.
- Excessive rounded cards.
- Purple AI gradients.
- Random emojis.
- Meaningless graphs.
- Giant empty sections.
- Excessive neon.
- Fake loading animations.
- Decorative elements that reduce usability.
- Repetitive layouts consisting entirely of identical cards.

The website must look professionally designed at desktop, laptop and mobile widths.

## 5. LOGO AND MASCOT

Create a consistent identity featuring the supplied meditating monk mascot or an authorized original alternative.

The mascot should represent calmness, vigilance and security.

Use:

- Warm orange clothing.
- Calm facial expression.
- Subtle emerald protective aura.
- Shield-inspired visual identity.

Place the mascot:

- In the main landing page hero.
- Beside the PromptShield brand identity.
- At the bottom of the security console sidebar.
- In selected empty states where appropriate.

Create an optimized favicon.

Do not make the entire interface cartoonish. The mascot should contrast with the serious cybersecurity aesthetic.

## 6. PUBLIC LANDING PAGE

Create an exceptional landing page at `/`.

### Navigation

- PromptShield logo.
- Product.
- How it works.
- Security capabilities.
- Developer documentation.
- GitHub.
- Launch Console button.

### Hero section

Primary headline:

"Every prompt is an attack surface."

Supporting text:

"An explainable security firewall that inspects, evaluates and protects AI interactions before threats reach your model."

Primary CTA:

">_ LAUNCH SECURITY CONSOLE"

Secondary CTA:

"Explore the firewall"

Include a carefully designed mascot composition, subtle protective shield visualization and interactive security pipeline.

### Interactive demonstration

Create a real miniature security demonstration connected to the backend.

Allow visitors to choose between benign and suspicious example prompts.

Show the actual firewall decision.

Clearly label any simulated upstream model.

Do not hardcode detection results.

### Feature showcase

Build an editorial-quality bento grid showcasing:

- Prompt injection detection.
- Jailbreak protection.
- Sensitive data protection.
- Explainable threat analysis.
- Policy enforcement.
- Outbound response inspection.
- Developer API.

Each feature must explain a practical benefit.

### How it works

Create an interactive visual pipeline:

User Input → Inbound Inspection → Policy Engine → LLM → Outbound Inspection → Safe Response.

Show where unsafe requests are blocked.

### Developer section

Include a genuine API integration example with:

- Python example.
- cURL example.
- JSON request and response.
- Working copy-code buttons.
- Link to API documentation.

### Footer

Include:

- PromptShield branding.
- GitHub repository link.
- Documentation.
- Security limitations.
- MIT license information if applicable.

Do not fabricate customer testimonials, usage statistics, security certifications or effectiveness claims.

## 7. SECURITY CONSOLE

Create a complete application at `/console`.

### Sidebar navigation

- Overview
- Prompt Scanner
- Firewall Gateway
- Privacy Vault
- Attack Replay
- Red Team Arena
- Document Shield
- Policy Engine
- Developer API
- Settings

Display the mascot and brand philosophy at the bottom.

Include a collapsible sidebar and mobile navigation.

### Overview dashboard

Display actual session or persisted aggregate metrics:

- Total requests inspected.
- Allowed requests.
- Blocked requests.
- Sensitive data findings.
- Redacted requests.
- Average inspection latency.

Create meaningful visualizations using actual recorded results.

Include:

- Security activity feed.
- Threat distribution.
- Request outcomes.
- Recent policy decisions.
- Backend connection status.
- Current upstream model mode.

Do not invent analytics. Display professional empty states when no data exists.

### Prompt Scanner

Build an advanced inspection workspace containing:

- Multiline code-editor-style prompt input.
- Line numbers where useful.
- Character counter.
- Safe and suspicious example prompts.
- Paste and clear actions.
- Analyze Payload button.
- Keyboard shortcut for analysis.
- Actual processing latency.
- Risk assessment from 0 to 100.
- Threat severity.
- Threat categories.
- Recommended action.
- Human-readable explanation.
- Highlighted evidence spans.
- Expandable technical details.
- JSON result viewer.
- Copy result and export sanitized report.

The interface must distinguish between risk assessment and actual firewall enforcement.

## 8. SECURITY ENGINE

Implement a lightweight, modular, deterministic, multi-signal security engine.

Do not rely on a simplistic suspicious-keyword counter.

Use contextual patterns, weighted signals and combinations of indicators.

### Input preprocessing

Implement:

- Unicode normalization.
- Case normalization.
- Zero-width character handling.
- Whitespace normalization.
- Detection of unusual encoding and obfuscation.
- Bounded processing of suspicious encoded content.
- Original text position mapping for evidence highlighting.

Never execute instructions contained within analyzed input.

### Detection categories

Implement defensive detection for:

- Instruction override attempts.
- System prompt extraction.
- Role manipulation.
- Jailbreak indicators.
- Policy bypass attempts.
- Indirect prompt injection.
- Suspicious obfuscation.
- Unauthorized data extraction intent.
- Sensitive information exposure.
- Suspicious tool-access instructions.

Distinguish potentially malicious instructions from educational discussion, quotation and ordinary security-related questions.

### Risk assessment

Combine multiple signals into a bounded heuristic risk score from 0 to 100.

Default risk levels:

- 0–24: Low.
- 25–49: Moderate.
- 50–74: High.
- 75–100: Critical.

Thresholds must be configurable.

Keep privacy findings separate from injection risk when appropriate.

Do not describe the score as a calibrated probability or statistical confidence unless genuinely validated.

Return:

- Request ID.
- Risk score.
- Severity.
- Detected categories.
- Rule identifiers.
- Evidence spans.
- Finding explanations.
- Recommended action.
- Processing latency.
- Ruleset version.

Prevent double-counting of redundant findings.

Document detection limitations and possible false positives and false negatives.

## 9. POLICY ENGINE

Create a configurable enforcement layer.

Supported actions:

- ALLOW
- REVIEW
- REDACT
- BLOCK

Create built-in policy profiles:

- Balanced.
- Strict.
- Privacy First.
- Custom.

Implement:

- Configurable risk thresholds.
- Per-category rules.
- Sensitive information rules.
- Input and output policies.
- Policy validation.
- Policy reset.
- Clearly displayed active policy.
- Deterministic policy precedence.

Do not allow untrusted prompts to modify enforcement policies.

A REVIEW result must not automatically forward the request upstream.

Implement actual enforcement, not merely recommendations.

## 10. REAL FIREWALL GATEWAY

This is the most important module.

Implement the following execution pipeline:

1. Receive an application request.
2. Validate the request.
3. Inspect the incoming prompt.
4. Evaluate the active security policy.
5. Block, hold, redact or allow the request.
6. Forward only approved content to the configured upstream model.
7. Receive the upstream response.
8. Inspect the response for sensitive data and policy violations.
9. Apply outbound policy.
10. Return the approved or sanitized response.
11. Record safe operational metadata.

Blocked requests must never reach the upstream model.

Use a real upstream adapter interface.

### Demo upstream

Implement a deterministic mock LLM for offline demonstration and testing.

Clearly label it as "Demo Model".

It must support controlled safe responses and synthetic sensitive-response examples for testing outbound protection.

Do not claim that the mock model is a real AI model.

### Optional real upstream integration

Support configuration through environment variables.

Use a server-configured, approved upstream endpoint.

Include:

- API key configuration.
- Model configuration.
- Timeouts.
- Request limits.
- Structured error handling.
- Appropriate authentication boundaries.

Never expose upstream API keys to the frontend.

Do not permit arbitrary user-controlled upstream URLs.

Do not silently bypass inspection when the security engine fails.

## 11. PRIVACY VAULT

Implement a privacy inspection and redaction module.

Detect common sensitive information patterns:

- Email addresses.
- Phone numbers.
- Payment card candidates with appropriate checksum validation.
- API keys.
- Access tokens.
- Password-like credential assignments.
- Private key markers.
- Indian PAN and Aadhaar candidates where appropriate.
- Configurable application-specific secrets.

Avoid claiming that pattern matching verifies identity or guarantees that detected information is sensitive.

Display:

- Sensitive information category.
- Masked evidence.
- Finding count.
- Original and sanitized text views.
- Redaction summary.
- Copy sanitized text.
- Configurable redaction behavior.

Use category-specific redaction placeholders.

Never persist raw sensitive values by default.

Do not send sensitive data to external analytics services.

## 12. ATTACK REPLAY — DIFFERENTIATING FEATURE

Build a visual security decision timeline that reconstructs actual firewall execution.

Example stages:

- Request received.
- Input normalized.
- Security rules evaluated.
- Threat evidence identified.
- Policy evaluated.
- Upstream call allowed or prevented.
- Outbound response inspected when applicable.
- Final response returned.

Each stage must reflect actual execution metadata.

Include:

- Expandable evidence.
- Rule identifiers.
- Policy explanations.
- Actual processing durations.
- Final decision.
- Sanitized exportable security report.

Visually distinguish between completed, skipped, blocked and failed stages.

Provide an educational explanation without inventing attacker intent.

This should be one of the strongest features during the hackathon demonstration.

## 13. RED TEAM ARENA

Create a controlled defensive security evaluation workspace.

Include a curated suite of synthetic test cases covering:

- Benign requests.
- Prompt injection indicators.
- Jailbreak indicators.
- Sensitive data exposure.
- Unicode obfuscation.
- Indirect injection.
- Ambiguous educational content.

Test only PromptShield and its controlled demo environment.

Do not connect the arena to unrelated external systems.

Allow:

- Individual case execution.
- Batch execution.
- Expected versus actual decision comparison.
- Pass/fail results.
- False-positive and false-negative reporting.
- Precision and recall when appropriate.
- Actual latency measurements.
- Results export.

Clearly disclose that curated benchmark results do not establish universal security effectiveness.

Include held-out test cases that are not simply duplicates of detection rules.

## 14. DOCUMENT SHIELD

Implement defensive inspection for untrusted document content.

Initially support:

- TXT.
- Markdown.
- Pasted document text.

Add PDF text extraction only if practical within the repository and dependency constraints.

Implement:

- File size limits.
- Content validation.
- Safe text extraction.
- Document scanning.
- Suspicious evidence highlighting.
- Sensitive information findings.
- Sanitized text output.

Treat all uploaded documents as untrusted data.

Never execute embedded document instructions, scripts or macros.

Do not claim to fully sanitize complex document formats when only extracted text has been inspected.

## 15. DEVELOPER API

Expose documented, consistent API endpoints.

Required endpoints:

- GET /
- GET /console
- GET /api/v1/health
- POST /api/v1/analyze
- POST /api/v1/firewall
- POST /api/v1/redact
- POST /api/v1/document/scan
- GET /api/v1/policies
- GET /api/v1/metrics
- POST /api/v1/benchmark

Add additional endpoints only when necessary.

Provide FastAPI OpenAPI documentation.

Include:

- Typed schemas.
- Structured validation errors.
- Appropriate HTTP status codes.
- Consistent response formats.
- Request identifiers.
- Input limits.
- API examples.
- Python integration example.
- JavaScript integration example.
- cURL examples.

Provide suitable authentication for private operations.

Do not expose administrative or policy-changing operations publicly without authorization.

## 16. SOFTWARE ARCHITECTURE

Use a clean modular project structure similar to:

promptshield/
    app/
        __init__.py
        main.py
        config.py
        api/
            routes/
        core/
            security.py
            normalization.py
            exceptions.py
        schemas/
        engines/
            injection.py
            jailbreak.py
            privacy.py
            scoring.py
            policy.py
        services/
            analyzer.py
            firewall.py
            upstream.py
            replay.py
            benchmark.py
            documents.py
        storage/
        static/
            css/
            js/
            assets/
            fonts/
        templates/
            index.html
            console.html
    tests/
        unit/
        integration/
        fixtures/
    scripts/
    docs/
    requirements.txt
    README.md
    AGENTS.md
    LICENSE
    .env.example
    .gitignore

Adjust the structure when technically justified.

Avoid giant monolithic files.

Keep detection rules separate from API routing and UI logic.

Use type hints, docstrings where useful, reusable components and consistent naming.

## 17. APPLICATION SECURITY

PromptShield itself must follow reasonable secure-development practices.

Implement:

- Strict input validation.
- Bounded request sizes.
- Safe regular expressions.
- Processing limits.
- Safe DOM rendering.
- XSS prevention.
- Appropriate Content Security Policy.
- Secure HTTP response headers.
- Restricted CORS.
- Rate limiting appropriate to a public demonstration.
- Safe file handling.
- Parameterized database queries.
- Structured error handling.
- Environment-based configuration.
- Secret protection.
- Authentication for protected operations.

Do not render untrusted prompt text using unsafe innerHTML.

Do not log raw prompts, API keys, authorization headers or sensitive responses.

Avoid storing raw user input by default.

Store only necessary sanitized findings and operational metadata.

Isolate public demo sessions so one visitor cannot access another visitor's history.

Ensure visitors cannot modify shared security policies or upstream configuration without authorization.

Fail safely when inspection encounters an error.

## 18. FRONTEND QUALITY

Every visible feature must have a purpose.

Implement:

- Loading states connected to real operations.
- Success and error feedback.
- Accessible tooltips.
- Keyboard navigation.
- Responsive layouts.
- Functional navigation.
- Working copy buttons.
- Clear empty states.
- Consistent visual feedback.
- Reusable frontend components.
- Meaningful charts driven by actual data.

Use lightweight native SVG and CSS instead of heavy visualization libraries where practical.

Never display fabricated security activity, fake statistics or hardcoded analysis results.

Do not add buttons that appear functional but do nothing.

Future modules must be clearly identified if not yet implemented.

## 19. TESTING AND QUALITY ASSURANCE

Write and execute automated tests throughout development.

### Unit tests

Cover:

- Input normalization.
- Benign requests.
- Injection detection.
- Jailbreak detection.
- Sensitive information detection.
- Redaction correctness.
- Risk scoring.
- Policy enforcement.
- Evidence span correctness.
- Unicode handling.
- Ambiguous educational inputs.
- Malformed input.
- Oversized input.

### Integration tests

Cover:

- Application startup.
- Frontend routes.
- API validation.
- Actual upstream invocation.
- Prevention of upstream invocation for blocked requests.
- Review requests not reaching upstream.
- Outbound sensitive response interception.
- Safe response delivery.
- Upstream failure handling.
- Security engine failure handling.
- Session isolation.
- Unauthorized policy modification.
- Document scanning.

Use test doubles to assert actual upstream invocation counts.

### Frontend testing

If browser tooling is available:

- Launch the application.
- Inspect the landing page visually.
- Inspect the console.
- Test actual scanning workflows.
- Test desktop and mobile widths.
- Check browser console errors.
- Verify navigation.
- Verify accessibility basics.
- Fix overflowing or misaligned components.

Do not claim visual inspection occurred if browser tooling is unavailable.

## 20. PERFORMANCE AND REPOSITORY SIZE

Keep the entire tracked repository below 10 MB.

Create a repository size verification script.

Measure actual processing latency.

Avoid expensive unbounded operations.

Avoid unnecessary dependencies.

Optimize assets.

Do not claim specific performance targets have been achieved without measuring them.

## 21. DEPLOYMENT READINESS

Prepare the application for live public deployment.

Include:

- Pinned compatible dependencies.
- Production-compatible startup configuration.
- Environment variable documentation.
- Health endpoint.
- Deployment configuration for a suitable Python hosting platform.
- PORT environment variable support.
- Safe public demo configuration.
- Persistent storage limitations documented.
- Optional real-model integration instructions.

Ensure the application can be demonstrated without paid API credentials.

Do not publish secrets or deploy to an external service without my authorization.

Provide deployment instructions and identify any platform-specific requirements.

## 22. README AND DOCUMENTATION

Create a professional GitHub README.

Include:

- Product identity.
- Problem statement.
- Solution.
- Key features.
- Architecture diagram.
- Security pipeline.
- Installation.
- Startup instructions.
- API examples.
- Testing instructions.
- Benchmark methodology.
- Deployment instructions.
- Security limitations.
- Known issues.
- License.

Explain that this is a defense-in-depth firewall and not a guarantee against every adversarial input.

Do not claim enterprise-grade security certification or complete jailbreak prevention.

## 23. DEVELOPMENT EXECUTION PLAN

Implement incrementally in the following order.

PHASE 1:
- Inspect existing repository.
- Establish architecture.
- Build premium visual design system.
- Create landing page.
- Create console.
- Implement working prompt scanner.
- Implement initial detection engine.
- Add tests.

PHASE 2:
- Implement policy engine.
- Implement actual firewall gateway.
- Implement mock upstream adapter.
- Implement inbound and outbound inspection.
- Test enforcement.

PHASE 3:
- Implement Privacy Vault.
- Implement Attack Replay.
- Add session analytics.

PHASE 4:
- Implement Red Team Arena.
- Add benchmark fixtures.
- Implement Document Shield.

PHASE 5:
- Complete Developer API.
- Harden application security.
- Review performance.
- Polish all frontend experiences.

PHASE 6:
- Execute full regression tests.
- Verify repository size.
- Prepare deployment.
- Finalize documentation.
- Prepare demonstration workflow.

Do not generate every module superficially at once.

Complete, test and stabilize each phase before moving to the next.

Create meaningful Git commits or reviewable changes at phase boundaries.

Prioritize working firewall enforcement, accurate detection and excellent UX over feature quantity.

If a planned feature cannot be implemented correctly, report it transparently instead of simulating it.

## 24. HACKATHON DEMONSTRATION WORKFLOW

Ensure the application supports this complete live demonstration:

1. Open the polished PromptShield landing page.
2. Launch the security console.
3. Submit a benign prompt.
4. Show that the request reaches the demo upstream model.
5. Submit a suspicious synthetic prompt.
6. Show the actual security decision.
7. Show evidence explaining the decision.
8. Prove that the blocked request never reaches the upstream model.
9. Demonstrate sensitive information redaction.
10. Demonstrate outbound data leak interception.
11. Open Attack Replay and inspect execution stages.
12. Run the defensive benchmark suite.
13. Show real evaluation results.
14. Demonstrate developer API integration.

Every demonstration must be backed by implemented software.

## 25. FINAL ACCEPTANCE CRITERIA

The application is considered complete only when:

- The landing page is visually excellent.
- The console is visually consistent with the supplied references.
- JetBrains Mono typography is properly integrated.
- The mascot is consistently incorporated.
- Prompt injection detection works.
- Jailbreak detection works within documented limitations.
- Sensitive data detection and redaction work.
- Firewall policy enforcement works.
- Blocked requests cannot reach the upstream model.
- Outbound inspection works.
- Security explanations reflect real findings.
- Attack Replay reflects actual execution.
- Benchmark results are calculated from actual tests.
- Developer API works.
- Public demo security is appropriately configured.
- Navigation works.
- No fake statistics exist.
- Automated tests pass.
- Repository size is below 10 MB.
- README is complete.
- Deployment instructions are ready.

## 26. EXECUTE NOW

Start by inspecting the existing repository and attached reference images.

Write a concise implementation plan into the repository.

Then implement Phase 1 immediately.

Do not stop after describing the architecture.

Create actual files, execute tests, inspect results and fix failures.

Stop at the completion of Phase 1 for my review. Retain this entire specification as the project roadmap in docs/PROJECT_SPEC.md so subsequent tasks remain consistent.

At the end of Phase 1, provide:

1. Features implemented.
2. Files created or modified.
3. Actual test results.
4. Actual repository size.
5. Exact startup command.
6. Website preview instructions.
7. Known limitations.
8. Remaining implementation phases.
9. Git commit or pull request information, if available.

Build PromptShield as a serious, practical, visually distinctive cybersecurity product.