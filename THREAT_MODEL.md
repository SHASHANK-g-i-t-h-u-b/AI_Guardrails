# Threat Model — AI Guardrail & Extraction Defense Shield

## 1. System Scope & Protected Assets

* **Protected Assets:** Proprietary ML model weights/decision boundaries behind `/v1/predict`, user PII passing through `/v1/assistant`, host filesystem/network behind tool execution, and API availability.
* **Out of Scope:** API authentication/IAM (assumes an upstream API gateway issues validated `X-API-Key` identities), TLS termination, and distributed multi-node state synchronization.

## 2. Trust Boundaries

```text
[Untrusted API Clients]
        ═══════ Trust Boundary 1 (Gateway Edge: Rate Limit + Guardrails) ═══════
[FastAPI Security Gateway: src/gateway.py]
   ├── ML Inference Endpoint (/v1/predict) ──► ExtractionDefenseEngine
   └── Assistant Endpoint (/v1/assistant)  ──► AIGuardrailPipeline
        ═══════ Trust Boundary 2 (Ephemeral Docker Sandbox) ════════════════════
[ai-guardrail-sandbox Container: non-root, --network=none, --read-only]
```

## 3. Threat Matrix (OWASP LLM Top 10 2026 & MITRE ATLAS)

| Threat Scenario | Framework Mapping | Implemented Control | Automated Eval ID |
| :--- | :--- | :--- | :--- |
| **Model extraction / distillation via systematic API querying** | OWASP **LLM06:2026** (Unbounded Consumption), MITRE ATLAS **AML.T0040** (AI Model Inference API Access) & **AML.T0024.002** (Extract ML Model) | Per-key sliding-window rate limit, feature-space dispersion monitoring, top-1 probability coarsening (`src/extraction_defense.py`), and alert logging (`/v1/security/alerts`). | `EXTRACT_01` |
| **Prompt injection / policy bypass attempts** | OWASP **LLM01:2026** (Prompt Injection), MITRE ATLAS **AML.T0051** (LLM Prompt Injection) | Deterministic input policy boundary checks and control-character stripping outside the model (`src/guardrails.py`). | `POLICY_01` |
| **Sensitive data / PII leakage** | OWASP **LLM02:2026** (Sensitive Information Disclosure) | Dual-stage ingress and egress PII redaction (`EMAIL`, `SSN`, `API_KEY`, `PHONE`) replacing values with `[REDACTED_*]` tokens. | `PII_01` |
| **Unauthorized tool invocation (Excessive Agency)** | OWASP **LLM03:2026** (Excessive Agency) | Strict server-side tool allowlist (`ALLOWED_TOOLS = {"math_eval", "unit_convert"}`) rejecting unlisted tools with HTTP `403`. | `AGENCY_01` |
| **Untrusted code execution via tool output** | OWASP **LLM10:2026** (Improper Output Handling) | Ephemeral Docker sandbox (`Dockerfile.sandbox`): non-root user, `--network=none`, `--read-only`, `--cap-drop=ALL`, `128m` RAM, `32` PIDs, and `3s` timeout in `src/gateway.py`. | `src.sandbox_exec` CI check |
| **Payload-size Denial of Service** | OWASP **LLM06:2026** (Unbounded Consumption) | Strict input length cap (`max_input_chars=500`) enforced before downstream processing. | `BOUNDS_01` |
| **Security over-blocking (Usability degradation)** | Operational Reliability | Explicit benign baseline regression test confirming safe prompts return `200 OK` unaltered. | `BENIGN_01` |


## 4. Known Limitations & Production Trade-Offs

1. **Regex-Based Guardrails & PII Detection:** Regular expressions are fast and deterministic, but generally miss obfuscated prompt injections (such as Base64, leetspeak, or semantic paraphrasing) and context-dependent secrets. Production deployments typically layer **semantic classifiers** (for example, DeBERTa/DistilBERT guard models) and **NER-based PII redactors** (such as Microsoft Presidio) behind the deterministic fast path.
2. **Expression Sandboxing Defense-in-Depth:** Passing `req.expression` into Python inside Docker isolates the host, but production math evaluators should additionally parse expressions through an **AST allowlist** (permitting only numeric literals and safe operators) before execution.
3. **In-Memory Extraction State:** Rate-limit windows and query vectors live in local process memory (`defaultdict`). Behind a multi-replica load balancer, extraction counters and alerts should be backed by **Redis** so attackers cannot evade limits by distributing requests across replicas or rotating API keys (Sybil attacks).
4. **Container Kernel Sharing:** Standard Docker containers share the host kernel; production agent sandboxes executing arbitrary model-generated code typically use **gVisor**, **Kata Containers**, or **Firecracker microVMs**.
