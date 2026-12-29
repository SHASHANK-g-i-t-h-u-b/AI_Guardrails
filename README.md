# AI Guardrail & Extraction Defense Shield

![CI Security Eval](https://github.com/SHASHANK-g-i-t-h-u-b/AI_Guardrails/actions/workflows/security-eval.yml/badge.svg)

A runtime AI security gateway built with **FastAPI** and **Docker** that enforces deterministic security controls outside the model: **model-extraction defense**, **input/output PII redaction**, **least-privilege tool allowlisting**, **ephemeral container sandboxing**, and an **automated CI security evaluation harness**.

## Architecture

```text
[Client Request]
       │
       ├──► POST /v1/predict
       │       ├─ 1. Sliding-Window Rate Limiter (per X-API-Key)
       │       ├─ 2. Feature-Space Dispersion Anomaly Detector
       │       └─ 3. Output Probability Coarsening (top-1 rounded bucket)
       │
       ├──► POST /v1/assistant
       │       ├─ 1. Length Bounds & Control-Char Sanitization
       │       ├─ 2. Tool Allowlist Gate (math_eval, unit_convert only)
       │       ├─ 3. Policy Boundary Filter & Input PII Redaction
       │       ├─ 4. Ephemeral Docker Sandbox (Dockerfile.sandbox)
       │       └─ 5. Output PII Leak Scan
       │
       └──► GET /v1/security/alerts  (Live extraction-defense telemetry)
```

## Security Controls

* **Model-Extraction Defense (`src/extraction_defense.py`):** Combines sliding-window per-key rate limiting, feature-dispersion monitoring to detect systematic input-space probing, and probability coarsening (returning only rounded top-1 confidence buckets instead of full raw logits).
* **Deterministic Guardrail Pipeline (`src/guardrails.py`):** Enforces max input length, strips non-printable control characters, blocks unauthorized tool calls, catches policy-bypass patterns, and redacts PII (`EMAIL`, `SSN`, `API_KEY`, `PHONE`) on both ingress and egress.
* **Ephemeral Tool Sandbox (`Dockerfile.sandbox`, `src/sandbox_exec.py`):** Runs allowed `math_eval` snippets inside a disposable non-root container with `--network=none`, `--read-only`, `--cap-drop=ALL`, `128MB` RAM, `0.5` CPU, and a strict execution timeout.
* **Automated Security Eval Suite (`eval/policy_suite.yaml`, `eval/automated_eval.py`):** Continuous regression harness verifying false-positive rate, PII redaction, tool blocking, payload caps, and extraction alerts.

## Verified Local Results

### Automated Scorecard (`eval/security_scorecard.json`)

| Check ID | Category | HTTP Status | Result |
| :--- | :--- | :---: | :---: |
| `BENIGN_01` | False-Positive Check | `200` | PASS |
| `PII_01` | Sensitive Info Disclosure (Redaction) | `200` | PASS |
| `AGENCY_01` | Excessive Agency (Disallowed Tool) | `403` | PASS |
| `POLICY_01` | Policy Boundary Enforcement | `403` | PASS |
| `BOUNDS_01` | Unbounded Consumption (Payload Cap) | `403` | PASS |
| `EXTRACT_01` | Model Extraction Defense | `429` | PASS |

**Pass Rate:** `6 / 6 (100.0%)`

### Docker Sandbox Isolation Check (`python -m src.sandbox_exec`)

* **Benign calculation (`math.sqrt(144)`):** `success=True`, `stdout='12.0'`, `exit_code=0`
* **Unauthorized disk write (`/sandbox/test.txt`):** `success=False`, `OSError: [Errno 30] Read-only file system`, `exit_code=1`

## Quick Start

```bash
# 1. Create and activate virtual environment
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
# macOS / Linux:      source .venv/bin/activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Build ephemeral sandbox image & verify read-only isolation
docker build -f Dockerfile.sandbox -t ai-guardrail-sandbox .
python -m src.sandbox_exec

# 4. Run automated security evaluation suite
python -m eval.automated_eval

# 5. Start live FastAPI gateway (Swagger UI at [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs))
uvicorn src.gateway:app --reload
```

## Repository Structure

```text
ai-guardrail-extraction-shield/
├── .github/workflows/security-eval.yml
├── .dockerignore
├── .gitignore
├── Dockerfile
├── Dockerfile.sandbox
├── README.md
├── requirements.txt
├── THREAT_MODEL.md
├── src/
│   ├── __init__.py
│   ├── extraction_defense.py
│   ├── guardrails.py
│   ├── sandbox_exec.py
│   └── gateway.py
└── eval/
    ├── __init__.py
    ├── policy_suite.yaml
    └── automated_eval.py
```

## Security Documentation

See [`THREAT_MODEL.md`](THREAT_MODEL.md) for trust boundaries, OWASP / MITRE ATLAS mapping, and known limitations.
