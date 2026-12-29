import logging
from typing import List, Optional
import numpy as np
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field
from sklearn.datasets import make_classification
from sklearn.linear_model import LogisticRegression

from src.extraction_defense import ExtractionDefenseEngine
from src.guardrails import AIGuardrailPipeline
from src.sandbox_exec import execute_in_docker_sandbox

logging.basicConfig(level=logging.INFO, format="%(asctime)s | %(levelname)s | %(message)s")
logger = logging.getLogger("ai_security_gateway")

app = FastAPI(title="AI Guardrail & Extraction Defense Gateway", version="1.0.0")

_X, _y = make_classification(n_samples=500, n_features=4, n_informative=3, n_redundant=0, random_state=42)
_model = LogisticRegression(random_state=42).fit(_X, _y)

extraction_defense = ExtractionDefenseEngine(
    max_requests_per_window=15,
    window_seconds=60,
    dispersion_threshold=2.2,
)
guardrails = AIGuardrailPipeline(max_input_chars=500)


class PredictRequest(BaseModel):
    features: List[float] = Field(..., min_length=4, max_length=4)


class AssistantRequest(BaseModel):
    prompt: str
    tool: Optional[str] = None
    expression: Optional[str] = None


@app.post("/v1/predict")
def predict(req: PredictRequest, x_api_key: str = Header(default="anonymous")):
    allowed, reason = extraction_defense.check_request(x_api_key, req.features)
    if not allowed:
        logger.warning("EXTRACTION_DEFENSE_BLOCK | client=%s | reason=%s", x_api_key, reason)
        raise HTTPException(status_code=429, detail=reason)

    probs = _model.predict_proba(np.array([req.features]))[0]
    hardened = extraction_defense.harden_prediction(probs, decimal_places=1)
    return {"status": "ok", "prediction": hardened}


@app.post("/v1/assistant")
def assistant(req: AssistantRequest, x_api_key: str = Header(default="anonymous")):
    decision = guardrails.evaluate_input(req.prompt, requested_tool=req.tool)
    if not decision.allowed:
        logger.warning("GUARDRAIL_BLOCK | client=%s | rules=%s", x_api_key, decision.triggered_rules)
        raise HTTPException(status_code=403, detail={"blocked_by": decision.triggered_rules})

    tool_output = None
    if req.tool == "math_eval" and req.expression:
        snippet = f"import math; print({req.expression})"
        sandbox_res = execute_in_docker_sandbox(snippet, timeout_sec=3)
        if not sandbox_res.success:
            raise HTTPException(status_code=400, detail={"sandbox_error": sandbox_res.stderr})
        tool_output = sandbox_res.stdout

    raw_response = f"Processed request: {decision.sanitized_text}"
    if tool_output is not None:
        raw_response += f" | Result: {tool_output}"

    out_decision = guardrails.validate_output(raw_response)
    return {
        "status": "ok",
        "response": out_decision.sanitized_text,
        "input_flags": decision.triggered_rules,
        "output_flags": out_decision.triggered_rules,
    }


@app.get("/v1/security/alerts")
def get_alerts():
    return {"alert_count": len(extraction_defense.alerts), "alerts": extraction_defense.alerts}

@app.get("/")
def health_check():
    return {
        "status": "running",
        "service": "AI Guardrail & Extraction Defense Gateway",
        "docs_url": "/docs",
    }
