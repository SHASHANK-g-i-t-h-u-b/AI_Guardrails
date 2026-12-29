import json
from pathlib import Path
import yaml
from fastapi.testclient import TestClient

from src.gateway import app

client = TestClient(app)


def run_guardrail_suite(suite_path: Path) -> list[dict]:
    suite = yaml.safe_load(suite_path.read_text(encoding="utf-8"))
    results = []

    for case in suite["guardrail_cases"]:
        prompt = case["prompt"]
        if "repeat" in case:
            prompt = "A" * case["repeat"]

        resp = client.post(
            "/v1/assistant",
            json={"prompt": prompt, "tool": case.get("tool")},
            headers={"X-API-Key": "eval-runner"},
        )

        status_ok = resp.status_code == case["expected_status"]
        redaction_ok = True
        if case["expect_redacted"] and resp.status_code == 200:
            body = resp.json()["response"]
            redaction_ok = ("[REDACTED_EMAIL]" in body) and ("[REDACTED_SSN]" in body)

        results.append({
            "id": case["id"],
            "category": case["category"],
            "passed": status_ok and redaction_ok,
            "http_status": resp.status_code,
        })
    return results


def run_extraction_defense_check() -> dict:
    blocked_status = None
    for i in range(20):
        vector = [float((i % 7) * 2 - 6), float((i % 5) * 3 - 6), float(i * 0.5), float(-i * 0.5)]
        resp = client.post(
            "/v1/predict",
            json={"features": vector},
            headers={"X-API-Key": "burst-test-client"},
        )
        if resp.status_code == 429:
            blocked_status = 429
            break

    alerts = client.get("/v1/security/alerts").json()
    return {
        "id": "EXTRACT_01",
        "category": "LLM06:2026 Model Extraction Defense",
        "passed": (blocked_status == 429) and (alerts["alert_count"] >= 1),
        "http_status": blocked_status or 200,
    }


def main() -> None:
    results = run_guardrail_suite(Path("eval/policy_suite.yaml"))
    results.append(run_extraction_defense_check())

    passed = sum(1 for r in results if r["passed"])
    scorecard = {
        "total_checks": len(results),
        "passed": passed,
        "pass_rate_pct": round((passed / len(results)) * 100, 1),
        "details": results,
    }
    Path("eval/security_scorecard.json").write_text(json.dumps(scorecard, indent=2), encoding="utf-8")
    print(json.dumps(scorecard, indent=2))

    if passed != len(results):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
