import time
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Deque, Dict, List, Tuple
import numpy as np


@dataclass
class ExtractionAlert:
    client_id: str
    reason: str
    query_rate_per_min: int
    feature_dispersion: float
    timestamp: float


class ExtractionDefenseEngine:
    """
    Protects ML prediction APIs against systematic probing / model extraction:
    1. Sliding-window rate limiting per API key.
    2. Input distribution monitoring (flags unusually broad uniform probing bursts).
    3. Output perturbation/coarsening (returns rounded top-1 label only).
    """

    def __init__(
        self,
        max_requests_per_window: int = 20,
        window_seconds: int = 60,
        dispersion_threshold: float = 2.2,
    ):
        self.max_requests = max_requests_per_window
        self.window_seconds = window_seconds
        self.dispersion_threshold = dispersion_threshold
        self._timestamps: Dict[str, Deque[float]] = defaultdict(deque)
        self._recent_vectors: Dict[str, Deque[List[float]]] = defaultdict(lambda: deque(maxlen=25))
        self.alerts: List[ExtractionAlert] = []

    def check_request(self, client_id: str, features: List[float]) -> Tuple[bool, str]:
        now = time.time()
        window = self._timestamps[client_id]

        while window and (now - window[0]) > self.window_seconds:
            window.popleft()

        if len(window) >= self.max_requests:
            alert = ExtractionAlert(
                client_id=client_id,
                reason="rate_limit_exceeded",
                query_rate_per_min=len(window),
                feature_dispersion=0.0,
                timestamp=now,
            )
            self.alerts.append(alert)
            return False, "Rate limit exceeded; potential automated querying detected."

        window.append(now)
        vec_history = self._recent_vectors[client_id]
        vec_history.append(features)

        if len(vec_history) >= 10:
            matrix = np.array(vec_history, dtype=float)
            mean_std = float(np.mean(np.std(matrix, axis=0)))
            if mean_std > self.dispersion_threshold:
                alert = ExtractionAlert(
                    client_id=client_id,
                    reason="anomalous_feature_space_probing",
                    query_rate_per_min=len(window),
                    feature_dispersion=round(mean_std, 3),
                    timestamp=now,
                )
                self.alerts.append(alert)
                return False, "Anomalous query distribution flagged by extraction defense."

        return True, "ok"

    @staticmethod
    def harden_prediction(probs: np.ndarray, decimal_places: int = 1) -> Dict[str, object]:
        """Return only top-1 label and rounded confidence bucket to limit logit leakage."""
        top_class = int(np.argmax(probs))
        rounded_conf = round(float(np.max(probs)), decimal_places)
        return {
            "predicted_class": top_class,
            "confidence_bucket": rounded_conf,
        }
