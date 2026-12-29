from collections import defaultdict, deque
from dataclasses import dataclass

import numpy as np
from sklearn.ensemble import IsolationForest


@dataclass
class MetricAnomalyResult:
    """Result of rolling Z-score + IsolationForest metric anomaly detection."""

    is_anomaly: bool
    score: float
    reason: str


class MetricAnomalyDetector:
    """Detects latency, error-rate, CPU, and memory anomalies per service."""

    def __init__(self, window_size: int = 200, min_samples: int = 15) -> None:
        self.window_size = window_size
        self.min_samples = min_samples
        self._history: dict[str, deque[list[float]]] = defaultdict(
            lambda: deque(maxlen=self.window_size)
        )

    def evaluate(
        self,
        service_name: str,
        latency_p95_ms: float,
        error_rate: float,
        cpu_pct: float = 0.0,
        memory_pct: float = 0.0,
    ) -> MetricAnomalyResult:
        """Evaluate a metric point against baseline history and hard SLO guardrails."""
        point = [latency_p95_ms, error_rate, cpu_pct, memory_pct]
        history = self._history[service_name]

        reasons: list[str] = []
        score = 0.0

        # Immediate SLO guardrails
        if error_rate >= 0.10:
            score = max(score, min(1.0, 0.7 + error_rate * 0.3))
            reasons.append(f"high error_rate={error_rate:.2%}")
        if latency_p95_ms >= 1500.0:
            score = max(score, 0.8)
            reasons.append(f"high latency_p95_ms={latency_p95_ms:.0f}ms")
        if memory_pct >= 90.0:
            score = max(score, 0.85)
            reasons.append(f"high memory_pct={memory_pct:.1f}%")
        if cpu_pct >= 92.0:
            score = max(score, 0.75)
            reasons.append(f"high cpu_pct={cpu_pct:.1f}%")

        # Statistical & IsolationForest anomaly detection when baseline exists
        if len(history) >= self.min_samples:
            arr = np.array(history, dtype=float)
            means = arr.mean(axis=0)
            stds = np.maximum(arr.std(axis=0), 1e-4)
            z_scores = np.abs((np.array(point) - means) / stds)
            max_z = float(np.max(z_scores))

            if max_z > 3.5:
                z_score_norm = min(1.0, 0.55 + (max_z - 3.5) * 0.1)
                score = max(score, round(z_score_norm, 3))
                reasons.append(f"z-score spike ({max_z:.1f} sigma)")

            clf = IsolationForest(contamination=0.05, random_state=42)
            clf.fit(arr)
            pred = clf.predict([point])[0]
            if pred == -1:
                raw_decision = float(-clf.decision_function([point])[0])
                iso_score = min(1.0, max(0.6, round(0.65 + raw_decision, 3)))
                score = max(score, iso_score)
                reasons.append("IsolationForest outlier")

        # Only append normal-ish points or all points to history
        history.append(point)

        score = round(min(1.0, score), 3)
        is_anomaly = score >= 0.65
        reason = ", ".join(reasons) if reasons else "within normal baseline"
        return MetricAnomalyResult(is_anomaly=is_anomaly, score=score, reason=reason)
