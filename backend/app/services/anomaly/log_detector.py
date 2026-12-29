from collections import defaultdict
from dataclasses import dataclass

from drain3 import TemplateMiner
from drain3.template_miner_config import TemplateMinerConfig

CRITICAL_KEYWORDS = (
    "fatal",
    "oomkilled",
    "crashloopbackoff",
    "out of memory",
    "connection pool exhausted",
    "database unavailable",
    "sql injection",
    "unauthorized",
    "traceback",
    "panic",
    "segfault",
)

ERROR_KEYWORDS = (
    "error",
    "exception",
    "timeout",
    "connection refused",
    "500",
    "503",
    "failed",
    "keyerror",
    "nullpointer",
)


@dataclass
class LogAnomalyResult:
    """Result of ML log template mining and anomaly scoring."""

    is_anomaly: bool
    score: float
    template: str
    cluster_id: int
    reason: str


class LogAnomalyDetector:
    """Detects anomalous log lines using Drain3 template mining + rarity/severity scoring."""

    def __init__(self, anomaly_threshold: float = 0.65, warmup_logs: int = 10) -> None:
        self.anomaly_threshold = anomaly_threshold
        self.warmup_logs = warmup_logs
        self._miners: dict[str, TemplateMiner] = {}
        self._total_seen: dict[str, int] = defaultdict(int)
        self._cluster_counts: dict[str, dict[int, int]] = defaultdict(lambda: defaultdict(int))

    def _get_miner(self, service_name: str) -> TemplateMiner:
        if service_name not in self._miners:
            config = TemplateMinerConfig()
            config.drain_sim_th = 0.4
            config.drain_depth = 4
            config.profiling_enabled = False
            self._miners[service_name] = TemplateMiner(config=config)
        return self._miners[service_name]

    def score_log(self, service_name: str, level: str, message: str) -> LogAnomalyResult:
        """Mine log template and compute an anomaly score in [0.0, 1.0]."""
        miner = self._get_miner(service_name)
        result = miner.add_log_message(message)
        cluster_id = int(result["cluster_id"])
        template = str(result["template_mined"])
        change_type = result.get("change_type", "none")

        self._total_seen[service_name] += 1
        self._cluster_counts[service_name][cluster_id] += 1
        total = self._total_seen[service_name]
        cluster_count = self._cluster_counts[service_name][cluster_id]

        msg_lower = message.lower()
        level_upper = level.upper()

        score = 0.0
        reasons: list[str] = []

        # 1. Severity / keyword signals
        if level_upper in ("CRITICAL", "FATAL"):
            score += 0.55
            reasons.append(f"log level {level_upper}")
        elif level_upper == "ERROR":
            score += 0.35
            reasons.append("ERROR log level")
        elif level_upper in ("WARN", "WARNING"):
            score += 0.15

        if any(kw in msg_lower for kw in CRITICAL_KEYWORDS):
            score += 0.40
            reasons.append("critical failure signature")
        elif any(kw in msg_lower for kw in ERROR_KEYWORDS):
            score += 0.25
            reasons.append("error signature")

        # 2. Drain3 template novelty / rarity after warmup
        if total > self.warmup_logs:
            if change_type == "cluster_created" or cluster_count == 1:
                score += 0.30
                reasons.append("unseen log template")
            elif cluster_count / total < 0.02:
                score += 0.15
                reasons.append("rare log template")

        score = min(1.0, round(score, 3))
        is_anomaly = score >= self.anomaly_threshold
        reason_str = ", ".join(reasons) if reasons else "normal log pattern"

        return LogAnomalyResult(
            is_anomaly=is_anomaly,
            score=score,
            template=template,
            cluster_id=cluster_id,
            reason=reason_str,
        )
