import logging
from dataclasses import dataclass, field

from kubernetes import client, config
from kubernetes.config.config_exception import ConfigException

logger = logging.getLogger(__name__)


@dataclass
class PodHealth:
    name: str
    phase: str
    ready: bool
    restarts: int
    reason: str | None = None


@dataclass
class ServiceK8sHealth:
    service_name: str
    namespace: str
    cluster_mode: str  # "live" | "simulated"
    healthy: bool
    desired_replicas: int
    ready_replicas: int
    pods: list[PodHealth] = field(default_factory=list)
    warning_events: list[str] = field(default_factory=list)


class KubernetesMonitor:
    """Monitors Kubernetes pod health, OOMKills, CrashLoopBackOff, and warning events."""

    def __init__(self) -> None:
        self._core_v1: client.CoreV1Api | None = None
        self._apps_v1: client.AppsV1Api | None = None
        self._cluster_mode = "simulated"
        self._simulated_overrides: dict[str, ServiceK8sHealth] = {}
        self._init_client()

    def _init_client(self) -> None:
        try:
            config.load_incluster_config()
            self._core_v1 = client.CoreV1Api()
            self._apps_v1 = client.AppsV1Api()
            self._cluster_mode = "live"
            logger.info("KubernetesMonitor initialized with in-cluster config.")
        except ConfigException:
            try:
                config.load_kube_config()
                self._core_v1 = client.CoreV1Api()
                self._apps_v1 = client.AppsV1Api()
                self._cluster_mode = "live"
                logger.info("KubernetesMonitor initialized with local kubeconfig.")
            except ConfigException:
                self._cluster_mode = "simulated"
                logger.info("No Kubernetes cluster found; KubernetesMonitor running in simulated mode.")

    def set_simulated_health(self, health: ServiceK8sHealth) -> None:
        """Register a simulated K8s health state for local testing/demos."""
        self._simulated_overrides[health.service_name] = health

    def get_service_health(
        self, service_name: str, namespace: str = "default"
    ) -> ServiceK8sHealth:
        """Inspect pod statuses, restarts, OOMKills, and warning events for a service."""
        if service_name in self._simulated_overrides:
            return self._simulated_overrides[service_name]

        if self._cluster_mode == "live" and self._core_v1 and self._apps_v1:
            try:
                return self._fetch_live_health(service_name, namespace)
            except Exception as exc:
                logger.warning("Live K8s query failed (%s); falling back to simulated state.", exc)

        return ServiceK8sHealth(
            service_name=service_name,
            namespace=namespace,
            cluster_mode="simulated",
            healthy=True,
            desired_replicas=2,
            ready_replicas=2,
            pods=[
                PodHealth(name=f"{service_name}-7d9f8c-abc12", phase="Running", ready=True, restarts=0),
                PodHealth(name=f"{service_name}-7d9f8c-def34", phase="Running", ready=True, restarts=0),
            ],
            warning_events=[],
        )

    def _fetch_live_health(self, service_name: str, namespace: str) -> ServiceK8sHealth:
        assert self._core_v1 is not None and self._apps_v1 is not None
        pods_resp = self._core_v1.list_namespaced_pod(
            namespace=namespace, label_selector=f"app={service_name}"
        )
        pod_list: list[PodHealth] = []
        unhealthy = False

        for pod in pods_resp.items:
            restarts = 0
            ready = True
            reason: str | None = None
            for cs in pod.status.container_statuses or []:
                restarts += cs.restart_count
                if not cs.ready:
                    ready = False
                if cs.state and cs.state.waiting and cs.state.waiting.reason:
                    reason = cs.state.waiting.reason
                elif cs.last_state and cs.last_state.terminated and cs.last_state.terminated.reason:
                    reason = cs.last_state.terminated.reason

            if not ready or reason in ("CrashLoopBackOff", "OOMKilled", "ImagePullBackOff"):
                unhealthy = True

            pod_list.append(
                PodHealth(
                    name=pod.metadata.name,
                    phase=pod.status.phase or "Unknown",
                    ready=ready,
                    restarts=restarts,
                    reason=reason,
                )
            )

        events_resp = self._core_v1.list_namespaced_event(
            namespace=namespace, field_selector="type=Warning"
        )
        warnings = [
            f"{ev.reason}: {ev.message}"
            for ev in events_resp.items
            if service_name in (ev.involved_object.name or "")
        ][:10]

        ready_count = sum(1 for p in pod_list if p.ready)
        return ServiceK8sHealth(
            service_name=service_name,
            namespace=namespace,
            cluster_mode="live",
            healthy=(not unhealthy and len(pod_list) > 0 and ready_count == len(pod_list)),
            desired_replicas=len(pod_list),
            ready_replicas=ready_count,
            pods=pod_list,
            warning_events=warnings,
        )
