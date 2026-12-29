import logging
from dataclasses import dataclass

from app.api.context import k8s_monitor
from app.models.incident import RemediationAction

logger = logging.getLogger(__name__)


@dataclass
class ExecutionResult:
    success: bool
    output: str
    mode: str  # "live" | "simulated"


class RemediationExecutor:
    """Safely executes approved remediation actions against K8s/GitHub (with simulated fallback)."""

    def execute(self, action: RemediationAction) -> ExecutionResult:
        params = action.parameters or {}
        service_name = params.get("service_name", action.target_resource)
        namespace = params.get("namespace", "default")
        action_type = action.action_type

        if k8s_monitor._cluster_mode == "live" and k8s_monitor._apps_v1 is not None:
            try:
                if action_type == "scale_deployment":
                    replicas = int(params.get("replicas", 3))
                    k8s_monitor._apps_v1.patch_namespaced_deployment_scale(
                        name=service_name,
                        namespace=namespace,
                        body={"spec": {"replicas": replicas}},
                    )
                    return ExecutionResult(
                        success=True,
                        output=f"Scaled deployment/{service_name} in {namespace} to {replicas} replicas.",
                        mode="live",
                    )
                if action_type in ("k8s_rollback", "restart_pod"):
                    k8s_monitor._apps_v1.patch_namespaced_deployment(
                        name=service_name,
                        namespace=namespace,
                        body={
                            "spec": {
                                "template": {
                                    "metadata": {
                                        "annotations": {"incident-ai/remediated-at": "now"}
                                    }
                                }
                            }
                        },
                    )
                    return ExecutionResult(
                        success=True,
                        output=f"Triggered rolling remediation ({action_type}) on deployment/{service_name}.",
                        mode="live",
                    )
            except Exception as exc:
                logger.warning("Live K8s execution failed (%s); reporting error.", exc)
                return ExecutionResult(success=False, output=f"Live execution failed: {exc}", mode="live")

        # Safe simulated execution for local Docker Compose / CI testing
        simulated_messages = {
            "k8s_rollback": f"[SIMULATED] Rolled back deployment/{service_name} (namespace={namespace}) to previous stable revision.",
            "restart_pod": f"[SIMULATED] Restarted unhealthy pods for {service_name} (namespace={namespace}); all pods Ready.",
            "scale_deployment": f"[SIMULATED] Scaled deployment/{service_name} to {params.get('replicas', 4)} replicas.",
            "revert_commit_pr": f"[SIMULATED] Opened GitHub revert PR for commit {params.get('commit_sha', 'HEAD')}.",
            "patch_cve": f"[SIMULATED] Triggered dependency & container CVE patch pipeline for {service_name}.",
        }
        msg = simulated_messages.get(
            action_type, f"[SIMULATED] Executed {action_type} on {action.target_resource}."
        )
        return ExecutionResult(success=True, output=msg, mode="simulated")
