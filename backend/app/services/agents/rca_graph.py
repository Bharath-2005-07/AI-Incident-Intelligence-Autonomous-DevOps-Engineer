import json
import logging
import re
from typing import Any, TypedDict

from langchain_core.messages import HumanMessage, SystemMessage
from langgraph.graph import END, START, StateGraph

from app.services.agents.llm_factory import get_chat_model
from app.services.anomaly import IncidentClassifier

logger = logging.getLogger(__name__)


class RCAState(TypedDict, total=False):
    incident_id: str
    service_name: str
    title: str
    description: str
    telemetry_events: list[dict[str, Any]]
    deployment_context: dict[str, Any]
    k8s_health: dict[str, Any]
    security_findings: list[dict[str, Any]]
    severity: str
    category: str
    root_causes: list[dict[str, Any]]
    root_cause_summary: str
    confidence: float
    evidence: list[str]
    proposed_actions: list[dict[str, Any]]
    reasoning_trace: list[str]


def triage_and_classify(state: RCAState) -> RCAState:
    """Node 1: Triage incident severity and domain category."""
    combined_text = f"{state.get('title', '')} {state.get('description', '')}"
    max_score = max(
        (float(e.get("anomaly_score") or 0.5) for e in state.get("telemetry_events", [])),
        default=0.7,
    )
    sev, cat = IncidentClassifier.classify(combined_text, anomaly_score=max_score)
    trace = list(state.get("reasoning_trace", []))
    trace.append(f"Triaged incident as {sev.value} / {cat.value} (max anomaly score={max_score:.2f}).")
    return {
        "severity": sev.value,
        "category": cat.value,
        "reasoning_trace": trace,
    }


def gather_context(state: RCAState) -> RCAState:
    """Node 2: Summarize telemetry, K8s pod health, deployments, and CVEs into evidence."""
    evidence: list[str] = []
    trace = list(state.get("reasoning_trace", []))

    for ev in state.get("telemetry_events", [])[:5]:
        evidence.append(f"[{ev.get('event_type', 'telemetry')}] {ev.get('raw_message', '')[:180]}")

    dep = state.get("deployment_context") or {}
    if dep.get("correlated"):
        evidence.append(
            f"[deployment] Commit {dep.get('commit_sha')} ({dep.get('ci_status')}): "
            f"{', '.join(dep.get('reasons', []))}"
        )

    k8s = state.get("k8s_health") or {}
    if k8s and not k8s.get("healthy", True):
        bad_pods = [p for p in k8s.get("pods", []) if not p.get("ready") or p.get("reason")]
        for pod in bad_pods[:3]:
            evidence.append(
                f"[k8s] Pod {pod.get('name')} phase={pod.get('phase')} "
                f"restarts={pod.get('restarts')} reason={pod.get('reason')}"
            )

    for sec in state.get("security_findings", [])[:3]:
        evidence.append(f"[security] {sec.get('message', '')[:160]}")

    trace.append(f"Gathered {len(evidence)} evidence items across telemetry, CI/CD, K8s, and security.")
    return {"evidence": evidence, "reasoning_trace": trace}


def _heuristic_rca(state: RCAState) -> tuple[list[dict[str, Any]], str, float]:
    """Deterministic evidence-backed RCA used when no external LLM key is configured."""
    text = f"{state.get('title', '')} {state.get('description', '')} {' '.join(state.get('evidence', []))}".lower()
    dep = state.get("deployment_context") or {}
    k8s = state.get("k8s_health") or {}

    causes: list[dict[str, Any]] = []
    if "oomkilled" in text or "memory" in text:
        causes.append({
            "cause": "Container memory exhaustion (OOMKilled) under load or memory leak",
            "confidence": 0.90,
            "evidence_ref": "K8s pod termination / memory telemetry",
        })
    if dep.get("correlated"):
        causes.append({
            "cause": f"Regression introduced by recent deployment {dep.get('commit_sha')} ({dep.get('commit_message', '')})",
            "confidence": float(dep.get("confidence", 0.80)),
            "evidence_ref": "Deployment correlation window",
        })
    if "connection pool" in text or "database unavailable" in text:
        causes.append({
            "cause": "PostgreSQL connection pool saturation or upstream DB unavailability",
            "confidence": 0.86,
            "evidence_ref": "Database error signatures in application logs",
        })
    if "cve-" in text or state.get("category") == "security":
        causes.append({
            "cause": "Critical/High security vulnerability or active threat signature detected",
            "confidence": 0.88,
            "evidence_ref": "Trivy CVE / security telemetry",
        })
    if not causes:
        if k8s and not k8s.get("healthy", True):
            causes.append({
                "cause": "Kubernetes pod instability / readiness probe failure",
                "confidence": 0.78,
                "evidence_ref": "Kubernetes pod status",
            })
        else:
            causes.append({
                "cause": "Application runtime error spike or latency degradation",
                "confidence": 0.72,
                "evidence_ref": "Anomaly detector telemetry",
            })

    causes.sort(key=lambda c: c["confidence"], reverse=True)
    top = causes[0]
    return causes, top["cause"], float(top["confidence"])


async def root_cause_analysis(state: RCAState) -> RCAState:
    """Node 3: Run LLM-powered (or offline heuristic) Root Cause Analysis."""
    trace = list(state.get("reasoning_trace", []))
    llm = get_chat_model()

    if llm is not None:
        try:
            prompt = (
                "Analyze this production incident and respond ONLY with valid JSON containing keys: "
                "`root_cause_summary` (string), `confidence` (float 0-1), and "
                "`root_causes` (list of {cause, confidence, evidence_ref}).\n\n"
                f"Service: {state.get('service_name')}\n"
                f"Title: {state.get('title')}\n"
                f"Description: {state.get('description')}\n"
                f"Evidence:\n- " + "\n- ".join(state.get("evidence", []))
            )
            resp = await llm.ainvoke([
                SystemMessage(content="You are an expert Staff SRE & DevSecOps Root Cause Analyst."),
                HumanMessage(content=prompt),
            ])
            content = resp.content
            if isinstance(content, list):
                raw = "".join(
                    part.get("text", "") if isinstance(part, dict) else str(part)
                    for part in content
                )
            else:
                raw = str(content)
            match = re.search(r"\{.*\}", raw, re.DOTALL)
            if not match:
                raise ValueError("No JSON object found in LLM response")
            parsed = json.loads(match.group(0))
            summary = str(parsed.get("root_cause_summary", "AI RCA completed"))
            conf = float(parsed.get("confidence", 0.8))
            causes = list(parsed.get("root_causes", [{"cause": summary, "confidence": conf}]))
            trace.append(f"LLM RCA completed with confidence {conf:.2f}.")
            return {
                "root_causes": causes,
                "root_cause_summary": summary,
                "confidence": conf,
                "reasoning_trace": trace,
            }
        except Exception as exc:
            logger.warning("LLM RCA failed (%s); falling back to heuristic RCA.", exc)
            trace.append(f"LLM unavailable ({exc}); used deterministic evidence RCA.")

    causes, summary, conf = _heuristic_rca(state)
    trace.append(f"Synthesized {len(causes)} probable root cause(s); top confidence={conf:.2f}.")
    return {
        "root_causes": causes,
        "root_cause_summary": summary,
        "confidence": conf,
        "reasoning_trace": trace,
    }


def plan_remediation(state: RCAState) -> RCAState:
    """Node 4: Propose safe, actionable remediations requiring HITL approval."""
    svc = state.get("service_name", "unknown-service")
    dep = state.get("deployment_context") or {}
    k8s = state.get("k8s_health") or {}
    summary = (state.get("root_cause_summary") or "").lower()
    actions: list[dict[str, Any]] = []

    if dep.get("correlated"):
        actions.append({
            "action_type": "k8s_rollback",
            "target_resource": f"deployment/{svc}",
            "description": f"Roll back {svc} to previous stable revision (reverting commit {dep.get('commit_sha')})",
            "parameters": {"service_name": svc, "namespace": "default", "commit_sha": dep.get("commit_sha")},
            "risk_level": "medium",
        })
        actions.append({
            "action_type": "revert_commit_pr",
            "target_resource": f"github:{svc}",
            "description": f"Open GitHub revert PR for commit {dep.get('commit_sha')}",
            "parameters": {"commit_sha": dep.get("commit_sha"), "service_name": svc},
            "risk_level": "low",
        })

    if "oomkilled" in summary or "memory" in summary or (k8s and not k8s.get("healthy", True)):
        actions.append({
            "action_type": "restart_pod",
            "target_resource": f"pods/{svc}",
            "description": f"Restart unhealthy pods for {svc} and verify readiness probes",
            "parameters": {"service_name": svc, "namespace": "default"},
            "risk_level": "low",
        })

    if "connection pool" in summary or "latency" in summary or "scale" in summary:
        actions.append({
            "action_type": "scale_deployment",
            "target_resource": f"deployment/{svc}",
            "description": f"Scale {svc} replicas from 2 to 4 to relieve load",
            "parameters": {"service_name": svc, "namespace": "default", "replicas": 4},
            "risk_level": "low",
        })

    if state.get("category") == "security" or "cve" in summary:
        actions.append({
            "action_type": "patch_cve",
            "target_resource": f"image/{svc}",
            "description": f"Trigger dependency/base-image security patch workflow for {svc}",
            "parameters": {"service_name": svc},
            "risk_level": "medium",
        })

    if not actions:
        actions.append({
            "action_type": "restart_pod",
            "target_resource": f"deployment/{svc}",
            "description": f"Perform rolling restart of {svc} to clear transient fault state",
            "parameters": {"service_name": svc, "namespace": "default"},
            "risk_level": "low",
        })

    trace = list(state.get("reasoning_trace", []))
    trace.append(f"Planned {len(actions)} remediation action(s) pending Human-in-the-Loop approval.")
    return {"proposed_actions": actions, "reasoning_trace": trace}


def build_rca_graph():
    """Compile the LangGraph StateGraph for incident investigation."""
    graph = StateGraph(RCAState)
    graph.add_node("triage_and_classify", triage_and_classify)
    graph.add_node("gather_context", gather_context)
    graph.add_node("root_cause_analysis", root_cause_analysis)
    graph.add_node("plan_remediation", plan_remediation)

    graph.add_edge(START, "triage_and_classify")
    graph.add_edge("triage_and_classify", "gather_context")
    graph.add_edge("gather_context", "root_cause_analysis")
    graph.add_edge("root_cause_analysis", "plan_remediation")
    graph.add_edge("plan_remediation", END)

    return graph.compile()


rca_graph = build_rca_graph()
