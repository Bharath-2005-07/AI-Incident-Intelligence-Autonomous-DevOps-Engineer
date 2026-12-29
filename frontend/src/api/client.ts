export interface Incident {
  id: string;
  title: string;
  description: string;
  service_name: string;
  severity: "P1" | "P2" | "P3" | "P4";
  status: "open" | "investigating" | "awaiting_approval" | "remediating" | "resolved";
  category: string;
  source: string;
  root_cause_summary?: string | null;
  rca_confidence?: number | null;
  rca_details?: {
    root_causes?: Array<{ cause: string; confidence: number; evidence_ref?: string }>;
    evidence?: string[];
    reasoning_trace?: string[];
    deployment_context?: {
      correlated?: boolean;
      commit_sha?: string;
      commit_message?: string;
      reasons?: string[];
    };
    k8s_healthy?: boolean;
  } | null;
  created_at: string;
  resolved_at?: string | null;
}

export interface RemediationAction {
  id: string;
  action_type: string;
  target_resource: string;
  description: string;
  risk_level: string;
  status: "pending" | "approved" | "rejected" | "executed" | "failed";
  approved_by?: string | null;
  execution_output?: string | null;
  created_at: string;
}

export interface ThreatCheckMatch {
  advisory_id: string;
  name: string;
  category: string;
  severity: string;
  relevance_score: number;
  matched_in_logs: boolean;
  matched_log_excerpt?: string | null;
  remediation: string;
}

export interface ThreatRAGReport {
  service_name: string;
  project_stack: string[];
  relevant_advisories: ThreatCheckMatch[];
  live_feed_count: number;
  incidents_created: string[];
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...init,
  });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(`API ${res.status}: ${text}`);
  }
  return res.json() as Promise<T>;
}

export const api = {
  health: () => request<{ status: string }>("/health/live"),
  listIncidents: () => request<Incident[]>("/api/v1/incidents?limit=50"),
  analyzeIncident: (id: string) =>
    request(`/api/v1/incidents/${id}/analyze`, { method: "POST" }),
  listIncidentActions: (id: string) =>
    request<RemediationAction[]>(`/api/v1/incidents/${id}/actions`),
  getPostmortem: (id: string) =>
    request<{ incident_id: string; postmortem_markdown: string }>(
      `/api/v1/incidents/${id}/postmortem`,
      { method: "POST" }
    ),
  listPendingApprovals: () =>
    request<RemediationAction[]>("/api/v1/approvals/pending"),
  approveAction: (actionId: string, actor = "sre-lead") =>
    request(`/api/v1/approvals/${actionId}/approve`, {
      method: "POST",
      body: JSON.stringify({ actor, reason: "Approved via SRE Command UI" }),
    }),
  rejectAction: (actionId: string, actor = "sre-lead") =>
    request(`/api/v1/approvals/${actionId}/reject`, {
      method: "POST",
      body: JSON.stringify({ actor, reason: "Rejected via SRE Command UI" }),
    }),
  simulateIncident: async () => {
    await request("/api/v1/webhooks/deployments", {
      method: "POST",
      body: JSON.stringify({
        service_name: "orders-service",
        commit_sha: "f9e8d7c6",
        image_tag: "orders:v2.5.0",
        ci_status: "failure",
        author: "ci-bot",
        commit_message: "Increase cache batch size & DB pool",
        changed_files: ["target-app/config.py", "infra/k8s/deployment.yaml"],
      }),
    });
    return request<{ incidents_created: string[] }>("/api/v1/webhooks/logs", {
      method: "POST",
      body: JSON.stringify({
        logs: [
          {
            service_name: "orders-service",
            level: "FATAL",
            message: "OOMKilled: container exceeded memory limit after cache batch update",
          },
        ],
      }),
    });
  },
  runSecurityThreatCheck: (payload: {
    service_name: string;
    tech_stack: string[];
    requirements: string[];
    sample_logs: string[];
    sync_live_feeds: boolean;
  }) =>
    request<ThreatRAGReport>("/api/v1/security/threat-check", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
};
