import { useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  Bot,
  CheckCircle2,
  ExternalLink,
  FileText,
  Flame,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  XCircle,
} from "lucide-react";
import { api, Incident, RemediationAction, ThreatRAGReport } from "./api/client";

type Tab = "incidents" | "approvals" | "security";

const SEV_STYLES: Record<string, string> = {
  P1: "bg-rose-500/15 text-rose-300 border-rose-500/40",
  P2: "bg-amber-500/15 text-amber-300 border-amber-500/40",
  P3: "bg-sky-500/15 text-sky-300 border-sky-500/40",
  P4: "bg-slate-500/15 text-slate-300 border-slate-500/40",
};

const STATUS_STYLES: Record<string, string> = {
  open: "bg-rose-500/15 text-rose-300",
  investigating: "bg-indigo-500/15 text-indigo-300",
  awaiting_approval: "bg-amber-500/15 text-amber-300",
  remediating: "bg-cyan-500/15 text-cyan-300",
  resolved: "bg-emerald-500/15 text-emerald-300",
};

export default function App() {
  const [tab, setTab] = useState<Tab>("incidents");
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [pendingApprovals, setPendingApprovals] = useState<RemediationAction[]>([]);
  const [selected, setSelected] = useState<Incident | null>(null);
  const [actions, setActions] = useState<RemediationAction[]>([]);
  const [postmortem, setPostmortem] = useState<string | null>(null);
  const [apiOnline, setApiOnline] = useState<boolean>(true);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Security RAG state
  const [secService, setSecService] = useState("orders-service");
  const [secStack, setSecStack] = useState("python, fastapi, postgresql, react, kubernetes");
  const [secReqs, setSecReqs] = useState("csrf, jwt, rbac, ssrf");
  const [secLogs, setSecLogs] = useState(
    "WARN Missing CSRF token on POST /api/orders\nERROR Blocked SSRF attempt to http://169.254.169.254/latest/meta-data/"
  );
  const [syncLive, setSyncLive] = useState(false);
  const [secReport, setSecReport] = useState<ThreatRAGReport | null>(null);

  const refreshAll = async () => {
    try {
      await api.health();
      setApiOnline(true);
      const [incList, pending] = await Promise.all([
        api.listIncidents(),
        api.listPendingApprovals(),
      ]);
      setIncidents(incList);
      setPendingApprovals(pending);
      if (selected) {
        const updated = incList.find((i) => i.id === selected.id) || null;
        setSelected(updated);
        if (updated) {
          setActions(await api.listIncidentActions(updated.id));
        }
      } else if (incList.length > 0) {
        setSelected(incList[0]);
        setActions(await api.listIncidentActions(incList[0].id));
      }
      setError(null);
    } catch (e) {
      setApiOnline(false);
      setError(e instanceof Error ? e.message : "Backend unreachable");
    }
  };

  useEffect(() => {
    void refreshAll();
  }, []);

  const selectIncident = async (inc: Incident) => {
    setSelected(inc);
    setPostmortem(null);
    try {
      setActions(await api.listIncidentActions(inc.id));
    } catch {
      setActions([]);
    }
  };

  const handleSimulate = async () => {
    setBusy("simulating");
    try {
      await api.simulateIncident();
      await refreshAll();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Simulation failed");
    } finally {
      setBusy(null);
    }
  };

  const handleAnalyze = async (id: string) => {
    setBusy("analyzing");
    try {
      await api.analyzeIncident(id);
      await refreshAll();
    } catch (e) {
      setError(e instanceof Error ? e.message : "RCA failed");
    } finally {
      setBusy(null);
    }
  };

  const handleApprove = async (actionId: string) => {
    setBusy(actionId);
    try {
      await api.approveAction(actionId);
      await refreshAll();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Approval failed");
    } finally {
      setBusy(null);
    }
  };

  const handleReject = async (actionId: string) => {
    setBusy(actionId);
    try {
      await api.rejectAction(actionId);
      await refreshAll();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Rejection failed");
    } finally {
      setBusy(null);
    }
  };

  const handlePostmortem = async (id: string) => {
    setBusy("postmortem");
    try {
      const res = await api.getPostmortem(id);
      setPostmortem(res.postmortem_markdown);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Postmortem failed");
    } finally {
      setBusy(null);
    }
  };

  const handleSecurityScan = async () => {
    setBusy("security");
    try {
      const res = await api.runSecurityThreatCheck({
        service_name: secService,
        tech_stack: secStack.split(",").map((s) => s.trim()).filter(Boolean),
        requirements: secReqs.split(",").map((s) => s.trim()).filter(Boolean),
        sample_logs: secLogs.split("\n").filter(Boolean),
        sync_live_feeds: syncLive,
      });
      setSecReport(res);
      await refreshAll();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Security scan failed");
    } finally {
      setBusy(null);
    }
  };

  const p1Count = incidents.filter((i) => i.severity === "P1" && i.status !== "resolved").length;
  const resolvedCount = incidents.filter((i) => i.status === "resolved").length;

  return (
    <div className="min-h-screen text-slate-100">
      {/* Top Navbar */}
      <header className="sticky top-0 z-20 border-b border-slate-800/80 bg-slate-950/80 backdrop-blur-md">
        <div className="mx-auto flex max-w-7xl items-center justify-between px-6 py-4">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-cyan-500 to-indigo-600 shadow-lg shadow-cyan-500/20">
              <Bot className="h-5 w-5 text-white" />
            </div>
            <div>
              <h1 className="text-lg font-semibold tracking-tight">
                AI Incident Intelligence
              </h1>
              <p className="text-xs text-slate-400">
                Autonomous SRE &amp; DevSecOps Command Center
              </p>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <span
              className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium ${
                apiOnline
                  ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                  : "border-rose-500/30 bg-rose-500/10 text-rose-300"
              }`}
            >
              <span
                className={`h-2 w-2 rounded-full ${
                  apiOnline ? "bg-emerald-400 animate-pulse" : "bg-rose-400"
                }`}
              />
              {apiOnline ? "Engine Online" : "Backend Offline"}
            </span>

            <button
              onClick={handleSimulate}
              disabled={busy !== null}
              className="inline-flex items-center gap-2 rounded-lg bg-rose-600/90 px-3.5 py-2 text-xs font-semibold text-white shadow hover:bg-rose-500 disabled:opacity-50"
            >
              <Flame className="h-3.5 w-3.5" />
              {busy === "simulating" ? "Injecting..." : "Simulate Incident"}
            </button>

            <a
              href="http://localhost:3000"
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-300 hover:bg-slate-800"
            >
              Grafana <ExternalLink className="h-3.5 w-3.5" />
            </a>

            <button
              onClick={refreshAll}
              className="rounded-lg border border-slate-700 bg-slate-900 p-2 text-slate-300 hover:bg-slate-800"
              title="Refresh"
            >
              <RefreshCw className="h-4 w-4" />
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl px-6 py-6 space-y-6">
        {error && (
          <div className="rounded-xl border border-rose-500/40 bg-rose-950/40 px-4 py-3 text-sm text-rose-200">
            {error}
          </div>
        )}

        {/* KPI Cards */}
        <section className="grid grid-cols-2 gap-4 md:grid-cols-4">
          <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4 backdrop-blur">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>Total Incidents</span>
              <Activity className="h-4 w-4 text-cyan-400" />
            </div>
            <div className="mt-2 text-2xl font-bold">{incidents.length}</div>
          </div>
          <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4 backdrop-blur">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>Active P1 Critical</span>
              <AlertTriangle className="h-4 w-4 text-rose-400" />
            </div>
            <div className="mt-2 text-2xl font-bold text-rose-400">{p1Count}</div>
          </div>
          <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4 backdrop-blur">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>Pending HITL Approvals</span>
              <ShieldAlert className="h-4 w-4 text-amber-400" />
            </div>
            <div className="mt-2 text-2xl font-bold text-amber-400">
              {pendingApprovals.length}
            </div>
          </div>
          <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4 backdrop-blur">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>Resolved</span>
              <CheckCircle2 className="h-4 w-4 text-emerald-400" />
            </div>
            <div className="mt-2 text-2xl font-bold text-emerald-400">
              {resolvedCount}
            </div>
          </div>
        </section>

        {/* Navigation Tabs */}
        <div className="flex gap-2 border-b border-slate-800 pb-2">
          {[
            { id: "incidents", label: "Incidents & AI RCA" },
            { id: "approvals", label: `HITL Approvals (${pendingApprovals.length})` },
            { id: "security", label: "Security Threat RAG (OWASP / CSRF)" },
          ].map((t) => (
            <button
              key={t.id}
              onClick={() => setTab(t.id as Tab)}
              className={`rounded-lg px-4 py-2 text-sm font-medium transition ${
                tab === t.id
                  ? "bg-cyan-500/15 text-cyan-300 border border-cyan-500/30"
                  : "text-slate-400 hover:bg-slate-900 hover:text-slate-200"
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>

        {/* Tab 1: Incidents & AI RCA */}
        {tab === "incidents" && (
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
            {/* Left List */}
            <div className="lg:col-span-5 space-y-3">
              {incidents.length === 0 ? (
                <div className="rounded-2xl border border-dashed border-slate-800 p-8 text-center text-sm text-slate-400">
                  No incidents yet. Click <strong>Simulate Incident</strong> above to trigger a live ML anomaly &amp; deployment correlation!
                </div>
              ) : (
                incidents.map((inc) => (
                  <button
                    key={inc.id}
                    onClick={() => selectIncident(inc)}
                    className={`w-full text-left rounded-2xl border p-4 transition ${
                      selected?.id === inc.id
                        ? "border-cyan-500/60 bg-slate-900 shadow-lg shadow-cyan-500/5"
                        : "border-slate-800 bg-slate-900/50 hover:border-slate-700"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span
                        className={`rounded-md border px-2 py-0.5 text-xs font-semibold ${
                          SEV_STYLES[inc.severity] || SEV_STYLES.P3
                        }`}
                      >
                        {inc.severity}
                      </span>
                      <span
                        className={`rounded-full px-2.5 py-0.5 text-xs font-medium ${
                          STATUS_STYLES[inc.status] || "bg-slate-800 text-slate-300"
                        }`}
                      >
                        {inc.status}
                      </span>
                    </div>
                    <h3 className="mt-2 font-medium text-slate-100 line-clamp-1">
                      {inc.title}
                    </h3>
                    <p className="mt-1 text-xs text-slate-400">
                      {inc.service_name} &bull; {inc.category} &bull; {inc.source}
                    </p>
                  </button>
                ))
              )}
            </div>

            {/* Right Inspector */}
            <div className="lg:col-span-7">
              {selected ? (
                <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-6 space-y-5">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div>
                      <h2 className="text-xl font-semibold">{selected.title}</h2>
                      <p className="mt-1 text-sm text-slate-400">{selected.description}</p>
                    </div>
                    <div className="flex gap-2">
                      <button
                        onClick={() => handleAnalyze(selected.id)}
                        disabled={busy !== null}
                        className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
                      >
                        <Bot className="h-4 w-4" />
                        {busy === "analyzing" ? "Running LangGraph..." : "Run AI RCA"}
                      </button>
                      <button
                        onClick={() => handlePostmortem(selected.id)}
                        disabled={busy !== null}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3.5 py-2 text-xs font-semibold text-slate-200 hover:bg-slate-700"
                      >
                        <FileText className="h-4 w-4" />
                        Postmortem
                      </button>
                    </div>
                  </div>

                  {selected.root_cause_summary && (
                    <div className="rounded-xl border border-cyan-500/30 bg-cyan-950/20 p-4 space-y-2">
                      <div className="flex items-center justify-between">
                        <span className="text-xs font-semibold uppercase tracking-wider text-cyan-300">
                          LangGraph Root Cause Analysis
                        </span>
                        {selected.rca_confidence != null && (
                          <span className="text-xs font-semibold text-cyan-200">
                            Confidence: {(selected.rca_confidence * 100).toFixed(0)}%
                          </span>
                        )}
                      </div>
                      <p className="text-sm text-slate-100">{selected.root_cause_summary}</p>
                      {selected.rca_details?.reasoning_trace && (
                        <ul className="mt-2 space-y-1 text-xs text-slate-300">
                          {selected.rca_details.reasoning_trace.map((step, i) => (
                            <li key={i} className="flex items-start gap-2">
                              <Terminal className="mt-0.5 h-3.5 w-3.5 shrink-0 text-cyan-400" />
                              <span>{step}</span>
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>
                  )}

                  {/* Proposed Remediation Actions */}
                  <div>
                    <h3 className="text-sm font-semibold text-slate-200 mb-2">
                      Remediation Actions (HITL Gated)
                    </h3>
                    {actions.length === 0 ? (
                      <p className="text-xs text-slate-400">
                        Click <strong>Run AI RCA</strong> to investigate and propose remediations.
                      </p>
                    ) : (
                      <div className="space-y-2.5">
                        {actions.map((act) => (
                          <div
                            key={act.id}
                            className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-950/70 p-3.5"
                          >
                            <div className="space-y-1">
                              <div className="flex items-center gap-2">
                                <span className="font-mono text-xs font-semibold text-cyan-300">
                                  {act.action_type}
                                </span>
                                <span className="text-xs text-slate-400">
                                  ({act.target_resource})
                                </span>
                                <span className="rounded bg-slate-800 px-2 py-0.5 text-[11px] text-slate-300">
                                  {act.status}
                                </span>
                              </div>
                              <p className="text-xs text-slate-300">{act.description}</p>
                              {act.execution_output && (
                                <p className="text-xs text-emerald-300 font-mono">
                                  {act.execution_output}
                                </p>
                              )}
                            </div>
                            {act.status === "pending" && (
                              <div className="flex gap-2">
                                <button
                                  onClick={() => handleApprove(act.id)}
                                  disabled={busy !== null}
                                  className="inline-flex items-center gap-1 rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500"
                                >
                                  <CheckCircle2 className="h-3.5 w-3.5" /> Approve
                                </button>
                                <button
                                  onClick={() => handleReject(act.id)}
                                  disabled={busy !== null}
                                  className="inline-flex items-center gap-1 rounded-lg border border-rose-500/40 px-3 py-1.5 text-xs font-semibold text-rose-300 hover:bg-rose-500/10"
                                >
                                  <XCircle className="h-3.5 w-3.5" /> Reject
                                </button>
                              </div>
                            )}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>

                  {postmortem && (
                    <div className="rounded-xl border border-slate-700 bg-slate-950 p-4">
                      <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
                        Generated Post-Incident Report (Markdown)
                      </h3>
                      <pre className="whitespace-pre-wrap text-xs text-slate-200 font-mono overflow-x-auto">
                        {postmortem}
                      </pre>
                    </div>
                  )}
                </div>
              ) : (
                <div className="rounded-2xl border border-slate-800 bg-slate-900/50 p-10 text-center text-sm text-slate-400">
                  Select an incident to inspect its telemetry, AI RCA, and remediations.
                </div>
              )}
            </div>
          </div>
        )}

        {/* Tab 2: HITL Approval Queue */}
        {tab === "approvals" && (
          <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-6 space-y-4">
            <h2 className="text-lg font-semibold">Pending Human-in-the-Loop Approvals</h2>
            {pendingApprovals.length === 0 ? (
              <p className="text-sm text-slate-400">No pending remediation actions.</p>
            ) : (
              pendingApprovals.map((act) => (
                <div
                  key={act.id}
                  className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-slate-800 bg-slate-950/70 p-4"
                >
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-sm font-semibold text-cyan-300">
                        {act.action_type}
                      </span>
                      <span className="rounded bg-amber-500/15 px-2 py-0.5 text-xs text-amber-300">
                        risk: {act.risk_level}
                      </span>
                    </div>
                    <p className="mt-1 text-sm text-slate-300">{act.description}</p>
                  </div>
                  <div className="flex gap-2">
                    <button
                      onClick={() => handleApprove(act.id)}
                      className="rounded-lg bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-emerald-500"
                    >
                      Approve &amp; Execute
                    </button>
                    <button
                      onClick={() => handleReject(act.id)}
                      className="rounded-lg border border-rose-500/40 px-3.5 py-2 text-xs font-semibold text-rose-300 hover:bg-rose-500/10"
                    >
                      Reject
                    </button>
                  </div>
                </div>
              ))
            )}
          </div>
        )}

        {/* Tab 3: Project-Aware Security Threat RAG */}
        {tab === "security" && (
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
            <div className="lg:col-span-5 rounded-2xl border border-slate-800 bg-slate-900/70 p-6 space-y-4">
              <div className="flex items-center gap-2">
                <ShieldCheck className="h-5 w-5 text-cyan-400" />
                <h2 className="text-lg font-semibold">Project-Aware Security RAG</h2>
              </div>
              <p className="text-xs text-slate-400">
                Retrieves only OWASP Top 10, CSRF, and trending CISA KEV threats relevant to your project&apos;s stack and requirements.
              </p>

              <div className="space-y-3 text-xs">
                <label className="block">
                  <span className="text-slate-300">Service Name</span>
                  <input
                    value={secService}
                    onChange={(e) => setSecService(e.target.value)}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100"
                  />
                </label>
                <label className="block">
                  <span className="text-slate-300">Tech Stack (comma-separated)</span>
                  <input
                    value={secStack}
                    onChange={(e) => setSecStack(e.target.value)}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100"
                  />
                </label>
                <label className="block">
                  <span className="text-slate-300">Security Requirements</span>
                  <input
                    value={secReqs}
                    onChange={(e) => setSecReqs(e.target.value)}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100"
                  />
                </label>
                <label className="block">
                  <span className="text-slate-300">Sample Logs to Scan</span>
                  <textarea
                    rows={4}
                    value={secLogs}
                    onChange={(e) => setSecLogs(e.target.value)}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-slate-100"
                  />
                </label>
                <label className="flex items-center gap-2 text-slate-300">
                  <input
                    type="checkbox"
                    checked={syncLive}
                    onChange={(e) => setSyncLive(e.target.checked)}
                  />
                  Sync live trending CVEs from CISA KEV feed
                </label>
                <button
                  onClick={handleSecurityScan}
                  disabled={busy !== null}
                  className="w-full rounded-lg bg-cyan-600 py-2.5 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
                >
                  {busy === "security" ? "Scanning..." : "Run Project Threat RAG Check"}
                </button>
              </div>
            </div>

            <div className="lg:col-span-7 rounded-2xl border border-slate-800 bg-slate-900/70 p-6 space-y-4">
              <h3 className="text-base font-semibold">Relevant Threats &amp; Remediations</h3>
              {!secReport ? (
                <p className="text-sm text-slate-400">
                  Run a scan to see stack-filtered OWASP Top 10 &amp; CSRF advisories.
                </p>
              ) : (
                <div className="space-y-3">
                  {secReport.relevant_advisories.map((adv) => (
                    <div
                      key={adv.advisory_id}
                      className={`rounded-xl border p-4 ${
                        adv.matched_in_logs
                          ? "border-rose-500/50 bg-rose-950/20"
                          : "border-slate-800 bg-slate-950/60"
                      }`}
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-mono text-xs font-semibold text-cyan-300">
                          {adv.advisory_id} &bull; {adv.name}
                        </span>
                        <span className="text-xs text-slate-400">
                          {adv.matched_in_logs ? "ACTIVE MATCH IN LOGS" : `Relevance ${(adv.relevance_score * 100).toFixed(0)}%`}
                        </span>
                      </div>
                      {adv.matched_log_excerpt && (
                        <p className="mt-1.5 font-mono text-xs text-rose-300">
                          {adv.matched_log_excerpt}
                        </p>
                      )}
                      <p className="mt-2 text-xs text-slate-300">
                        <strong>Remediation:</strong> {adv.remediation}
                      </p>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}
      </main>
    </div>
  );
}
