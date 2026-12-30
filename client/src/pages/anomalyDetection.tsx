import React, { useEffect, useState } from "react";
import {
  Activity,
  AlertOctagon,
  CheckCircle2,
  Cpu,
  Layers,
  RefreshCw,
  Send,
  ShieldAlert,
  XCircle,
} from "lucide-react";
import api from "../api/axios";
import Sidebar from "../components/sidebar";
import { useAuth } from "../context/authContext";

type ActiveTab = "behavior" | "suspicious" | "patterns" | "classification";

interface BehaviorRow {
  id: number;
  source_ip: string;
  destination_ip: string;
  protocol: string;
  destination_port: number;
  packet_count: number;
  total_bytes: number;
  avg_packet_size: number;
  flow_rate_pps: number;
  syn_ratio: number;
  behavioral_profile: string;
  detection_trigger: string;
  is_new_ip: boolean;
  unauthorized_clearance: boolean;
  risk_score: number;
  risk_level: string;
  classification: "DANGEROUS" | "RISK_ASSESSED" | "MISTAKE" | string;
  rationale: string;
}

interface RegularPatternItem {
  pattern_key: string;
  ip_address: string;
  role: string;
  protocol: string;
  port: number;
  avg_bytes: number;
  frequency: number;
  cadence: string;
}

interface SuspiciousReport {
  id: number;
  anomaly_id: number | null;
  reported_by_user_id: number;
  reported_by_name: string | null;
  source_ip: string;
  destination_ip: string;
  reason: string;
  clearance_violation: string;
  severity: string;
  status: string;
  lead_resolution_note: string | null;
  created_at: string;
}

interface AnomalyOverviewResponse {
  behaviors: BehaviorRow[];
  suspicious_detections: BehaviorRow[];
  regular_patterns: RegularPatternItem[];
  classifications: BehaviorRow[];
  reports: SuspiciousReport[];
}

export default function AnomalyDetection() {
  const { user } = useAuth();
  const roles: string[] = user?.roles?.map((r: { role_name: string }) => r.role_name) || [];
  const isLeadOrAdmin = roles.includes("Team Lead") || roles.includes("Administrator");

  const [activeTab, setActiveTab] = useState<ActiveTab>("behavior");
  const [data, setData] = useState<AnomalyOverviewResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [classFilter, setClassFilter] = useState<string>("ALL");
  const [feedback, setFeedback] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // Analyst report form state
  const [reportSourceIp, setReportSourceIp] = useState("");
  const [reportDestIp, setReportDestIp] = useState("");
  const [reportClearance, setReportClearance] = useState("Restricted Admin Port / Clearance");
  const [reportSeverity, setReportSeverity] = useState("High");
  const [reportReason, setReportReason] = useState("");
  const [selectedAnomalyId, setSelectedAnomalyId] = useState<number | null>(null);

  const loadOverview = async (forceRefresh = false) => {
    setLoading(true);
    setErrorMsg(null);
    try {
      const res = await api.get<AnomalyOverviewResponse>("/anomaly/overview", {
        params: forceRefresh ? { refresh: true } : undefined,
      });
      setData(res.data);
    } catch (err: any) {
      setErrorMsg(err.response?.data?.detail || "Failed to load anomaly telemetry.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadOverview(true);
  }, []);

  const prefillReportFromRow = (row: BehaviorRow) => {
    setSelectedAnomalyId(row.id);
    setReportSourceIp(row.source_ip);
    setReportDestIp(row.destination_ip);
    setReportClearance(
      row.unauthorized_clearance
        ? `Unauthorized Access (Port ${row.destination_port})`
        : row.is_new_ip
          ? "Unverified New External IP"
          : "Standard Clearance"
    );
    setReportSeverity(row.risk_level === "Critical" || row.risk_level === "High" ? "High" : "Medium");
    setReportReason(`Escalated ${row.behavioral_profile} (${row.detection_trigger})`);
    setActiveTab("suspicious");
  };

  const handleReportSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!reportSourceIp.trim() || !reportReason.trim()) return;
    setFeedback(null);
    setErrorMsg(null);

    try {
      await api.post("/anomaly/reports", {
        anomaly_id: selectedAnomalyId,
        source_ip: reportSourceIp.trim(),
        destination_ip: reportDestIp.trim() || "0.0.0.0",
        reason: reportReason.trim(),
        clearance_violation: reportClearance,
        severity: reportSeverity,
      });
      setFeedback("Suspicious activity reported to Team Lead.");
      setReportReason("");
      setSelectedAnomalyId(null);
      loadOverview(false);
    } catch (err: any) {
      setErrorMsg(err.response?.data?.detail || "Failed to submit suspicious report.");
    }
  };

  const handleLeadDecision = async (reportId: number, decision: "ACTION_TAKEN" | "DISMISSED") => {
    setFeedback(null);
    setErrorMsg(null);
    try {
      await api.post(`/anomaly/reports/${reportId}/resolve`, {
        decision,
        note:
          decision === "ACTION_TAKEN"
            ? "Team Lead initiated containment / mitigation action."
            : "Team Lead dismissed alert after review.",
      });
      setFeedback(
        decision === "ACTION_TAKEN"
          ? `Report #${reportId} marked as Action Taken.`
          : `Report #${reportId} dismissed.`
      );
      loadOverview(false);
    } catch (err: any) {
      setErrorMsg(err.response?.data?.detail || "Failed to update report status.");
    }
  };

  const classificationBadge = (cls: string) => {
    if (cls === "DANGEROUS") return "bg-danger/15 text-danger border border-danger/30";
    if (cls === "RISK_ASSESSED") return "bg-warning/15 text-warning border border-warning/30";
    return "bg-success/15 text-success border border-success/30";
  };

  const reportStatusBadge = (status: string) => {
    if (status === "ACTION_TAKEN") return "bg-success/15 text-success border border-success/30";
    if (status === "DISMISSED") return "bg-primary/15 text-primary border border-primary/30";
    return "bg-warning/15 text-warning border border-warning/30";
  };

  const behaviors = data?.behaviors || [];
  const suspiciousDetections = data?.suspicious_detections || [];
  const regularPatterns = data?.regular_patterns || [];
  const allClassifications = data?.classifications || [];
  const reports = data?.reports || [];

  const filteredClassifications = allClassifications.filter((c) =>
    classFilter === "ALL" ? true : c.classification === classFilter
  );

  // Metrics across all 4 sections
  const dangerousCount = allClassifications.filter((c) => c.classification === "DANGEROUS").length;
  const riskAssessedCount = allClassifications.filter((c) => c.classification === "RISK_ASSESSED").length;
  const mistakeCount = allClassifications.filter((c) => c.classification === "MISTAKE").length;
  const totalClassified = Math.max(allClassifications.length, 1);

  const avgRiskScore =
    behaviors.length > 0
      ? Math.round(behaviors.reduce((acc, b) => acc + b.risk_score, 0) / behaviors.length)
      : 0;

  const newIpCount = suspiciousDetections.filter((s) => s.is_new_ip).length;
  const clearanceViolationCount = suspiciousDetections.filter((s) => s.unauthorized_clearance).length;

  // Common Anomaly Metrics (SVG Bar Chart)
  const commonBarItems = [
    {
      name: "Risk Score",
      short: "Risk",
      valueText: `${avgRiskScore}/100`,
      pct: Math.max(8, avgRiskScore),
      hex: "#22D3EE",
    },
    {
      name: "New IPs",
      short: "New IP",
      valueText: `${newIpCount}`,
      pct: suspiciousDetections.length
        ? Math.max(10, Math.min(100, Math.round((newIpCount / suspiciousDetections.length) * 100)))
        : 0,
      hex: "#F59E0B",
    },
    {
      name: "Clearance",
      short: "Clearance",
      valueText: `${clearanceViolationCount}`,
      pct: suspiciousDetections.length
        ? Math.max(
          10,
          Math.min(100, Math.round((clearanceViolationCount / suspiciousDetections.length) * 100))
        )
        : 0,
      hex: "#F43F5E",
    },
    {
      name: "Patterns",
      short: "Patterns",
      valueText: `${regularPatterns.length}`,
      pct: regularPatterns.length ? Math.min(100, regularPatterns.length * 10) : 0,
      hex: "#10B981",
    },
    {
      name: "Dangerous",
      short: "Danger",
      valueText: `${dangerousCount}`,
      pct: dangerousCount ? Math.max(10, Math.round((dangerousCount / totalClassified) * 100)) : 0,
      hex: "#F43F5E",
    },
    {
      name: "Risky",
      short: "Risky",
      valueText: `${riskAssessedCount}`,
      pct: riskAssessedCount
        ? Math.max(10, Math.round((riskAssessedCount / totalClassified) * 100))
        : 0,
      hex: "#F59E0B",
    },
    {
      name: "Mistake",
      short: "Mistake",
      valueText: `${mistakeCount}`,
      pct: mistakeCount ? Math.max(10, Math.round((mistakeCount / totalClassified) * 100)) : 0,
      hex: "#10B981",
    },
  ];

  // Threat & Baseline Split (Pie / Donut)
  const pieSlices = [
    { label: "Dangerous", count: dangerousCount, hex: "#F43F5E", textClass: "text-danger" },
    { label: "Risk Assessed", count: riskAssessedCount, hex: "#F59E0B", textClass: "text-warning" },
    { label: "Mistake", count: mistakeCount, hex: "#10B981", textClass: "text-success" },
    { label: "Baselines", count: regularPatterns.length, hex: "#22D3EE", textClass: "text-primary" },
  ];
  const pieTotal = Math.max(
    pieSlices.reduce((sum, s) => sum + s.count, 0),
    1
  );
  const pieRadius = 42;
  const pieCircumference = 2 * Math.PI * pieRadius;
  let pieOffset = 0;

  // Tab 1 (Behavior) chart helpers
  const topBehaviors = behaviors.slice(0, 7);
  const maxBehaviorPps = Math.max(...topBehaviors.map((b) => b.flow_rate_pps), 1);

  // Tab 2 (Suspicious) triage counts
  const pendingCount = reports.filter((r) => r.status === "PENDING_LEAD_REVIEW").length;
  const actionCount = reports.filter((r) => r.status === "ACTION_TAKEN").length;
  const dismissedCount = reports.filter((r) => r.status === "DISMISSED").length;
  const triageTotal = Math.max(pendingCount + actionCount + dismissedCount, 1);

  // Tab 3 (Patterns) chart helpers
  const topPatterns = regularPatterns.slice(0, 8);
  const maxPatternFreq = Math.max(...topPatterns.map((p) => p.frequency), 1);

  // Tab 4 (Classification) chart helpers
  const classPieSlices = [
    { label: "Dangerous", count: dangerousCount, hex: "#F43F5E", textClass: "text-danger" },
    { label: "Risk Assessed", count: riskAssessedCount, hex: "#F59E0B", textClass: "text-warning" },
    { label: "Mistake", count: mistakeCount, hex: "#10B981", textClass: "text-success" },
  ];
  const classPieTotal = Math.max(
    classPieSlices.reduce((sum, s) => sum + s.count, 0),
    1
  );
  let classPieOffset = 0;

  const tabs: {
    id: ActiveTab;
    label: string;
    icon: React.ReactNode;
    count: number;
  }[] = [
      { id: "behavior", label: "Behavior Analysis", icon: <Activity size={16} />, count: behaviors.length },
      {
        id: "suspicious",
        label: "Suspicious Activity",
        icon: <ShieldAlert size={16} />,
        count: suspiciousDetections.length,
      },
      { id: "patterns", label: "Pattern Recognition", icon: <Layers size={16} />, count: regularPatterns.length },
      {
        id: "classification",
        label: "Anomaly Classification",
        icon: <AlertOctagon size={16} />,
        count: allClassifications.length,
      },
    ];

  // SVG bar chart geometry
  const barSvgW = 560;
  const barSvgH = 185;
  const barTop = 22;
  const barBottom = 152;
  const barPlotH = barBottom - barTop;
  const barLeft = 24;
  const barRight = 536;
  const barSlotW = (barRight - barLeft) / commonBarItems.length;

  return (
    <div className="min-h-screen bg-background text-text flex">
      <Sidebar />
      <main className="flex-1 p-8 overflow-y-auto space-y-6">
        {/* Header */}
        <header className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-5 border-b border-border">
          <div>
            <h1 className="text-2xl font-bold font-heading text-text-h flex items-center gap-2.5">
              <Cpu className="text-primary" size={24} /> AI Anomaly Detection
            </h1>
            <p className="text-sm text-muted mt-1">
              Side-by-side anomaly bar and pie overview above, with dedicated tabs below for all four sections
            </p>
          </div>

          <button
            onClick={() => loadOverview(true)}
            className="px-4 py-2 rounded-lg bg-surface border border-border text-text-h font-semibold text-xs flex items-center gap-2 hover:bg-surface-hover transition-colors cursor-pointer self-start"
          >
            <RefreshCw size={15} className={loading ? "animate-spin text-primary" : "text-primary"} />
            Re-Analyze
          </button>
        </header>

        {/* SIDE-BY-SIDE: COMMON ANOMALY METRICS (BAR CHART) + THREAT & BASELINE SPLIT (PIE) */}
        <section className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <div className="lg:col-span-7 bg-[#0B1220] border border-[#1E293B] rounded-2xl p-6 flex flex-col justify-between gap-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <h2 className="text-base font-heading font-semibold text-text-h">
                Common Anomaly Metrics (Bar Chart)
              </h2>
              <div className="flex items-center gap-4 text-xs font-mono">
                <span className="flex items-center gap-1.5 text-primary">
                  <span className="w-2.5 h-2.5 rounded-full bg-primary" /> Risk / Baseline
                </span>
                <span className="flex items-center gap-1.5 text-warning">
                  <span className="w-2.5 h-2.5 rounded-full bg-warning" /> Suspicious
                </span>
                <span className="flex items-center gap-1.5 text-danger">
                  <span className="w-2.5 h-2.5 rounded-full bg-danger" /> Dangerous
                </span>
              </div>
            </div>

            <svg viewBox={`0 0 ${barSvgW} ${barSvgH}`} className="w-full h-44">
              {[0, 0.5, 1].map((ratio, idx) => {
                const gy = barBottom - ratio * barPlotH;
                return (
                  <line
                    key={idx}
                    x1={barLeft}
                    y1={gy}
                    x2={barRight}
                    y2={gy}
                    stroke="#1E293B"
                    strokeDasharray="3 3"
                    strokeWidth="1"
                  />
                );
              })}

              {commonBarItems.map((item, idx) => {
                const hPx = Math.max(6, (item.pct / 100) * barPlotH);
                const xPos = barLeft + idx * barSlotW + barSlotW * 0.25;
                const bWidth = Math.max(16, barSlotW * 0.5);
                const yPos = barBottom - hPx;

                return (
                  <g key={item.name}>
                    <rect x={xPos} y={yPos} width={bWidth} height={hPx} rx="4" fill={item.hex}>
                      <title>{`${item.name}: ${item.valueText}`}</title>
                    </rect>
                    <text
                      x={xPos + bWidth / 2}
                      y={yPos - 6}
                      textAnchor="middle"
                      fill="#E2E8F0"
                      fontSize="9.5"
                      fontFamily="JetBrains Mono, monospace"
                    >
                      {item.valueText}
                    </text>
                    <text
                      x={xPos + bWidth / 2}
                      y={barSvgH - 8}
                      textAnchor="middle"
                      fill="#64748B"
                      fontSize="9.5"
                      fontFamily="JetBrains Mono, monospace"
                    >
                      {item.short}
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>

          <div className="lg:col-span-5 bg-[#0B1220] border border-[#1E293B] rounded-2xl p-6 flex flex-col justify-between gap-4">
            <div className="flex items-center justify-between">
              <h2 className="text-base font-heading font-semibold text-text-h">
                Threat & Baseline Split (Pie)
              </h2>
              <span className="text-xs font-mono text-muted">{pieTotal} total</span>
            </div>

            <div className="flex flex-col sm:flex-row items-center justify-around gap-6 my-auto py-2">
              <div className="relative w-32 h-32 shrink-0 flex items-center justify-center">
                <svg width="128" height="128" viewBox="0 0 112 112" className="-rotate-90">
                  <circle cx="56" cy="56" r={pieRadius} fill="transparent" stroke="#1E293B" strokeWidth="15" />
                  {pieSlices.map((sl) => {
                    const segLen = (sl.count / pieTotal) * pieCircumference;
                    const dashArray = `${segLen} ${pieCircumference}`;
                    const dashOffset = -pieOffset;
                    pieOffset += segLen;
                    return (
                      <circle
                        key={sl.label}
                        cx="56"
                        cy="56"
                        r={pieRadius}
                        fill="transparent"
                        stroke={sl.hex}
                        strokeWidth="15"
                        strokeDasharray={dashArray}
                        strokeDashoffset={dashOffset}
                      />
                    );
                  })}
                </svg>
                <div className="absolute text-center font-mono">
                  <p className="text-base font-bold text-text-h">{pieTotal}</p>
                  <p className="text-[10px] text-muted">Items</p>
                </div>
              </div>

              <div className="flex-1 w-full space-y-2.5 text-xs font-mono">
                {pieSlices.map((sl) => {
                  const pct = Math.round((sl.count / pieTotal) * 100);
                  return (
                    <div key={sl.label} className="flex items-center justify-between">
                      <span className="flex items-center gap-2 text-text-h">
                        <span
                          className="w-2.5 h-2.5 rounded-full inline-block"
                          style={{ backgroundColor: sl.hex }}
                        />
                        {sl.label}
                      </span>
                      <span className={`font-bold ${sl.textClass}`}>
                        {sl.count} ({pct}%)
                      </span>
                    </div>
                  );
                })}
              </div>
            </div>
          </div>
        </section>

        {/* TABS FOR ALL 4 SECTIONS */}
        <div
          role="tablist"
          aria-label="Anomaly Detection Sections"
          className="flex items-center gap-2 border-b border-border overflow-x-auto pb-px"
        >
          {tabs.map((tab) => {
            const isActive = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                role="tab"
                aria-selected={isActive}
                onClick={() => setActiveTab(tab.id)}
                className={`flex items-center gap-2 px-4 py-3 text-xs font-mono font-semibold border-b-2 transition-all whitespace-nowrap cursor-pointer ${isActive
                  ? "border-primary text-primary bg-surface/80 rounded-t-lg"
                  : "border-transparent text-muted hover:text-text-h hover:bg-surface/40 rounded-t-lg"
                  }`}
              >
                <span className={isActive ? "text-primary" : "text-muted"}>{tab.icon}</span>
                <span>{tab.label}</span>
                <span
                  className={`px-1.5 py-0.5 rounded text-[10px] ${isActive
                    ? "bg-primary/15 text-primary"
                    : "bg-background text-muted border border-border"
                    }`}
                >
                  {tab.count}
                </span>
              </button>
            );
          })}
        </div>

        {feedback && (
          <div className="p-3.5 rounded-lg bg-success/10 border border-success/30 text-success text-xs font-mono">
            {feedback}
          </div>
        )}
        {errorMsg && (
          <div className="p-3.5 rounded-lg bg-danger/10 border border-danger/30 text-danger text-xs font-mono">
            {errorMsg}
          </div>
        )}

        {/* TAB 1: BEHAVIOR ANALYSIS */}
        {activeTab === "behavior" && (
          <div className="space-y-6">
            <section className="bg-surface border border-border rounded-xl p-6 space-y-4">
              <div className="flex items-center justify-between">
                <h2 className="text-base font-heading font-semibold text-text-h">
                  Flow Rate (PPS) & Risk Score Chart
                </h2>
                <div className="flex items-center gap-4 text-xs font-mono">
                  <span className="flex items-center gap-1.5 text-primary">
                    <span className="w-2.5 h-2.5 rounded-sm bg-primary" /> PPS
                  </span>
                  <span className="flex items-center gap-1.5 text-warning">
                    <span className="w-2.5 h-2.5 rounded-sm bg-warning" /> Risk %
                  </span>
                </div>
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-3">
                {topBehaviors.map((b) => {
                  const ppsPct = Math.max(10, Math.round((b.flow_rate_pps / maxBehaviorPps) * 100));
                  const riskPct = Math.max(8, Math.min(100, b.risk_score));
                  return (
                    <div
                      key={b.id}
                      className="bg-background border border-border rounded-lg p-3 flex flex-col justify-between gap-2"
                    >
                      <div className="h-24 flex items-end justify-center gap-2">
                        <div
                          className="w-4 rounded-t bg-primary"
                          style={{ height: `${ppsPct}%` }}
                          title={`${b.flow_rate_pps} pps`}
                        />
                        <div
                          className="w-4 rounded-t bg-warning"
                          style={{ height: `${riskPct}%` }}
                          title={`Risk ${b.risk_score}/100`}
                        />
                      </div>
                      <div className="text-center font-mono text-[10px]">
                        <p className="text-text-h font-semibold truncate">{b.source_ip}</p>
                        <p className="text-muted">
                          {b.flow_rate_pps}p / {b.risk_score}r
                        </p>
                      </div>
                    </div>
                  );
                })}
              </div>
            </section>

            <section className="bg-surface border border-border rounded-xl overflow-hidden">
              <div className="p-5 border-b border-border flex items-center justify-between">
                <h2 className="text-base font-heading font-semibold text-text-h">
                  Network Behavior Analysis Table
                </h2>
                <span className="text-xs font-mono text-muted">{behaviors.length} flows</span>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="bg-background border-b border-border text-[11px] font-mono text-muted uppercase">
                      <th className="p-3.5">Src → Dst</th>
                      <th className="p-3.5">Proto / Port</th>
                      <th className="p-3.5">Behavioral Profile</th>
                      <th className="p-3.5">Rate (PPS)</th>
                      <th className="p-3.5">SYN Ratio</th>
                      <th className="p-3.5">Avg Payload</th>
                      <th className="p-3.5">Risk Score</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border text-xs font-mono">
                    {behaviors.length > 0 ? (
                      behaviors.map((row) => (
                        <tr key={row.id} className="hover:bg-surface-hover transition-colors">
                          <td className="p-3.5 text-text-h">
                            {row.source_ip} <span className="text-primary">→</span> {row.destination_ip}
                          </td>
                          <td className="p-3.5 text-text">
                            {row.protocol}:<span className="text-muted">{row.destination_port}</span>
                          </td>
                          <td className="p-3.5 text-text-h font-sans font-medium">
                            {row.behavioral_profile}
                          </td>
                          <td className="p-3.5 text-primary">{row.flow_rate_pps} pps</td>
                          <td className="p-3.5 text-text">{row.syn_ratio.toFixed(2)}</td>
                          <td className="p-3.5 text-muted">{row.avg_packet_size} B</td>
                          <td className="p-3.5 font-bold text-text-h">{row.risk_score}/100</td>
                        </tr>
                      ))
                    ) : (
                      <tr>
                        <td colSpan={7} className="p-6 text-center text-muted">
                          No network flow telemetry available yet.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </section>
          </div>
        )}

        {/* TAB 2: SUSPICIOUS ACTIVITY */}
        {activeTab === "suspicious" && (
          <div className="space-y-6">
            <section className="grid grid-cols-1 md:grid-cols-2 gap-6">
              <div className="bg-surface border border-border rounded-xl p-5 space-y-3">
                <h2 className="text-sm font-heading font-semibold text-text-h">
                  Suspicious Trigger Bars
                </h2>
                <div className="space-y-3 text-xs font-mono">
                  <div>
                    <div className="flex justify-between mb-1">
                      <span className="text-warning">New / Unseen IP Addresses</span>
                      <span className="text-text-h font-bold">{newIpCount}</span>
                    </div>
                    <div className="w-full h-2.5 bg-background rounded-full overflow-hidden">
                      <div
                        className="h-full bg-warning rounded-full"
                        style={{
                          width: `${Math.min(
                            100,
                            (newIpCount / Math.max(suspiciousDetections.length, 1)) * 100
                          )}%`,
                        }}
                      />
                    </div>
                  </div>
                  <div>
                    <div className="flex justify-between mb-1">
                      <span className="text-danger">Unauthorized Clearance / Restricted Ports</span>
                      <span className="text-text-h font-bold">{clearanceViolationCount}</span>
                    </div>
                    <div className="w-full h-2.5 bg-background rounded-full overflow-hidden">
                      <div
                        className="h-full bg-danger rounded-full"
                        style={{
                          width: `${Math.min(
                            100,
                            (clearanceViolationCount / Math.max(suspiciousDetections.length, 1)) * 100
                          )}%`,
                        }}
                      />
                    </div>
                  </div>
                </div>
              </div>

              <div className="bg-surface border border-border rounded-xl p-5 space-y-3">
                <h2 className="text-sm font-heading font-semibold text-text-h">
                  Team Lead Triage Progress
                </h2>
                <div className="space-y-2.5 text-xs font-mono">
                  <div className="flex justify-between text-muted">
                    <span>Pending: {pendingCount}</span>
                    <span className="text-success">Action Taken: {actionCount}</span>
                    <span>Dismissed: {dismissedCount}</span>
                  </div>
                  <div className="w-full h-3 bg-background rounded-full overflow-hidden flex">
                    <div
                      className="h-full bg-warning"
                      style={{ width: `${(pendingCount / triageTotal) * 100}%` }}
                    />
                    <div
                      className="h-full bg-success"
                      style={{ width: `${(actionCount / triageTotal) * 100}%` }}
                    />
                    <div
                      className="h-full bg-primary"
                      style={{ width: `${(dismissedCount / triageTotal) * 100}%` }}
                    />
                  </div>
                </div>
              </div>
            </section>

            <section className="bg-surface border border-border rounded-xl p-6 space-y-6">
              <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
                {suspiciousDetections.slice(0, 6).map((item) => (
                  <div
                    key={item.id}
                    className="bg-background border border-border rounded-lg p-4 flex flex-col justify-between gap-3"
                  >
                    <div className="space-y-1 text-xs font-mono">
                      <div className="flex items-center justify-between">
                        <span className="text-primary font-semibold">{item.source_ip}</span>
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] font-bold ${classificationBadge(
                            item.classification
                          )}`}
                        >
                          {item.classification}
                        </span>
                      </div>
                      <p className="text-muted">
                        Target: {item.destination_ip}:{item.destination_port}
                      </p>
                      <p className="text-text-h font-sans font-medium">{item.detection_trigger}</p>
                    </div>

                    <button
                      onClick={() => prefillReportFromRow(item)}
                      className="w-full py-1.5 px-3 rounded bg-primary/15 text-primary border border-primary/30 text-xs font-semibold hover:bg-primary/25 transition-colors cursor-pointer"
                    >
                      Report This Activity
                    </button>
                  </div>
                ))}
              </div>

              <form
                onSubmit={handleReportSubmit}
                className="bg-background border border-border rounded-xl p-4 space-y-3"
              >
                <p className="text-xs font-mono uppercase text-primary font-semibold">
                  Report Suspicious Activity to Team Lead
                </p>
                <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
                  <input
                    type="text"
                    required
                    value={reportSourceIp}
                    onChange={(e) => setReportSourceIp(e.target.value)}
                    placeholder="Source IP"
                    className="bg-surface border border-border rounded-lg px-3 py-2 text-xs text-text-h outline-none focus:border-primary"
                  />
                  <input
                    type="text"
                    value={reportDestIp}
                    onChange={(e) => setReportDestIp(e.target.value)}
                    placeholder="Destination IP"
                    className="bg-surface border border-border rounded-lg px-3 py-2 text-xs text-text-h outline-none focus:border-primary"
                  />
                  <input
                    type="text"
                    value={reportClearance}
                    onChange={(e) => setReportClearance(e.target.value)}
                    placeholder="Clearance Violation"
                    className="bg-surface border border-border rounded-lg px-3 py-2 text-xs text-text-h outline-none focus:border-primary"
                  />
                  <select
                    value={reportSeverity}
                    onChange={(e) => setReportSeverity(e.target.value)}
                    className="bg-surface border border-border rounded-lg px-3 py-2 text-xs text-text-h outline-none focus:border-primary"
                  >
                    <option value="Critical">Critical</option>
                    <option value="High">High</option>
                    <option value="Medium">Medium</option>
                    <option value="Low">Low</option>
                  </select>
                </div>
                <div className="flex flex-col sm:flex-row gap-3">
                  <input
                    type="text"
                    required
                    value={reportReason}
                    onChange={(e) => setReportReason(e.target.value)}
                    placeholder="Escalation reason / observed anomaly details..."
                    className="flex-1 bg-surface border border-border rounded-lg px-3 py-2 text-xs text-text-h outline-none focus:border-primary"
                  />
                  <button
                    type="submit"
                    className="px-4 py-2 rounded-lg bg-primary text-background font-semibold text-xs flex items-center justify-center gap-2 hover:opacity-90 cursor-pointer"
                  >
                    <Send size={14} /> Submit Report
                  </button>
                </div>
              </form>

              <div className="space-y-3">
                <h3 className="text-sm font-heading font-semibold text-text-h">
                  Escalated Reports ({reports.length})
                </h3>
                <div className="overflow-x-auto border border-border rounded-xl">
                  <table className="w-full text-left border-collapse text-xs font-mono">
                    <thead>
                      <tr className="bg-background border-b border-border text-[11px] text-muted uppercase">
                        <th className="p-3">ID</th>
                        <th className="p-3">Source → Target</th>
                        <th className="p-3">Reason</th>
                        <th className="p-3">Severity</th>
                        <th className="p-3">Status</th>
                        {isLeadOrAdmin && <th className="p-3">Lead Action</th>}
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-border">
                      {reports.length > 0 ? (
                        reports.map((rep) => (
                          <tr key={rep.id} className="hover:bg-surface-hover">
                            <td className="p-3 text-muted">#{rep.id}</td>
                            <td className="p-3 text-primary">
                              {rep.source_ip} → {rep.destination_ip}
                            </td>
                            <td className="p-3 font-sans text-text-h">{rep.reason}</td>
                            <td className="p-3 text-warning">{rep.severity}</td>
                            <td className="p-3">
                              <span className={`px-2 py-0.5 rounded border text-[10px] ${reportStatusBadge(rep.status)}`}>
                                {rep.status}
                              </span>
                            </td>
                            {isLeadOrAdmin && (
                              <td className="p-3">
                                {rep.status === "PENDING_LEAD_REVIEW" ? (
                                  <div className="flex items-center gap-2">
                                    <button
                                      onClick={() => handleLeadDecision(rep.id, "ACTION_TAKEN")}
                                      className="px-2 py-1 rounded bg-success/15 text-success border border-success/30 flex items-center gap-1 cursor-pointer"
                                    >
                                      <CheckCircle2 size={12} /> Act
                                    </button>
                                    <button
                                      onClick={() => handleLeadDecision(rep.id, "DISMISSED")}
                                      className="px-2 py-1 rounded bg-danger/15 text-danger border border-danger/30 flex items-center gap-1 cursor-pointer"
                                    >
                                      <XCircle size={12} /> Dismiss
                                    </button>
                                  </div>
                                ) : (
                                  <span className="text-muted">{rep.lead_resolution_note || "Resolved"}</span>
                                )}
                              </td>
                            )}
                          </tr>
                        ))
                      ) : (
                        <tr>
                          <td colSpan={isLeadOrAdmin ? 6 : 5} className="p-6 text-center text-muted">
                            No escalated reports yet.
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </section>
          </div>
        )}

        {/* TAB 3: PATTERN RECOGNITION */}
        {activeTab === "patterns" && (
          <div className="space-y-6">
            <section className="bg-surface border border-border rounded-xl p-6 space-y-4">
              <div className="flex items-center justify-between">
                <h2 className="text-base font-heading font-semibold text-text-h">
                  Baseline Pattern Frequency
                </h2>
                <span className="text-xs font-mono text-muted">{regularPatterns.length} baselines</span>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5 text-xs font-mono">
                {topPatterns.length > 0 ? (
                  topPatterns.map((pat) => {
                    const pct = Math.max(8, Math.round((pat.frequency / maxPatternFreq) * 100));
                    return (
                      <div
                        key={pat.pattern_key}
                        className="bg-background border border-border rounded-lg p-3.5 space-y-2"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-primary font-bold truncate">
                            {pat.ip_address} ({pat.protocol}:{pat.port})
                          </span>
                          <span className="text-success font-bold">{pat.frequency} hits</span>
                        </div>
                        <div className="w-full h-2 bg-surface rounded-full overflow-hidden">
                          <div className="h-full bg-primary rounded-full" style={{ width: `${pct}%` }} />
                        </div>
                        <div className="flex justify-between text-[11px] text-muted">
                          <span>{pat.role}</span>
                          <span>{pat.cadence} • ~{pat.avg_bytes} B</span>
                        </div>
                      </div>
                    );
                  })
                ) : (
                  <p className="text-muted col-span-2">No recurring traffic baselines detected yet.</p>
                )}
              </div>
            </section>
          </div>
        )}

        {/* TAB 4: ANOMALY CLASSIFICATION */}
        {activeTab === "classification" && (
          <div className="space-y-6">
            <section className="bg-surface border border-border rounded-xl p-6 flex flex-col md:flex-row items-center justify-between gap-6">
              <div className="relative w-32 h-32 shrink-0 flex items-center justify-center">
                <svg width="128" height="128" viewBox="0 0 112 112" className="-rotate-90">
                  <circle cx="56" cy="56" r={pieRadius} fill="transparent" stroke="#1E293B" strokeWidth="15" />
                  {classPieSlices.map((sl) => {
                    const segLen = (sl.count / classPieTotal) * pieCircumference;
                    const dashArray = `${segLen} ${pieCircumference}`;
                    const dashOffset = -classPieOffset;
                    classPieOffset += segLen;
                    return (
                      <circle
                        key={sl.label}
                        cx="56"
                        cy="56"
                        r={pieRadius}
                        fill="transparent"
                        stroke={sl.hex}
                        strokeWidth="15"
                        strokeDasharray={dashArray}
                        strokeDashoffset={dashOffset}
                      />
                    );
                  })}
                </svg>
                <div className="absolute text-center font-mono">
                  <p className="text-base font-bold text-text-h">{allClassifications.length}</p>
                  <p className="text-[10px] text-muted">Flows</p>
                </div>
              </div>

              <div className="flex-1 grid grid-cols-1 sm:grid-cols-3 gap-4 w-full font-mono text-xs">
                {classPieSlices.map((sl) => (
                  <div key={sl.label} className="bg-background border border-border rounded-lg p-4">
                    <p className="text-muted">{sl.label}</p>
                    <p className={`text-xl font-bold mt-1 ${sl.textClass}`}>{sl.count}</p>
                  </div>
                ))}
              </div>
            </section>

            <section className="bg-surface border border-border rounded-xl overflow-hidden">
              <div className="p-5 border-b border-border flex flex-wrap items-center justify-between gap-3">
                <h2 className="text-base font-heading font-semibold text-text-h">
                  Classified Anomalies
                </h2>
                <div className="flex items-center gap-2 text-xs font-mono">
                  {["ALL", "DANGEROUS", "RISK_ASSESSED", "MISTAKE"].map((flt) => (
                    <button
                      key={flt}
                      onClick={() => setClassFilter(flt)}
                      className={`px-3 py-1.5 rounded-lg border cursor-pointer ${classFilter === flt
                        ? "bg-primary/15 text-primary border-primary/40 font-bold"
                        : "bg-background text-muted border-border hover:text-text-h"
                        }`}
                    >
                      {flt}
                    </button>
                  ))}
                </div>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs font-mono">
                  <thead>
                    <tr className="bg-background border-b border-border text-[11px] text-muted uppercase">
                      <th className="p-3.5">Flow</th>
                      <th className="p-3.5">Classification</th>
                      <th className="p-3.5">Risk</th>
                      <th className="p-3.5">Rationale</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border">
                    {filteredClassifications.length > 0 ? (
                      filteredClassifications.map((row) => (
                        <tr key={row.id} className="hover:bg-surface-hover">
                          <td className="p-3.5 text-primary">
                            {row.source_ip} → {row.destination_ip}:{row.destination_port}
                          </td>
                          <td className="p-3.5">
                            <span
                              className={`px-2 py-0.5 rounded border text-[10px] font-bold ${classificationBadge(
                                row.classification
                              )}`}
                            >
                              {row.classification}
                            </span>
                          </td>
                          <td className="p-3.5 font-bold text-text-h">{row.risk_score}/100</td>
                          <td className="p-3.5 font-sans text-muted">{row.rationale}</td>
                        </tr>
                      ))
                    ) : (
                      <tr>
                        <td colSpan={4} className="p-6 text-center text-muted">
                          No anomalies match the selected filter.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </section>
          </div>
        )}
      </main>
    </div>
  );
}