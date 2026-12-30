import React, { useEffect, useMemo, useState } from "react";
import {
    Activity,
    Brain,
    CheckCircle2,
    Cpu,
    Database,
    Layers,
    Play,
    RefreshCw,
    Search,
    ShieldAlert,
    Sparkles,
} from "lucide-react";
import api from "../api/axios";
import Sidebar from "../components/sidebar";

type ActiveTab = "training" | "classification" | "behavioral" | "prediction";

interface AIModelRunRow {
    id: number;
    model_name: string;
    model_type: string;
    dataset_name: string;
    sample_count: number;
    accuracy: number;
    precision_score: number;
    recall_score: number;
    f1_score: number;
    false_positive_rate: number;
    metrics_source: string;
    model_version: string;
    artifact_path: string | null;
    status: string;
    trained_by: string;
    trained_at: string;
}

interface AIPredictionRow {
    id: number;
    model_name: string;
    source_ip: string;
    target_ip: string;
    protocol: string;
    port: number;
    predicted_class: string;
    behavior_label: string;
    confidence_score: number;
    risk_score: number;
    severity: string;
    rationale: string | null;
    inference_source: string;
    model_version: string;
    predicted_at: string;
}

interface AIBehaviorProfileItem {
    ip_address: string;
    behavior_label: string;
    flow_count: number;
    avg_packet_size: number;
    syn_count: number;
    risk_score: number;
}

interface AIDetectionOverviewResponse {
    models: AIModelRunRow[];
    predictions: AIPredictionRow[];
    behaviors: AIBehaviorProfileItem[];
    total_models: number;
    total_predictions: number;
    avg_f1_score: number;
    critical_predictions: number;
    artifact_loaded: boolean;
    active_model_version: string;
    available_artifacts: string[];
}

const FLOW_PRESETS = [
    {
        label: "SSH Brute Force",
        source_ip: "185.220.101.4",
        target_ip: "192.168.1.10",
        protocol: "TCP",
        port: 22,
        packet_length: 96,
        flag: "SYN",
    },
    {
        label: "RDP Probe",
        source_ip: "91.240.118.22",
        target_ip: "192.168.1.18",
        protocol: "TCP",
        port: 3389,
        packet_length: 140,
        flag: "SYN",
    },
    {
        label: "Benign HTTPS",
        source_ip: "192.168.1.10",
        target_ip: "104.21.44.12",
        protocol: "TCP",
        port: 443,
        packet_length: 1240,
        flag: "ACK",
    },
];

export default function AIDetection() {
    const [activeTab, setActiveTab] = useState<ActiveTab>("training");
    const [data, setData] = useState<AIDetectionOverviewResponse | null>(null);
    const [loading, setLoading] = useState(false);
    const [submitting, setSubmitting] = useState(false);

    const [modelName, setModelName] = useState("Random Forest");
    const [modelType, setModelType] = useState("Supervised");
    const [datasetName, setDatasetName] = useState("CSE-CIC-IDS2018 / DB");
    const [selectedModelId, setSelectedModelId] = useState<number | null>(null);

    const [searchQuery, setSearchQuery] = useState("");
    const [severityFilter, setSeverityFilter] = useState("ALL");
    const [selectedPred, setSelectedPred] = useState<AIPredictionRow | null>(null);

    const [srcIp, setSrcIp] = useState("185.220.101.4");
    const [dstIp, setDstIp] = useState("192.168.1.10");
    const [protocol, setProtocol] = useState("TCP");
    const [port, setPort] = useState(22);
    const [packetLength, setPacketLength] = useState(96);
    const [flag, setFlag] = useState("SYN");

    const [feedback, setFeedback] = useState<string | null>(null);
    const [errorMsg, setErrorMsg] = useState<string | null>(null);

    const loadOverview = async (silent = false) => {
        if (!silent) setLoading(true);
        if (!silent) setErrorMsg(null);
        try {
            const res = await api.get<AIDetectionOverviewResponse>("/ai-detection/overview");
            setData(res.data);

            setSelectedModelId((prev) => {
                if (!res.data.models.length) return null;
                if (prev && res.data.models.some((m) => m.id === prev)) return prev;
                return res.data.models[0].id;
            });

            setSelectedPred((prev) => {
                if (!res.data.predictions.length) return null;
                if (!prev) return res.data.predictions[0];
                return res.data.predictions.find((p) => p.id === prev.id) ?? res.data.predictions[0];
            });
        } catch (err: any) {
            if (!silent) setErrorMsg(err.response?.data?.detail || "Failed to load AI Detection module.");
        } finally {
            if (!silent) setLoading(false);
        }
    };

    useEffect(() => {
        loadOverview(false);
    }, []);

    const handleReload = async () => {
        setSubmitting(true);
        setFeedback(null);
        setErrorMsg(null);
        try {
            const res = await api.post("/ai-detection/reload-artifact");
            const list = res.data.artifacts || [];
            setFeedback(list.length ? `Cached artifacts: ${list.join(", ")}` : "No saved artifact bundles found yet.");
            await loadOverview(true);
        } catch (err: any) {
            setErrorMsg(err.response?.data?.detail || "Cache reload failed.");
        } finally {
            setSubmitting(false);
        }
    };

    const handleTrain = async (e: React.FormEvent) => {
        e.preventDefault();
        setSubmitting(true);
        setFeedback(null);
        setErrorMsg(null);
        try {
            const res = await api.post<AIModelRunRow>("/ai-detection/train", {
                model_name: modelName,
                model_type: modelType,
                dataset_name: datasetName,
            });
            setSelectedModelId(res.data.id);
            setFeedback(
                `Trained ${res.data.model_name} (#${res.data.id}) -> Acc ${res.data.accuracy}% | F1 ${res.data.f1_score}% | FPR ${res.data.false_positive_rate}%`
            );
            await loadOverview(true);
        } catch (err: any) {
            setErrorMsg(err.response?.data?.detail || "Training failed.");
        } finally {
            setSubmitting(false);
        }
    };

    const handlePredict = async (e: React.FormEvent) => {
        e.preventDefault();
        setSubmitting(true);
        setFeedback(null);
        setErrorMsg(null);
        try {
            const res = await api.post<AIPredictionRow>("/ai-detection/predict", {
                source_ip: srcIp.trim(),
                target_ip: dstIp.trim(),
                protocol,
                port: Number(port),
                packet_length: Number(packetLength),
                flag: flag.trim() || null,
                model_name: modelName,
            });
            setSelectedPred(res.data);
            setFeedback(
                `${res.data.source_ip} -> ${res.data.predicted_class} (${res.data.confidence_score}%, ${res.data.model_name})`
            );
            setActiveTab("classification");
            await loadOverview(true);
        } catch (err: any) {
            setErrorMsg(err.response?.data?.detail || "Prediction failed.");
        } finally {
            setSubmitting(false);
        }
    };

    const models = data?.models || [];
    const predictions = data?.predictions || [];
    const behaviors = data?.behaviors || [];

    const inspectedModel = useMemo(() => {
        if (!models.length) return null;
        return models.find((m) => m.id === selectedModelId) ?? models[0];
    }, [models, selectedModelId]);

    const bestModel = useMemo(() => {
        if (!models.length) return null;
        return [...models].sort((a, b) => b.f1_score - a.f1_score)[0];
    }, [models]);

    const filteredPredictions = useMemo(() => {
        return predictions.filter((p) => {
            const sevOk = severityFilter === "ALL" || p.severity === severityFilter;
            const q = searchQuery.trim().toLowerCase();
            const txtOk =
                !q ||
                p.source_ip.toLowerCase().includes(q) ||
                p.target_ip.toLowerCase().includes(q) ||
                p.predicted_class.toLowerCase().includes(q) ||
                p.model_name.toLowerCase().includes(q);
            return sevOk && txtOk;
        });
    }, [predictions, severityFilter, searchQuery]);

    const barItems = [
        { label: "Accuracy", val: inspectedModel?.accuracy ?? 0, hex: "#22D3EE" },
        { label: "Precision", val: inspectedModel?.precision_score ?? 0, hex: "#10B981" },
        { label: "Recall", val: inspectedModel?.recall_score ?? 0, hex: "#F59E0B" },
        { label: "F1-Score", val: inspectedModel?.f1_score ?? 0, hex: "#38BDF8" },
        { label: "FPR", val: inspectedModel?.false_positive_rate ?? 0, hex: "#F43F5E" },
    ];

    const classCounts: Record<string, number> = {};
    predictions.forEach((p) => {
        classCounts[p.predicted_class] = (classCounts[p.predicted_class] || 0) + 1;
    });
    const piePalette = ["#22D3EE", "#F43F5E", "#F59E0B", "#10B981"];
    const pieSlices = Object.entries(classCounts)
        .sort((a, b) => b[1] - a[1])
        .slice(0, 4)
        .map(([label, count], idx) => ({
            label,
            count,
            hex: piePalette[idx % piePalette.length],
        }));
    const pieTotal = Math.max(pieSlices.reduce((s, x) => s + x.count, 0), 1);
    const pieRadius = 42;
    const pieCircumference = 2 * Math.PI * pieRadius;
    let pieOffset = 0;

    const severityStyle = (sev: string) => {
        if (sev === "Critical") return "bg-danger/15 text-danger border-danger/30";
        if (sev === "High") return "bg-warning/15 text-warning border-warning/30";
        if (sev === "Medium") return "bg-primary/15 text-primary border-primary/30";
        return "bg-success/15 text-success border-success/30";
    };

    const tabs: { id: ActiveTab; label: string; icon: React.ReactNode; count: number }[] = [
        { id: "training", label: "Model Training", icon: <Brain size={16} />, count: models.length },
        {
            id: "classification",
            label: "Attack Classification",
            icon: <ShieldAlert size={16} />,
            count: filteredPredictions.length,
        },
        { id: "behavioral", label: "Behavioral Analysis", icon: <Activity size={16} />, count: behaviors.length },
        { id: "prediction", label: "Prediction Workflows", icon: <Cpu size={16} />, count: 0 },
    ];

    return (
        <div className="min-h-screen bg-background text-text flex">
            <Sidebar />
            <main className="flex-1 p-6 lg:p-8 overflow-y-auto space-y-6">
                {/* Header */}
                <header className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-5 border-b border-border">
                    <div className="space-y-1.5">
                        <div className="flex items-center gap-2.5 flex-wrap">
                            <h1 className="text-2xl font-bold font-heading text-text-h flex items-center gap-2.5">
                                <Brain className="text-primary" size={24} /> AI Detection Module
                            </h1>
                            <span
                                className={`px-2.5 py-0.5 rounded-full text-[11px] font-mono font-semibold border ${data?.artifact_loaded
                                    ? "bg-success/15 text-success border-success/30"
                                    : "bg-warning/15 text-warning border-warning/30"
                                    }`}
                            >
                                {data?.artifact_loaded ? "ARTIFACTS READY" : "NO ARTIFACTS YET"}
                            </span>
                        </div>
                        <p className="text-xs font-mono text-muted flex items-center gap-2 flex-wrap">
                            <Database size={13} className="text-primary" />
                            <span>Active Version: {data?.active_model_version || "unfitted-v0"}</span>
                            <span>•</span>
                            <span>Bundles: {(data?.available_artifacts || []).join(", ") || "none"}</span>
                        </p>
                    </div>

                    <div className="flex items-center gap-2.5 flex-wrap self-start xl:self-auto">
                        {models.length > 0 && (
                            <label className="flex items-center gap-2 bg-surface border border-border rounded-lg px-3 py-1.5 text-xs font-mono">
                                <Layers size={14} className="text-primary shrink-0" />
                                <span className="text-muted hidden sm:inline">Inspect:</span>
                                <select
                                    value={inspectedModel?.id ?? ""}
                                    onChange={(e) => setSelectedModelId(Number(e.target.value))}
                                    className="bg-transparent text-text-h font-semibold outline-none cursor-pointer"
                                >
                                    {models.map((m) => (
                                        <option key={m.id} value={m.id} className="bg-surface text-text-h">
                                            #{m.id} {m.model_name} ({m.accuracy}% acc)
                                        </option>
                                    ))}
                                </select>
                            </label>
                        )}
                        <button
                            type="button"
                            onClick={handleReload}
                            disabled={submitting}
                            className="px-3.5 py-2 rounded-lg bg-primary/15 border border-primary/30 text-primary font-mono font-semibold text-xs hover:bg-primary/25 transition-colors cursor-pointer disabled:opacity-50"
                        >
                            Reload Cache
                        </button>
                        <button
                            type="button"
                            onClick={() => loadOverview(false)}
                            className="px-4 py-2 rounded-lg bg-surface border border-border text-text-h font-mono font-semibold text-xs flex items-center gap-2 hover:bg-surface-hover transition-colors cursor-pointer"
                        >
                            <RefreshCw size={14} className={loading ? "animate-spin text-primary" : "text-primary"} />
                            Refresh
                        </button>
                    </div>
                </header>

                {/* Selected Model Telemetry Strip */}
                <section className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-3.5 font-mono">
                    <div className="bg-surface border border-border border-t-2 border-t-primary rounded-xl p-3.5">
                        <p className="text-[10px] text-muted uppercase tracking-wider">Selected Accuracy</p>
                        <p className="text-xl font-bold text-primary mt-1 tabular-nums">
                            {inspectedModel?.accuracy ?? 0}%
                        </p>
                        <p className="text-[10px] text-muted truncate mt-0.5">
                            {inspectedModel?.model_name || "No model"}
                        </p>
                    </div>
                    <div className="bg-surface border border-border border-t-2 border-t-success rounded-xl p-3.5">
                        <p className="text-[10px] text-muted uppercase tracking-wider">Precision</p>
                        <p className="text-xl font-bold text-success mt-1 tabular-nums">
                            {inspectedModel?.precision_score ?? 0}%
                        </p>
                        <p className="text-[10px] text-muted mt-0.5">{inspectedModel?.model_type || "—"}</p>
                    </div>
                    <div className="bg-surface border border-border border-t-2 border-t-warning rounded-xl p-3.5">
                        <p className="text-[10px] text-muted uppercase tracking-wider">Recall</p>
                        <p className="text-xl font-bold text-warning mt-1 tabular-nums">
                            {inspectedModel?.recall_score ?? 0}%
                        </p>
                        <p className="text-[10px] text-muted mt-0.5">
                            {inspectedModel?.sample_count ?? 0} samples
                        </p>
                    </div>
                    <div className="bg-surface border border-border border-t-2 border-t-sky-400 rounded-xl p-3.5">
                        <p className="text-[10px] text-muted uppercase tracking-wider">F1-Score</p>
                        <p className="text-xl font-bold text-text-h mt-1 tabular-nums">
                            {inspectedModel?.f1_score ?? 0}%
                        </p>
                        <p className="text-[10px] text-muted mt-0.5">
                            Suite avg: {data?.avg_f1_score ?? 0}%
                        </p>
                    </div>
                    <div className="bg-surface border border-border border-t-2 border-t-danger rounded-xl p-3.5">
                        <p className="text-[10px] text-muted uppercase tracking-wider">False Pos. Rate</p>
                        <p className="text-xl font-bold text-danger mt-1 tabular-nums">
                            {inspectedModel?.false_positive_rate ?? 0}%
                        </p>
                        <p className="text-[10px] text-muted mt-0.5">
                            {inspectedModel?.metrics_source || "IDLE"}
                        </p>
                    </div>
                    <div className="bg-surface border border-border border-t-2 border-t-emerald-400 rounded-xl p-3.5">
                        <p className="text-[10px] text-muted uppercase tracking-wider">Best Run / Alerts</p>
                        <p className="text-xl font-bold text-text-h mt-1 tabular-nums">
                            {bestModel ? `${bestModel.f1_score}%` : "—"}
                        </p>
                        <p className="text-[10px] text-danger mt-0.5">
                            {data?.critical_predictions ?? 0} critical flows
                        </p>
                    </div>
                </section>

                {/* Milestone Strip */}
                <section className="grid grid-cols-2 lg:grid-cols-4 gap-3 font-mono text-xs">
                    {[
                        { k: "M1", t: "Core & Hosts", v: `${behaviors.length} tracked hosts`, ok: behaviors.length > 0 },
                        { k: "M2", t: "ML Models", v: `${models.length} fitted runs`, ok: models.length > 0 },
                        { k: "M3", t: "Classification", v: `${predictions.length} logged flows`, ok: predictions.length > 0 },
                        { k: "M4", t: "Artifacts", v: `${(data?.available_artifacts || []).length} joblib bundles`, ok: Boolean(data?.artifact_loaded) },
                    ].map((m) => (
                        <div
                            key={m.k}
                            className="bg-surface/80 border border-border rounded-xl px-4 py-3 flex items-center justify-between gap-2"
                        >
                            <div>
                                <p className="text-primary font-bold">
                                    {m.k} • {m.t}
                                </p>
                                <p className="text-muted mt-0.5">{m.v}</p>
                            </div>
                            <CheckCircle2 size={16} className={m.ok ? "text-success shrink-0" : "text-muted/50 shrink-0"} />
                        </div>
                    ))}
                </section>

                {/* Charts */}
                <section className="grid grid-cols-1 lg:grid-cols-12 gap-6">
                    <div className="lg:col-span-7 bg-[#0B1220] border border-[#1E293B] rounded-2xl p-6 space-y-4">
                        <div className="flex flex-wrap justify-between items-center gap-2">
                            <div>
                                <h2 className="text-base font-heading font-semibold text-text-h">
                                    Model Metrics Breakdown — {inspectedModel?.model_name || "No Model"}
                                </h2>
                                <p className="text-[11px] font-mono text-muted">
                                    Version: {inspectedModel?.model_version || "unfitted-v0"} • Dataset:{" "}
                                    {inspectedModel?.dataset_name || "—"}
                                </p>
                            </div>
                            <span className="px-2.5 py-1 rounded bg-primary/10 border border-primary/25 text-[11px] font-mono text-primary">
                                {inspectedModel?.metrics_source || "IDLE"}
                            </span>
                        </div>
                        <svg viewBox="0 0 560 175" className="w-full h-40">
                            {barItems.map((item, idx) => {
                                const slotW = 512 / barItems.length;
                                const h = Math.max(6, (item.val / 100) * 115);
                                const x = 24 + idx * slotW + slotW * 0.25;
                                const w = Math.max(24, slotW * 0.5);
                                const y = 142 - h;
                                return (
                                    <g key={item.label}>
                                        <rect x={x} y={y} width={w} height={h} rx="5" fill={item.hex} />
                                        <text
                                            x={x + w / 2}
                                            y={y - 6}
                                            textAnchor="middle"
                                            fill="#E2E8F0"
                                            fontSize="9.5"
                                            fontFamily="JetBrains Mono, monospace"
                                        >
                                            {item.val}%
                                        </text>
                                        <text
                                            x={x + w / 2}
                                            y={162}
                                            textAnchor="middle"
                                            fill="#64748B"
                                            fontSize="9.5"
                                            fontFamily="JetBrains Mono, monospace"
                                        >
                                            {item.label}
                                        </text>
                                    </g>
                                );
                            })}
                        </svg>
                    </div>

                    <div className="lg:col-span-5 bg-[#0B1220] border border-[#1E293B] rounded-2xl p-6 flex flex-col justify-between gap-4">
                        <div className="flex items-center justify-between">
                            <h2 className="text-base font-heading font-semibold text-text-h">Attack Distribution</h2>
                            <span className="text-xs font-mono text-muted">{predictions.length} total</span>
                        </div>
                        <div className="flex items-center justify-around gap-6 my-auto">
                            <div className="relative w-28 h-28 flex items-center justify-center">
                                <svg width="112" height="112" viewBox="0 0 112 112" className="-rotate-90">
                                    <circle cx="56" cy="56" r={pieRadius} fill="transparent" stroke="#1E293B" strokeWidth="14" />
                                    {pieSlices.map((sl) => {
                                        const seg = (sl.count / pieTotal) * pieCircumference;
                                        const dash = `${seg} ${pieCircumference}`;
                                        const off = -pieOffset;
                                        pieOffset += seg;
                                        return (
                                            <circle
                                                key={sl.label}
                                                cx="56"
                                                cy="56"
                                                r={pieRadius}
                                                fill="transparent"
                                                stroke={sl.hex}
                                                strokeWidth="14"
                                                strokeDasharray={dash}
                                                strokeDashoffset={off}
                                            />
                                        );
                                    })}
                                </svg>
                                <div className="absolute text-center font-mono">
                                    <p className="text-sm font-bold text-text-h">{predictions.length}</p>
                                    <p className="text-[10px] text-muted">Flows</p>
                                </div>
                            </div>
                            <div className="space-y-2 text-xs font-mono flex-1">
                                {pieSlices.length ? (
                                    pieSlices.map((sl) => (
                                        <div key={sl.label} className="flex justify-between items-center">
                                            <span className="flex items-center gap-2 text-text-h truncate">
                                                <span className="w-2.5 h-2.5 rounded-full shrink-0" style={{ backgroundColor: sl.hex }} />
                                                {sl.label}
                                            </span>
                                            <span className="font-bold tabular-nums">{sl.count}</span>
                                        </div>
                                    ))
                                ) : (
                                    <p className="text-muted">Run a prediction to populate chart.</p>
                                )}
                            </div>
                        </div>
                    </div>
                </section>

                {/* Tabs */}
                <div role="tablist" className="flex items-center gap-2 border-b border-border overflow-x-auto pb-px">
                    {tabs.map((t) => {
                        const active = activeTab === t.id;
                        return (
                            <button
                                key={t.id}
                                role="tab"
                                aria-selected={active}
                                onClick={() => setActiveTab(t.id)}
                                className={`flex items-center gap-2 px-4 py-3 text-xs font-mono font-semibold border-b-2 whitespace-nowrap transition-colors cursor-pointer ${active
                                    ? "border-primary text-primary bg-surface/80 rounded-t-lg"
                                    : "border-transparent text-muted hover:text-text-h"
                                    }`}
                            >
                                {t.icon}
                                <span>{t.label}</span>
                                {t.count > 0 && (
                                    <span className="px-1.5 py-0.5 rounded text-[10px] bg-background border border-border tabular-nums">
                                        {t.count}
                                    </span>
                                )}
                            </button>
                        );
                    })}
                </div>

                {feedback && (
                    <div className="px-4 py-3 rounded-xl bg-success/10 border border-success/30 text-success text-xs font-mono">
                        {feedback}
                    </div>
                )}
                {errorMsg && (
                    <div className="px-4 py-3 rounded-xl bg-danger/10 border border-danger/30 text-danger text-xs font-mono">
                        {errorMsg}
                    </div>
                )}

                {/* Tab 1: Training */}
                {activeTab === "training" && (
                    <div className="space-y-6">
                        <form
                            onSubmit={handleTrain}
                            className="bg-surface border border-border rounded-xl p-5 grid grid-cols-1 md:grid-cols-4 gap-3.5 text-xs font-mono items-end"
                        >
                            <div>
                                <label className="block text-muted mb-1.5">Algorithm</label>
                                <select
                                    value={modelName}
                                    onChange={(e) => setModelName(e.target.value)}
                                    className="w-full bg-background border border-border rounded-lg px-3 py-2.5 text-text-h outline-none focus:border-primary"
                                >
                                    <option value="Random Forest">Random Forest</option>
                                    <option value="Logistic Regression">Logistic Regression</option>
                                    <option value="Isolation Forest">Isolation Forest</option>
                                    <option value="Local Outlier Factor">Local Outlier Factor</option>
                                </select>
                            </div>
                            <div>
                                <label className="block text-muted mb-1.5">Learning Mode</label>
                                <select
                                    value={modelType}
                                    onChange={(e) => setModelType(e.target.value)}
                                    className="w-full bg-background border border-border rounded-lg px-3 py-2.5 text-text-h outline-none focus:border-primary"
                                >
                                    <option value="Supervised">Supervised</option>
                                    <option value="Unsupervised">Unsupervised</option>
                                </select>
                            </div>
                            <div>
                                <label className="block text-muted mb-1.5">Dataset Tag</label>
                                <input
                                    value={datasetName}
                                    onChange={(e) => setDatasetName(e.target.value)}
                                    className="w-full bg-background border border-border rounded-lg px-3 py-2.5 text-text-h outline-none focus:border-primary"
                                />
                            </div>
                            <button
                                type="submit"
                                disabled={submitting}
                                className="px-4 py-2.5 rounded-lg bg-primary text-background font-bold flex items-center justify-center gap-2 hover:opacity-90 transition-opacity cursor-pointer disabled:opacity-50"
                            >
                                <Play size={14} /> {submitting ? "Training..." : "Train Model"}
                            </button>
                        </form>

                        <section className="bg-surface border border-border rounded-xl overflow-x-auto">
                            <table className="w-full text-left border-collapse text-xs font-mono">
                                <thead>
                                    <tr className="bg-background/80 border-b border-border text-[11px] text-muted uppercase">
                                        <th className="p-3.5">Model</th>
                                        <th className="p-3.5">Rows</th>
                                        <th className="p-3.5">Source</th>
                                        <th className="p-3.5">F1 Progress</th>
                                        <th className="p-3.5">Acc</th>
                                        <th className="p-3.5">Prec</th>
                                        <th className="p-3.5">Rec</th>
                                        <th className="p-3.5">FPR</th>
                                    </tr>
                                </thead>
                                <tbody className="divide-y divide-border">
                                    {models.length ? (
                                        models.map((m) => {
                                            const isSelected = inspectedModel?.id === m.id;
                                            return (
                                                <tr
                                                    key={m.id}
                                                    onClick={() => setSelectedModelId(m.id)}
                                                    className={`cursor-pointer transition-colors ${isSelected ? "bg-primary/10" : "hover:bg-surface-hover/60"
                                                        }`}
                                                >
                                                    <td className="p-3.5">
                                                        <p className="text-text-h font-bold flex items-center gap-2">
                                                            <span>{m.model_name}</span>
                                                            {isSelected && (
                                                                <span className="px-1.5 py-0.5 rounded text-[9px] bg-primary/20 text-primary">
                                                                    INSPECTING
                                                                </span>
                                                            )}
                                                        </p>
                                                        <p className="text-[10px] text-muted">{m.model_version}</p>
                                                    </td>
                                                    <td className="p-3.5 text-muted tabular-nums">{m.sample_count}</td>
                                                    <td className="p-3.5">
                                                        <span className="px-2 py-0.5 rounded bg-primary/10 text-primary border border-primary/20 text-[10px]">
                                                            {m.metrics_source}
                                                        </span>
                                                    </td>
                                                    <td className="p-3.5 min-w-[130px]">
                                                        <div className="flex items-center gap-2">
                                                            <div className="flex-1 h-2 rounded-full bg-background overflow-hidden">
                                                                <div
                                                                    className="h-full bg-success rounded-full"
                                                                    style={{ width: `${Math.min(100, Math.max(0, m.f1_score))}%` }}
                                                                />
                                                            </div>
                                                            <span className="text-text-h font-bold tabular-nums">{m.f1_score}%</span>
                                                        </div>
                                                    </td>
                                                    <td className="p-3.5 text-primary font-semibold tabular-nums">{m.accuracy}%</td>
                                                    <td className="p-3.5 text-success tabular-nums">{m.precision_score}%</td>
                                                    <td className="p-3.5 text-warning tabular-nums">{m.recall_score}%</td>
                                                    <td className="p-3.5 text-danger tabular-nums">{m.false_positive_rate}%</td>
                                                </tr>
                                            );
                                        })
                                    ) : (
                                        <tr>
                                            <td colSpan={8} className="p-8 text-center text-muted">
                                                No model runs yet. Train a model above to generate a fitted artifact.
                                            </td>
                                        </tr>
                                    )}
                                </tbody>
                            </table>
                        </section>
                    </div>
                )}

                {/* Tab 2: Attack Classification */}
                {activeTab === "classification" && (
                    <div className="space-y-4">
                        <div className="flex flex-col sm:flex-row gap-3 text-xs font-mono">
                            <div className="relative flex-1">
                                <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-muted" />
                                <input
                                    value={searchQuery}
                                    onChange={(e) => setSearchQuery(e.target.value)}
                                    placeholder="Filter by IP, attack class, or model..."
                                    className="w-full bg-surface border border-border rounded-lg pl-9 pr-3 py-2.5 text-text-h outline-none focus:border-primary"
                                />
                            </div>
                            <select
                                value={severityFilter}
                                onChange={(e) => setSeverityFilter(e.target.value)}
                                className="bg-surface border border-border rounded-lg px-3.5 py-2.5 text-text-h outline-none focus:border-primary"
                            >
                                <option value="ALL">All Severities</option>
                                <option value="Critical">Critical</option>
                                <option value="High">High</option>
                                <option value="Medium">Medium</option>
                                <option value="Low">Low</option>
                            </select>
                        </div>

                        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
                            <section className="xl:col-span-8 bg-surface border border-border rounded-xl overflow-x-auto">
                                <table className="w-full text-left border-collapse text-xs font-mono">
                                    <thead>
                                        <tr className="bg-background/80 border-b border-border text-[11px] text-muted uppercase">
                                            <th className="p-3.5">Flow</th>
                                            <th className="p-3.5">Class</th>
                                            <th className="p-3.5">Model</th>
                                            <th className="p-3.5">Severity</th>
                                            <th className="p-3.5">Conf</th>
                                            <th className="p-3.5">Risk</th>
                                        </tr>
                                    </thead>
                                    <tbody className="divide-y divide-border">
                                        {filteredPredictions.length ? (
                                            filteredPredictions.map((p) => (
                                                <tr
                                                    key={p.id}
                                                    onClick={() => setSelectedPred(p)}
                                                    className={`cursor-pointer transition-colors ${selectedPred?.id === p.id ? "bg-primary/10" : "hover:bg-surface-hover/60"
                                                        }`}
                                                >
                                                    <td className="p-3.5 text-primary">
                                                        {`${p.source_ip} -> ${p.target_ip}:${p.port}`}
                                                    </td>
                                                    <td className="p-3.5 text-text-h font-bold">{p.predicted_class}</td>
                                                    <td className="p-3.5 text-muted">{p.model_name}</td>
                                                    <td className="p-3.5">
                                                        <span className={`px-2 py-0.5 rounded border text-[10px] font-bold ${severityStyle(p.severity)}`}>
                                                            {p.severity}
                                                        </span>
                                                    </td>
                                                    <td className="p-3.5 tabular-nums">{p.confidence_score}%</td>
                                                    <td className="p-3.5 text-warning font-bold tabular-nums">{p.risk_score}</td>
                                                </tr>
                                            ))
                                        ) : (
                                            <tr>
                                                <td colSpan={6} className="p-8 text-center text-muted">
                                                    No matching predictions.
                                                </td>
                                            </tr>
                                        )}
                                    </tbody>
                                </table>
                            </section>

                            <aside className="xl:col-span-4 bg-surface border border-border rounded-xl p-5 space-y-3 text-xs font-mono">
                                <h3 className="text-sm font-heading font-semibold text-text-h flex items-center gap-2">
                                    <Sparkles size={15} className="text-primary" /> Rationale Inspector
                                </h3>
                                {selectedPred ? (
                                    <div className="space-y-2.5">
                                        <div className="flex items-center justify-between gap-2">
                                            <span className="text-text-h font-bold">{selectedPred.predicted_class}</span>
                                            <span className={`px-2 py-0.5 rounded border text-[10px] ${severityStyle(selectedPred.severity)}`}>
                                                {selectedPred.severity}
                                            </span>
                                        </div>
                                        <p className="text-muted">
                                            Model: <span className="text-text-h">{selectedPred.model_name}</span> •{" "}
                                            <span className="text-primary">{selectedPred.inference_source}</span>
                                        </p>
                                        <p className="text-muted">Version: {selectedPred.model_version}</p>
                                        <p className="text-text-h leading-relaxed bg-background border border-border rounded-lg p-3.5">
                                            {selectedPred.rationale || "No rationale recorded."}
                                        </p>
                                    </div>
                                ) : (
                                    <p className="text-muted">Select a row to inspect model rationale.</p>
                                )}
                            </aside>
                        </div>
                    </div>
                )}

                {/* Tab 3: Behavioral Analysis */}
                {activeTab === "behavioral" && (
                    <section className="bg-surface border border-border rounded-xl overflow-x-auto">
                        <table className="w-full text-left border-collapse text-xs font-mono">
                            <thead>
                                <tr className="bg-background/80 border-b border-border text-[11px] text-muted uppercase">
                                    <th className="p-3.5">Host</th>
                                    <th className="p-3.5">Behavior</th>
                                    <th className="p-3.5">Flows</th>
                                    <th className="p-3.5">Avg Len</th>
                                    <th className="p-3.5">SYN</th>
                                    <th className="p-3.5">Risk</th>
                                    <th className="p-3.5">Action</th>
                                </tr>
                            </thead>
                            <tbody className="divide-y divide-border">
                                {behaviors.map((b) => (
                                    <tr key={b.ip_address} className="hover:bg-surface-hover/60">
                                        <td className="p-3.5 text-primary font-bold">{b.ip_address}</td>
                                        <td className="p-3.5">{b.behavior_label}</td>
                                        <td className="p-3.5 tabular-nums">{b.flow_count}</td>
                                        <td className="p-3.5 tabular-nums">{b.avg_packet_size} B</td>
                                        <td className="p-3.5 text-warning tabular-nums">{b.syn_count}</td>
                                        <td className="p-3.5 min-w-[120px]">
                                            <div className="flex items-center gap-2">
                                                <div className="flex-1 h-2 rounded-full bg-background overflow-hidden">
                                                    <div
                                                        className="h-full bg-danger rounded-full"
                                                        style={{ width: `${Math.min(100, b.risk_score)}%` }}
                                                    />
                                                </div>
                                                <span className="text-danger font-bold tabular-nums">{b.risk_score}</span>
                                            </div>
                                        </td>
                                        <td className="p-3.5">
                                            <button
                                                type="button"
                                                onClick={() => {
                                                    setSrcIp(b.ip_address);
                                                    setActiveTab("prediction");
                                                }}
                                                className="px-2.5 py-1 rounded bg-primary/15 text-primary border border-primary/30 hover:bg-primary/25 cursor-pointer"
                                            >
                                                Test
                                            </button>
                                        </td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    </section>
                )}

                {/* Tab 4: Prediction Workflows */}
                {activeTab === "prediction" && (
                    <form
                        onSubmit={handlePredict}
                        className="bg-surface border border-border rounded-xl p-6 space-y-4 max-w-3xl text-xs font-mono"
                    >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                            <h2 className="text-base font-heading font-semibold text-text-h">
                                Run Prediction ({modelName})
                            </h2>
                            <div className="flex flex-wrap gap-1.5">
                                {FLOW_PRESETS.map((preset) => (
                                    <button
                                        key={preset.label}
                                        type="button"
                                        onClick={() => {
                                            setSrcIp(preset.source_ip);
                                            setDstIp(preset.target_ip);
                                            setProtocol(preset.protocol);
                                            setPort(preset.port);
                                            setPacketLength(preset.packet_length);
                                            setFlag(preset.flag);
                                        }}
                                        className="px-2.5 py-1 rounded bg-background border border-border text-primary hover:border-primary cursor-pointer"
                                    >
                                        {preset.label}
                                    </button>
                                ))}
                            </div>
                        </div>

                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                            <input
                                value={srcIp}
                                onChange={(e) => setSrcIp(e.target.value)}
                                placeholder="Source IP"
                                className="bg-background border border-border rounded-lg px-3.5 py-2.5 text-text-h outline-none focus:border-primary"
                            />
                            <input
                                value={dstIp}
                                onChange={(e) => setDstIp(e.target.value)}
                                placeholder="Target IP"
                                className="bg-background border border-border rounded-lg px-3.5 py-2.5 text-text-h outline-none focus:border-primary"
                            />
                            <select
                                value={protocol}
                                onChange={(e) => setProtocol(e.target.value)}
                                className="bg-background border border-border rounded-lg px-3.5 py-2.5 text-text-h outline-none focus:border-primary"
                            >
                                <option value="TCP">TCP</option>
                                <option value="UDP">UDP</option>
                                <option value="ICMP">ICMP</option>
                            </select>
                            <input
                                type="number"
                                value={port}
                                onChange={(e) => setPort(Number(e.target.value))}
                                placeholder="Port"
                                className="bg-background border border-border rounded-lg px-3.5 py-2.5 text-text-h outline-none focus:border-primary"
                            />
                            <input
                                type="number"
                                value={packetLength}
                                onChange={(e) => setPacketLength(Number(e.target.value))}
                                placeholder="Packet Length (bytes)"
                                className="bg-background border border-border rounded-lg px-3.5 py-2.5 text-text-h outline-none focus:border-primary"
                            />
                            <input
                                value={flag}
                                onChange={(e) => setFlag(e.target.value)}
                                placeholder="TCP Flag (SYN / ACK / RST)"
                                className="bg-background border border-border rounded-lg px-3.5 py-2.5 text-text-h outline-none focus:border-primary"
                            />
                        </div>

                        <button
                            type="submit"
                            disabled={submitting}
                            className="px-5 py-2.5 rounded-lg bg-primary text-background font-bold hover:opacity-90 transition-opacity cursor-pointer disabled:opacity-50"
                        >
                            {submitting ? "Scoring..." : "Classify & Score Flow"}
                        </button>
                    </form>
                )}
            </main>
        </div>
    );
}