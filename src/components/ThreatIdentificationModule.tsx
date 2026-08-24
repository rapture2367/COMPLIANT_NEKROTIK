import React, { useState, useEffect } from "react";
import {
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  Clock,
  Layers,
  FileText,
  Database,
  Search,
  ExternalLink,
  Info,
  CheckCircle2,
  XCircle,
  HelpCircle,
  Settings,
  RefreshCw,
  Zap,
  Sliders,
  Terminal,
  Cpu,
  Lock,
  ArrowRight,
  ChevronDown,
  ChevronRight,
  GitMerge,
  Filter,
  Eye,
  Activity,
  Crosshair,
  Target,
  FileSearch,
  List,
  Flame,
  Check,
  CheckSquare,
  Square
} from "lucide-react";
import {
  analyzeThreatForCase,
  loadPhase20Config,
  savePhase20Config,
  ThreatIdentificationVerdict,
  ThreatEngineConfig,
  ThreatVerdictType,
  ThreatCategory,
  ThreatIndicator,
  AttackNarrativeStep,
  MitreAttackMapping,
  ContradictoryEvidenceItem
} from "../utils/threatIdentificationEngine";
import { getCompositionForCase } from "../utils/alertEvidenceDataModel";

interface ThreatIdentificationModuleProps {
  caseId?: string;
  caseTitle?: string;
  onAskCopilot?: (prompt: string) => void;
}

function computeAdjustedVerdict(
  raw: ThreatIdentificationVerdict,
  enabledIds: string[],
  cfg: ThreatEngineConfig
): ThreatIdentificationVerdict {
  if (!raw.indicators || raw.indicators.length === 0) return raw;

  const activeIndicators = raw.indicators.filter((ind) => enabledIds.includes(ind.indicatorId));
  const totalWeight = raw.indicators.reduce((acc, i) => acc + i.confidenceWeight, 0);
  const activeWeight = activeIndicators.reduce((acc, i) => acc + i.confidenceWeight, 0);

  let newScore = 0;
  if (totalWeight > 0) {
    newScore = Math.round((activeWeight / totalWeight) * raw.confidenceScore);
  }

  let newVerdictType: ThreatVerdictType = "BENIGN";
  let newClassification = "";

  if (newScore >= cfg.confirmedThreshold) {
    newVerdictType = "CONFIRMED_MALICIOUS";
    newClassification = `Confirmed Threat (${newScore}% >= ${cfg.confirmedThreshold}%)`;
  } else if (newScore >= cfg.highConfidenceThreshold) {
    newVerdictType = "LIKELY_MALICIOUS";
    newClassification = `High-Confidence Threat (${newScore}% >= ${cfg.highConfidenceThreshold}%)`;
  } else if (newScore >= cfg.suspiciousThreshold) {
    newVerdictType = "SUSPICIOUS";
    newClassification = `Suspicious / Investigation Required (${newScore}%)`;
  } else if (newScore >= cfg.lowConfidenceThreshold) {
    newVerdictType = "INCONCLUSIVE";
    newClassification = `Inconclusive / Insufficient Evidence (${newScore}%)`;
  } else {
    newVerdictType = "BENIGN";
    newClassification = `Likely Benign / Insufficient Threat Evidence (${newScore}% <= ${cfg.lowConfidenceThreshold}%)`;
  }

  const disabledCount = raw.indicators.length - activeIndicators.length;
  const reasoningNote =
    disabledCount > 0
      ? ` [Note: ${disabledCount} of ${raw.indicators.length} IOC(s) toggled OFF in Correlation Table. Aggregate threat score recalculated from ${raw.confidenceScore}% to ${newScore}%].`
      : "";

  return {
    ...raw,
    threatVerdict: newVerdictType,
    confidenceScore: newScore,
    confidenceClassification: newClassification,
    reasoning: `${raw.reasoning}${reasoningNote}`
  };
}

export const ThreatIdentificationModule: React.FC<ThreatIdentificationModuleProps> = ({
  caseId = "vertivco_yomal",
  caseTitle,
  onAskCopilot
}) => {
  const [config, setConfig] = useState<ThreatEngineConfig>(loadPhase20Config());
  const [rawVerdict, setRawVerdict] = useState<ThreatIdentificationVerdict>(() =>
    analyzeThreatForCase(caseId, undefined, config)
  );

  const [enabledIndicatorIds, setEnabledIndicatorIds] = useState<string[]>(() =>
    rawVerdict.indicators ? rawVerdict.indicators.map((i) => i.indicatorId) : []
  );

  const [iocSearchQuery, setIocSearchQuery] = useState<string>("");
  const [iocTypeFilter, setIocTypeFilter] = useState<string>("ALL");

  const [activeTab, setActiveTab] = useState<
    "VERDICT" | "INDICATORS" | "NARRATIVE" | "MITRE" | "FACTS_VS_INFERENCE" | "POLICY"
  >("VERDICT");

  const [isPolicyModalOpen, setIsPolicyModalOpen] = useState<boolean>(false);

  // Policy threshold temp inputs
  const [tempConfirmed, setTempConfirmed] = useState(config.confirmedThreshold);
  const [tempHigh, setTempHigh] = useState(config.highConfidenceThreshold);

  useEffect(() => {
    const res = analyzeThreatForCase(caseId, undefined, config);
    setRawVerdict(res);
    setEnabledIndicatorIds(res.indicators ? res.indicators.map((i) => i.indicatorId) : []);
  }, [caseId, config]);

  const handleApplyPresetScenario = (
    presetCaseId: "vertivco_yomal" | "fin7_intrusion" | "benign_admin_powershell" | "ambiguous_dns_beacon"
  ) => {
    const res = analyzeThreatForCase(presetCaseId, undefined, config);
    setRawVerdict(res);
    setEnabledIndicatorIds(res.indicators ? res.indicators.map((i) => i.indicatorId) : []);
  };

  const handleToggleIndicator = (indicatorId: string) => {
    setEnabledIndicatorIds((prev) =>
      prev.includes(indicatorId) ? prev.filter((id) => id !== indicatorId) : [...prev, indicatorId]
    );
  };

  const handleToggleAllIndicators = () => {
    if (!rawVerdict.indicators) return;
    if (enabledIndicatorIds.length === rawVerdict.indicators.length) {
      setEnabledIndicatorIds([]);
    } else {
      setEnabledIndicatorIds(rawVerdict.indicators.map((i) => i.indicatorId));
    }
  };

  const handleResetIndicators = () => {
    if (rawVerdict.indicators) {
      setEnabledIndicatorIds(rawVerdict.indicators.map((i) => i.indicatorId));
    }
  };

  const verdict = computeAdjustedVerdict(rawVerdict, enabledIndicatorIds, config);

  const handleSavePolicy = () => {
    const updated = {
      ...config,
      confirmedThreshold: tempConfirmed,
      highConfidenceThreshold: tempHigh
    };
    setConfig(updated);
    savePhase20Config(updated);
    setIsPolicyModalOpen(false);
  };

  const getVerdictBadgeColor = (verdictType: ThreatVerdictType) => {
    switch (verdictType) {
      case "CONFIRMED_MALICIOUS":
        return "bg-rose-500/20 text-rose-300 border-rose-500/40";
      case "LIKELY_MALICIOUS":
        return "bg-amber-500/20 text-amber-300 border-amber-500/40";
      case "SUSPICIOUS":
        return "bg-amber-500/10 text-amber-400 border-amber-500/30";
      case "BENIGN":
        return "bg-emerald-500/20 text-emerald-300 border-emerald-500/40";
      case "INCONCLUSIVE":
        return "bg-sky-500/20 text-sky-300 border-sky-500/40";
      default:
        return "bg-slate-800 text-slate-300 border-slate-700";
    }
  };

  return (
    <div className="bg-slate-950 border border-slate-800 rounded-2xl p-6 text-slate-100 space-y-6 shadow-2xl">
      {/* Top Header & Context Bar */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-5 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <span className="px-2.5 py-0.5 rounded-md text-[11px] font-bold uppercase tracking-wider bg-rose-500/10 text-rose-400 border border-rose-500/20 flex items-center gap-1.5">
              <Crosshair className="w-3.5 h-3.5 text-rose-400" /> Phase 20 Engine
            </span>
            <span className="text-xs text-slate-400 font-mono">
              Case ID: <span className="text-slate-200 font-semibold">{verdict.caseId}</span>
            </span>
          </div>
          <h2 className="text-xl font-bold tracking-tight text-slate-100 flex items-center gap-2">
            Threat Identification Engine
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl">
            Evidence-first analytical engine that correlates normalized telemetry indicators, establishes chronological attack narratives, maps MITRE ATT&CK tactics, and determines threat confidence without assuming every alert is a compromise.
          </p>
        </div>

        {/* Action Controls */}
        <div className="flex items-center gap-2">
          <button
            onClick={() => setIsPolicyModalOpen(true)}
            className="px-3 py-1.5 bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-300 rounded-lg text-xs font-medium flex items-center gap-1.5 transition-all"
            title="Configure Threat Confidence Thresholds"
          >
            <Sliders className="w-3.5 h-3.5 text-rose-400" /> Threshold Policy ({config.confirmedThreshold}%)
          </button>

          {onAskCopilot && (
            <button
              onClick={() =>
                onAskCopilot(
                  `Explain Phase 20 Threat Verdict (${verdict.threatVerdict}, Score: ${verdict.confidenceScore}%) for Case ${verdict.caseId}.`
                )
              }
              className="px-3 py-1.5 bg-rose-600/20 hover:bg-rose-600/30 border border-rose-500/30 text-rose-300 rounded-lg text-xs font-semibold flex items-center gap-1.5 transition-all"
            >
              <Cpu className="w-3.5 h-3.5 text-rose-400" /> Explain via AI Copilot
            </button>
          )}
        </div>
      </div>

      {/* Top Banner: Verdict, Score Dial & Category */}
      <div
        className={`p-5 rounded-2xl border flex flex-col lg:flex-row items-start lg:items-center justify-between gap-6 transition-all ${
          verdict.threatVerdict === "CONFIRMED_MALICIOUS"
            ? "bg-rose-950/20 border-rose-800/40"
            : verdict.threatVerdict === "LIKELY_MALICIOUS"
            ? "bg-amber-950/20 border-amber-800/40"
            : verdict.threatVerdict === "BENIGN"
            ? "bg-emerald-950/20 border-emerald-800/40"
            : "bg-sky-950/20 border-sky-800/40"
        }`}
      >
        <div className="flex items-start gap-4">
          <div
            className={`p-3.5 rounded-xl ${
              verdict.threatVerdict === "CONFIRMED_MALICIOUS"
                ? "bg-rose-500/10 text-rose-400"
                : verdict.threatVerdict === "LIKELY_MALICIOUS"
                ? "bg-amber-500/10 text-amber-400"
                : verdict.threatVerdict === "BENIGN"
                ? "bg-emerald-500/10 text-emerald-400"
                : "bg-sky-500/10 text-sky-400"
            }`}
          >
            {verdict.threatVerdict === "CONFIRMED_MALICIOUS" || verdict.threatVerdict === "LIKELY_MALICIOUS" ? (
              <ShieldAlert className="w-8 h-8" />
            ) : verdict.threatVerdict === "BENIGN" ? (
              <ShieldCheck className="w-8 h-8" />
            ) : (
              <HelpCircle className="w-8 h-8" />
            )}
          </div>

          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <span
                className={`text-xs px-3 py-1 rounded-full font-bold uppercase tracking-wider border font-mono ${getVerdictBadgeColor(
                  verdict.threatVerdict
                )}`}
              >
                VERDICT: {verdict.threatVerdict.replace("_", " ")}
              </span>

              <span className="text-xs px-2.5 py-0.5 rounded-md font-medium bg-slate-900 border border-slate-700 text-slate-300">
                Category: <strong className="text-slate-100">{verdict.threatCategory}</strong>
              </span>
            </div>

            <h3 className="text-base font-bold text-slate-100 pt-1">{verdict.confidenceClassification}</h3>
            <p className="text-xs text-slate-300 max-w-2xl leading-relaxed">{verdict.reasoning}</p>
          </div>
        </div>

        {/* Right Side Stat Dial */}
        <div className="flex items-center gap-4 bg-slate-900/90 px-5 py-3 rounded-2xl border border-slate-800 shrink-0 font-mono">
          <div className="text-center">
            <div className="text-[10px] text-slate-400 uppercase tracking-wider">Threat Score</div>
            <div
              className={`text-2xl font-black ${
                verdict.confidenceScore >= 90
                  ? "text-rose-400"
                  : verdict.confidenceScore >= 75
                  ? "text-amber-400"
                  : verdict.confidenceScore <= 25
                  ? "text-emerald-400"
                  : "text-sky-400"
              }`}
            >
              {verdict.confidenceScore}%
            </div>
          </div>

          <div className="h-8 w-px bg-slate-800" />

          <div className="text-xs text-slate-300 space-y-1">
            <div>Indicators: <span className="font-bold text-slate-100">{verdict.indicators.length}</span></div>
            <div>MITRE Tactics: <span className="font-bold text-slate-100">{verdict.mitreMappings.length}</span></div>
          </div>
        </div>
      </div>

      {/* Preset Scenario Sandbox Switcher */}
      <div className="bg-slate-900/60 p-3 rounded-xl border border-slate-800/80 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-xs text-slate-300 font-medium">
          <Zap className="w-3.5 h-3.5 text-amber-400" />
          <span>Test Threat Engine Scenarios:</span>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <button
            onClick={() => handleApplyPresetScenario("vertivco_yomal")}
            className="px-2.5 py-1 text-[11px] font-mono rounded bg-slate-800 hover:bg-slate-700 text-rose-300 border border-rose-500/20 transition-all"
          >
            Trojan:Win32/Yomal (Confirmed 94%)
          </button>
          <button
            onClick={() => handleApplyPresetScenario("fin7_intrusion")}
            className="px-2.5 py-1 text-[11px] font-mono rounded bg-slate-800 hover:bg-slate-700 text-amber-300 border border-amber-500/20 transition-all"
          >
            FIN7 Memory Injection (Likely 88%)
          </button>
          <button
            onClick={() => handleApplyPresetScenario("benign_admin_powershell")}
            className="px-2.5 py-1 text-[11px] font-mono rounded bg-slate-800 hover:bg-slate-700 text-emerald-300 border border-emerald-500/20 transition-all"
          >
            IT Admin Script (Benign 12%)
          </button>
          <button
            onClick={() => handleApplyPresetScenario("ambiguous_dns_beacon")}
            className="px-2.5 py-1 text-[11px] font-mono rounded bg-slate-800 hover:bg-slate-700 text-sky-300 border border-sky-500/20 transition-all"
          >
            TXT DNS Queries (Inconclusive 42%)
          </button>
        </div>
      </div>

      {/* Navigation Sub-Tabs */}
      <div className="flex items-center gap-2 border-b border-slate-800 text-xs font-semibold overflow-x-auto">
        <button
          onClick={() => setActiveTab("VERDICT")}
          className={`pb-2.5 px-3 border-b-2 flex items-center gap-2 transition-all whitespace-nowrap ${
            activeTab === "VERDICT"
              ? "border-rose-500 text-rose-400"
              : "border-transparent text-slate-400 hover:text-slate-200"
          }`}
        >
          <FileText className="w-3.5 h-3.5" />
          Verdict & Evidence Reasoning
        </button>

        <button
          onClick={() => setActiveTab("INDICATORS")}
          className={`pb-2.5 px-3 border-b-2 flex items-center gap-2 transition-all whitespace-nowrap ${
            activeTab === "INDICATORS"
              ? "border-rose-500 text-rose-400"
              : "border-transparent text-slate-400 hover:text-slate-200"
          }`}
        >
          <Target className="w-3.5 h-3.5" />
          Threat Indicators & Correlation ({verdict.indicators.length})
        </button>

        <button
          onClick={() => setActiveTab("NARRATIVE")}
          className={`pb-2.5 px-3 border-b-2 flex items-center gap-2 transition-all whitespace-nowrap ${
            activeTab === "NARRATIVE"
              ? "border-rose-500 text-rose-400"
              : "border-transparent text-slate-400 hover:text-slate-200"
          }`}
        >
          <Activity className="w-3.5 h-3.5" />
          Attack Narrative Chain ({verdict.attackNarrative.filter((s) => s.isSupportedByEvidence).length} Supported)
        </button>

        <button
          onClick={() => setActiveTab("MITRE")}
          className={`pb-2.5 px-3 border-b-2 flex items-center gap-2 transition-all whitespace-nowrap ${
            activeTab === "MITRE"
              ? "border-rose-500 text-rose-400"
              : "border-transparent text-slate-400 hover:text-slate-200"
          }`}
        >
          <ShieldAlert className="w-3.5 h-3.5" />
          MITRE ATT&CK Mapping ({verdict.mitreMappings.length})
        </button>

        <button
          onClick={() => setActiveTab("FACTS_VS_INFERENCE")}
          className={`pb-2.5 px-3 border-b-2 flex items-center gap-2 transition-all whitespace-nowrap ${
            activeTab === "FACTS_VS_INFERENCE"
              ? "border-rose-500 text-rose-400"
              : "border-transparent text-slate-400 hover:text-slate-200"
          }`}
        >
          <Database className="w-3.5 h-3.5" />
          Observed Facts vs. Inferences
        </button>

        <button
          onClick={() => setActiveTab("POLICY")}
          className={`pb-2.5 px-3 border-b-2 flex items-center gap-2 transition-all whitespace-nowrap ${
            activeTab === "POLICY"
              ? "border-rose-500 text-rose-400"
              : "border-transparent text-slate-400 hover:text-slate-200"
          }`}
        >
          <Sliders className="w-3.5 h-3.5" />
          Engine Policy Rules
        </button>
      </div>

      {/* Tab 1: Verdict & Evidence Reasoning */}
      {activeTab === "VERDICT" && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Primary & Corroborating Evidence Cards */}
            <div className="space-y-4">
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
                <div className="text-xs font-bold uppercase tracking-wider text-slate-300 flex items-center gap-2 pb-2 border-b border-slate-800">
                  <CheckCircle2 className="w-4 h-4 text-rose-400" /> Primary Supporting Evidence
                </div>

                <div className="space-y-2">
                  {verdict.primaryEvidence.map((ev) => (
                    <div
                      key={ev.evidenceId}
                      className="p-3 bg-slate-950 border border-slate-800 rounded-lg text-xs space-y-1.5"
                    >
                      <div className="flex items-center justify-between font-mono">
                        <span className="font-bold text-rose-300">{ev.evidenceId}</span>
                        <span className="text-[10px] text-slate-400">{ev.telemetrySource}</span>
                      </div>
                      <p className="text-slate-200 font-medium">{ev.summary}</p>
                      <div className="text-[10px] font-mono text-slate-500">
                        Original Timestamp: {ev.originalTimestamp}
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {/* Contradictory Evidence Panel (CRITICAL REQUIREMENT) */}
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
                <div className="text-xs font-bold uppercase tracking-wider text-slate-300 flex items-center gap-2 pb-2 border-b border-slate-800">
                  <AlertTriangle className="w-4 h-4 text-amber-400" /> Contradictory / Alternative Benign Evidence
                </div>

                {verdict.contradictoryEvidence.length === 0 ? (
                  <div className="p-3 bg-slate-950 border border-slate-800/60 rounded-lg text-xs text-slate-400">
                    No contradictory or benign alternative explanation evidence recorded for this case.
                  </div>
                ) : (
                  <div className="space-y-2">
                    {verdict.contradictoryEvidence.map((item) => (
                      <div
                        key={item.evidenceId}
                        className="p-3 bg-amber-950/20 border border-amber-800/40 rounded-lg text-xs space-y-1.5"
                      >
                        <div className="flex items-center justify-between font-mono text-amber-300 font-bold">
                          <span>{item.evidenceId}</span>
                          <span className="text-[10px] text-slate-400">{item.source}</span>
                        </div>
                        <p className="text-slate-200 font-medium">{item.description}</p>
                        <div className="text-[11px] text-amber-200 bg-slate-950 p-2 rounded border border-slate-800">
                          <strong>Benign Explanation:</strong> {item.benignExplanation}
                        </div>
                        <div className="text-[10px] font-mono text-slate-400">
                          Impact on Verdict: {item.impactOnVerdict}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>

            {/* Right Column: Reasoning & Recommended Next Actions */}
            <div className="space-y-4">
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
                <div className="text-xs font-bold uppercase tracking-wider text-slate-300 flex items-center gap-2 pb-2 border-b border-slate-800">
                  <FileText className="w-4 h-4 text-indigo-400" /> Evidence-Based Analytical Reasoning
                </div>
                <div className="p-3.5 bg-slate-950 rounded-lg border border-slate-800 text-xs text-slate-200 leading-relaxed font-sans">
                  {verdict.reasoning}
                </div>
              </div>

              <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
                <div className="text-xs font-bold uppercase tracking-wider text-slate-300 flex items-center gap-2 pb-2 border-b border-slate-800">
                  <Activity className="w-4 h-4 text-cyan-400" /> Recommended Next Investigation Actions
                </div>

                <div className="space-y-2">
                  {verdict.recommendedNextActions.map((action, idx) => (
                    <div
                      key={idx}
                      className="p-3 bg-slate-950 border border-slate-800 rounded-lg text-xs flex items-start gap-2 text-slate-200 font-medium"
                    >
                      <span className="w-5 h-5 rounded-full bg-cyan-500/10 text-cyan-400 flex items-center justify-center text-[10px] font-mono font-bold shrink-0 mt-0.5">
                        {idx + 1}
                      </span>
                      <span>{action}</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Tab 2: Threat Indicators & Correlation */}
      {activeTab === "INDICATORS" && (
        <div className="space-y-6">
          {/* Indicator Correlation Table Card */}
          <div className="bg-slate-900 border border-slate-800 rounded-2xl p-5 space-y-4">
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 pb-3 border-b border-slate-800">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                    <GitMerge className="w-4 h-4 text-rose-400" /> Indicator Correlation Table (Phase 19 / 20)
                  </h3>
                  <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-rose-500/10 text-rose-300 border border-rose-500/20">
                    {enabledIndicatorIds.length} / {rawVerdict.indicators.length} Active in Score
                  </span>
                </div>
                <p className="text-xs text-slate-400">
                  Multi-select checkboxes toggle individual normalized IOCs to dynamically evaluate their influence on the aggregate threat confidence score.
                </p>
              </div>

              {/* Table Control Buttons */}
              <div className="flex flex-wrap items-center gap-2">
                <button
                  onClick={handleToggleAllIndicators}
                  className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-semibold rounded-lg border border-slate-700 flex items-center gap-1.5 transition-all"
                >
                  {enabledIndicatorIds.length === rawVerdict.indicators.length ? (
                    <>
                      <CheckSquare className="w-3.5 h-3.5 text-rose-400" /> Deselect All
                    </>
                  ) : (
                    <>
                      <Square className="w-3.5 h-3.5 text-emerald-400" /> Select All ({rawVerdict.indicators.length})
                    </>
                  )}
                </button>

                {enabledIndicatorIds.length !== rawVerdict.indicators.length && (
                  <button
                    onClick={handleResetIndicators}
                    className="px-3 py-1.5 bg-rose-500/20 hover:bg-rose-500/30 text-rose-300 text-xs font-semibold rounded-lg border border-rose-500/30 flex items-center gap-1.5 transition-all"
                  >
                    <RefreshCw className="w-3.5 h-3.5 text-rose-400" /> Reset Selection
                  </button>
                )}
              </div>
            </div>

            {/* Filter and Search Bar */}
            <div className="flex flex-col md:flex-row items-stretch md:items-center justify-between gap-3 bg-slate-950 p-3 rounded-xl border border-slate-800">
              <div className="relative flex-1">
                <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
                <input
                  type="text"
                  value={iocSearchQuery}
                  onChange={(e) => setIocSearchQuery(e.target.value)}
                  placeholder="Filter by IOC value, domain, process, host, IP..."
                  className="w-full bg-slate-900 border border-slate-800 rounded-lg pl-9 pr-3 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-rose-500"
                />
              </div>

              <div className="flex items-center gap-1 overflow-x-auto text-xs">
                {["ALL", "NETWORK", "HOST", "HASH", "EXPLOIT"].map((cat) => (
                  <button
                    key={cat}
                    onClick={() => setIocTypeFilter(cat)}
                    className={`px-2.5 py-1 rounded-md text-[11px] font-bold uppercase transition-all ${
                      iocTypeFilter === cat
                        ? "bg-rose-600 text-white shadow-md shadow-rose-950"
                        : "bg-slate-900 text-slate-400 hover:text-slate-200 hover:bg-slate-800"
                    }`}
                  >
                    {cat}
                  </button>
                ))}
              </div>
            </div>

            {/* Live Recalculation Alert Banner */}
            {enabledIndicatorIds.length !== rawVerdict.indicators.length && (
              <div className="p-3.5 bg-amber-950/20 border border-amber-500/40 rounded-xl flex items-center justify-between gap-4 text-xs font-mono">
                <div className="flex items-center gap-2.5 text-amber-300">
                  <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
                  <span>
                    <strong>Aggregate Score Recalculated:</strong> Excluded {rawVerdict.indicators.length - enabledIndicatorIds.length} IOC(s). Score shifted from <span className="text-slate-400 line-through">{rawVerdict.confidenceScore}%</span> to <span className="text-amber-300 font-bold">{verdict.confidenceScore}%</span> ({verdict.threatVerdict}).
                  </span>
                </div>
                <button
                  onClick={handleResetIndicators}
                  className="text-[11px] underline text-amber-400 hover:text-amber-200 shrink-0"
                >
                  Restore All IOCs
                </button>
              </div>
            )}

            {/* Indicator Correlation Table */}
            <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-950">
              <table className="w-full text-left text-xs font-sans">
                <thead className="bg-slate-900 text-slate-400 font-mono text-[11px] uppercase tracking-wider border-b border-slate-800">
                  <tr>
                    <th className="py-3 px-4 w-12 text-center">Score</th>
                    <th className="py-3 px-4">Normalized IOC Observable</th>
                    <th className="py-3 px-4">Associated Threat Verdict</th>
                    <th className="py-3 px-4">Context & Host</th>
                    <th className="py-3 px-4">Weight Impact</th>
                    <th className="py-3 px-4">Evidence Link</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 font-mono">
                  {rawVerdict.indicators
                    .filter((ind) => {
                      const query = iocSearchQuery.toLowerCase();
                      const matchesQuery =
                        !query ||
                        ind.value.toLowerCase().includes(query) ||
                        (ind.normalizedIocValue && ind.normalizedIocValue.toLowerCase().includes(query)) ||
                        ind.description.toLowerCase().includes(query) ||
                        (ind.entityContext?.host && ind.entityContext.host.toLowerCase().includes(query)) ||
                        (ind.entityContext?.process && ind.entityContext.process.toLowerCase().includes(query));

                      const matchesType =
                        iocTypeFilter === "ALL" ||
                        (iocTypeFilter === "NETWORK" && (ind.type === "C2_BEHAVIOR" || ind.type === "SUSPICIOUS_IP" || ind.type === "MALICIOUS_DOMAIN")) ||
                        (iocTypeFilter === "HOST" && (ind.type === "LOLBIN_EXECUTION" || ind.type === "SUSPICIOUS_PROCESS" || ind.type === "UNUSUAL_PARENT_CHILD")) ||
                        (iocTypeFilter === "HASH" && ind.type === "MALWARE_HASH") ||
                        (iocTypeFilter === "EXPLOIT" && (ind.type === "EXPLOIT_ACTIVITY" || ind.type === "CREDENTIAL_ACCESS"));

                      return matchesQuery && matchesType;
                    })
                    .map((ind) => {
                      const isEnabled = enabledIndicatorIds.includes(ind.indicatorId);
                      const iocVerdict =
                        ind.associatedVerdict ||
                        (rawVerdict.threatVerdict === "CONFIRMED_MALICIOUS"
                          ? "CONFIRMED_MALICIOUS"
                          : ind.severity === "CRITICAL"
                          ? "CONFIRMED_MALICIOUS"
                          : ind.severity === "HIGH"
                          ? "LIKELY_MALICIOUS"
                          : ind.severity === "MEDIUM"
                          ? "SUSPICIOUS"
                          : "BENIGN");

                      return (
                        <tr
                          key={ind.indicatorId}
                          className={`hover:bg-slate-900/60 transition-colors ${
                            isEnabled ? "bg-slate-950 text-slate-200" : "bg-slate-950/40 text-slate-500 opacity-60"
                          }`}
                        >
                          {/* Checkbox Column */}
                          <td className="py-3 px-4 text-center">
                            <input
                              type="checkbox"
                              checked={isEnabled}
                              onChange={() => handleToggleIndicator(ind.indicatorId)}
                              className="w-4 h-4 rounded border-slate-700 bg-slate-900 text-rose-600 focus:ring-rose-500 focus:ring-offset-slate-950 cursor-pointer"
                              title={
                                isEnabled
                                  ? "Included in Score Calculation - Click to Toggle Off"
                                  : "Excluded from Score Calculation - Click to Toggle On"
                              }
                            />
                          </td>

                          {/* Normalized IOC Observable */}
                          <td className="py-3 px-4 space-y-1 max-w-xs">
                            <div className="flex items-center gap-2 flex-wrap">
                              <span className="px-1.5 py-0.5 rounded text-[10px] font-bold uppercase bg-slate-800 text-slate-300 border border-slate-700">
                                {ind.normalizedType || ind.type}
                              </span>
                              <span className="px-1.5 py-0.5 rounded text-[10px] bg-indigo-500/10 text-indigo-300 border border-indigo-500/20">
                                {ind.sourcePhase || "Phase 19 Normalization"}
                              </span>
                            </div>
                            <div className="font-bold text-slate-100 break-all text-xs">
                              {ind.normalizedIocValue || ind.value}
                            </div>
                            <p className="font-sans text-[11px] text-slate-400 line-clamp-2">
                              {ind.description}
                            </p>
                          </td>

                          {/* Associated Threat Verdict */}
                          <td className="py-3 px-4 whitespace-nowrap">
                            <span
                              className={`px-2 py-1 rounded-md text-[10px] font-bold border ${getVerdictBadgeColor(
                                iocVerdict as ThreatVerdictType
                              )}`}
                            >
                              {iocVerdict.replace("_", " ")}
                            </span>
                          </td>

                          {/* Context & Host */}
                          <td className="py-3 px-4 space-y-1 text-[11px] text-slate-300 whitespace-nowrap">
                            {ind.entityContext?.host && (
                              <div>Host: <span className="text-slate-100 font-semibold">{ind.entityContext.host}</span></div>
                            )}
                            {ind.entityContext?.user && (
                              <div>User: <span className="text-slate-100">{ind.entityContext.user}</span></div>
                            )}
                            {ind.entityContext?.process && (
                              <div>Proc: <span className="text-slate-100">{ind.entityContext.process}</span></div>
                            )}
                            {ind.entityContext?.destinationIP && (
                              <div>Dest: <span className="text-cyan-300">{ind.entityContext.destinationIP}</span></div>
                            )}
                          </td>

                          {/* Weight Impact */}
                          <td className="py-3 px-4 whitespace-nowrap">
                            {isEnabled ? (
                              <span className="px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-300 border border-emerald-500/30 text-[11px] font-bold">
                                +{ind.confidenceWeight}% Weight
                              </span>
                            ) : (
                              <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-500 border border-slate-700 text-[11px] line-through">
                                +{ind.confidenceWeight}% Excluded
                              </span>
                            )}
                          </td>

                          {/* Evidence Reference */}
                          <td className="py-3 px-4 whitespace-nowrap text-[11px]">
                            <span className="px-2 py-0.5 rounded bg-cyan-500/10 text-cyan-300 border border-cyan-500/20 font-bold">
                              {ind.supportingEvidenceIds.join(", ")}
                            </span>
                          </td>
                        </tr>
                      );
                    })}
                </tbody>
              </table>
            </div>
          </div>

          {/* Correlated Indicator Cards */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-slate-800">
              <div className="flex items-center gap-2 text-sm font-bold text-slate-200">
                <Target className="w-4 h-4 text-rose-400" /> Correlated Indicator Cards ({verdict.indicators.length})
              </div>
              <span className="text-xs text-slate-400">
                Contextual view of correlated Host, User, Process & Network indicators
              </span>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              {verdict.indicators.map((ind) => {
                const isEnabled = enabledIndicatorIds.includes(ind.indicatorId);
                return (
                  <div
                    key={ind.indicatorId}
                    className={`p-4 bg-slate-950 border rounded-xl space-y-2 font-mono text-xs transition-all ${
                      isEnabled ? "border-slate-800" : "border-slate-800/40 opacity-50"
                    }`}
                  >
                    <div className="flex items-center justify-between">
                      <div className="flex items-center gap-2">
                        <input
                          type="checkbox"
                          checked={isEnabled}
                          onChange={() => handleToggleIndicator(ind.indicatorId)}
                          className="w-3.5 h-3.5 rounded border-slate-700 bg-slate-900 text-rose-600 focus:ring-rose-500 cursor-pointer"
                        />
                        <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-rose-500/20 text-rose-300 border border-rose-500/30">
                          {ind.type}
                        </span>
                      </div>
                      <span className="text-[10px] text-amber-400 font-bold">
                        Weight: +{ind.confidenceWeight}%
                      </span>
                    </div>

                    <div className="text-sm font-bold text-slate-100 break-all">{ind.value}</div>
                    <p className="text-xs font-sans text-slate-300">{ind.description}</p>

                    <div className="p-2 bg-slate-900 rounded border border-slate-800/80 text-[10px] text-slate-400 space-y-1">
                      {ind.entityContext?.host && <div>Host: <span className="text-slate-200">{ind.entityContext.host}</span></div>}
                      {ind.entityContext?.user && <div>User: <span className="text-slate-200">{ind.entityContext.user}</span></div>}
                      {ind.entityContext?.process && <div>Process: <span className="text-slate-200">{ind.entityContext.process}</span></div>}
                      <div>Evidence Link: <span className="text-cyan-300">{ind.supportingEvidenceIds.join(", ")}</span></div>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      )}

      {/* Tab 3: Chronological Attack Narrative */}
      {activeTab === "NARRATIVE" && (
        <div className="space-y-4">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-slate-800">
              <div>
                <h3 className="text-sm font-bold text-slate-200 flex items-center gap-2">
                  <Activity className="w-4 h-4 text-indigo-400" /> Chronological Evidence Attack Chain
                </h3>
                <p className="text-xs text-slate-400">
                  Strictly populates attack stages supported by evidence. Unobserved stages remain explicitly flagged.
                </p>
              </div>
              <span className="text-xs font-mono text-slate-400">
                Rule: Do NOT invent unobserved attack stages
              </span>
            </div>

            <div className="space-y-3 font-mono text-xs">
              {verdict.attackNarrative.map((step, idx) => (
                <div
                  key={idx}
                  className={`p-3.5 rounded-xl border transition-all ${
                    step.isSupportedByEvidence
                      ? "bg-slate-950 border-indigo-500/40 text-slate-200"
                      : "bg-slate-950/40 border-slate-800/60 text-slate-500 opacity-60"
                  }`}
                >
                  <div className="flex items-center justify-between mb-1.5">
                    <div className="flex items-center gap-2">
                      <span className="font-bold text-indigo-400 uppercase tracking-wider">{step.stage}</span>
                      {step.isSupportedByEvidence ? (
                        <span className="text-[10px] px-2 py-0.2 rounded bg-emerald-500/20 text-emerald-300 border border-emerald-500/30 font-bold">
                          SUPPORTED BY EVIDENCE
                        </span>
                      ) : (
                        <span className="text-[10px] px-2 py-0.2 rounded bg-slate-800 text-slate-400 border border-slate-700">
                          UNOBSERVED STAGE
                        </span>
                      )}
                    </div>
                    {step.timestamp && <span className="text-[10px] text-slate-400">{step.timestamp}</span>}
                  </div>

                  <p className="font-sans text-xs text-slate-200 font-medium mb-1">{step.summary}</p>
                  <div className="text-[11px] text-slate-400 bg-slate-900 p-2 rounded border border-slate-800/80">
                    Observed Activity: <span className="text-slate-300">{step.observedActivity}</span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Tab 4: MITRE ATT&CK Mapping */}
      {activeTab === "MITRE" && (
        <div className="space-y-4">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-slate-800">
              <div className="flex items-center gap-2 text-sm font-bold text-slate-200">
                <ShieldAlert className="w-4 h-4 text-rose-400" /> Evidence-Grounded MITRE ATT&CK Mapping
              </div>
              <span className="text-xs text-slate-400">
                Mapped strictly when evidence exists (Not theoretical)
              </span>
            </div>

            <div className="space-y-3 text-xs">
              {verdict.mitreMappings.map((m, idx) => (
                <div
                  key={idx}
                  className="p-4 bg-slate-950 border border-slate-800 rounded-xl space-y-2 font-mono"
                >
                  <div className="flex items-center justify-between">
                    <span className="font-bold text-rose-300">{m.tactic}</span>
                    <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-rose-500/20 text-rose-300 border border-rose-500/30">
                      {m.techniqueId}: {m.techniqueName}
                    </span>
                  </div>

                  <p className="font-sans text-slate-200 text-xs font-medium">{m.evidenceSummary}</p>
                  <div className="text-[10px] text-slate-400">
                    Supporting Evidence ID: <span className="text-cyan-300">{m.supportingEvidenceIds.join(", ")}</span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Tab 5: Observed Facts vs Inferences */}
      {activeTab === "FACTS_VS_INFERENCE" && (
        <div className="space-y-4">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-slate-800">
              <div>
                <h3 className="text-sm font-bold text-slate-200 flex items-center gap-2">
                  <Database className="w-4 h-4 text-cyan-400" /> Fact vs. Analytical Inference Audit Matrix
                </h3>
                <p className="text-xs text-slate-400">
                  Strictly separates immutable raw telemetry facts from AI / analyst conclusions.
                </p>
              </div>
              <span className="text-xs font-mono text-cyan-300 bg-cyan-500/10 px-3 py-1 rounded border border-cyan-500/20 font-bold">
                FACT-INFERENCE AUDIT COMPLETE
              </span>
            </div>

            <div className="p-4 bg-slate-950 border border-slate-800 rounded-xl space-y-3 font-mono text-xs">
              <div className="flex items-center justify-between text-slate-300 pb-2 border-b border-slate-800">
                <div>Observed Facts Count: <strong className="text-emerald-400">{verdict.factVsInferenceAudit.observedFactsCount}</strong></div>
                <div>Analytical Inferences Count: <strong className="text-amber-400">{verdict.factVsInferenceAudit.analyticalInferencesCount}</strong></div>
              </div>

              <div className="p-3 bg-slate-900 rounded border border-slate-800 text-slate-300 leading-relaxed font-sans">
                {verdict.factVsInferenceAudit.disclaimer}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Tab 6: Engine Policy Rules */}
      {activeTab === "POLICY" && (
        <div className="space-y-4">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4 text-xs">
            <h3 className="text-sm font-bold text-slate-200 flex items-center gap-2 pb-2 border-b border-slate-800">
              <Sliders className="w-4 h-4 text-rose-400" /> Phase 20 Threat Engine Policy & Threshold Rules
            </h3>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="p-3.5 bg-slate-950 border border-slate-800 rounded-lg space-y-2">
                <div className="font-bold text-slate-200">Confidence Rating Scale</div>
                <ul className="space-y-1 text-slate-300 font-mono text-[11px]">
                  <li>• 90–100%: Confirmed Malicious Threat</li>
                  <li>• 75–89%: High-Confidence Threat</li>
                  <li>• 50–74%: Suspicious / Investigation Required</li>
                  <li>• 25–49%: Low-Confidence Suspicious Activity</li>
                  <li>• 0–24%: Likely Benign / Insufficient Threat Evidence</li>
                </ul>
              </div>

              <div className="p-3.5 bg-slate-950 border border-slate-800 rounded-lg space-y-2">
                <div className="font-bold text-slate-200">Critical Engine Guardrails</div>
                <ul className="space-y-1 text-slate-300 text-[11px]">
                  <li>✓ Never declare maliciousness solely from domain/IP reputation</li>
                  <li>✓ Never treat an alert as proof of compromise</li>
                  <li>✓ Never invent evidence or attack narrative stages</li>
                  <li>✓ Always report contradictory/benign evidence</li>
                </ul>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Policy Modal */}
      {isPolicyModalOpen && (
        <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-700 rounded-2xl p-6 max-w-md w-full space-y-4 shadow-2xl text-slate-100">
            <div className="flex items-center justify-between pb-3 border-b border-slate-800">
              <h3 className="text-base font-bold flex items-center gap-2">
                <Sliders className="w-4 h-4 text-rose-400" /> Configure Threat Engine Policy
              </h3>
              <button
                onClick={() => setIsPolicyModalOpen(false)}
                className="text-slate-400 hover:text-slate-200 text-xs font-mono"
              >
                ✕
              </button>
            </div>

            <div className="space-y-3 text-xs">
              <div>
                <label className="block text-slate-300 font-medium mb-1">
                  Confirmed Malicious Threshold Score (%):
                </label>
                <input
                  type="number"
                  value={tempConfirmed}
                  onChange={(e) => setTempConfirmed(Number(e.target.value))}
                  className="w-full bg-slate-950 border border-slate-700 rounded px-3 py-1.5 font-mono text-slate-200"
                  min={50}
                  max={100}
                />
              </div>

              <div>
                <label className="block text-slate-300 font-medium mb-1">
                  High-Confidence Threat Threshold Score (%):
                </label>
                <input
                  type="number"
                  value={tempHigh}
                  onChange={(e) => setTempHigh(Number(e.target.value))}
                  className="w-full bg-slate-950 border border-slate-700 rounded px-3 py-1.5 font-mono text-slate-200"
                  min={40}
                  max={95}
                />
              </div>
            </div>

            <div className="flex items-center justify-end gap-2 pt-3 border-t border-slate-800">
              <button
                onClick={() => setIsPolicyModalOpen(false)}
                className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 rounded text-xs text-slate-300"
              >
                Cancel
              </button>
              <button
                onClick={handleSavePolicy}
                className="px-4 py-1.5 bg-rose-600 hover:bg-rose-500 rounded text-xs font-semibold text-white"
              >
                Save Thresholds
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
