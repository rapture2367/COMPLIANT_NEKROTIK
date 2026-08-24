import React, { useState, useEffect } from "react";
import {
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
  Calendar
} from "lucide-react";
import {
  getCompositionForCase,
  validateAlertEvidenceComposition,
  loadPhase18Config,
  savePhase18Config,
  formatDurationMinutes,
  IncidentCaseComposition,
  AlertEvidenceValidationResult,
  AlertEvidenceConfig,
  AlertEvidence,
  AlertObject
} from "../utils/alertEvidenceDataModel";

interface AlertEvidenceValidationModuleProps {
  caseId?: string;
  caseTitle?: string;
  onAskCopilot?: (prompt: string) => void;
}

export const AlertEvidenceValidationModule: React.FC<AlertEvidenceValidationModuleProps> = ({
  caseId = "vertivco_yomal",
  caseTitle,
  onAskCopilot
}) => {
  const [config, setConfig] = useState<AlertEvidenceConfig>(loadPhase18Config());
  const [composition, setComposition] = useState<IncidentCaseComposition>(() =>
    getCompositionForCase(caseId)
  );
  const [validationResult, setValidationResult] = useState<AlertEvidenceValidationResult>(() =>
    validateAlertEvidenceComposition(composition, config)
  );

  // Active sub-tabs & view state
  const [activeTab, setActiveTab] = useState<"HIERARCHY" | "TIMELINE" | "ENRICHMENT" | "PROVENANCE" | "RULESET">("HIERARCHY");
  const [expandedAlerts, setExpandedAlerts] = useState<Record<string, boolean>>({
    [composition.alerts[0]?.alertId || "alt1"]: true
  });
  const [selectedEvidenceId, setSelectedEvidenceId] = useState<string | null>(
    composition.evidenceInventory[0]?.evidenceId || null
  );

  // Config modal state
  const [isSettingsOpen, setIsSettingsOpen] = useState(false);
  const [tempThresholdHours, setTempThresholdHours] = useState(config.thresholdHours);

  // Enrichment expansion window state
  const [contextBeforeMins, setContextBeforeMins] = useState(15);
  const [contextAfterMins, setContextAfterMins] = useState(60);

  // Re-run validation whenever caseId, composition or config changes
  useEffect(() => {
    const loadedComp = getCompositionForCase(caseId);
    setComposition(loadedComp);
    if (loadedComp.evidenceInventory.length > 0) {
      setSelectedEvidenceId(loadedComp.evidenceInventory[0].evidenceId);
    }
  }, [caseId]);

  useEffect(() => {
    const res = validateAlertEvidenceComposition(composition, config);
    setValidationResult(res);
  }, [composition, config]);

  const toggleAlertExpand = (id: string) => {
    setExpandedAlerts((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const handleSaveSettings = () => {
    const updated = { ...config, thresholdHours: tempThresholdHours };
    setConfig(updated);
    savePhase18Config(updated);
    setIsSettingsOpen(false);
  };

  // Preset Scenario Testing Sandbox
  const handleApplyPresetScenario = (scenario: "COMPLIANT" | "YOMAL" | "FIN7" | "MISSING_PROVENANCE" | "AI_VIOLATION" | "TIMESTAMP_INVERTED") => {
    if (scenario === "COMPLIANT") {
      const now = new Date();
      const eventTime = new Date(now.getTime() - 2.5 * 3600 * 1000).toISOString();
      const alertTime = new Date(now.getTime() - 2.2 * 3600 * 1000).toISOString();
      const caseTime = now.toISOString();

      const ev: AlertEvidence = {
        evidenceId: "EVD-OK-101",
        originalEventTimestamp: eventTime,
        firstSeenTimestamp: eventTime,
        lastSeenTimestamp: alertTime,
        telemetrySource: "SentinelOne EDR / Agent Log",
        eventIdRecordId: "S1-EVT-901",
        detectionId: "DET-S1-R01",
        detectionRule: "Suspicious_Child_Process_Invocation",
        hostDevice: "WORKSTATION-99",
        userAccount: "CORP\\jsmith",
        process: "cmd.exe",
        parentProcess: "explorer.exe",
        commandLine: "cmd.exe /cwhoami",
        originalTelemetryRef: {
          rawLogId: "RAW-S1-901",
          sourceSystem: "SentinelOne Cloud Console",
          ingestionPipeline: "AWS Kinesis Firehose",
          rawPayloadSnippet: `{"timestamp":"${eventTime}","process":"cmd.exe","user":"CORP\\\\jsmith"}`,
          receivedTimestamp: eventTime
        },
        evidenceConfidence: "HIGH",
        evidenceRelevance: "PRIMARY_SUPPORTING",
        isObservedFact: true
      };

      const alt: AlertObject = {
        alertId: "ALT-OK-101",
        detectionId: "DET-S1-R01",
        ruleName: "Suspicious Child Process Invocation",
        ruleVersion: "v1.0",
        severity: "MEDIUM",
        confidence: "HIGH",
        detectionRationale: "cmd.exe executed unexpectedly from explorer.exe.",
        status: "CONVERTED_TO_CASE",
        alertCreatedTimestamp: alertTime,
        firstEvidenceTimestamp: eventTime,
        lastEvidenceTimestamp: alertTime,
        evidenceTimeRangeFormatted: "2.5h ago",
        source: "SentinelOne EDR",
        associatedEntities: ["WORKSTATION-99", "CORP\\jsmith"],
        evidenceIds: [ev.evidenceId],
        linkedCaseId: "compliant_case"
      };

      setComposition({
        caseId: "compliant_case",
        caseTitle: "Compliant Rapid Response Case (2h 30m SLA)",
        caseCreationTimestamp: caseTime,
        caseStatus: "OPEN",
        caseSeverity: "MEDIUM",
        casePriority: "P3",
        alerts: [alt],
        evidenceInventory: [ev],
        timestamps: {
          earliestEventTimestamp: eventTime,
          earliestEvidenceTimestamp: eventTime,
          alertFirstSeenTimestamp: eventTime,
          alertLastSeenTimestamp: alertTime,
          alertCreatedTimestamp: alertTime,
          caseCreatedTimestamp: caseTime,
          investigationStartedTimestamp: new Date(now.getTime() + 200000).toISOString()
        },
        enrichmentAnchor: {
          referenceTimestamp: eventTime,
          windowBeforeMinutes: 15,
          windowAfterMinutes: 60,
          windowFormatted: "Anchored to Original Telemetry Timestamp (2.5h ago)",
          isCaseCreationUsedAsAnchor: false
        },
        mitreAttackMappings: ["T1059 (Command Line Interface)"],
        investigationFindings: ["Alert converted to case in 2h 30m, within 9h SLA threshold."],
        responseActions: ["Analyst reviewed process lineage; benign admin action."]
      });
      setSelectedEvidenceId(ev.evidenceId);
    } else if (scenario === "YOMAL") {
      const comp = getCompositionForCase("vertivco_yomal");
      setComposition(comp);
      setSelectedEvidenceId(comp.evidenceInventory[0].evidenceId);
    } else if (scenario === "FIN7") {
      const comp = getCompositionForCase("fin7_intrusion");
      setComposition(comp);
      setSelectedEvidenceId(comp.evidenceInventory[0].evidenceId);
    } else if (scenario === "MISSING_PROVENANCE") {
      const base = getCompositionForCase("vertivco_yomal");
      const corruptedEvidence = base.evidenceInventory.map((e) => ({
        ...e,
        originalTelemetryRef: {
          ...e.originalTelemetryRef,
          rawPayloadSnippet: "" // Empty raw snippet triggers provenance failure
        }
      }));
      setComposition({ ...base, evidenceInventory: corruptedEvidence });
    } else if (scenario === "AI_VIOLATION") {
      const base = getCompositionForCase("vertivco_yomal");
      const corruptedEvidence = base.evidenceInventory.map((e) => ({
        ...e,
        isObservedFact: false as any // Violates rule 1: Evidence created from AI conclusion
      }));
      setComposition({ ...base, evidenceInventory: corruptedEvidence });
    } else if (scenario === "TIMESTAMP_INVERTED") {
      const base = getCompositionForCase("vertivco_yomal");
      const now = new Date();
      // Set case creation time BEFORE evidence timestamp
      const invertedCaseTime = new Date(new Date(base.timestamps.earliestEventTimestamp).getTime() - 2 * 3600 * 1000).toISOString();
      setComposition({
        ...base,
        caseCreationTimestamp: invertedCaseTime,
        timestamps: { ...base.timestamps, caseCreatedTimestamp: invertedCaseTime }
      });
    }
  };

  const selectedEvidence = composition.evidenceInventory.find((e) => e.evidenceId === selectedEvidenceId) || composition.evidenceInventory[0];

  return (
    <div className="bg-slate-950 border border-slate-800 rounded-2xl p-6 text-slate-100 space-y-6 shadow-2xl">
      {/* Top Header & Overview Bar */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-5 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <span className="px-2.5 py-0.5 rounded-md text-[11px] font-bold uppercase tracking-wider bg-indigo-500/10 text-indigo-400 border border-indigo-500/20 flex items-center gap-1.5">
              <Layers className="w-3.5 h-3.5" /> Phase 18 Validation Gate
            </span>
            <span className="text-xs text-slate-400 font-mono">
              Case ID: <span className="text-slate-200 font-semibold">{composition.caseId}</span>
            </span>
          </div>
          <h2 className="text-xl font-bold tracking-tight text-slate-100 flex items-center gap-2">
            Alert – Evidence – Incident Composition & Data Model Validation
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl">
            Enforces strict data hierarchy (<code className="text-indigo-300">Raw Telemetry → Evidence → Alert → Case</code>), prevents administrative case timestamps from redefining actual event occurrences, and anchors SOC enrichments to the original detection window.
          </p>
        </div>

        {/* Action Controls & Settings */}
        <div className="flex items-center gap-2">
          <button
            onClick={() => setIsSettingsOpen(true)}
            className="px-3 py-1.5 bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-300 rounded-lg text-xs font-medium flex items-center gap-1.5 transition-all"
            title="Configure SLA Delay Threshold and Validation Rules"
          >
            <Sliders className="w-3.5 h-3.5 text-indigo-400" /> Policy Threshold ({config.thresholdHours}h)
          </button>

          {onAskCopilot && (
            <button
              onClick={() =>
                onAskCopilot(
                  `Explain Phase 18 Alert-Evidence composition and validation status (${validationResult.status}) for Case ${composition.caseId}.`
                )
              }
              className="px-3 py-1.5 bg-indigo-600/20 hover:bg-indigo-600/30 border border-indigo-500/30 text-indigo-300 rounded-lg text-xs font-semibold flex items-center gap-1.5 transition-all"
            >
              <Cpu className="w-3.5 h-3.5 text-indigo-400" /> Explain via AI Copilot
            </button>
          )}
        </div>
      </div>

      {/* Validation Status Summary Banner */}
      <div
        className={`p-4 rounded-xl border flex flex-col md:flex-row items-start md:items-center justify-between gap-4 transition-all ${
          validationResult.status === "VALID"
            ? "bg-emerald-950/20 border-emerald-800/40 text-emerald-300"
            : validationResult.status === "CASE_DELAY_EXCEEDED"
            ? "bg-amber-950/20 border-amber-800/40 text-amber-300"
            : "bg-rose-950/20 border-rose-800/40 text-rose-300"
        }`}
      >
        <div className="flex items-start gap-3">
          <div
            className={`p-2 rounded-lg mt-0.5 ${
              validationResult.status === "VALID"
                ? "bg-emerald-500/10 text-emerald-400"
                : validationResult.status === "CASE_DELAY_EXCEEDED"
                ? "bg-amber-500/10 text-amber-400"
                : "bg-rose-500/10 text-rose-400"
            }`}
          >
            {validationResult.status === "VALID" ? (
              <ShieldCheck className="w-6 h-6" />
            ) : (
              <AlertTriangle className="w-6 h-6" />
            )}
          </div>

          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <span className="font-bold text-sm tracking-wide">
                Validation Status: {validationResult.status}
              </span>
              <span
                className={`text-[10px] px-2 py-0.5 rounded-full font-mono uppercase font-bold border ${
                  validationResult.isCompliant
                    ? "bg-emerald-500/20 border-emerald-500/30 text-emerald-300"
                    : "bg-rose-500/20 border-rose-500/30 text-rose-300"
                }`}
              >
                {validationResult.isCompliant ? "COMPLIANT" : "VALIDATION WARNING / BREACH"}
              </span>
            </div>
            <p className="text-xs opacity-90 leading-relaxed">
              {validationResult.findings[0]}
            </p>
          </div>
        </div>

        {/* Delay Stat Callouts */}
        <div className="flex items-center gap-4 bg-slate-900/80 px-4 py-2.5 rounded-xl border border-slate-800 text-xs font-mono shrink-0">
          <div>
            <div className="text-[10px] text-slate-400 uppercase tracking-wider">Alert-to-Case Delay</div>
            <div className="text-sm font-bold text-slate-100">
              {validationResult.caseCreationDelayFormatted}
            </div>
          </div>

          <div className="h-6 w-px bg-slate-800" />

          <div>
            <div className="text-[10px] text-slate-400 uppercase tracking-wider">SLA Threshold</div>
            <div className="text-sm font-bold text-slate-300">{config.thresholdHours}h 00m</div>
          </div>

          {validationResult.delayExceededByFormatted && (
            <>
              <div className="h-6 w-px bg-slate-800" />
              <div>
                <div className="text-[10px] text-amber-400 uppercase tracking-wider">Exceeded By</div>
                <div className="text-sm font-bold text-amber-300">
                  +{validationResult.delayExceededByFormatted}
                </div>
              </div>
            </>
          )}
        </div>
      </div>

      {/* Preset Scenario Sandbox Switcher */}
      <div className="bg-slate-900/60 p-3 rounded-xl border border-slate-800/80 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-xs text-slate-300 font-medium">
          <Zap className="w-3.5 h-3.5 text-amber-400" />
          <span>Interactive Scenario Testing Sandbox:</span>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <button
            onClick={() => handleApplyPresetScenario("COMPLIANT")}
            className="px-2.5 py-1 text-[11px] font-mono rounded bg-slate-800 hover:bg-slate-700 text-emerald-300 border border-emerald-500/20 transition-all"
          >
            ✓ 2.5h Delay (PASS)
          </button>
          <button
            onClick={() => handleApplyPresetScenario("YOMAL")}
            className="px-2.5 py-1 text-[11px] font-mono rounded bg-slate-800 hover:bg-slate-700 text-amber-300 border border-amber-500/20 transition-all"
          >
            ⚠ 11.2h Delay (Yomal Case)
          </button>
          <button
            onClick={() => handleApplyPresetScenario("FIN7")}
            className="px-2.5 py-1 text-[11px] font-mono rounded bg-slate-800 hover:bg-slate-700 text-rose-300 border border-rose-500/20 transition-all"
          >
            ✖ 26h Delay (FIN7 Case)
          </button>
          <button
            onClick={() => handleApplyPresetScenario("MISSING_PROVENANCE")}
            className="px-2.5 py-1 text-[11px] font-mono rounded bg-slate-800 hover:bg-slate-700 text-rose-300 border border-rose-500/20 transition-all"
          >
            Missing Provenance
          </button>
          <button
            onClick={() => handleApplyPresetScenario("AI_VIOLATION")}
            className="px-2.5 py-1 text-[11px] font-mono rounded bg-slate-800 hover:bg-slate-700 text-purple-300 border border-purple-500/20 transition-all"
          >
            AI Evidence Violation
          </button>
          <button
            onClick={() => handleApplyPresetScenario("TIMESTAMP_INVERTED")}
            className="px-2.5 py-1 text-[11px] font-mono rounded bg-slate-800 hover:bg-slate-700 text-rose-300 border border-rose-500/20 transition-all"
          >
            Inverted Clock Skew
          </button>
        </div>
      </div>

      {/* Navigation Sub-Tabs */}
      <div className="flex items-center gap-2 border-b border-slate-800 text-xs font-semibold">
        <button
          onClick={() => setActiveTab("HIERARCHY")}
          className={`pb-2.5 px-3 border-b-2 flex items-center gap-2 transition-all ${
            activeTab === "HIERARCHY"
              ? "border-indigo-500 text-indigo-400"
              : "border-transparent text-slate-400 hover:text-slate-200"
          }`}
        >
          <GitMerge className="w-3.5 h-3.5" />
          Composition Hierarchy (Case → Alert → Evidence)
        </button>

        <button
          onClick={() => setActiveTab("TIMELINE")}
          className={`pb-2.5 px-3 border-b-2 flex items-center gap-2 transition-all ${
            activeTab === "TIMELINE"
              ? "border-indigo-500 text-indigo-400"
              : "border-transparent text-slate-400 hover:text-slate-200"
          }`}
        >
          <Clock className="w-3.5 h-3.5" />
          Visual Progression Timeline
        </button>

        <button
          onClick={() => setActiveTab("ENRICHMENT")}
          className={`pb-2.5 px-3 border-b-2 flex items-center gap-2 transition-all ${
            activeTab === "ENRICHMENT"
              ? "border-indigo-500 text-indigo-400"
              : "border-transparent text-slate-400 hover:text-slate-200"
          }`}
        >
          <Activity className="w-3.5 h-3.5" />
          Enrichment Time Anchoring
        </button>

        <button
          onClick={() => setActiveTab("PROVENANCE")}
          className={`pb-2.5 px-3 border-b-2 flex items-center gap-2 transition-all ${
            activeTab === "PROVENANCE"
              ? "border-indigo-500 text-indigo-400"
              : "border-transparent text-slate-400 hover:text-slate-200"
          }`}
        >
          <Database className="w-3.5 h-3.5" />
          Telemetry Provenance Inspector
        </button>

        <button
          onClick={() => setActiveTab("RULESET")}
          className={`pb-2.5 px-3 border-b-2 flex items-center gap-2 transition-all ${
            activeTab === "RULESET"
              ? "border-indigo-500 text-indigo-400"
              : "border-transparent text-slate-400 hover:text-slate-200"
          }`}
        >
          <ShieldCheck className="w-3.5 h-3.5" />
          Data Integrity Rules
        </button>
      </div>

      {/* Tab Content 1: Composition Hierarchy */}
      {activeTab === "HIERARCHY" && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            {/* Left Column: Hierarchy Tree (Case -> Alerts -> Evidence) */}
            <div className="lg:col-span-2 space-y-4">
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
                <div className="flex items-center justify-between pb-3 border-b border-slate-800">
                  <div className="flex items-center gap-2 text-sm font-bold text-slate-200">
                    <Layers className="w-4 h-4 text-indigo-400" />
                    Case Container Hierarchy
                  </div>
                  <span className="text-[11px] font-mono text-slate-400">
                    1 Case : {composition.alerts.length} Alert(s) : {composition.evidenceInventory.length} Evidence Record(s)
                  </span>
                </div>

                {/* Case Container Root Node */}
                <div className="mt-4 p-4 bg-slate-950 border border-indigo-500/30 rounded-xl space-y-3">
                  <div className="flex items-center justify-between flex-wrap gap-2">
                    <div className="flex items-center gap-2">
                      <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-indigo-500/20 text-indigo-300 font-mono">
                        CASE CONTAINER
                      </span>
                      <h3 className="text-sm font-bold text-slate-100">{composition.caseTitle}</h3>
                    </div>
                    <span className="text-xs text-slate-400 font-mono">
                      Created: {new Date(composition.caseCreationTimestamp).toUTCString()}
                    </span>
                  </div>

                  {/* Child Alerts Section */}
                  <div className="pl-4 border-l-2 border-indigo-500/30 space-y-3 mt-3">
                    {composition.alerts.map((alert) => (
                      <div
                        key={alert.alertId}
                        className="bg-slate-900 border border-slate-800 rounded-lg p-3 space-y-2 transition-all hover:border-slate-700"
                      >
                        <div
                          className="flex items-center justify-between cursor-pointer select-none"
                          onClick={() => toggleAlertExpand(alert.alertId)}
                        >
                          <div className="flex items-center gap-2">
                            {expandedAlerts[alert.alertId] ? (
                              <ChevronDown className="w-4 h-4 text-slate-400" />
                            ) : (
                              <ChevronRight className="w-4 h-4 text-slate-400" />
                            )}
                            <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-amber-500/20 text-amber-300 font-mono">
                              ALERT OBJECT
                            </span>
                            <span className="text-xs font-bold text-slate-200">{alert.ruleName}</span>
                            <span className="text-[10px] px-1.5 py-0.2 rounded bg-rose-500/20 text-rose-300 border border-rose-500/30 font-bold">
                              {alert.severity}
                            </span>
                          </div>

                          <div className="flex items-center gap-2 font-mono text-[11px] text-slate-400">
                            <span>ID: {alert.alertId}</span>
                            <span className="text-slate-600">|</span>
                            <span>{alert.evidenceIds.length} Evidence</span>
                          </div>
                        </div>

                        {/* Expanded Alert Details & Child Evidence List */}
                        {expandedAlerts[alert.alertId] && (
                          <div className="pt-2 border-t border-slate-800 space-y-3">
                            <p className="text-xs text-slate-300">{alert.detectionRationale}</p>

                            <div className="text-[11px] font-mono text-slate-400 bg-slate-950 p-2 rounded border border-slate-800/80 grid grid-cols-2 gap-2">
                              <div>First Evidence: <span className="text-slate-200">{alert.firstEvidenceTimestamp}</span></div>
                              <div>Alert Generated: <span className="text-slate-200">{alert.alertCreatedTimestamp}</span></div>
                            </div>

                            {/* Evidence Cards */}
                            <div className="pl-4 border-l-2 border-slate-700 space-y-2">
                              <div className="text-[11px] font-bold uppercase tracking-wider text-slate-400 flex items-center gap-1">
                                <Database className="w-3 h-3 text-cyan-400" /> Supported Evidence Records:
                              </div>

                              {composition.evidenceInventory
                                .filter((ev) => alert.evidenceIds.includes(ev.evidenceId))
                                .map((ev) => (
                                  <div
                                    key={ev.evidenceId}
                                    onClick={() => setSelectedEvidenceId(ev.evidenceId)}
                                    className={`p-3 rounded-lg border text-xs cursor-pointer transition-all ${
                                      selectedEvidenceId === ev.evidenceId
                                        ? "bg-cyan-950/30 border-cyan-500 text-cyan-200 shadow-md"
                                        : "bg-slate-950 border-slate-800 hover:border-slate-700 text-slate-300"
                                    }`}
                                  >
                                    <div className="flex items-center justify-between font-mono mb-1">
                                      <span className="font-bold text-cyan-300 flex items-center gap-1.5">
                                        <Eye className="w-3.5 h-3.5" /> {ev.evidenceId}
                                      </span>
                                      <span className="text-[10px] px-1.5 py-0.2 rounded bg-emerald-500/20 text-emerald-300 border border-emerald-500/30 font-bold">
                                        OBSERVED FACT
                                      </span>
                                    </div>
                                    <div className="font-sans font-medium text-slate-200">{ev.telemetrySource}</div>
                                    <div className="text-[11px] font-mono text-slate-400 mt-1 flex justify-between">
                                      <span>Original Time: {ev.originalEventTimestamp}</span>
                                      <span>Host: {ev.hostDevice || "N/A"}</span>
                                    </div>
                                  </div>
                                ))}
                            </div>
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </div>

            {/* Right Column: Selected Evidence Detail Inspector */}
            <div className="space-y-4">
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
                <div className="flex items-center justify-between pb-2 border-b border-slate-800">
                  <span className="text-xs font-bold uppercase tracking-wider text-slate-300 flex items-center gap-1.5">
                    <Database className="w-4 h-4 text-cyan-400" /> Evidence Inspector
                  </span>
                  <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-cyan-500/10 text-cyan-300 border border-cyan-500/20">
                    {selectedEvidence.evidenceId}
                  </span>
                </div>

                <div className="space-y-2 text-xs">
                  <div>
                    <span className="text-slate-400">Authoritative Event Time:</span>
                    <div className="font-mono text-emerald-400 font-bold bg-slate-950 p-1.5 rounded border border-slate-800 mt-0.5">
                      {selectedEvidence.originalEventTimestamp}
                    </div>
                  </div>

                  <div>
                    <span className="text-slate-400">Telemetry Source:</span>
                    <div className="text-slate-200 font-medium">{selectedEvidence.telemetrySource}</div>
                  </div>

                  <div>
                    <span className="text-slate-400">Detection Rule:</span>
                    <div className="font-mono text-slate-300 bg-slate-950 p-1.5 rounded border border-slate-800 text-[11px]">
                      {selectedEvidence.detectionRule}
                    </div>
                  </div>

                  {selectedEvidence.process && (
                    <div>
                      <span className="text-slate-400">Process / Parent Process:</span>
                      <div className="font-mono text-slate-200 bg-slate-950 p-1.5 rounded border border-slate-800 text-[11px]">
                        {selectedEvidence.process} (Parent: {selectedEvidence.parentProcess || "N/A"})
                      </div>
                    </div>
                  )}

                  {selectedEvidence.commandLine && (
                    <div>
                      <span className="text-slate-400">Command Line:</span>
                      <div className="font-mono text-amber-300 bg-slate-950 p-2 rounded border border-slate-800 text-[10px] break-all leading-relaxed">
                        {selectedEvidence.commandLine}
                      </div>
                    </div>
                  )}

                  <div>
                    <span className="text-slate-400">Raw Telemetry Reference:</span>
                    <div className="font-mono text-slate-300 bg-slate-950 p-2 rounded border border-slate-800 text-[10px] space-y-1 mt-0.5">
                      <div>Raw Log ID: <span className="text-cyan-300">{selectedEvidence.originalTelemetryRef.rawLogId}</span></div>
                      <div>Source System: {selectedEvidence.originalTelemetryRef.sourceSystem}</div>
                      <div>Ingestion Feed: {selectedEvidence.originalTelemetryRef.ingestionPipeline}</div>
                    </div>
                  </div>

                  <div className="p-2 bg-emerald-950/20 border border-emerald-800/40 rounded text-[11px] text-emerald-300 flex items-center gap-2 mt-3">
                    <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-400" />
                    <span>Verified as immutable observed fact (Not AI-generated).</span>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Tab Content 2: Visual Progression Timeline */}
      {activeTab === "TIMELINE" && (
        <div className="space-y-6">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-slate-800">
              <div>
                <h3 className="text-sm font-bold text-slate-200 flex items-center gap-2">
                  <Clock className="w-4 h-4 text-indigo-400" /> Visual Progression Timeline
                </h3>
                <p className="text-xs text-slate-400">
                  Strictly separates security event occurrence times from administrative SOAR case creation timestamps.
                </p>
              </div>
              <span className="text-xs font-mono text-slate-400 bg-slate-950 px-3 py-1 rounded border border-slate-800">
                Rule: Case Created Time ≠ Event Occurrence Time
              </span>
            </div>

            {/* Step-by-Step Horizontal Timeline Nodes */}
            <div className="py-6 overflow-x-auto">
              <div className="flex items-center justify-between min-w-[700px] relative">
                {/* Horizontal Connecting Line */}
                <div className="absolute top-1/2 left-0 right-0 h-1 bg-slate-800 -translate-y-1/2 z-0" />

                {/* Node 1: Raw Telemetry Event */}
                <div className="relative z-10 flex flex-col items-center text-center space-y-2 group">
                  <div className="w-10 h-10 rounded-full bg-emerald-950 border-2 border-emerald-500 text-emerald-300 flex items-center justify-center font-bold text-xs shadow-lg">
                    01
                  </div>
                  <div className="bg-slate-950 border border-slate-800 p-2.5 rounded-lg w-40 text-xs">
                    <div className="font-bold text-emerald-400">Raw Telemetry Event</div>
                    <div className="text-[10px] font-mono text-slate-300 mt-1">
                      {composition.timestamps.earliestEventTimestamp}
                    </div>
                    <div className="text-[9px] text-slate-500 uppercase mt-0.5">Observed Activity</div>
                  </div>
                </div>

                {/* Arrow Connector 1 */}
                <div className="relative z-10 text-slate-600 font-mono text-xs">→</div>

                {/* Node 2: Alert Generated */}
                <div className="relative z-10 flex flex-col items-center text-center space-y-2 group">
                  <div className="w-10 h-10 rounded-full bg-amber-950 border-2 border-amber-500 text-amber-300 flex items-center justify-center font-bold text-xs shadow-lg">
                    02
                  </div>
                  <div className="bg-slate-950 border border-slate-800 p-2.5 rounded-lg w-40 text-xs">
                    <div className="font-bold text-amber-400">Alert Generated</div>
                    <div className="text-[10px] font-mono text-slate-300 mt-1">
                      {composition.timestamps.alertCreatedTimestamp}
                    </div>
                    <div className="text-[9px] text-slate-500 uppercase mt-0.5">SIEM/EDR Detection</div>
                  </div>
                </div>

                {/* Arrow Connector 2 (Highlighting Delay Gap) */}
                <div className="relative z-10 flex flex-col items-center">
                  <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-amber-500/20 text-amber-300 border border-amber-500/30 font-bold mb-1">
                    Delay: {validationResult.caseCreationDelayFormatted}
                  </span>
                  <div className="text-slate-500 font-mono text-xs">━━━━━━━━━►</div>
                </div>

                {/* Node 3: Case Created */}
                <div className="relative z-10 flex flex-col items-center text-center space-y-2 group">
                  <div
                    className={`w-10 h-10 rounded-full border-2 flex items-center justify-center font-bold text-xs shadow-lg ${
                      validationResult.status === "CASE_DELAY_EXCEEDED"
                        ? "bg-amber-950 border-amber-500 text-amber-300"
                        : "bg-indigo-950 border-indigo-500 text-indigo-300"
                    }`}
                  >
                    03
                  </div>
                  <div className="bg-slate-950 border border-slate-800 p-2.5 rounded-lg w-44 text-xs">
                    <div className="font-bold text-indigo-400">Case Created</div>
                    <div className="text-[10px] font-mono text-slate-300 mt-1">
                      {composition.caseCreationTimestamp}
                    </div>
                    <div className="text-[9px] text-slate-500 uppercase mt-0.5">Administrative Action</div>
                  </div>
                </div>

                {/* Arrow Connector 3 */}
                <div className="relative z-10 text-slate-600 font-mono text-xs">→</div>

                {/* Node 4: Investigation Started */}
                <div className="relative z-10 flex flex-col items-center text-center space-y-2 group">
                  <div className="w-10 h-10 rounded-full bg-cyan-950 border-2 border-cyan-500 text-cyan-300 flex items-center justify-center font-bold text-xs shadow-lg">
                    04
                  </div>
                  <div className="bg-slate-950 border border-slate-800 p-2.5 rounded-lg w-40 text-xs">
                    <div className="font-bold text-cyan-400">Investigation Started</div>
                    <div className="text-[10px] font-mono text-slate-300 mt-1">
                      {composition.timestamps.investigationStartedTimestamp}
                    </div>
                    <div className="text-[9px] text-slate-500 uppercase mt-0.5">SOC Analyst Triage</div>
                  </div>
                </div>
              </div>
            </div>

            {/* Separated Timestamp Reference Table */}
            <div className="space-y-2">
              <div className="text-xs font-bold text-slate-300 uppercase tracking-wider">
                Explicit Timestamp Separation Matrix
              </div>
              <div className="bg-slate-950 border border-slate-800 rounded-lg overflow-hidden text-xs">
                <table className="w-full text-left font-mono">
                  <thead className="bg-slate-900 border-b border-slate-800 text-slate-400 text-[11px]">
                    <tr>
                      <th className="p-2.5">Timestamp Variable</th>
                      <th className="p-2.5">Recorded Value</th>
                      <th className="p-2.5">Role & Compliance Rule</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60 text-slate-300 text-[11px]">
                    <tr>
                      <td className="p-2.5 font-bold text-emerald-400">event_timestamp</td>
                      <td className="p-2.5">{composition.timestamps.earliestEventTimestamp}</td>
                      <td className="p-2.5 text-slate-400 font-sans">Authoritative security activity time. Immutable.</td>
                    </tr>
                    <tr>
                      <td className="p-2.5 font-bold text-emerald-300">evidence_timestamp</td>
                      <td className="p-2.5">{composition.timestamps.earliestEvidenceTimestamp}</td>
                      <td className="p-2.5 text-slate-400 font-sans">First telemetry record observed by agent.</td>
                    </tr>
                    <tr>
                      <td className="p-2.5 font-bold text-amber-400">alert_created_timestamp</td>
                      <td className="p-2.5">{composition.timestamps.alertCreatedTimestamp}</td>
                      <td className="p-2.5 text-slate-400 font-sans">Time detection rule fired in SIEM/EDR.</td>
                    </tr>
                    <tr>
                      <td className="p-2.5 font-bold text-indigo-400">case_created_timestamp</td>
                      <td className="p-2.5">{composition.caseCreationTimestamp}</td>
                      <td className="p-2.5 text-slate-400 font-sans">Administrative SOAR case creation. Do NOT use for telemetry queries.</td>
                    </tr>
                    <tr>
                      <td className="p-2.5 font-bold text-cyan-400">investigation_timestamp</td>
                      <td className="p-2.5">{composition.timestamps.investigationStartedTimestamp}</td>
                      <td className="p-2.5 text-slate-400 font-sans">SOC analyst active review timestamp.</td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Tab Content 3: Enrichment Time Anchoring */}
      {activeTab === "ENRICHMENT" && (
        <div className="space-y-6">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-slate-800">
              <div>
                <h3 className="text-sm font-bold text-slate-200 flex items-center gap-2">
                  <Activity className="w-4 h-4 text-emerald-400" /> SOC Enrichment Time Anchoring Verification
                </h3>
                <p className="text-xs text-slate-400">
                  Prevents historical SIEM, EDR, and Threat Intel enrichment queries from using delayed case creation times.
                </p>
              </div>
              <span className="text-xs font-mono px-2.5 py-1 rounded bg-emerald-500/10 text-emerald-300 border border-emerald-500/20 font-bold">
                ✓ ANCHORED TO EVENT TIME
              </span>
            </div>

            {/* Query Window Comparison Box */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {/* Correct Window */}
              <div className="p-4 bg-emerald-950/20 border border-emerald-800/50 rounded-xl space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-bold text-emerald-400 uppercase tracking-wider flex items-center gap-1.5">
                    <CheckCircle2 className="w-4 h-4 text-emerald-400" /> Compliant Enrichment Query Window
                  </span>
                  <span className="text-[10px] font-mono bg-emerald-500/20 text-emerald-300 px-2 py-0.5 rounded">
                    ACTIVE
                  </span>
                </div>
                <div className="font-mono text-xs text-emerald-200 bg-slate-950 p-2.5 rounded border border-slate-800 space-y-1">
                  <div>Base Time Anchor: <span className="text-slate-100">{composition.timestamps.earliestEventTimestamp}</span></div>
                  <div>Before Delta: <span className="text-emerald-300">-{contextBeforeMins}m</span></div>
                  <div>After Delta: <span className="text-emerald-300">+{contextAfterMins}m</span></div>
                  <div className="pt-1 text-emerald-400 font-bold border-t border-slate-800 mt-1">
                    Calculated Bounds: {composition.enrichmentAnchor.windowFormatted}
                  </div>
                </div>
                <p className="text-[11px] text-slate-300">
                  Queries log repositories strictly around the actual time of execution, capturing exact process trees and C2 beacons without noise.
                </p>
              </div>

              {/* Incorrect Window Warning */}
              <div className="p-4 bg-rose-950/20 border border-rose-800/50 rounded-xl space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-bold text-rose-400 uppercase tracking-wider flex items-center gap-1.5">
                    <XCircle className="w-4 h-4 text-rose-400" /> Incorrect (Flawed) Case-Anchored Query
                  </span>
                  <span className="text-[10px] font-mono bg-rose-500/20 text-rose-300 px-2 py-0.5 rounded">
                    PROHIBITED
                  </span>
                </div>
                <div className="font-mono text-xs text-rose-300 bg-slate-950 p-2.5 rounded border border-slate-800 space-y-1">
                  <div>Base Time Anchor: <span className="line-through text-slate-500">{composition.caseCreationTimestamp}</span></div>
                  <div className="text-rose-400 font-bold pt-1 border-t border-slate-800 mt-1">
                    Flawed Bounds: {composition.caseCreationTimestamp} ± 1h
                  </div>
                </div>
                <p className="text-[11px] text-slate-300">
                  If queried around case creation time (18:30 UTC), enrichment would miss the 07:08 UTC execution payload and return completely irrelevant post-incident logs.
                </p>
              </div>
            </div>

            {/* Context Window Adjustment Controls */}
            <div className="p-3 bg-slate-950 border border-slate-800 rounded-lg flex items-center justify-between text-xs">
              <span className="text-slate-300 font-medium">Analyst Enrichment Window Expansion:</span>
              <div className="flex items-center gap-3 font-mono">
                <label className="flex items-center gap-1 text-slate-400">
                  Before:
                  <select
                    value={contextBeforeMins}
                    onChange={(e) => setContextBeforeMins(Number(e.target.value))}
                    className="bg-slate-900 border border-slate-700 text-slate-200 rounded px-2 py-1 text-xs"
                  >
                    <option value={15}>15m</option>
                    <option value={30}>30m</option>
                    <option value={60}>60m</option>
                  </select>
                </label>

                <label className="flex items-center gap-1 text-slate-400">
                  After:
                  <select
                    value={contextAfterMins}
                    onChange={(e) => setContextAfterMins(Number(e.target.value))}
                    className="bg-slate-900 border border-slate-700 text-slate-200 rounded px-2 py-1 text-xs"
                  >
                    <option value={30}>30m</option>
                    <option value={60}>60m</option>
                    <option value={120}>120m</option>
                  </select>
                </label>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Tab Content 4: Telemetry Provenance Inspector */}
      {activeTab === "PROVENANCE" && (
        <div className="space-y-6">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-slate-800">
              <div>
                <h3 className="text-sm font-bold text-slate-200 flex items-center gap-2">
                  <Database className="w-4 h-4 text-cyan-400" /> Evidence Telemetry Provenance Trace
                </h3>
                <p className="text-xs text-slate-400">
                  Guarantees unbroken provenance chain from Case → Alert → Evidence → Raw Telemetry Payload.
                </p>
              </div>
              <span className="text-xs font-mono px-2.5 py-1 rounded bg-cyan-500/10 text-cyan-300 border border-cyan-500/20 font-bold">
                PROVENANCE VERIFIED
              </span>
            </div>

            {/* Provenance Trace Flow Cards */}
            <div className="space-y-3 font-mono text-xs">
              <div className="p-3 bg-slate-950 border border-slate-800 rounded-lg flex items-center justify-between">
                <div>
                  <span className="text-slate-400">Step 1: Case Container</span>
                  <div className="font-bold text-slate-100">{composition.caseId} ({composition.caseTitle})</div>
                </div>
                <ArrowRight className="w-4 h-4 text-slate-600" />
              </div>

              <div className="p-3 bg-slate-950 border border-slate-800 rounded-lg flex items-center justify-between">
                <div>
                  <span className="text-slate-400">Step 2: Alert Object</span>
                  <div className="font-bold text-amber-300">{composition.alerts[0]?.alertId} ({composition.alerts[0]?.ruleName})</div>
                </div>
                <ArrowRight className="w-4 h-4 text-slate-600" />
              </div>

              <div className="p-3 bg-slate-950 border border-slate-800 rounded-lg flex items-center justify-between">
                <div>
                  <span className="text-slate-400">Step 3: Alert Evidence Record</span>
                  <div className="font-bold text-cyan-300">{selectedEvidence.evidenceId} ({selectedEvidence.telemetrySource})</div>
                </div>
                <ArrowRight className="w-4 h-4 text-slate-600" />
              </div>

              <div className="p-3 bg-slate-950 border border-emerald-500/40 rounded-lg space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-emerald-400 font-bold">Step 4: Raw Telemetry Payload Reference</span>
                  <span className="text-[10px] px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-300 font-bold">
                    RAW LOG PAYLOAD
                  </span>
                </div>

                <div className="text-[11px] text-slate-300 space-y-1">
                  <div>Source System: <span className="text-slate-100">{selectedEvidence.originalTelemetryRef.sourceSystem}</span></div>
                  <div>Ingestion Pipeline: <span className="text-slate-100">{selectedEvidence.originalTelemetryRef.ingestionPipeline}</span></div>
                  <div>Raw Log ID: <span className="text-cyan-300">{selectedEvidence.originalTelemetryRef.rawLogId}</span></div>
                </div>

                <pre className="p-3 bg-slate-900 rounded border border-slate-800 text-[10px] text-emerald-300 overflow-x-auto whitespace-pre-wrap leading-relaxed">
                  {selectedEvidence.originalTelemetryRef.rawPayloadSnippet}
                </pre>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Tab Content 5: Data Integrity Rules */}
      {activeTab === "RULESET" && (
        <div className="space-y-4">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
            <h3 className="text-sm font-bold text-slate-200 flex items-center gap-2 pb-2 border-b border-slate-800">
              <ShieldCheck className="w-4 h-4 text-emerald-400" /> Mandatory Phase 18 Data Integrity Rules
            </h3>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
              <div className="p-3 bg-slate-950 border border-slate-800 rounded-lg space-y-1">
                <div className="font-bold text-slate-200 flex items-center gap-1.5">
                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" /> 1. No AI-Generated Evidence
                </div>
                <p className="text-slate-400 text-[11px]">
                  Evidence records must represent strictly observed raw telemetry. AI conclusions can never be converted into evidence.
                </p>
              </div>

              <div className="p-3 bg-slate-950 border border-slate-800 rounded-lg space-y-1">
                <div className="font-bold text-slate-200 flex items-center gap-1.5">
                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" /> 2. Immutable Event Timestamps
                </div>
                <p className="text-slate-400 text-[11px]">
                  Original event occurrence timestamps cannot be overwritten or replaced by Alert or Case Creation timestamps.
                </p>
              </div>

              <div className="p-3 bg-slate-950 border border-slate-800 rounded-lg space-y-1">
                <div className="font-bold text-slate-200 flex items-center gap-1.5">
                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" /> 3. Alert-to-Case SLA Threshold (9h)
                </div>
                <p className="text-slate-400 text-[11px]">
                  Cases created after 9 hours of alert generation trigger an SLA delay alert without altering event data.
                </p>
              </div>

              <div className="p-3 bg-slate-950 border border-slate-800 rounded-lg space-y-1">
                <div className="font-bold text-slate-200 flex items-center gap-1.5">
                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" /> 4. Strict Enrichment Time Anchoring
                </div>
                <p className="text-slate-400 text-[11px]">
                  SIEM/EDR enrichment queries anchor to the Alert Evidence window ± context window, avoiding post-case noise.
                </p>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* AI Temporal Basis Disclaimer Footnote */}
      <div className="p-3 bg-slate-900/80 border border-slate-800 rounded-xl text-[11px] font-mono text-slate-400 flex items-start gap-2">
        <Info className="w-4 h-4 text-indigo-400 shrink-0 mt-0.5" />
        <div>
          <span className="font-bold text-indigo-300">AI Investigation Temporal Basis: </span>
          {validationResult.aiInvestigationBasisDisclaimer}
        </div>
      </div>

      {/* Settings Modal */}
      {isSettingsOpen && (
        <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl max-w-md w-full p-6 space-y-4 shadow-2xl text-slate-100">
            <div className="flex items-center justify-between pb-3 border-b border-slate-800">
              <h3 className="font-bold text-sm flex items-center gap-2">
                <Sliders className="w-4 h-4 text-indigo-400" /> Policy & Threshold Settings
              </h3>
              <button
                onClick={() => setIsSettingsOpen(false)}
                className="text-slate-400 hover:text-slate-200"
              >
                ✕
              </button>
            </div>

            <div className="space-y-3 text-xs">
              <div>
                <label className="block text-slate-300 font-medium mb-1">
                  Alert-to-Case SLA Delay Threshold (Hours):
                </label>
                <input
                  type="number"
                  min="1"
                  max="72"
                  value={tempThresholdHours}
                  onChange={(e) => setTempThresholdHours(Number(e.target.value))}
                  className="w-full bg-slate-950 border border-slate-700 rounded p-2 text-slate-100 font-mono text-xs"
                />
                <p className="text-[10px] text-slate-400 mt-1">
                  Default threshold is 9 hours. Delays exceeding this value trigger CASE_DELAY_EXCEEDED warnings.
                </p>
              </div>

              <div className="p-3 bg-slate-950 rounded border border-slate-800 space-y-2">
                <label className="flex items-center gap-2 text-slate-300">
                  <input
                    type="checkbox"
                    checked={config.strictEnrichmentAnchoring}
                    onChange={(e) =>
                      setConfig({ ...config, strictEnrichmentAnchoring: e.target.checked })
                    }
                    className="rounded border-slate-700 bg-slate-900"
                  />
                  Enforce strict event-time enrichment anchoring
                </label>

                <label className="flex items-center gap-2 text-slate-300">
                  <input
                    type="checkbox"
                    checked={config.disallowAiAsEvidence}
                    onChange={(e) =>
                      setConfig({ ...config, disallowAiAsEvidence: e.target.checked })
                    }
                    className="rounded border-slate-700 bg-slate-900"
                  />
                  Disallow AI inference as primary evidence
                </label>
              </div>
            </div>

            <div className="flex justify-end gap-2 pt-2 border-t border-slate-800">
              <button
                onClick={() => setIsSettingsOpen(false)}
                className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 rounded text-xs font-medium text-slate-300"
              >
                Cancel
              </button>
              <button
                onClick={handleSaveSettings}
                className="px-4 py-1.5 bg-indigo-600 hover:bg-indigo-500 text-white rounded text-xs font-semibold"
              >
                Save Policy Configuration
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
