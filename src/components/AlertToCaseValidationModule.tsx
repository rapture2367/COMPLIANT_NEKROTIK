import React, { useState, useEffect } from "react";
import {
  Clock,
  ShieldCheck,
  AlertTriangle,
  AlertOctagon,
  CheckCircle2,
  Sliders,
  Sparkles,
  UserCheck,
  FileText,
  Activity,
  Calendar,
  ChevronRight,
  Info,
  Download,
  RotateCcw,
  Check,
  Search,
  Zap,
  HelpCircle,
  X,
  History,
  Layers,
  ArrowRight,
  Database
} from "lucide-react";
import {
  AlertToCaseConfig,
  AlertToCaseValidationResult,
  AlertToCaseAuditRecord,
  IndividualAlertMetadata,
  loadAlertToCaseConfig,
  saveAlertToCaseConfig,
  loadAuditTrail,
  saveAuditRecord,
  saveAcknowledgement,
  validateAlertToCaseTransition,
  formatDuration,
  getPreloadedTelemetryForCase
} from "../utils/alertToCaseEngine";

interface AlertToCaseValidationModuleProps {
  caseId: string;
  caseTitle?: string;
  onAskCopilot?: (prompt: string) => void;
}

export const AlertToCaseValidationModule: React.FC<AlertToCaseValidationModuleProps> = ({
  caseId,
  caseTitle,
  onAskCopilot
}) => {
  // Config & Audit States
  const [config, setConfig] = useState<AlertToCaseConfig>(loadAlertToCaseConfig());
  const [showConfigModal, setShowConfigModal] = useState<boolean>(false);
  const [auditTrail, setAuditTrail] = useState<AlertToCaseAuditRecord[]>(loadAuditTrail());

  // Local Telemetry Overrides (allows testing custom timestamps)
  const [isCustomEditing, setIsCustomEditing] = useState<boolean>(false);
  const [customAlertTs, setCustomAlertTs] = useState<string>("");
  const [customCaseTs, setCustomCaseTs] = useState<string>("");

  // Validation Result State
  const [validationResult, setValidationResult] = useState<AlertToCaseValidationResult>(() =>
    validateAlertToCaseTransition(caseId, caseTitle, undefined, config)
  );

  // Acknowledgement form states
  const [analystName, setAnalystName] = useState<string>("SOC Lead Analyst");
  const [ackNotes, setAckNotes] = useState<string>("");
  const [ackSubmitted, setAckSubmitted] = useState<boolean>(false);

  // Time format toggle: UTC vs Local
  const [useLocalTime, setUseLocalTime] = useState<boolean>(false);

  // Re-run validation whenever caseId or config changes
  useEffect(() => {
    const defaults = getPreloadedTelemetryForCase(caseId);
    setCustomAlertTs(defaults.alerts[0]?.alertGenerationTime || "");
    setCustomCaseTs(defaults.caseCreationTime || "");
    setIsCustomEditing(false);

    const res = validateAlertToCaseTransition(caseId, caseTitle, undefined, config);
    setValidationResult(res);

    // Record initial audit record
    const record: AlertToCaseAuditRecord = {
      id: `audit_${Date.now()}`,
      executionTimestamp: new Date().toISOString(),
      caseId,
      alertIds: res.alerts.map(a => a.alertId),
      alertGenerationTimestamp: res.alertGenerationTime,
      caseCreationTimestamp: res.caseCreationTime,
      calculatedDelayFormatted: res.elapsedFormatted,
      configuredThresholdHours: res.configuredThresholdHours,
      validationStatus: res.status,
      enrichmentReferenceTimestamp: res.enrichmentReferenceTimestamp,
      investigationReferenceTimestamp: res.investigationReferenceTimestamp,
      userOrSystemResponsible: "Phase 17 Auto-Validation Pipeline"
    };
    const updatedTrail = saveAuditRecord(record);
    setAuditTrail(updatedTrail);
  }, [caseId, caseTitle]);

  const handleReevaluate = (overrideAlertTs?: string, overrideCaseTs?: string) => {
    let telemetryInput = undefined;

    if (isCustomEditing || overrideAlertTs || overrideCaseTs) {
      const aTs = overrideAlertTs || customAlertTs;
      const cTs = overrideCaseTs || customCaseTs;
      telemetryInput = {
        caseCreationTime: cTs,
        firstAnalystActivityTime: new Date(new Date(cTs).getTime() + 5 * 60000).toISOString(),
        enrichmentTime: new Date(new Date(cTs).getTime() + 2 * 60000).toISOString(),
        investigationStartTime: new Date(new Date(cTs).getTime() + 1 * 60000).toISOString(),
        alerts: [
          {
            alertId: `ALT-SIM-${caseId.toUpperCase()}`,
            alertName: "Simulated Alert Entry",
            sourceSystem: "SOC Custom Tester",
            alertGenerationTime: aTs
          }
        ]
      };
    }

    const res = validateAlertToCaseTransition(caseId, caseTitle, telemetryInput, config);
    setValidationResult(res);

    // Save audit record
    const record: AlertToCaseAuditRecord = {
      id: `audit_${Date.now()}`,
      executionTimestamp: new Date().toISOString(),
      caseId,
      alertIds: res.alerts.map(a => a.alertId),
      alertGenerationTimestamp: res.alertGenerationTime,
      caseCreationTimestamp: res.caseCreationTime,
      calculatedDelayFormatted: res.elapsedFormatted,
      configuredThresholdHours: res.configuredThresholdHours,
      validationStatus: res.status,
      enrichmentReferenceTimestamp: res.enrichmentReferenceTimestamp,
      investigationReferenceTimestamp: res.investigationReferenceTimestamp,
      userOrSystemResponsible: "SOC Analyst (Manual Re-evaluation)",
      notes: isCustomEditing ? "Custom timestamp override applied" : undefined
    };
    const updatedTrail = saveAuditRecord(record);
    setAuditTrail(updatedTrail);
  };

  const handleSaveConfig = (newConfig: AlertToCaseConfig) => {
    setConfig(newConfig);
    saveAlertToCaseConfig(newConfig);
    setShowConfigModal(false);

    // Re-run validation with new config
    const res = validateAlertToCaseTransition(caseId, caseTitle, undefined, newConfig);
    setValidationResult(res);
  };

  const handleAcknowledge = (e: React.FormEvent) => {
    e.preventDefault();
    if (!ackNotes.trim()) return;

    const ackData = {
      acknowledgedBy: analystName,
      acknowledgedAt: new Date().toISOString(),
      notes: ackNotes
    };
    saveAcknowledgement(caseId, ackData);

    setValidationResult(prev => ({
      ...prev,
      isAcknowledged: true,
      acknowledgedBy: analystName,
      acknowledgedAt: ackData.acknowledgedAt,
      acknowledgementNotes: ackNotes
    }));

    // Save audit log for acknowledgement
    const ackRecord: AlertToCaseAuditRecord = {
      id: `audit_ack_${Date.now()}`,
      executionTimestamp: new Date().toISOString(),
      caseId,
      alertIds: validationResult.alerts.map(a => a.alertId),
      alertGenerationTimestamp: validationResult.alertGenerationTime,
      caseCreationTimestamp: validationResult.caseCreationTime,
      calculatedDelayFormatted: validationResult.elapsedFormatted,
      configuredThresholdHours: config.thresholdHours,
      validationStatus: validationResult.status,
      enrichmentReferenceTimestamp: validationResult.enrichmentReferenceTimestamp,
      investigationReferenceTimestamp: validationResult.investigationReferenceTimestamp,
      userOrSystemResponsible: analystName,
      correctiveAction: "Analyst Acknowledgement & Risk Sign-Off",
      acknowledgementNotes: ackNotes
    };
    const updatedTrail = saveAuditRecord(ackRecord);
    setAuditTrail(updatedTrail);
    setAckSubmitted(true);
  };

  // Preset testing scenarios
  const applyPresetScenario = (type: "pass" | "warning" | "critical" | "inverted" | "missing") => {
    const now = new Date();
    setIsCustomEditing(true);

    if (type === "pass") {
      const cTs = now.toISOString();
      const aTs = new Date(now.getTime() - 4 * 3600 * 1000).toISOString(); // 4h delay
      setCustomCaseTs(cTs);
      setCustomAlertTs(aTs);
      handleReevaluate(aTs, cTs);
    } else if (type === "warning") {
      const cTs = now.toISOString();
      const aTs = new Date(now.getTime() - 11.5 * 3600 * 1000).toISOString(); // 11.5h delay
      setCustomCaseTs(cTs);
      setCustomAlertTs(aTs);
      handleReevaluate(aTs, cTs);
    } else if (type === "critical") {
      const cTs = now.toISOString();
      const aTs = new Date(now.getTime() - 26 * 3600 * 1000).toISOString(); // 26h delay
      setCustomCaseTs(cTs);
      setCustomAlertTs(aTs);
      handleReevaluate(aTs, cTs);
    } else if (type === "inverted") {
      const cTs = new Date(now.getTime() - 2 * 3600 * 1000).toISOString(); // Case earlier than alert
      const aTs = now.toISOString();
      setCustomCaseTs(cTs);
      setCustomAlertTs(aTs);
      handleReevaluate(aTs, cTs);
    } else if (type === "missing") {
      setCustomCaseTs(now.toISOString());
      setCustomAlertTs("");
      handleReevaluate("", now.toISOString());
    }
  };

  const formatTs = (isoStr: string) => {
    if (!isoStr || isoStr === "N/A" || isoStr === "MISSING") return isoStr;
    try {
      const d = new Date(isoStr);
      if (isNaN(d.getTime())) return isoStr;
      return useLocalTime ? d.toLocaleString() : d.toISOString().replace("T", " ").replace("Z", " UTC");
    } catch {
      return isoStr;
    }
  };

  const getStatusBadge = (status: AlertToCaseValidationResult["status"]) => {
    switch (status) {
      case "PASS":
        return (
          <span className="px-3 py-1 bg-emerald-500/15 border border-emerald-500/30 text-emerald-300 font-extrabold text-xs rounded-lg flex items-center gap-1.5 shadow-sm">
            <CheckCircle2 size={14} className="text-emerald-400" />
            PASS
          </span>
        );
      case "WARNING":
        return (
          <span className="px-3 py-1 bg-amber-500/20 border border-amber-500/40 text-amber-300 font-extrabold text-xs rounded-lg flex items-center gap-1.5 shadow-sm animate-pulse">
            <AlertTriangle size={14} className="text-amber-400" />
            WARNING (SLA Exceeded)
          </span>
        );
      case "HIGH_DELAY":
        return (
          <span className="px-3 py-1 bg-orange-500/20 border border-orange-500/40 text-orange-300 font-extrabold text-xs rounded-lg flex items-center gap-1.5 shadow-sm animate-pulse">
            <AlertOctagon size={14} className="text-orange-400" />
            HIGH DELAY (&gt;12h)
          </span>
        );
      case "CRITICAL_DELAY":
        return (
          <span className="px-3 py-1 bg-rose-500/25 border border-rose-500/50 text-rose-300 font-extrabold text-xs rounded-lg flex items-center gap-1.5 shadow-sm animate-pulse">
            <AlertOctagon size={14} className="text-rose-400" />
            CRITICAL DELAY (&gt;24h)
          </span>
        );
      case "ERROR_INTEGRITY":
        return (
          <span className="px-3 py-1 bg-rose-950/80 border border-rose-500 text-rose-300 font-extrabold text-xs rounded-lg flex items-center gap-1.5 shadow-sm">
            <X size={14} className="text-rose-400" />
            ERROR — TIMESTAMP INTEGRITY
          </span>
        );
      case "ERROR_MISSING":
        return (
          <span className="px-3 py-1 bg-slate-800 border border-slate-700 text-slate-300 font-extrabold text-xs rounded-lg flex items-center gap-1.5 shadow-sm">
            <HelpCircle size={14} className="text-amber-400" />
            ERROR — MISSING DATA
          </span>
        );
    }
  };

  const exportAuditTrailCsv = () => {
    if (auditTrail.length === 0) return;
    const headers = [
      "ID",
      "Execution Timestamp",
      "Case ID",
      "Alert IDs",
      "Alert Gen TS",
      "Case Creation TS",
      "Calculated Delay",
      "Config Threshold (h)",
      "Validation Status",
      "Enrichment Ref TS",
      "Responsible User",
      "Notes"
    ];
    const rows = auditTrail.map(r => [
      r.id,
      r.executionTimestamp,
      r.caseId,
      (r.alertIds || []).join(";"),
      r.alertGenerationTimestamp,
      r.caseCreationTimestamp,
      r.calculatedDelayFormatted,
      r.configuredThresholdHours,
      r.validationStatus,
      r.enrichmentReferenceTimestamp,
      r.userOrSystemResponsible,
      `"${(r.acknowledgementNotes || r.notes || "").replace(/"/g, '""')}"`
    ]);

    const csvContent = [headers.join(","), ...rows.map(row => row.join(","))].join("\n");
    const blob = new Blob([csvContent], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.setAttribute("download", `alert_to_case_audit_trail_${caseId}.csv`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  return (
    <div className="space-y-6 text-slate-100 font-sans">
      {/* Top Banner & Module Header */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-xl relative overflow-hidden">
        <div className="absolute -right-12 -bottom-12 w-48 h-48 bg-purple-500/5 rounded-full blur-3xl pointer-events-none" />

        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-4 border-b border-slate-800/80">
          <div className="flex items-start gap-3.5">
            <div className="p-3 bg-purple-500/10 border border-purple-500/20 rounded-xl text-purple-400 shrink-0 mt-0.5">
              <Clock size={24} />
            </div>
            <div>
              <div className="flex items-center gap-2 flex-wrap">
                <h2 className="text-base font-extrabold text-slate-100 tracking-tight">
                  Phase 17: Alert-to-Case Validation Engine
                </h2>
                <span className="px-2 py-0.5 bg-purple-500/15 border border-purple-500/30 text-purple-300 font-mono text-[10px] font-bold rounded">
                  SLA & Temporal Integrity
                </span>
              </div>
              <p className="text-xs text-slate-400 mt-1 leading-relaxed max-w-2xl">
                Validates the elapsed time between Alert Generation and Case Creation against the configured threshold.
                Ensures SOC enrichment &amp; historical telemetry queries anchor to the authoritative Alert Generation Timestamp rather than Case Creation Time.
              </p>
            </div>
          </div>

          {/* Action Bar */}
          <div className="flex items-center gap-2 flex-wrap shrink-0">
            <button
              onClick={() => setUseLocalTime(!useLocalTime)}
              className="px-2.5 py-1.5 bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-300 text-xs font-semibold rounded-lg transition-colors flex items-center gap-1.5 cursor-pointer"
              title="Toggle between UTC and Local Browser Timezone"
            >
              <Calendar size={13} className="text-sky-400" />
              <span>{useLocalTime ? "Format: Local Time" : "Format: UTC"}</span>
            </button>

            <button
              onClick={() => setShowConfigModal(true)}
              className="px-3 py-1.5 bg-purple-600/20 hover:bg-purple-600/30 border border-purple-500/40 text-purple-200 text-xs font-bold rounded-lg transition-colors flex items-center gap-1.5 cursor-pointer"
            >
              <Sliders size={13} className="text-purple-400" />
              <span>Configure Thresholds</span>
            </button>
          </div>
        </div>

        {/* Primary Validation Status Bar */}
        <div className="mt-4 pt-2 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3 flex-wrap">
            <span className="text-xs font-bold text-slate-400 uppercase tracking-wider">Validation Status:</span>
            {getStatusBadge(validationResult.status)}
          </div>

          <div className="flex items-center gap-4 text-xs font-mono flex-wrap bg-slate-950/60 px-4 py-2 rounded-lg border border-slate-800">
            <div>
              <span className="text-slate-500">Threshold:</span>{" "}
              <span className="font-bold text-purple-300">{validationResult.configuredThresholdHours}h</span>
            </div>
            <div className="text-slate-700">|</div>
            <div>
              <span className="text-slate-500">Actual Delay:</span>{" "}
              <span className={`font-bold ${
                validationResult.status === "PASS" ? "text-emerald-400" : "text-amber-400"
              }`}>
                {validationResult.elapsedFormatted}
              </span>
            </div>
            {validationResult.exceededByFormatted && (
              <>
                <div className="text-slate-700">|</div>
                <div>
                  <span className="text-slate-500">Exceeded By:</span>{" "}
                  <span className="font-bold text-rose-400 bg-rose-500/10 px-1.5 py-0.5 rounded border border-rose-500/20">
                    +{validationResult.exceededByFormatted}
                  </span>
                </div>
              </>
            )}
          </div>
        </div>
      </div>

      {/* Primary Finding Alert Box */}
      <div className={`p-4 rounded-xl border flex items-start gap-3.5 shadow-md ${
        validationResult.status === "PASS"
          ? "bg-emerald-950/20 border-emerald-500/30 text-emerald-200"
          : validationResult.status === "ERROR_INTEGRITY" || validationResult.status === "ERROR_MISSING"
          ? "bg-rose-950/30 border-rose-500/40 text-rose-200"
          : "bg-amber-950/25 border-amber-500/40 text-amber-200"
      }`}>
        <div className="mt-0.5 shrink-0">
          {validationResult.status === "PASS" ? (
            <CheckCircle2 size={20} className="text-emerald-400" />
          ) : validationResult.status === "ERROR_INTEGRITY" || validationResult.status === "ERROR_MISSING" ? (
            <AlertOctagon size={20} className="text-rose-400" />
          ) : (
            <AlertTriangle size={20} className="text-amber-400" />
          )}
        </div>
        <div className="space-y-1 text-xs">
          <div className="font-bold text-sm flex items-center gap-2">
            <span>{validationResult.finding}</span>
          </div>
          <p className="text-slate-300 font-medium leading-relaxed">
            <span className="font-bold text-slate-200">Recommended Action:</span> {validationResult.recommendedAction}
          </p>
        </div>
      </div>

      {/* Interactive Timeline Diagram */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4 shadow-lg">
        <div className="flex items-center justify-between border-b border-slate-800 pb-3">
          <h3 className="text-xs font-bold text-slate-200 uppercase tracking-wider flex items-center gap-2">
            <Activity size={14} className="text-sky-400" />
            <span>Alert-to-Case Temporal Progression Timeline</span>
          </h3>
          <span className="text-[11px] text-slate-400 font-mono">
            Case ID: <span className="text-slate-200 font-bold">{caseId}</span>
          </span>
        </div>

        {/* Timeline Visualization */}
        <div className="pt-2 pb-4 overflow-x-auto">
          <div className="min-w-[680px] flex items-center justify-between relative px-4">
            {/* Connecting Progress Bar Background */}
            <div className="absolute left-12 right-12 top-6 h-1 bg-slate-800 -z-0" />
            {/* Highlighted Delay Line */}
            <div className={`absolute left-12 top-6 h-1 -z-0 transition-all duration-500 ${
              validationResult.status === "PASS"
                ? "bg-emerald-500 w-[28%]"
                : validationResult.status === "ERROR_INTEGRITY"
                ? "bg-rose-500 w-[28%]"
                : "bg-amber-500 w-[28%]"
            }`} />

            {/* Stage 1: ALERT GENERATED */}
            <div className="relative z-10 flex flex-col items-center text-center group">
              <div className="w-12 h-12 rounded-xl bg-sky-500/10 border-2 border-sky-400 text-sky-400 flex items-center justify-center font-bold shadow-md group-hover:scale-105 transition-transform">
                <Clock size={20} />
              </div>
              <span className="text-xs font-extrabold text-sky-300 mt-2 block">ALERT GENERATED</span>
              <span className="text-[10px] text-slate-400 font-mono mt-0.5 max-w-[130px] truncate" title={validationResult.alertGenerationTime}>
                {formatTs(validationResult.alertGenerationTime)}
              </span>
              <span className="text-[9px] px-1.5 py-0.5 bg-sky-950/80 border border-sky-500/30 text-sky-300 rounded mt-1 font-bold">
                Authoritative Ref Point
              </span>
            </div>

            {/* Delay Indicator Overlay */}
            <div className="relative z-10 -mt-5 flex flex-col items-center">
              <span className={`text-[11px] font-extrabold font-mono px-2.5 py-1 rounded-md border shadow-md ${
                validationResult.status === "PASS"
                  ? "bg-emerald-950/90 border-emerald-500/40 text-emerald-300"
                  : validationResult.status === "ERROR_INTEGRITY"
                  ? "bg-rose-950/90 border-rose-500/40 text-rose-300"
                  : "bg-amber-950/90 border-amber-500/50 text-amber-300 animate-pulse"
              }`}>
                Elapsed: {validationResult.elapsedFormatted}
              </span>
              {validationResult.exceededByFormatted && (
                <span className="text-[9px] font-bold text-rose-300 bg-rose-950/80 px-1.5 py-0.5 rounded border border-rose-500/30 mt-1">
                  Exceeded by {validationResult.exceededByFormatted}
                </span>
              )}
            </div>

            {/* Stage 2: CASE CREATED */}
            <div className="relative z-10 flex flex-col items-center text-center group">
              <div className={`w-12 h-12 rounded-xl border-2 flex items-center justify-center font-bold shadow-md group-hover:scale-105 transition-transform ${
                validationResult.status === "PASS"
                  ? "bg-purple-500/10 border-purple-400 text-purple-300"
                  : "bg-amber-500/10 border-amber-400 text-amber-300"
              }`}>
                <FileText size={20} />
              </div>
              <span className="text-xs font-extrabold text-purple-300 mt-2 block">CASE CREATED</span>
              <span className="text-[10px] text-slate-400 font-mono mt-0.5 max-w-[130px] truncate" title={validationResult.caseCreationTime}>
                {formatTs(validationResult.caseCreationTime)}
              </span>
              <span className="text-[9px] px-1.5 py-0.5 bg-slate-800 border border-slate-700 text-slate-400 rounded mt-1 font-semibold">
                SOAR Ingestion
              </span>
            </div>

            {/* Arrow */}
            <div className="text-slate-600 font-bold">─►</div>

            {/* Stage 3: ENRICHMENT */}
            <div className="relative z-10 flex flex-col items-center text-center group">
              <div className="w-12 h-12 rounded-xl bg-teal-500/10 border-2 border-teal-400 text-teal-300 flex items-center justify-center font-bold shadow-md group-hover:scale-105 transition-transform">
                <Sparkles size={20} />
              </div>
              <span className="text-xs font-extrabold text-teal-300 mt-2 block">ENRICHMENT</span>
              <span className="text-[10px] text-slate-400 font-mono mt-0.5 max-w-[130px] truncate" title={validationResult.enrichmentTime}>
                {formatTs(validationResult.enrichmentTime)}
              </span>
              <span className="text-[9px] px-1.5 py-0.5 bg-teal-950/80 border border-teal-500/30 text-teal-300 rounded mt-1 font-bold">
                Anchored to Event Time
              </span>
            </div>

            {/* Arrow */}
            <div className="text-slate-600 font-bold">─►</div>

            {/* Stage 4: FIRST ANALYST ACTIVITY */}
            <div className="relative z-10 flex flex-col items-center text-center group">
              <div className="w-12 h-12 rounded-xl bg-indigo-500/10 border-2 border-indigo-400 text-indigo-300 flex items-center justify-center font-bold shadow-md group-hover:scale-105 transition-transform">
                <UserCheck size={20} />
              </div>
              <span className="text-xs font-extrabold text-indigo-300 mt-2 block">ANALYST ACTIVITY</span>
              <span className="text-[10px] text-slate-400 font-mono mt-0.5 max-w-[130px] truncate" title={validationResult.firstAnalystActivityTime}>
                {formatTs(validationResult.firstAnalystActivityTime)}
              </span>
              <span className="text-[9px] px-1.5 py-0.5 bg-slate-800 border border-slate-700 text-slate-400 rounded mt-1 font-semibold">
                Triage Initiated
              </span>
            </div>
          </div>
        </div>
      </div>

      {/* Explicit Timestamp Reference Cards Grid */}
      <div className="space-y-3">
        <h3 className="text-xs font-bold text-slate-300 uppercase tracking-wider flex items-center gap-2">
          <Calendar size={14} className="text-purple-400" />
          <span>Explicit Timestamp Reference Definitions</span>
        </h3>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-5 gap-3">
          {/* Card 1: Alert Generation Time */}
          <div className="bg-slate-900 border-2 border-sky-500/40 rounded-xl p-3.5 space-y-2 relative shadow-md">
            <div className="flex items-center justify-between text-xs">
              <span className="font-extrabold text-sky-300 flex items-center gap-1">
                <Clock size={13} /> Alert Generation Time
              </span>
              <span className="text-[9px] font-black uppercase px-1.5 py-0.5 bg-sky-500/20 text-sky-300 rounded border border-sky-500/30">
                Authoritative
              </span>
            </div>
            <div className="font-mono text-xs font-bold text-slate-100 bg-slate-950 p-2 rounded border border-slate-800 break-all">
              {formatTs(validationResult.alertGenerationTime)}
            </div>
            <p className="text-[10px] text-slate-400 leading-tight">
              Original detection/alert creation timestamp by security platform. Authoritative reference for age &amp; queries.
            </p>
          </div>

          {/* Card 2: Case Creation Time */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5 space-y-2 shadow-md">
            <div className="flex items-center justify-between text-xs">
              <span className="font-extrabold text-purple-300 flex items-center gap-1">
                <FileText size={13} /> Case Creation Time
              </span>
            </div>
            <div className="font-mono text-xs font-bold text-slate-100 bg-slate-950 p-2 rounded border border-slate-800 break-all">
              {formatTs(validationResult.caseCreationTime)}
            </div>
            <p className="text-[10px] text-slate-400 leading-tight">
              Timestamp when the alert was converted/grouped into a SOC case inside SOAR platform.
            </p>
          </div>

          {/* Card 3: First Analyst Activity */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5 space-y-2 shadow-md">
            <div className="flex items-center justify-between text-xs">
              <span className="font-extrabold text-indigo-300 flex items-center gap-1">
                <UserCheck size={13} /> First Analyst Activity
              </span>
            </div>
            <div className="font-mono text-xs font-bold text-slate-100 bg-slate-950 p-2 rounded border border-slate-800 break-all">
              {formatTs(validationResult.firstAnalystActivityTime)}
            </div>
            <p className="text-[10px] text-slate-400 leading-tight">
              Timestamp of first meaningful analyst action or note entry in case record.
            </p>
          </div>

          {/* Card 4: Enrichment Time */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5 space-y-2 shadow-md">
            <div className="flex items-center justify-between text-xs">
              <span className="font-extrabold text-teal-300 flex items-center gap-1">
                <Sparkles size={13} /> Enrichment Time
              </span>
            </div>
            <div className="font-mono text-xs font-bold text-slate-100 bg-slate-950 p-2 rounded border border-slate-800 break-all">
              {formatTs(validationResult.enrichmentTime)}
            </div>
            <p className="text-[10px] text-slate-400 leading-tight">
              Timestamp when automated threat intel &amp; asset context enrichment ran.
            </p>
          </div>

          {/* Card 5: Investigation Start Time */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5 space-y-2 shadow-md">
            <div className="flex items-center justify-between text-xs">
              <span className="font-extrabold text-amber-300 flex items-center gap-1">
                <Search size={13} /> Investigation Start
              </span>
            </div>
            <div className="font-mono text-xs font-bold text-slate-100 bg-slate-950 p-2 rounded border border-slate-800 break-all">
              {formatTs(validationResult.investigationStartTime)}
            </div>
            <p className="text-[10px] text-slate-400 leading-tight">
              Timestamp when formal investigation playbook workflow was initialized.
            </p>
          </div>
        </div>
      </div>

      {/* SOC Enrichment & Investigation Window Validation Block */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4 shadow-lg">
        <div className="flex items-center justify-between border-b border-slate-800 pb-3">
          <div className="flex items-center gap-2">
            <ShieldCheck size={16} className="text-teal-400" />
            <h3 className="text-xs font-bold text-slate-200 uppercase tracking-wider">
              SOC Enrichment &amp; Telemetry Window Verification
            </h3>
          </div>

          <span className={`text-xs px-2.5 py-1 rounded font-extrabold border ${
            validationResult.enrichmentValidationStatus === "PASSED"
              ? "bg-teal-500/15 border-teal-500/30 text-teal-300"
              : "bg-amber-500/20 border-amber-500/40 text-amber-300 animate-pulse"
          }`}>
            {validationResult.enrichmentValidationStatus}
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
          <div className="p-3.5 bg-slate-950/80 border border-slate-800 rounded-lg space-y-2">
            <span className="text-[11px] font-bold text-slate-400 block uppercase tracking-wider">
              Enrichment Reference Timestamp
            </span>
            <div className="font-mono text-xs font-extrabold text-teal-300 bg-teal-950/30 p-2 rounded border border-teal-500/20">
              {formatTs(validationResult.enrichmentReferenceTimestamp)}
            </div>
            <p className="text-[11px] text-slate-400 leading-relaxed">
              Enrichment queries MUST use this original alert event time as the center anchor rather than the delayed Case Creation Time.
            </p>
          </div>

          <div className="p-3.5 bg-slate-950/80 border border-slate-800 rounded-lg space-y-2">
            <span className="text-[11px] font-bold text-slate-400 block uppercase tracking-wider">
              Investigation Window Anchor
            </span>
            <div className="font-mono text-xs font-extrabold text-sky-300 bg-sky-950/30 p-2 rounded border border-sky-500/20">
              {formatTs(validationResult.investigationReferenceTimestamp)}
            </div>
            <p className="text-[11px] text-slate-400 leading-relaxed">
              Historical SIEM, endpoint logs, and network netflow queries are anchored strictly to Event Time = {formatTs(validationResult.investigationReferenceTimestamp)}.
            </p>
          </div>
        </div>

        <div className="p-3 bg-slate-950/50 border border-slate-800 rounded-lg text-xs leading-relaxed">
          <span className="font-bold text-slate-300">Enrichment Audit Reason: </span>
          <span className="text-slate-400 font-medium">{validationResult.enrichmentReason}</span>
        </div>
      </div>

      {/* Multi-Alert Breakdown Table (If multiple alerts associated with case) */}
      {validationResult.alerts && validationResult.alerts.length > 0 && (
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3 shadow-lg">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <div className="flex items-center gap-2">
              <Layers size={16} className="text-purple-400" />
              <h3 className="text-xs font-bold text-slate-200 uppercase tracking-wider">
                Associated Alerts Breakdown ({validationResult.alerts.length} Alert{validationResult.alerts.length > 1 ? "s" : ""})
              </h3>
            </div>
            <span className="text-[11px] text-slate-400 font-mono">
              Earliest: <span className="text-sky-300 font-bold">{formatTs(validationResult.alertGenerationTime)}</span>
            </span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs border-collapse">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400 font-mono text-[11px] bg-slate-950/60">
                  <th className="py-2.5 px-3 font-bold">Alert ID &amp; Title</th>
                  <th className="py-2.5 px-3 font-bold">Source System</th>
                  <th className="py-2.5 px-3 font-bold">Alert Generation Time</th>
                  <th className="py-2.5 px-3 font-bold">Delay to Case</th>
                  <th className="py-2.5 px-3 font-bold">Status</th>
                  <th className="py-2.5 px-3 font-bold">Audit Reason</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 bg-slate-950/20">
                {validationResult.alerts.map((alt, idx) => (
                  <tr key={idx} className="hover:bg-slate-800/30 transition-colors">
                    <td className="py-2.5 px-3 font-mono font-bold text-slate-200">
                      <div>{alt.alertName}</div>
                      <span className="text-[10px] text-slate-500">{alt.alertId}</span>
                    </td>
                    <td className="py-2.5 px-3 text-slate-300 font-medium">
                      {alt.sourceSystem}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-slate-300">
                      {formatTs(alt.alertGenerationTime)}
                    </td>
                    <td className="py-2.5 px-3 font-mono font-bold text-purple-300">
                      {alt.delayFormatted}
                      {alt.exceededByFormatted && (
                        <span className="block text-[10px] text-rose-400 font-medium">
                          (+{alt.exceededByFormatted} over threshold)
                        </span>
                      )}
                    </td>
                    <td className="py-2.5 px-3">
                      {getStatusBadge(alt.status)}
                    </td>
                    <td className="py-2.5 px-3 text-slate-400 text-[11px] max-w-xs truncate" title={alt.findingReason}>
                      {alt.findingReason}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Analyst Acknowledgement Section */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4 shadow-lg">
        <div className="flex items-center justify-between border-b border-slate-800 pb-3">
          <div className="flex items-center gap-2">
            <UserCheck size={16} className="text-indigo-400" />
            <h3 className="text-xs font-bold text-slate-200 uppercase tracking-wider">
              Analyst Risk Acknowledgement &amp; Sign-Off
            </h3>
          </div>
          {validationResult.isAcknowledged && (
            <span className="px-2.5 py-1 bg-emerald-500/20 border border-emerald-500/40 text-emerald-300 font-extrabold text-xs rounded flex items-center gap-1">
              <CheckCircle2 size={12} /> Acknowledged by {validationResult.acknowledgedBy}
            </span>
          )}
        </div>

        {validationResult.isAcknowledged ? (
          <div className="p-4 bg-slate-950/80 border border-emerald-500/30 rounded-xl space-y-2 text-xs">
            <div className="flex items-center justify-between text-slate-400 font-mono text-[11px]">
              <span>Signed off by: <strong className="text-slate-200">{validationResult.acknowledgedBy}</strong></span>
              <span>Timestamp: <strong className="text-emerald-400">{formatTs(validationResult.acknowledgedAt || "")}</strong></span>
            </div>
            <div className="p-2.5 bg-slate-900 rounded border border-slate-800 text-slate-300 font-medium italic">
              "{validationResult.acknowledgementNotes}"
            </div>
          </div>
        ) : (
          <form onSubmit={handleAcknowledge} className="space-y-3">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <div>
                <label className="text-[11px] font-bold text-slate-400 block mb-1">Responsible Analyst Name / Title</label>
                <input
                  type="text"
                  value={analystName}
                  onChange={(e) => setAnalystName(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-200 focus:outline-none focus:border-purple-500"
                  placeholder="e.g. Lead SOC Analyst"
                  required
                />
              </div>
              <div>
                <label className="text-[11px] font-bold text-slate-400 block mb-1">SLA Delay Justification / Corrective Action</label>
                <input
                  type="text"
                  value={ackNotes}
                  onChange={(e) => setAckNotes(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-200 focus:outline-none focus:border-purple-500"
                  placeholder="e.g., Reviewed raw event logs; verified enrichment window covers original 01:15 alert time."
                  required
                />
              </div>
            </div>

            <div className="flex justify-end">
              <button
                type="submit"
                className="px-4 py-2 bg-indigo-600 hover:bg-indigo-500 text-white font-bold text-xs rounded-lg transition-colors flex items-center gap-1.5 shadow-md cursor-pointer"
              >
                <UserCheck size={14} />
                <span>Acknowledge Delay &amp; Record Audit Sign-Off</span>
              </button>
            </div>
          </form>
        )}
      </div>

      {/* Interactive Telemetry Testing & Preset Scenarios Box */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4 shadow-lg">
        <div className="flex items-center justify-between border-b border-slate-800 pb-3">
          <div className="flex items-center gap-2">
            <Zap size={16} className="text-amber-400" />
            <h3 className="text-xs font-bold text-slate-200 uppercase tracking-wider">
              Interactive Timestamp Testing &amp; Preset Scenarios
            </h3>
          </div>
          <button
            onClick={() => setIsCustomEditing(!isCustomEditing)}
            className="text-xs text-purple-400 hover:text-purple-300 font-bold underline cursor-pointer"
          >
            {isCustomEditing ? "Hide Manual Inputs" : "Show Manual Inputs"}
          </button>
        </div>

        <p className="text-xs text-slate-400 leading-relaxed">
          Test Phase 17 validation logic against edge cases including inverted timestamps, 26-hour delays, missing alert timestamps, or custom SLA parameters.
        </p>

        {/* Preset Quick Buttons */}
        <div className="flex items-center gap-2 flex-wrap">
          <button
            onClick={() => applyPresetScenario("pass")}
            className="px-3 py-1.5 bg-emerald-500/10 hover:bg-emerald-500/20 border border-emerald-500/30 text-emerald-300 text-xs font-bold rounded-lg transition-colors cursor-pointer"
          >
            Preset: 4h Delay (PASS)
          </button>
          <button
            onClick={() => applyPresetScenario("warning")}
            className="px-3 py-1.5 bg-amber-500/10 hover:bg-amber-500/20 border border-amber-500/30 text-amber-300 text-xs font-bold rounded-lg transition-colors cursor-pointer"
          >
            Preset: 11.5h Delay (WARNING)
          </button>
          <button
            onClick={() => applyPresetScenario("critical")}
            className="px-3 py-1.5 bg-rose-500/10 hover:bg-rose-500/20 border border-rose-500/30 text-rose-300 text-xs font-bold rounded-lg transition-colors cursor-pointer"
          >
            Preset: 26h Delay (CRITICAL)
          </button>
          <button
            onClick={() => applyPresetScenario("inverted")}
            className="px-3 py-1.5 bg-purple-500/10 hover:bg-purple-500/20 border border-purple-500/30 text-purple-300 text-xs font-bold rounded-lg transition-colors cursor-pointer"
          >
            Preset: Inverted Timestamps (ERROR)
          </button>
          <button
            onClick={() => applyPresetScenario("missing")}
            className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-300 text-xs font-bold rounded-lg transition-colors cursor-pointer"
          >
            Preset: Missing Timestamp (ERROR)
          </button>
        </div>

        {/* Manual Override Inputs */}
        {isCustomEditing && (
          <div className="p-4 bg-slate-950/80 border border-slate-800 rounded-xl space-y-3 pt-3">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <div>
                <label className="text-[11px] font-bold text-sky-400 block mb-1">
                  Alert Generation Timestamp (ISO)
                </label>
                <input
                  type="text"
                  value={customAlertTs}
                  onChange={(e) => setCustomAlertTs(e.target.value)}
                  className="w-full bg-slate-900 border border-slate-800 rounded-lg px-3 py-1.5 font-mono text-xs text-slate-200 focus:outline-none focus:border-purple-500"
                  placeholder="2026-08-13T01:15:00.000Z"
                />
              </div>
              <div>
                <label className="text-[11px] font-bold text-purple-400 block mb-1">
                  Case Creation Timestamp (ISO)
                </label>
                <input
                  type="text"
                  value={customCaseTs}
                  onChange={(e) => setCustomCaseTs(e.target.value)}
                  className="w-full bg-slate-900 border border-slate-800 rounded-lg px-3 py-1.5 font-mono text-xs text-slate-200 focus:outline-none focus:border-purple-500"
                  placeholder="2026-08-13T11:00:00.000Z"
                />
              </div>
            </div>

            <div className="flex justify-end gap-2 pt-1">
              <button
                onClick={() => {
                  const defaults = getPreloadedTelemetryForCase(caseId);
                  setCustomAlertTs(defaults.alerts[0]?.alertGenerationTime || "");
                  setCustomCaseTs(defaults.caseCreationTime || "");
                  handleReevaluate();
                }}
                className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-semibold rounded-lg transition-colors cursor-pointer"
              >
                Reset to Case Defaults
              </button>
              <button
                onClick={() => handleReevaluate()}
                className="px-4 py-1.5 bg-purple-600 hover:bg-purple-500 text-white text-xs font-bold rounded-lg transition-colors flex items-center gap-1 shadow-md cursor-pointer"
              >
                <RotateCcw size={13} />
                <span>Re-Evaluate Logic</span>
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Immutable Audit Trail Section */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3 shadow-lg">
        <div className="flex items-center justify-between border-b border-slate-800 pb-3">
          <div className="flex items-center gap-2">
            <History size={16} className="text-purple-400" />
            <h3 className="text-xs font-bold text-slate-200 uppercase tracking-wider">
              Immutable Validation Audit Trail ({auditTrail.length} Record{auditTrail.length > 1 ? "s" : ""})
            </h3>
          </div>

          <button
            onClick={exportAuditTrailCsv}
            className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 rounded-lg text-xs font-bold transition-colors flex items-center gap-1.5 cursor-pointer"
          >
            <Download size={13} />
            <span>Export CSV</span>
          </button>
        </div>

        <div className="overflow-x-auto max-h-64 scrollbar-thin scrollbar-thumb-slate-800">
          <table className="w-full text-left text-xs border-collapse">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400 font-mono text-[11px] bg-slate-950/60 sticky top-0 z-10">
                <th className="py-2.5 px-3 font-bold">Execution Time</th>
                <th className="py-2.5 px-3 font-bold">Case ID</th>
                <th className="py-2.5 px-3 font-bold">Calculated Delay</th>
                <th className="py-2.5 px-3 font-bold">Threshold</th>
                <th className="py-2.5 px-3 font-bold">Result</th>
                <th className="py-2.5 px-3 font-bold">Enrichment Ref TS</th>
                <th className="py-2.5 px-3 font-bold">Responsible Party</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 bg-slate-950/20">
              {auditTrail.map((rec) => (
                <tr key={rec.id} className="hover:bg-slate-800/20 transition-colors">
                  <td className="py-2 px-3 font-mono text-slate-400 whitespace-nowrap">
                    {formatTs(rec.executionTimestamp)}
                  </td>
                  <td className="py-2 px-3 font-mono font-bold text-slate-300">
                    {rec.caseId}
                  </td>
                  <td className="py-2 px-3 font-mono font-bold text-purple-300 whitespace-nowrap">
                    {rec.calculatedDelayFormatted}
                  </td>
                  <td className="py-2 px-3 font-mono text-slate-400 whitespace-nowrap">
                    {rec.configuredThresholdHours}h
                  </td>
                  <td className="py-2 px-3">
                    <span className={`px-2 py-0.5 rounded text-[10px] font-extrabold border ${
                      rec.validationStatus === "PASS"
                        ? "bg-emerald-500/15 border-emerald-500/30 text-emerald-300"
                        : "bg-amber-500/20 border-amber-500/40 text-amber-300"
                    }`}>
                      {rec.validationStatus}
                    </span>
                  </td>
                  <td className="py-2 px-3 font-mono text-teal-300 text-[11px] whitespace-nowrap truncate max-w-[140px]" title={rec.enrichmentReferenceTimestamp}>
                    {formatTs(rec.enrichmentReferenceTimestamp)}
                  </td>
                  <td className="py-2 px-3 text-slate-300 text-[11px]">
                    {rec.userOrSystemResponsible}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Threshold & Policy Configuration Modal */}
      {showConfigModal && (
        <AlertToCaseConfigModal
          config={config}
          onSave={handleSaveConfig}
          onClose={() => setShowConfigModal(false)}
        />
      )}
    </div>
  );
};

interface AlertToCaseConfigModalProps {
  config: AlertToCaseConfig;
  onSave: (newConfig: AlertToCaseConfig) => void;
  onClose: () => void;
}

const AlertToCaseConfigModal: React.FC<AlertToCaseConfigModalProps> = ({ config, onSave, onClose }) => {
  const [thresholdHours, setThresholdHours] = useState<number>(config.thresholdHours);
  const [customInput, setCustomInput] = useState<string>(config.thresholdHours.toString());
  const [enableAlertToCase, setEnableAlertToCase] = useState<boolean>(config.enableAlertToCaseValidation);
  const [enableEnrichment, setEnableEnrichment] = useState<boolean>(config.enableEnrichmentValidation);
  const [warnWhenExceeded, setWarnWhenExceeded] = useState<boolean>(config.warnWhenExceeded);
  const [requireAck, setRequireAck] = useState<boolean>(config.requireAnalystAcknowledgement);

  const [passMax, setPassMax] = useState<number>(config.passMaxHours);
  const [warningMax, setWarningMax] = useState<number>(config.warningMaxHours);
  const [highMax, setHighMax] = useState<number>(config.highDelayMaxHours);

  const handleSelectPreset = (hrs: number) => {
    setThresholdHours(hrs);
    setCustomInput(hrs.toString());
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const finalHours = parseFloat(customInput) || thresholdHours || 9;
    onSave({
      thresholdHours: finalHours,
      enableAlertToCaseValidation: enableAlertToCase,
      enableEnrichmentValidation: enableEnrichment,
      warnWhenExceeded,
      requireAnalystAcknowledgement: requireAck,
      passMaxHours: passMax,
      warningMaxHours: warningMax,
      highDelayMaxHours: highMax
    });
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-sm animate-fadeIn">
      <div className="bg-slate-900 border border-purple-500/30 rounded-xl max-w-lg w-full shadow-2xl overflow-hidden flex flex-col">
        {/* Modal Header */}
        <div className="px-5 py-4 bg-slate-950/80 border-b border-slate-800 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="p-2 bg-purple-500/10 border border-purple-500/20 rounded-lg text-purple-400">
              <Sliders size={18} />
            </div>
            <div>
              <h3 className="text-sm font-bold text-slate-100">
                Alert-to-Case Policy &amp; Threshold Configuration
              </h3>
              <p className="text-[11px] text-slate-400 mt-0.5">
                Set threshold SLA limits and validation policy rules for SOC workflow
              </p>
            </div>
          </div>

          <button
            onClick={onClose}
            className="p-1.5 text-slate-400 hover:text-slate-200 hover:bg-slate-800 rounded-lg transition-colors cursor-pointer"
          >
            <X size={16} />
          </button>
        </div>

        {/* Form Body */}
        <form onSubmit={handleSubmit} className="p-5 space-y-5 text-xs">
          {/* Threshold Preset Selector */}
          <div className="space-y-2">
            <label className="font-bold text-slate-200 block">
              Alert-to-Case Threshold SLA (Hours)
            </label>
            <div className="grid grid-cols-5 gap-1.5">
              {[1, 4, 9, 12, 24].map((hrs) => (
                <button
                  key={hrs}
                  type="button"
                  onClick={() => handleSelectPreset(hrs)}
                  className={`py-2 text-xs font-bold rounded-lg border transition-all cursor-pointer ${
                    parseFloat(customInput) === hrs
                      ? "bg-purple-600 border-purple-400 text-white shadow-md"
                      : "bg-slate-950 border-slate-800 text-slate-300 hover:bg-slate-800"
                  }`}
                >
                  {hrs}h {hrs === 9 ? "(Default)" : ""}
                </button>
              ))}
            </div>

            <div className="pt-1 flex items-center gap-2">
              <span className="text-slate-400">Custom Threshold (Hours):</span>
              <input
                type="number"
                step="0.5"
                min="0.1"
                max="168"
                value={customInput}
                onChange={(e) => {
                  setCustomInput(e.target.value);
                  setThresholdHours(parseFloat(e.target.value) || 9);
                }}
                className="w-24 bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1 text-xs text-purple-300 font-bold focus:outline-none focus:border-purple-500 font-mono"
              />
            </div>
          </div>

          {/* Policy Toggles */}
          <div className="space-y-2.5 pt-2 border-t border-slate-800">
            <span className="font-bold text-slate-200 block">Validation Policy Controls</span>

            <label className="flex items-center justify-between p-2.5 bg-slate-950/80 rounded-lg border border-slate-850 cursor-pointer hover:bg-slate-950 transition-colors">
              <div>
                <span className="font-bold text-slate-200 block">Enable Alert-to-Case Validation</span>
                <span className="text-[10px] text-slate-400">Validate temporal SLA difference between Alert time and Case creation time</span>
              </div>
              <input
                type="checkbox"
                checked={enableAlertToCase}
                onChange={(e) => setEnableAlertToCase(e.target.checked)}
                className="w-4 h-4 rounded text-purple-600 bg-slate-900 border-slate-700 focus:ring-purple-500"
              />
            </label>

            <label className="flex items-center justify-between p-2.5 bg-slate-950/80 rounded-lg border border-slate-850 cursor-pointer hover:bg-slate-950 transition-colors">
              <div>
                <span className="font-bold text-slate-200 block">Enable Enrichment Timestamp Validation</span>
                <span className="text-[10px] text-slate-400">Enforce original Alert Generation Timestamp as reference anchor for IOC queries</span>
              </div>
              <input
                type="checkbox"
                checked={enableEnrichment}
                onChange={(e) => setEnableEnrichment(e.target.checked)}
                className="w-4 h-4 rounded text-purple-600 bg-slate-900 border-slate-700 focus:ring-purple-500"
              />
            </label>

            <label className="flex items-center justify-between p-2.5 bg-slate-950/80 rounded-lg border border-slate-850 cursor-pointer hover:bg-slate-950 transition-colors">
              <div>
                <span className="font-bold text-slate-200 block">Warn When Threshold Exceeded</span>
                <span className="text-[10px] text-slate-400">Display prominent warning indicators on cases exceeding SLA threshold</span>
              </div>
              <input
                type="checkbox"
                checked={warnWhenExceeded}
                onChange={(e) => setWarnWhenExceeded(e.target.checked)}
                className="w-4 h-4 rounded text-purple-600 bg-slate-900 border-slate-700 focus:ring-purple-500"
              />
            </label>

            <label className="flex items-center justify-between p-2.5 bg-slate-950/80 rounded-lg border border-slate-850 cursor-pointer hover:bg-slate-950 transition-colors">
              <div>
                <span className="font-bold text-slate-200 block">Require Analyst Acknowledgement</span>
                <span className="text-[10px] text-slate-400">Require analyst notes &amp; sign-off when closing or reviewing delayed cases</span>
              </div>
              <input
                type="checkbox"
                checked={requireAck}
                onChange={(e) => setRequireAck(e.target.checked)}
                className="w-4 h-4 rounded text-purple-600 bg-slate-900 border-slate-700 focus:ring-purple-500"
              />
            </label>
          </div>

          {/* Severity Classification Ranges */}
          <div className="space-y-2 pt-2 border-t border-slate-800">
            <span className="font-bold text-slate-200 block">Severity Delay Ranges</span>
            <div className="grid grid-cols-3 gap-2 text-[11px]">
              <div className="bg-slate-950 p-2 rounded border border-slate-800">
                <span className="font-bold text-emerald-400 block">PASS</span>
                <span className="text-[10px] text-slate-400">&le; {customInput}h</span>
              </div>
              <div className="bg-slate-950 p-2 rounded border border-slate-800">
                <span className="font-bold text-amber-400 block">WARNING</span>
                <span className="text-[10px] text-slate-400">&gt; {customInput}h to 12h</span>
              </div>
              <div className="bg-slate-950 p-2 rounded border border-slate-800">
                <span className="font-bold text-rose-400 block">CRITICAL</span>
                <span className="text-[10px] text-slate-400">&gt; 24h</span>
              </div>
            </div>
          </div>

          {/* Modal Footer */}
          <div className="pt-3 border-t border-slate-800 flex justify-end gap-2">
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-300 font-semibold rounded-lg transition-colors cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="px-5 py-2 bg-purple-600 hover:bg-purple-500 text-white font-bold rounded-lg transition-colors shadow-md cursor-pointer"
            >
              Save Configuration
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};

export default AlertToCaseValidationModule;
