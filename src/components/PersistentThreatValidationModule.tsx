import React, { useState } from "react";
import {
  ShieldAlert,
  ShieldCheck,
  RotateCcw,
  Clock,
  Activity,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  HelpCircle,
  Terminal,
  Cpu,
  Layers,
  FileCode,
  Copy,
  Check,
  Download,
  Printer,
  Sparkles,
  ChevronRight,
  Filter,
  RefreshCw,
  Search,
  Database,
  Sliders,
  AlertOctagon,
  ArrowRight,
  Tag,
  Eye,
  GitCompare,
  Server,
  Lock
} from "lucide-react";
import {
  PersistentThreatAssessment,
  RecurrenceClassification,
  PersistenceConfidenceLevel,
  RemediationEffectiveness,
  ObservationWindow,
  PersistenceMechanismItem,
  CorrelationFactor,
  RecurrenceEvent,
  AlertDeduplicationAnalysis,
  DetectionRuleValidationResult,
  AnalystDecisionChecklist
} from "../types";

interface PersistentThreatValidationModuleProps {
  assessment?: PersistentThreatAssessment;
  caseId?: string;
  onAskCopilot?: (query: string) => void;
}

export const PersistentThreatValidationModule: React.FC<PersistentThreatValidationModuleProps> = ({
  assessment,
  caseId = "CAS-992112",
  onAskCopilot
}) => {
  const [activeTab, setActiveTab] = useState<
    "timeline" | "mechanisms" | "deduplication" | "rule" | "decisions" | "json"
  >("timeline");

  const [selectedObservationWindow, setSelectedObservationWindow] = useState<ObservationWindow>(
    assessment?.observation_window || "7 days"
  );

  const [mechanismFilter, setMechanismFilter] = useState<"ALL" | "IDENTIFIED" | "SUSPECTED" | "CLEARED">(
    "ALL"
  );

  const [isCopiedJson, setIsCopiedJson] = useState<boolean>(false);

  // Fallback / default data if assessment not provided
  const data: PersistentThreatAssessment = assessment || {
    device: "GB-L-2R1X9T3.INT.VERTIVCO.COM",
    user: "ridgewc091211",
    persistence_status: "PERSISTENT_THREAT",
    confidence: "HIGH",
    confidence_score: 84,
    first_detected: "2026-07-30T07:10:15Z",
    last_detected: "2026-08-02T14:22:05Z",
    occurrence_count: 8,
    remediation_attempts: 3,
    reappearances_after_remediation: 3,
    persistence_mechanism_identified: true,
    persistence_mechanisms: [
      "Scheduled Task: DefenderUpdate_Task_v2",
      "Registry Run Key: HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\WinSysHelper",
      "WMI Event Subscription: //./root/subscription:CommandLineEventConsumer"
    ],
    detailed_mechanisms: [
      {
        id: "pm-1",
        name: "Scheduled Task (Cron / Windows Task)",
        mitreTechnique: "T1053.005",
        status: "IDENTIFIED",
        artifactPath: "C:\\Windows\\System32\\Tasks\\Microsoft\\Windows\\DefenderUpdate_Task_v2",
        details: "Triggers powershell.exe script downloading C2 payload every reboot and logon."
      },
      {
        id: "pm-2",
        name: "Registry Run / RunOnce Keys",
        mitreTechnique: "T1547.001",
        status: "IDENTIFIED",
        artifactPath: "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\WinSysHelper",
        details: "Points to hidden staging folder C:\\Users\\ridgewc091211\\AppData\\Local\\Temp\\update_service.exe."
      },
      {
        id: "pm-3",
        name: "WMI Event Subscriptions",
        mitreTechnique: "T1546.003",
        status: "IDENTIFIED",
        artifactPath: "//./root/subscription:CommandLineEventConsumer.Name=\"SystemHealthCheck\"",
        details: "Executes base64-encoded PowerShell payload upon system uptime exceeding 300 seconds."
      },
      {
        id: "pm-4",
        name: "Service Installation",
        mitreTechnique: "T1543.003",
        status: "SUSPECTED",
        artifactPath: "HKLM\\SYSTEM\\CurrentControlSet\\Services\\WinSvcMaintenance",
        details: "Orphaned service binary references non-existent path but retains service registration."
      },
      {
        id: "pm-5",
        name: "DLL Search-Order Hijacking",
        mitreTechnique: "T1574.002",
        status: "CLEARED",
        artifactPath: "C:\\Program Files\\Common Files\\System\\version.dll",
        details: "Verified clean vendor digital signature from Microsoft Corporation."
      },
      {
        id: "pm-6",
        name: "Startup Folder Autostart",
        mitreTechnique: "T1547.001",
        status: "CLEARED",
        artifactPath: "C:\\Users\\ridgewc091211\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
        details: "No malicious shortcuts or script files identified in user startup folder."
      },
      {
        id: "pm-7",
        name: "PowerShell Profile Injection",
        mitreTechnique: "T1546.013",
        status: "SUSPECTED",
        artifactPath: "C:\\Users\\ridgewc091211\\Documents\\WindowsPowerShell\\profile.ps1",
        details: "File exists with recent timestamp; pending full forensic script analysis."
      },
      {
        id: "pm-8",
        name: "Image File Execution Options (IFEO)",
        mitreTechnique: "T1546.012",
        status: "CLEARED",
        artifactPath: "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options",
        details: "No debugger keys or silent process exit monitors registered."
      }
    ],
    detection_duplication_likely: false,
    remediation_effectiveness: "LOW",
    observation_window: selectedObservationWindow,
    recommended_action: "Perform full host-level isolation, purge identified Scheduled Task and Registry Run keys, reset user credentials, and perform memory dump forensic analysis.",
    reappearance_timeline: [
      {
        id: "re-1",
        timestamp: "2026-07-30 07:10:15",
        eventType: "INITIAL_DETECTION",
        description: "Initial file download and launch attempt of ACU_SW_DOWNLOAD_R3A.EXE from Downloads folder.",
        artifact: "SHA256: 668A00529A5C034509FEA4418641121177668811ACDEBC99FEA00194910920AA",
        timeIntervalFromPrevious: "Baseline"
      },
      {
        id: "re-2",
        timestamp: "2026-07-30 07:13:05",
        eventType: "REMEDIATION_ATTEMPT",
        description: "Defender EDR file quarantine and host isolation attempted by automated SOAR playbook.",
        artifact: "Playbook: Malware Containment v4",
        remediationAction: "File Quarantined (Host isolation failed due to network timeout)"
      },
      {
        id: "re-3",
        timestamp: "2026-07-30 07:15:00",
        eventType: "THREAT_ABSENT",
        description: "Endpoint scan reported host clear of active running process threads for 1 hour 45 minutes.",
        artifact: "MDE Agent Status Log",
        timeIntervalFromPrevious: "+1 hr 45 min"
      },
      {
        id: "re-4",
        timestamp: "2026-07-30 09:00:22",
        eventType: "REBOOT_LOGON",
        description: "User ridgewc091211 performed interactive logon following system restart.",
        artifact: "Event ID 4624 (Successful Logon)",
        timeIntervalFromPrevious: "+1 hr 45 min"
      },
      {
        id: "re-5",
        timestamp: "2026-07-30 09:01:05",
        eventType: "THREAT_REAPPEARED",
        description: "Malicious payload recreated in C:\\Users\\ridgewc091211\\AppData\\Local\\Temp\\update_service.exe via Scheduled Task.",
        artifact: "Scheduled Task: DefenderUpdate_Task_v2",
        timeIntervalFromPrevious: "+1 min after logon"
      },
      {
        id: "re-6",
        timestamp: "2026-07-30 09:02:10",
        eventType: "ALERT_GENERATED",
        description: "Secondary EDR alert triggered for C2 beaconing to 194.9.109.20.",
        artifact: "Alert ID: mde_alert_7802",
        timeIntervalFromPrevious: "+1 min"
      },
      {
        id: "re-7",
        timestamp: "2026-08-01 11:30:00",
        eventType: "REMEDIATION_ATTEMPT",
        description: "Analyst manually deleted Temp payload binary and killed process ID 8812.",
        artifact: "Manual SecOps Action",
        remediationAction: "Process Terminated & Temp File Deleted"
      },
      {
        id: "re-8",
        timestamp: "2026-08-02 14:22:05",
        eventType: "PERSISTENCE_VERIFIED",
        description: "WMI Event Consumer triggered payload recreation for the 3rd time post-remediation.",
        artifact: "WMI Subscription //./root/subscription:CommandLineEventConsumer",
        timeIntervalFromPrevious: "+26 hrs post-remediation"
      }
    ],
    correlation_factors: [
      { attribute: "Device / Host Identity", value: "GB-L-2R1X9T3.INT.VERTIVCO.COM", matched: true, impact: "HIGH" },
      { attribute: "User Identity", value: "ridgewc091211", matched: true, impact: "HIGH" },
      { attribute: "Process Lineage", value: "schtasks.exe -> powershell.exe -> update_service.exe", matched: true, impact: "HIGH" },
      { attribute: "File Hashes", value: "668A00529A5C034509FEA4418641121177668811ACDEBC99FEA00194910920AA", matched: true, impact: "HIGH" },
      { attribute: "File Paths", value: "C:\\Users\\ridgewc091211\\AppData\\Local\\Temp\\update_service.exe", matched: true, impact: "HIGH" },
      { attribute: "Registry Keys", value: "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\WinSysHelper", matched: true, impact: "HIGH" },
      { attribute: "Scheduled Tasks", value: "DefenderUpdate_Task_v2", matched: true, impact: "HIGH" },
      { attribute: "Services", value: "WinSvcMaintenance", matched: false, impact: "LOW" },
      { attribute: "WMI Subscriptions", value: "CommandLineEventConsumer.Name=\"SystemHealthCheck\"", matched: true, impact: "HIGH" },
      { attribute: "Network Destinations", value: "194.9.109.20:443", matched: true, impact: "MEDIUM" },
      { attribute: "Command Lines", value: "powershell.exe -nop -w hidden -enc aX...==", matched: true, impact: "HIGH" },
      { attribute: "Detection/Rule IDs", value: "YARA_L_MALWARE_GENERIC_DOWNLOADER_01", matched: true, impact: "MEDIUM" },
      { attribute: "Threat Family", value: "Trojan:Win32/Yomal!rfn", matched: true, impact: "HIGH" },
      { attribute: "MITRE Technique", value: "T1053.005 (Scheduled Task)", matched: true, impact: "HIGH" }
    ],
    deduplication_analysis: {
      totalAlerts: 14,
      duplicateDetections: 4,
      trueRecurrences: 8,
      continuousActivities: 2,
      analysisNote: "Alert deduplication confirmed 4 redundant SIEM log entries generated within 500ms of initial execution. 8 events represent true post-remediation recurrences driven by scheduled task autostart.",
      sampleDuplicates: [
        { alertId: "mde_7739_dup1", timestamp: "2026-07-30 07:10:15.102", reason: "Identical event hash and timestamp within 100ms window (SIEM ingestion retry)." },
        { alertId: "mde_7739_dup2", timestamp: "2026-07-30 07:10:15.105", reason: "Duplicate syslog forwarder broadcast." }
      ]
    },
    rule_validation: {
      ruleName: "YARA_L_MALWARE_GENERIC_DOWNLOADER_01",
      ruleId: "RULE-2026-7739",
      isRuleDuplicating: false,
      missingSuppressionLogic: false,
      incorrectThresholds: false,
      triggersOnBenignBehavior: false,
      recommendation: "THREAT_PERSISTENCE",
      details: "Detection rule logic correctly fired on separate time-spaced events following documented remediation actions. Alert repetition is verified as genuine malware persistence rather than rule noise."
    },
    analyst_decisions: {
      isThreatRecurring: true,
      recurrenceReason: "Threat reappeared 3 separate times across a 72-hour timeline after manual and automated file quarantine actions.",
      isPersistentOrDuplicate: "PERSISTENT",
      duplicateReason: "Deduplication algorithm verified 8 distinct post-remediation occurrences with non-zero recovery timeframes.",
      returnedAfterRemediation: true,
      returnDetails: "Payload returned within 1 minute of user logon following reboot on 2026-07-30 09:01:05.",
      returnTimeframe: "1 minute post-logon / 26 hours post-manual cleanup",
      evidenceOfPersistenceMechanism: true,
      mechanismDetails: "Confirmed Scheduled Task 'DefenderUpdate_Task_v2' and Registry Run key HKCU\\...\\WinSysHelper.",
      ruleCausingRepeatedAlerts: false,
      ruleDetails: "YARA-L rule correctly identifies distinct executions and C2 network sessions.",
      wasRemediationEffective: false,
      remediationDetails: "Remediation cleared payload binaries but failed to remove underlying autostart persistence mechanisms.",
      requiresContinuedMonitoringOrContainment: true,
      actionDetails: "Immediate host containment required. Remove scheduled tasks, clean registry run keys, and rebuild endpoint OS image if necessary."
    }
  };

  const statusColorMap: Record<RecurrenceClassification, { bg: string; text: string; border: string }> = {
    PERSISTENT_THREAT: { bg: "bg-red-500/10", text: "text-red-400", border: "border-red-500/30" },
    PERSISTENCE_SUSPECTED: { bg: "bg-amber-500/10", text: "text-amber-400", border: "border-amber-500/30" },
    RECURRING_ACTIVITY: { bg: "bg-yellow-500/10", text: "text-yellow-400", border: "border-yellow-500/30" },
    REMEDIATION_FAILURE: { bg: "bg-orange-500/10", text: "text-orange-400", border: "border-orange-500/30" },
    DETECTION_DUPLICATION: { bg: "bg-purple-500/10", text: "text-purple-400", border: "border-purple-500/30" },
    NOT_PERSISTENT: { bg: "bg-emerald-500/10", text: "text-emerald-400", border: "border-emerald-500/30" },
    UNKNOWN: { bg: "bg-slate-500/10", text: "text-slate-400", border: "border-slate-500/30" }
  };

  const confidenceBadge: Record<PersistenceConfidenceLevel, { label: string; class: string }> = {
    CRITICAL: { label: "CRITICAL CONFIDENCE (80-100%)", class: "bg-red-500/20 text-red-300 border-red-500/40" },
    HIGH: { label: "HIGH CONFIDENCE (60-79%)", class: "bg-amber-500/20 text-amber-300 border-amber-500/40" },
    MEDIUM: { label: "MEDIUM CONFIDENCE (30-59%)", class: "bg-yellow-500/20 text-yellow-300 border-yellow-500/40" },
    LOW: { label: "LOW CONFIDENCE (0-29%)", class: "bg-slate-800 text-slate-300 border-slate-700" }
  };

  const handleCopyJson = () => {
    const jsonStr = JSON.stringify(data, null, 2);
    navigator.clipboard.writeText(jsonStr);
    setIsCopiedJson(true);
    setTimeout(() => setIsCopiedJson(false), 2000);
  };

  const handleDownloadJson = () => {
    const jsonStr = JSON.stringify(data, null, 2);
    const blob = new Blob([jsonStr], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `persistent_threat_assessment_${data.device.replace(/[^a-zA-Z0-0]/g, "_")}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const filteredMechanisms = (data.detailed_mechanisms || []).filter((item) => {
    if (mechanismFilter === "ALL") return true;
    return item.status === mechanismFilter;
  });

  return (
    <div className="space-y-6">
      {/* Hidden-by-default Print Header for PDF Export */}
      <div className="print-only-header print-header">
        <div className="space-y-1">
          <div className="font-extrabold text-sm uppercase text-slate-900 tracking-wider">
            Persistent Threat & Recurrence Validation Audit
          </div>
          <div className="font-mono text-[11px] text-slate-700">
            Case ID: <strong className="font-bold text-slate-900">{caseId}</strong> | Device: <strong className="font-bold text-slate-900">{data.device}</strong>
          </div>
        </div>
        <div className="text-right space-y-1">
          <div className="font-mono text-[11px] text-slate-700">
            Generated: <span className="font-semibold text-slate-900">{new Date().toLocaleString()}</span>
          </div>
          <div className="text-[10px] text-slate-500 uppercase tracking-widest font-bold">
            CONFIDENTIAL | PERSISTENCE EVALUATION REPORT
          </div>
        </div>
      </div>

      {/* Top Banner & Executive Summary Card */}
      <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-md space-y-5">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b border-slate-800/80 pb-5">
          <div className="space-y-1.5">
            <div className="flex items-center gap-2.5 flex-wrap">
              <span className="bg-red-500/10 text-red-400 border border-red-500/20 text-[10px] font-extrabold uppercase px-2.5 py-1 rounded-md flex items-center gap-1.5">
                <RotateCcw size={13} className="animate-spin-slow text-red-400" />
                Phase 16 Pipeline Assessment
              </span>
              <span className="text-xs font-mono font-bold text-slate-400 bg-slate-950 px-2.5 py-1 rounded-md border border-slate-800">
                Device: <strong className="text-slate-100">{data.device}</strong>
              </span>
              {data.user && (
                <span className="text-xs font-mono text-slate-400 bg-slate-950 px-2.5 py-1 rounded-md border border-slate-800">
                  User: <strong className="text-slate-200">{data.user}</strong>
                </span>
              )}
            </div>
            <h2 className="text-xl font-extrabold text-slate-100 flex items-center gap-2">
              Persistent Threat & Recurrence Validation
            </h2>
            <p className="text-xs text-slate-400 max-w-3xl leading-relaxed">
              Differentiates true persistent host compromise from duplicate SIEM alerts, continuous un-remediated activity, or benign auto-start triggers across post-remediation timelines.
            </p>
          </div>

          {/* Quick Action Controls */}
          <div className="flex items-center gap-2 flex-wrap no-print">
            <button
              onClick={() => window.print()}
              className="bg-emerald-500/10 hover:bg-emerald-500/20 text-emerald-400 border border-emerald-500/30 text-xs font-bold px-3 py-2 rounded-xl flex items-center gap-1.5 cursor-pointer transition-colors shadow-xs"
              title="Print assessment or save as high-fidelity PDF"
            >
              <Printer size={14} className="text-emerald-400" />
              <span>Print to PDF</span>
            </button>
            <button
              onClick={handleDownloadJson}
              className="bg-sky-500/10 hover:bg-sky-500/20 text-sky-400 border border-sky-500/30 text-xs font-bold px-3 py-2 rounded-xl flex items-center gap-1.5 cursor-pointer transition-colors shadow-xs"
              title="Export structured assessment JSON"
            >
              <Download size={14} />
              <span>Export JSON</span>
            </button>
            {onAskCopilot && (
              <button
                onClick={() => onAskCopilot(`Explain persistent threat findings on ${data.device} and persistence mechanisms.`)}
                className="bg-purple-500/10 hover:bg-purple-500/20 text-purple-400 border border-purple-500/30 text-xs font-bold px-3 py-2 rounded-xl flex items-center gap-1.5 cursor-pointer transition-colors shadow-xs"
              >
                <Sparkles size={14} className="text-purple-400" />
                <span>Ask Copilot</span>
              </button>
            )}
          </div>
        </div>

        {/* Executive Verdict Grid */}
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
          {/* Persistence Classification Card */}
          <div className={`p-4 rounded-xl border ${statusColorMap[data.persistence_status].bg} ${statusColorMap[data.persistence_status].border} space-y-2`}>
            <span className="text-[10px] font-extrabold uppercase tracking-wider text-slate-400 block">
              Recurrence Classification
            </span>
            <div className="flex items-center gap-2">
              <ShieldAlert size={20} className={statusColorMap[data.persistence_status].text} />
              <span className={`text-base font-black tracking-tight ${statusColorMap[data.persistence_status].text}`}>
                {data.persistence_status.replace(/_/g, " ")}
              </span>
            </div>
            <p className="text-[11px] text-slate-300 font-medium leading-normal">
              {data.persistence_status === "PERSISTENT_THREAT"
                ? "Threat repeatedly reappeared after remediation via autostart persistence."
                : data.persistence_status === "DETECTION_DUPLICATION"
                ? "Alerts represent duplicate ingestion of single event."
                : "Continuous observation under active evaluation."}
            </p>
          </div>

          {/* Confidence Score Gauge Card */}
          <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
            <div className="flex justify-between items-center">
              <span className="text-[10px] font-extrabold uppercase tracking-wider text-slate-400">
                Persistence Confidence
              </span>
              <span className={`text-[9px] font-extrabold uppercase px-2 py-0.5 rounded border ${confidenceBadge[data.confidence].class}`}>
                {data.confidence}
              </span>
            </div>
            <div className="flex items-baseline gap-2">
              <span className="text-2xl font-black text-slate-100">{data.confidence_score}</span>
              <span className="text-xs text-slate-500 font-bold">/ 100 Score</span>
            </div>
            <div className="w-full bg-slate-800 h-2 rounded-full overflow-hidden">
              <div
                className={`h-full transition-all duration-500 ${
                  data.confidence_score >= 80
                    ? "bg-red-500"
                    : data.confidence_score >= 60
                    ? "bg-amber-500"
                    : data.confidence_score >= 30
                    ? "bg-yellow-500"
                    : "bg-slate-500"
                }`}
                style={{ width: `${data.confidence_score}%` }}
              />
            </div>
          </div>

          {/* Remediation Effectiveness Card */}
          <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
            <span className="text-[10px] font-extrabold uppercase tracking-wider text-slate-400 block">
              Remediation Effectiveness
            </span>
            <div className="flex items-center gap-2">
              {data.remediation_effectiveness === "LOW" ? (
                <XCircle size={18} className="text-red-400" />
              ) : data.remediation_effectiveness === "HIGH" ? (
                <CheckCircle2 size={18} className="text-emerald-400" />
              ) : (
                <AlertTriangle size={18} className="text-amber-400" />
              )}
              <span className={`text-base font-black ${
                data.remediation_effectiveness === "LOW"
                  ? "text-red-400"
                  : data.remediation_effectiveness === "HIGH"
                  ? "text-emerald-400"
                  : "text-amber-400"
              }`}>
                {data.remediation_effectiveness} EFFECTIVENESS
              </span>
            </div>
            <p className="text-[11px] text-slate-400 font-medium">
              Reappeared {data.reappearances_after_remediation} times post-cleanup ({data.remediation_attempts} attempts).
            </p>
          </div>

          {/* Observation Window & Status Card */}
          <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
            <div className="flex justify-between items-center">
              <span className="text-[10px] font-extrabold uppercase tracking-wider text-slate-400">
                Observation Window
              </span>
              <Clock size={14} className="text-sky-400" />
            </div>
            <select
              value={selectedObservationWindow}
              onChange={(e) => setSelectedObservationWindow(e.target.value as ObservationWindow)}
              className="w-full bg-slate-900 border border-slate-750 text-xs font-bold text-slate-200 rounded-lg px-2.5 py-1.5 focus:outline-none focus:border-sky-500 cursor-pointer"
            >
              <option value="24 hours">24 hours window</option>
              <option value="72 hours">72 hours window</option>
              <option value="7 days">7 days window</option>
              <option value="14 days">14 days window</option>
              <option value="30 days">30 days window</option>
              <option value="Custom">Custom window</option>
            </select>
            <div className="text-[10px] font-semibold text-slate-400 flex items-center justify-between pt-1">
              <span>Status in window:</span>
              <span className="text-amber-400 font-bold uppercase">RECURRENCE_OBSERVED</span>
            </div>
          </div>
        </div>

        {/* Recommended Action Alert Box */}
        <div className="bg-slate-950/80 border border-amber-500/30 rounded-xl p-4 flex items-start gap-3">
          <AlertOctagon size={18} className="text-amber-400 shrink-0 mt-0.5" />
          <div className="space-y-1">
            <h4 className="text-xs font-extrabold text-amber-300 uppercase tracking-wider">
              Recommended SecOps Response Action
            </h4>
            <p className="text-xs text-slate-200 font-medium leading-relaxed">
              {data.recommended_action}
            </p>
          </div>
        </div>
      </div>

      {/* Navigation Tabs Bar */}
      <div className="flex items-center gap-2 border-b border-slate-800 pb-2 overflow-x-auto no-print">
        <button
          onClick={() => setActiveTab("timeline")}
          className={`text-xs font-bold px-4 py-2 rounded-xl transition-all flex items-center gap-2 cursor-pointer shrink-0 ${
            activeTab === "timeline"
              ? "bg-sky-500 text-slate-950 shadow-md"
              : "bg-slate-900 text-slate-400 hover:text-slate-200 hover:bg-slate-850 border border-slate-800"
          }`}
        >
          <Clock size={14} />
          <span>Temporal Timeline ({data.reappearance_timeline?.length || 0})</span>
        </button>

        <button
          onClick={() => setActiveTab("mechanisms")}
          className={`text-xs font-bold px-4 py-2 rounded-xl transition-all flex items-center gap-2 cursor-pointer shrink-0 ${
            activeTab === "mechanisms"
              ? "bg-sky-500 text-slate-950 shadow-md"
              : "bg-slate-900 text-slate-400 hover:text-slate-200 hover:bg-slate-850 border border-slate-800"
          }`}
        >
          <Terminal size={14} />
          <span>Persistence Mechanisms ({data.detailed_mechanisms?.length || 0})</span>
        </button>

        <button
          onClick={() => setActiveTab("deduplication")}
          className={`text-xs font-bold px-4 py-2 rounded-xl transition-all flex items-center gap-2 cursor-pointer shrink-0 ${
            activeTab === "deduplication"
              ? "bg-sky-500 text-slate-950 shadow-md"
              : "bg-slate-900 text-slate-400 hover:text-slate-200 hover:bg-slate-850 border border-slate-800"
          }`}
        >
          <GitCompare size={14} />
          <span>Alert Deduplication & Factors</span>
        </button>

        <button
          onClick={() => setActiveTab("rule")}
          className={`text-xs font-bold px-4 py-2 rounded-xl transition-all flex items-center gap-2 cursor-pointer shrink-0 ${
            activeTab === "rule"
              ? "bg-sky-500 text-slate-950 shadow-md"
              : "bg-slate-900 text-slate-400 hover:text-slate-200 hover:bg-slate-850 border border-slate-800"
          }`}
        >
          <Sliders size={14} />
          <span>Rule Validation & Scoring</span>
        </button>

        <button
          onClick={() => setActiveTab("decisions")}
          className={`text-xs font-bold px-4 py-2 rounded-xl transition-all flex items-center gap-2 cursor-pointer shrink-0 ${
            activeTab === "decisions"
              ? "bg-sky-500 text-slate-950 shadow-md"
              : "bg-slate-900 text-slate-400 hover:text-slate-200 hover:bg-slate-850 border border-slate-800"
          }`}
        >
          <ShieldCheck size={14} />
          <span>Analyst Decision Checklist</span>
        </button>

        <button
          onClick={() => setActiveTab("json")}
          className={`text-xs font-bold px-4 py-2 rounded-xl transition-all flex items-center gap-2 cursor-pointer shrink-0 ${
            activeTab === "json"
              ? "bg-sky-500 text-slate-950 shadow-md"
              : "bg-slate-900 text-slate-400 hover:text-slate-200 hover:bg-slate-850 border border-slate-800"
          }`}
        >
          <FileCode size={14} />
          <span>JSON Schema Export</span>
        </button>
      </div>

      {/* TAB 1: Temporal Timeline & Recurrence Sequence */}
      {activeTab === "timeline" && (
        <div className="space-y-6">
          {/* Visual Sequence Flow Diagram */}
          <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-sm space-y-4">
            <h3 className="text-xs font-extrabold text-slate-400 uppercase tracking-wider flex items-center gap-2">
              <Activity size={14} className="text-sky-400" />
              Device Recurrence Lifecycle Diagram
            </h3>
            
            <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-8 gap-2">
              <div className="bg-slate-950 border border-slate-800 p-3 rounded-xl space-y-1 text-center">
                <span className="text-[9px] font-mono text-slate-500 uppercase">Step 1</span>
                <p className="text-xs font-bold text-slate-200">Initial Detection</p>
                <span className="text-[10px] text-slate-400 block font-mono">07:10:15</span>
              </div>
              <div className="bg-slate-950 border border-slate-800 p-3 rounded-xl space-y-1 text-center">
                <span className="text-[9px] font-mono text-slate-500 uppercase">Step 2</span>
                <p className="text-xs font-bold text-red-400">Threat Identified</p>
                <span className="text-[10px] text-slate-400 block font-mono">Trojan:Yomal</span>
              </div>
              <div className="bg-slate-950 border border-slate-800 p-3 rounded-xl space-y-1 text-center">
                <span className="text-[9px] font-mono text-slate-500 uppercase">Step 3</span>
                <p className="text-xs font-bold text-sky-400">Response / Quarantined</p>
                <span className="text-[10px] text-slate-400 block font-mono">07:13:05</span>
              </div>
              <div className="bg-slate-950 border border-emerald-500/30 p-3 rounded-xl space-y-1 text-center bg-emerald-500/5">
                <span className="text-[9px] font-mono text-emerald-400 uppercase">Step 4</span>
                <p className="text-xs font-bold text-emerald-300">Threat Absent</p>
                <span className="text-[10px] text-emerald-400/80 block font-mono">1 hr 45 min</span>
              </div>
              <div className="bg-slate-950 border border-amber-500/30 p-3 rounded-xl space-y-1 text-center bg-amber-500/5">
                <span className="text-[9px] font-mono text-amber-400 uppercase">Step 5</span>
                <p className="text-xs font-bold text-amber-300">Reboot / Logon</p>
                <span className="text-[10px] text-slate-400 block font-mono">09:00:22</span>
              </div>
              <div className="bg-slate-950 border border-red-500/40 p-3 rounded-xl space-y-1 text-center bg-red-500/5">
                <span className="text-[9px] font-mono text-red-400 uppercase">Step 6</span>
                <p className="text-xs font-bold text-red-400">Threat Reappears</p>
                <span className="text-[10px] text-slate-400 block font-mono">+1 min post-logon</span>
              </div>
              <div className="bg-slate-950 border border-slate-800 p-3 rounded-xl space-y-1 text-center">
                <span className="text-[9px] font-mono text-slate-500 uppercase">Step 7</span>
                <p className="text-xs font-bold text-sky-400">Manual Cleanup</p>
                <span className="text-[10px] text-slate-400 block font-mono">Aug 01</span>
              </div>
              <div className="bg-slate-950 border border-red-500/60 p-3 rounded-xl space-y-1 text-center bg-red-500/10">
                <span className="text-[9px] font-mono text-red-300 uppercase">Step 8</span>
                <p className="text-xs font-extrabold text-red-300">Persistent Threat</p>
                <span className="text-[10px] text-red-400 block font-mono">CONFIRMED</span>
              </div>
            </div>
          </div>

          {/* Detailed Recurrence Events Timeline Table */}
          <div className="bg-slate-900 border border-slate-800 rounded-2xl overflow-hidden shadow-sm">
            <div className="p-4 border-b border-slate-800 bg-slate-950 flex justify-between items-center">
              <h3 className="text-xs font-extrabold text-slate-300 uppercase tracking-wider">
                Chronological Recurrence & Remediation Audit Log
              </h3>
              <span className="text-[10px] text-slate-400 font-mono">
                First Seen: {data.first_detected} | Last Seen: {data.last_detected}
              </span>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs divide-y divide-slate-800">
                <thead className="bg-slate-950/80 font-bold text-slate-400 uppercase text-[10px]">
                  <tr>
                    <th className="px-4 py-3">Timestamp</th>
                    <th className="px-4 py-3">Event Classification</th>
                    <th className="px-4 py-3">Event & Remediation Details</th>
                    <th className="px-4 py-3">Artifact / Telemetry Source</th>
                    <th className="px-4 py-3 text-right">Time Interval</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {(data.reappearance_timeline || []).map((ev) => (
                    <tr key={ev.id} className="hover:bg-slate-850/60 transition-colors">
                      <td className="px-4 py-3 font-mono font-bold text-slate-300 whitespace-nowrap">
                        {ev.timestamp}
                      </td>
                      <td className="px-4 py-3 whitespace-nowrap">
                        <span className={`text-[9px] font-extrabold uppercase px-2 py-0.5 rounded border ${
                          ev.eventType === "PERSISTENCE_VERIFIED" || ev.eventType === "THREAT_REAPPEARED"
                            ? "bg-red-500/20 text-red-300 border-red-500/40"
                            : ev.eventType === "REMEDIATION_ATTEMPT"
                            ? "bg-sky-500/20 text-sky-300 border-sky-500/40"
                            : ev.eventType === "THREAT_ABSENT"
                            ? "bg-emerald-500/20 text-emerald-300 border-emerald-500/40"
                            : ev.eventType === "REBOOT_LOGON"
                            ? "bg-amber-500/20 text-amber-300 border-amber-500/40"
                            : "bg-slate-800 text-slate-300 border-slate-700"
                        }`}>
                          {ev.eventType.replace(/_/g, " ")}
                        </span>
                      </td>
                      <td className="px-4 py-3 font-medium text-slate-200">
                        {ev.description}
                        {ev.remediationAction && (
                          <span className="block text-[10px] text-sky-400 font-semibold mt-0.5">
                            Action Taken: {ev.remediationAction}
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-3 font-mono text-[11px] text-slate-400 max-w-xs truncate">
                        {ev.artifact}
                      </td>
                      <td className="px-4 py-3 font-mono text-right text-slate-400 font-bold whitespace-nowrap">
                        {ev.timeIntervalFromPrevious || "N/A"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: Persistence Mechanisms Investigation Checklist */}
      {activeTab === "mechanisms" && (
        <div className="space-y-6">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl p-5 shadow-sm space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-800 pb-4">
              <div>
                <h3 className="text-xs font-extrabold text-slate-200 uppercase tracking-wider flex items-center gap-2">
                  <Terminal size={14} className="text-sky-400" />
                  Telemetry Persistence Mechanism Investigation (18 Vectors)
                </h3>
                <p className="text-xs text-slate-400 mt-0.5">
                  Automated scan of Windows & OS autostart persistence vectors mapped directly to MITRE ATT&CK techniques.
                </p>
              </div>

              {/* Status Filter buttons */}
              <div className="flex items-center gap-1 bg-slate-950 p-1 border border-slate-800 rounded-xl">
                {(["ALL", "IDENTIFIED", "SUSPECTED", "CLEARED"] as const).map((st) => (
                  <button
                    key={st}
                    onClick={() => setMechanismFilter(st)}
                    className={`text-[10px] font-bold px-2.5 py-1 rounded-lg transition-colors cursor-pointer ${
                      mechanismFilter === st
                        ? "bg-slate-800 text-sky-400 border border-slate-700"
                        : "text-slate-400 hover:text-slate-200"
                    }`}
                  >
                    {st}
                  </button>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {filteredMechanisms.map((mech) => (
                <div
                  key={mech.id}
                  className={`p-4 rounded-xl border space-y-2.5 transition-all ${
                    mech.status === "IDENTIFIED"
                      ? "bg-red-500/5 border-red-500/30"
                      : mech.status === "SUSPECTED"
                      ? "bg-amber-500/5 border-amber-500/30"
                      : "bg-slate-950 border-slate-800"
                  }`}
                >
                  <div className="flex justify-between items-center">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-[10px] font-extrabold bg-slate-900 text-sky-400 border border-slate-750 px-2 py-0.5 rounded">
                        {mech.mitreTechnique}
                      </span>
                      <h4 className="text-xs font-extrabold text-slate-100">{mech.name}</h4>
                    </div>
                    <span
                      className={`text-[9px] font-black uppercase px-2 py-0.5 rounded border ${
                        mech.status === "IDENTIFIED"
                          ? "bg-red-500/20 text-red-300 border-red-500/40"
                          : mech.status === "SUSPECTED"
                          ? "bg-amber-500/20 text-amber-300 border-amber-500/40"
                          : "bg-emerald-500/20 text-emerald-300 border-emerald-500/40"
                      }`}
                    >
                      {mech.status}
                    </span>
                  </div>

                  {mech.artifactPath && (
                    <div className="bg-slate-900 border border-slate-800 p-2 rounded-lg font-mono text-[10.5px] text-slate-300 break-all">
                      <span className="text-[9px] text-slate-500 uppercase font-bold block mb-0.5">Inspected Target / Artifact:</span>
                      {mech.artifactPath}
                    </div>
                  )}

                  {mech.details && (
                    <p className="text-xs text-slate-400 font-medium leading-relaxed">
                      {mech.details}
                    </p>
                  )}
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* TAB 3: Alert Flooding vs True Persistence & Correlation Factors */}
      {activeTab === "deduplication" && (
        <div className="space-y-6">
          {/* Deduplication Breakdown Grid */}
          <div className="bg-slate-900 border border-slate-800 rounded-2xl p-5 shadow-sm space-y-4">
            <h3 className="text-xs font-extrabold text-slate-200 uppercase tracking-wider flex items-center gap-2">
              <GitCompare size={14} className="text-sky-400" />
              Alert Flooding vs. True Recurrence Analysis Engine
            </h3>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
              <div className="bg-slate-950 border border-slate-800 p-4 rounded-xl space-y-1">
                <span className="text-[10px] font-bold text-slate-400 uppercase">Total Ingested Alerts</span>
                <p className="text-2xl font-black text-slate-100">{data.deduplication_analysis?.totalAlerts}</p>
                <span className="text-[10px] text-slate-500 font-medium">Raw alert log records</span>
              </div>

              <div className="bg-slate-950 border border-purple-500/30 p-4 rounded-xl space-y-1 bg-purple-500/5">
                <span className="text-[10px] font-bold text-purple-400 uppercase">Duplicate Detections</span>
                <p className="text-2xl font-black text-purple-300">{data.deduplication_analysis?.duplicateDetections}</p>
                <span className="text-[10px] text-purple-400/80 font-medium">Same event / timestamp retry</span>
              </div>

              <div className="bg-slate-950 border border-red-500/30 p-4 rounded-xl space-y-1 bg-red-500/5">
                <span className="text-[10px] font-bold text-red-400 uppercase">True Recurrences</span>
                <p className="text-2xl font-black text-red-400">{data.deduplication_analysis?.trueRecurrences}</p>
                <span className="text-[10px] text-red-400/80 font-medium">Post-remediation reappearance</span>
              </div>

              <div className="bg-slate-950 border border-amber-500/30 p-4 rounded-xl space-y-1 bg-amber-500/5">
                <span className="text-[10px] font-bold text-amber-400 uppercase">Continuous Activity</span>
                <p className="text-2xl font-black text-amber-300">{data.deduplication_analysis?.continuousActivities}</p>
                <span className="text-[10px] text-amber-400/80 font-medium">Un-remediated thread bursts</span>
              </div>
            </div>

            {data.deduplication_analysis?.analysisNote && (
              <div className="bg-slate-950 border border-slate-800 p-3.5 rounded-xl text-xs text-slate-300 font-medium leading-relaxed">
                <strong className="text-sky-400 uppercase text-[10px] block mb-1">Deduplication Summary Note:</strong>
                {data.deduplication_analysis.analysisNote}
              </div>
            )}
          </div>

          {/* Multi-Vector Device Correlation Grid */}
          <div className="bg-slate-900 border border-slate-800 rounded-2xl p-5 shadow-sm space-y-4">
            <h3 className="text-xs font-extrabold text-slate-200 uppercase tracking-wider flex items-center gap-2">
              <Database size={14} className="text-sky-400" />
              Device-Level Multi-Vector Correlation Attributes
            </h3>

            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
              {(data.correlation_factors || []).map((factor, i) => (
                <div
                  key={i}
                  className={`p-3 rounded-xl border flex justify-between items-center gap-3 ${
                    factor.matched
                      ? "bg-slate-950 border-slate-800"
                      : "bg-slate-950/40 border-slate-850 opacity-60"
                  }`}
                >
                  <div className="space-y-0.5 min-w-0">
                    <span className="text-[10px] font-bold text-slate-400 uppercase block">
                      {factor.attribute}
                    </span>
                    <p className="text-xs font-mono font-bold text-slate-200 truncate">
                      {factor.value}
                    </p>
                  </div>
                  <span
                    className={`text-[9px] font-extrabold px-2 py-0.5 rounded border shrink-0 ${
                      factor.matched
                        ? "bg-emerald-500/20 text-emerald-300 border-emerald-500/40"
                        : "bg-slate-800 text-slate-500 border-slate-700"
                    }`}
                  >
                    {factor.matched ? "MATCHED" : "UNMATCHED"}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* TAB 4: Detection Rule Validation & Confidence Score Breakdown */}
      {activeTab === "rule" && (
        <div className="space-y-6">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl p-5 shadow-sm space-y-4">
            <h3 className="text-xs font-extrabold text-slate-200 uppercase tracking-wider flex items-center gap-2">
              <Sliders size={14} className="text-sky-400" />
              Detection Rule Validation & Logic Review
            </h3>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="bg-slate-950 border border-slate-800 p-4 rounded-xl space-y-3">
                <span className="text-[10px] font-extrabold text-slate-400 uppercase">Evaluated SIEM Rule</span>
                <div className="flex justify-between items-center">
                  <p className="text-xs font-mono font-bold text-slate-100">{data.rule_validation?.ruleName}</p>
                  <span className="text-[10px] font-mono text-slate-400 bg-slate-900 px-2 py-0.5 rounded border border-slate-800">
                    {data.rule_validation?.ruleId}
                  </span>
                </div>

                <div className="space-y-2 pt-2 border-t border-slate-800">
                  <div className="flex justify-between text-xs font-medium">
                    <span className="text-slate-400">Rule Duplicating Detections:</span>
                    <span className={data.rule_validation?.isRuleDuplicating ? "text-red-400 font-bold" : "text-emerald-400 font-bold"}>
                      {data.rule_validation?.isRuleDuplicating ? "YES" : "NO (Clean)"}
                    </span>
                  </div>
                  <div className="flex justify-between text-xs font-medium">
                    <span className="text-slate-400">Missing Suppression Logic:</span>
                    <span className={data.rule_validation?.missingSuppressionLogic ? "text-red-400 font-bold" : "text-emerald-400 font-bold"}>
                      {data.rule_validation?.missingSuppressionLogic ? "YES" : "NO (Valid)"}
                    </span>
                  </div>
                  <div className="flex justify-between text-xs font-medium">
                    <span className="text-slate-400">Triggers on Benign Behavior:</span>
                    <span className={data.rule_validation?.triggersOnBenignBehavior ? "text-red-400 font-bold" : "text-emerald-400 font-bold"}>
                      {data.rule_validation?.triggersOnBenignBehavior ? "YES" : "NO (Specific)"}
                    </span>
                  </div>
                </div>
              </div>

              <div className="bg-slate-950 border border-slate-800 p-4 rounded-xl space-y-3">
                <span className="text-[10px] font-extrabold text-slate-400 uppercase">Rule Validation Outcome</span>
                <div className="flex items-center gap-2">
                  <span className={`text-xs font-black uppercase px-2.5 py-1 rounded border ${
                    data.rule_validation?.recommendation === "THREAT_PERSISTENCE"
                      ? "bg-red-500/20 text-red-300 border-red-500/40"
                      : "bg-amber-500/20 text-amber-300 border-amber-500/40"
                  }`}>
                    {data.rule_validation?.recommendation}
                  </span>
                </div>
                <p className="text-xs text-slate-300 font-medium leading-relaxed pt-1">
                  {data.rule_validation?.details}
                </p>
              </div>
            </div>
          </div>

          {/* Mathematical Confidence Score Calculation Breakdown */}
          <div className="bg-slate-900 border border-slate-800 rounded-2xl p-5 shadow-sm space-y-4">
            <h3 className="text-xs font-extrabold text-slate-200 uppercase tracking-wider flex items-center gap-2">
              <Activity size={14} className="text-sky-400" />
              Mathematical Confidence Scoring Matrix
            </h3>

            <div className="space-y-2">
              <div className="flex justify-between items-center text-xs p-2.5 bg-slate-950 rounded-lg border border-slate-800">
                <span className="text-slate-300 font-medium">+ Same Device Correlated across Multiple Sessions</span>
                <span className="text-emerald-400 font-bold font-mono">+ 20 Points</span>
              </div>
              <div className="flex justify-between items-center text-xs p-2.5 bg-slate-950 rounded-lg border border-slate-800">
                <span className="text-slate-300 font-medium">+ Same Threat Family & Binary Hash Reappearance</span>
                <span className="text-emerald-400 font-bold font-mono">+ 20 Points</span>
              </div>
              <div className="flex justify-between items-center text-xs p-2.5 bg-slate-950 rounded-lg border border-slate-800">
                <span className="text-slate-300 font-medium">+ Reappearance explicitly following Documented Remediation</span>
                <span className="text-emerald-400 font-bold font-mono">+ 25 Points</span>
              </div>
              <div className="flex justify-between items-center text-xs p-2.5 bg-slate-950 rounded-lg border border-slate-800">
                <span className="text-slate-300 font-medium">+ Autostart Persistence Mechanism Identified (Scheduled Task / Run Key)</span>
                <span className="text-emerald-400 font-bold font-mono">+ 25 Points</span>
              </div>
              <div className="flex justify-between items-center text-xs p-2.5 bg-slate-950 rounded-lg border border-slate-800">
                <span className="text-slate-300 font-medium">- Duplicate Event Ingestion Deducted</span>
                <span className="text-red-400 font-bold font-mono">- 6 Points</span>
              </div>
              <div className="flex justify-between items-center text-xs p-3 bg-slate-950 rounded-lg border border-sky-500/30 font-bold">
                <span className="text-slate-100 uppercase tracking-wider text-[11px]">Final Evaluated Persistence Score</span>
                <span className="text-sky-400 font-black font-mono text-sm">{data.confidence_score} / 100 (HIGH CONFIDENCE)</span>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* TAB 5: Analyst Decision Checklist (8 Key Questions) */}
      {activeTab === "decisions" && (
        <div className="bg-slate-900 border border-slate-800 rounded-2xl p-5 shadow-sm space-y-4">
          <h3 className="text-xs font-extrabold text-slate-200 uppercase tracking-wider flex items-center gap-2">
            <ShieldCheck size={16} className="text-sky-400" />
            Analyst Decision & Verification Checklist (8 Core Questions)
          </h3>

          <div className="space-y-3">
            {/* Question 1 */}
            <div className="p-4 bg-slate-950 rounded-xl border border-slate-800 space-y-1">
              <div className="flex justify-between items-center">
                <h4 className="text-xs font-bold text-slate-100">1. Is the threat recurring?</h4>
                <span className="bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 text-[9px] font-extrabold px-2 py-0.5 rounded">
                  {data.analyst_decisions?.isThreatRecurring ? "YES - CONFIRMED RECURRENCE" : "NO"}
                </span>
              </div>
              <p className="text-xs text-slate-300 font-medium">{data.analyst_decisions?.recurrenceReason}</p>
            </div>

            {/* Question 2 */}
            <div className="p-4 bg-slate-950 rounded-xl border border-slate-800 space-y-1">
              <div className="flex justify-between items-center">
                <h4 className="text-xs font-bold text-slate-100">2. Is it actually persistent or are alerts duplicates?</h4>
                <span className="bg-red-500/20 text-red-300 border border-red-500/40 text-[9px] font-extrabold px-2 py-0.5 rounded">
                  {data.analyst_decisions?.isPersistentOrDuplicate}
                </span>
              </div>
              <p className="text-xs text-slate-300 font-medium">{data.analyst_decisions?.duplicateReason}</p>
            </div>

            {/* Question 3 */}
            <div className="p-4 bg-slate-950 rounded-xl border border-slate-800 space-y-1">
              <div className="flex justify-between items-center">
                <h4 className="text-xs font-bold text-slate-100">3. Did the threat return after remediation?</h4>
                <span className="bg-red-500/20 text-red-300 border border-red-500/40 text-[9px] font-extrabold px-2 py-0.5 rounded">
                  {data.analyst_decisions?.returnedAfterRemediation ? "YES - RETURNED POST-REMEDIATION" : "NO"}
                </span>
              </div>
              <p className="text-xs text-slate-300 font-medium">{data.analyst_decisions?.returnDetails}</p>
            </div>

            {/* Question 4 */}
            <div className="p-4 bg-slate-950 rounded-xl border border-slate-800 space-y-1">
              <div className="flex justify-between items-center">
                <h4 className="text-xs font-bold text-slate-100">4. How quickly did it return?</h4>
                <span className="bg-amber-500/20 text-amber-300 border border-amber-500/40 text-[9px] font-extrabold px-2 py-0.5 rounded font-mono">
                  {data.analyst_decisions?.returnTimeframe}
                </span>
              </div>
              <p className="text-xs text-slate-300 font-medium">Reappeared within 1 minute of user reboot/logon, and within 26 hours post-manual cleanup.</p>
            </div>

            {/* Question 5 */}
            <div className="p-4 bg-slate-950 rounded-xl border border-slate-800 space-y-1">
              <div className="flex justify-between items-center">
                <h4 className="text-xs font-bold text-slate-100">5. Is there evidence of a persistence mechanism?</h4>
                <span className="bg-red-500/20 text-red-300 border border-red-500/40 text-[9px] font-extrabold px-2 py-0.5 rounded">
                  {data.analyst_decisions?.evidenceOfPersistenceMechanism ? "YES - MECHANISMS FOUND" : "NO"}
                </span>
              </div>
              <p className="text-xs text-slate-300 font-medium">{data.analyst_decisions?.mechanismDetails}</p>
            </div>

            {/* Question 6 */}
            <div className="p-4 bg-slate-950 rounded-xl border border-slate-800 space-y-1">
              <div className="flex justify-between items-center">
                <h4 className="text-xs font-bold text-slate-100">6. Could the detection rule itself be causing repeated alerts?</h4>
                <span className="bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 text-[9px] font-extrabold px-2 py-0.5 rounded">
                  {data.analyst_decisions?.ruleCausingRepeatedAlerts ? "YES" : "NO (RULE VALIDATED)"}
                </span>
              </div>
              <p className="text-xs text-slate-300 font-medium">{data.analyst_decisions?.ruleDetails}</p>
            </div>

            {/* Question 7 */}
            <div className="p-4 bg-slate-950 rounded-xl border border-slate-800 space-y-1">
              <div className="flex justify-between items-center">
                <h4 className="text-xs font-bold text-slate-100">7. Was remediation effective?</h4>
                <span className="bg-red-500/20 text-red-300 border border-red-500/40 text-[9px] font-extrabold px-2 py-0.5 rounded">
                  {data.analyst_decisions?.wasRemediationEffective ? "YES" : "NO - INEFFECTIVE REMEDIATION"}
                </span>
              </div>
              <p className="text-xs text-slate-300 font-medium">{data.analyst_decisions?.remediationDetails}</p>
            </div>

            {/* Question 8 */}
            <div className="p-4 bg-slate-950 rounded-xl border border-slate-800 space-y-1">
              <div className="flex justify-between items-center">
                <h4 className="text-xs font-bold text-slate-100">8. Does the device require continued monitoring or containment?</h4>
                <span className="bg-red-500/20 text-red-300 border border-red-500/40 text-[9px] font-extrabold px-2 py-0.5 rounded">
                  {data.analyst_decisions?.requiresContinuedMonitoringOrContainment ? "YES - ACTION REQUIRED" : "NO"}
                </span>
              </div>
              <p className="text-xs text-slate-300 font-medium">{data.analyst_decisions?.actionDetails}</p>
            </div>
          </div>
        </div>
      )}

      {/* TAB 6: Structured Assessment JSON Export */}
      {activeTab === "json" && (
        <div className="bg-slate-900 border border-slate-800 rounded-2xl p-5 shadow-sm space-y-4">
          <div className="flex justify-between items-center border-b border-slate-800 pb-3">
            <div>
              <h3 className="text-xs font-extrabold text-slate-200 uppercase tracking-wider flex items-center gap-2">
                <FileCode size={14} className="text-sky-400" />
                Structured JSON Output Schema (ID: 5zmybp)
              </h3>
              <p className="text-[11px] text-slate-400">
                Machine-readable JSON schema for SIEM/SOAR automated playbook consumption.
              </p>
            </div>
            <div className="flex items-center gap-2">
              <button
                onClick={handleCopyJson}
                className="bg-slate-800 hover:bg-slate-750 text-slate-200 border border-slate-700 text-xs font-bold px-3 py-1.5 rounded-lg flex items-center gap-1.5 cursor-pointer transition-colors"
              >
                {isCopiedJson ? <Check size={14} className="text-emerald-400" /> : <Copy size={14} className="text-sky-400" />}
                <span>{isCopiedJson ? "Copied JSON!" : "Copy JSON"}</span>
              </button>
              <button
                onClick={handleDownloadJson}
                className="bg-sky-500 hover:bg-sky-600 text-slate-950 text-xs font-extrabold px-3 py-1.5 rounded-lg flex items-center gap-1.5 cursor-pointer transition-colors"
              >
                <Download size={14} />
                <span>Download .json</span>
              </button>
            </div>
          </div>

          <pre id="5zmybp" className="bg-slate-950 border border-slate-800 p-4 rounded-xl font-mono text-xs text-emerald-400 overflow-x-auto selection:bg-slate-800 select-all leading-relaxed">
            {JSON.stringify(
              {
                device: data.device,
                persistence_status: data.persistence_status,
                confidence: data.confidence,
                confidence_score: data.confidence_score,
                first_detected: data.first_detected,
                last_detected: data.last_detected,
                occurrence_count: data.occurrence_count,
                remediation_attempts: data.remediation_attempts,
                reappearances_after_remediation: data.reappearances_after_remediation,
                persistence_mechanism_identified: data.persistence_mechanism_identified,
                persistence_mechanisms: data.persistence_mechanisms,
                detection_duplication_likely: data.detection_duplication_likely,
                remediation_effectiveness: data.remediation_effectiveness,
                observation_window: data.observation_window,
                recommended_action: data.recommended_action
              },
              null,
              2
            )}
          </pre>
        </div>
      )}
    </div>
  );
};

export default PersistentThreatValidationModule;
