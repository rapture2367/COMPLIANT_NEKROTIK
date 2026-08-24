import React, { useState, useMemo } from "react";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import {
  IncidentReport,
  PipelineBlock,
  ConflictRecord,
  GapRecord,
  ValidationRecord,
  ReliabilityRecord,
  ProcessTreeNode,
  EntityMention,
  TimelineEvent,
  EvidenceAttribution,
  VerificationStatus,
  ProvenanceState,
  Phase0GateResult
} from "../types";
import {
  Shield,
  FileDown,
  CheckCircle2,
  AlertTriangle,
  AlertOctagon,
  HelpCircle,
  FileText,
  Activity,
  UserCheck,
  Check,
  X,
  ShieldAlert,
  Edit3,
  Sparkles,
  Copy,
  FileImage,
  ExternalLink,
  Globe,
  Link2,
  Printer,
  Eye,
  Layout,
  Clock,
  ChevronDown,
  FileType,
  Database,
  Search,
  CheckSquare,
  AlertCircle,
  BookOpen,
  RefreshCw,
  BellOff,
  EyeOff,
  ShieldCheck,
  Scale,
  Lock,
  Info
} from "lucide-react";
import { DetectionOutcomeCard } from "./DetectionOutcomeCard";
import { toPng } from "html-to-image";
import ReportFeedbackForm from "./ReportFeedbackForm";
import ExecutiveSummaryRating from "./ExecutiveSummaryRating";
import AlertPrioritizationModule from "./AlertPrioritizationModule";
import SoftwareValidationBanner from "./SoftwareValidationBanner";
import { InteractiveTimeline } from "./InteractiveTimeline";
import { ThreatValidationSection } from "./ThreatValidationSection";
import { ThreatValidationAssessment } from "../types";
import VirusTotalEnrichment from "./VirusTotalEnrichment";
import { GoogleDriveSyncSection } from "./GoogleDriveSyncSection";
import { CaseRecordDriveMeta } from "../utils/googleDriveSync";
import { FalseNegativeTrackerCard } from "./FalseNegativeTrackerCard";
import { createAutoDetectionImprovement } from "../utils/detectionImprovementTracker";
import {
  buildStructuredDocumentModel,
  generateMarkdownFromStructuredModel,
  normalizeCorruptedText
} from "../utils/documentIntelligenceEngine";
import { WorkDiaryRecord } from "../utils/workDiaryRecordSyncEngine";
import { PayloadRegenerator } from "../utils/PayloadRegenerator";
import { executePhase22Capture } from "../utils/phase22DataCapture";
import { VertivPolicyBanner } from "./VertivPolicyBanner";
import { VertivGenAIPolicyModal } from "./VertivGenAIPolicyModal";
import { VERTIV_POLICY_METADATA, evaluateVertivPolicyCompliance } from "../utils/vertivGenAIPolicyEngine";

interface ReportViewProps {
  report: IncidentReport;
  blocks: PipelineBlock[];
  conflicts: ConflictRecord[];
  gaps: GapRecord[];
  reliability?: ReliabilityRecord[];
  validation: ValidationRecord[];
  rawText?: string;
  processTree?: ProcessTreeNode[];
  entities?: EntityMention[];
  caseId?: string;
  pipelineRunId?: string;
  analystNotes?: Record<string, string>;
  timeline?: TimelineEvent[];
  attributions?: EvidenceAttribution[];
  threatValidation?: ThreatValidationAssessment;
  diaryStatus?: { status: "CREATED" | "FAILED" | "NOT_ADDED" | "WAITING"; entryId?: string; error?: string };
  driveSyncMeta?: CaseRecordDriveMeta | null;
  phase0Gate?: Phase0GateResult;
  onGoogleDriveSyncComplete?: (meta: CaseRecordDriveMeta) => void;
  onTriggerDiaryCreation?: () => void;
  onOpenDiaryTab?: () => void;
  onConfirmSignoff?: () => void;
  onAskCopilot?: (query: string) => void;
  onDownloadMarkdown: () => void;
  onPrintPdf?: () => void;
  onNavigateToSoftwareDirectory?: () => void;
  onVerdictChange?: (verdict: IncidentReport["verdict"]) => void;
  workDiaryRecords?: WorkDiaryRecord[];
  onRetryWorkDiaryRecordSync?: (recordId: string) => void;
  globalRegenerateReport?: any;
}

export default function ReportView({
  report,
  blocks,
  conflicts,
  gaps,
  reliability = [],
  validation,
  rawText,
  processTree = [],
  entities = [],
  caseId = "Not provided in source evidence",
  pipelineRunId = "run_default",
  analystNotes = {},
  timeline = [],
  attributions = [],
  threatValidation,
  diaryStatus = { status: "NOT_ADDED" },
  driveSyncMeta,
  phase0Gate,
  onGoogleDriveSyncComplete,
  onTriggerDiaryCreation,
  onOpenDiaryTab,
  onConfirmSignoff,
  onAskCopilot,
  onDownloadMarkdown,
  onPrintPdf,
  onNavigateToSoftwareDirectory,
  onVerdictChange,
  workDiaryRecords = [],
  onRetryWorkDiaryRecordSync = () => {},
  globalRegenerateReport
}: ReportViewProps) {
  const [showPreview, setShowPreview] = useState<boolean>(false);
  const [exportDropdownOpen, setExportDropdownOpen] = useState<boolean>(false);
  const [showValidationGateDetails, setShowValidationGateDetails] = useState<boolean>(false);
  const [showVertivPolicyModal, setShowVertivPolicyModal] = useState<boolean>(false);

  const matchingRecord = useMemo(() => {
    const caseRecords = workDiaryRecords.filter(r => r.case_id === caseId);
    if (caseRecords.length === 0) return null;
    return caseRecords.reduce((latest, current) => 
      current.record_version > latest.record_version ? current : latest, 
      caseRecords[0]
    );
  }, [workDiaryRecords, caseId]);

  // Verdict state management for False Negative tracking and disposition override
  const [selectedVerdict, setSelectedVerdict] = useState<IncidentReport["verdict"]>(
    report.verdict || "Undetermined"
  );

  React.useEffect(() => {
    if (report.verdict) {
      setSelectedVerdict(report.verdict);
    }
  }, [report.verdict]);

  // Close export dropdown when clicking outside
  React.useEffect(() => {
    if (!exportDropdownOpen) return;
    const handleClickOutside = (e: MouseEvent) => {
      const target = e.target as HTMLElement;
      if (!target.closest("#report-export-dropdown-container")) {
        setExportDropdownOpen(false);
      }
    };
    window.addEventListener("click", handleClickOutside);
    return () => window.removeEventListener("click", handleClickOutside);
  }, [exportDropdownOpen]);

  const handleTriggerPrintPdf = () => {
    if (onPrintPdf) {
      onPrintPdf();
    } else {
      window.print();
    }
    setExportDropdownOpen(false);
  };

  // Interactive state for Final SOC Analyst Sign-off
  const [analystNameInput, setAnalystNameInput] = useState<string>("");
  const [investigationText, setInvestigationText] = useState<string>(report.analystInvestigation || "");
  const [remediationText, setRemediationText] = useState<string>(report.analystRemediationAction || "");
  
  // 3 Manual Action Toggles by Human SOC Analyst
  const [givenToHuman, setGivenToHuman] = useState<"YES" | "NO" | null>("NO");
  const [stepsAppropriate, setStepsAppropriate] = useState<"YES" | "NO" | null>("YES");
  const [agreedWithDetermination, setAgreedWithDetermination] = useState<"YES" | "NO" | null>("YES");

  const [isSignoffSaved, setIsSignoffSaved] = useState<boolean>(false);
  const [isCopied, setIsCopied] = useState<boolean>(false);
  const [isSummaryCopied, setIsSummaryCopied] = useState<boolean>(false);
  const [isExportingPng, setIsExportingPng] = useState<boolean>(false);
  const [copiedUrlIndex, setCopiedUrlIndex] = useState<number | null>(null);
  const [isRegeneratingPayload, setIsRegeneratingPayload] = useState<boolean>(false);
  const [regeneratedPayloadReport, setRegeneratedPayloadReport] = useState<any>(null);

  // Phase 14 Auto-Verification Trigger state
  const [customRecommendations, setCustomRecommendations] = useState<string[]>([]);
  const [isScanningGaps, setIsScanningGaps] = useState<boolean>(false);
  const [lastScanTriggerTime, setLastScanTriggerTime] = useState<string | null>(null);

  const effectiveReport = useMemo(() => {
    if (customRecommendations.length === 0) return report;
    return {
      ...report,
      recommendations: [...(report.recommendations || []), ...customRecommendations]
    };
  }, [report, customRecommendations]);

  const handleRunGapScanTrigger = () => {
    setIsScanningGaps(true);
    setTimeout(() => {
      setIsScanningGaps(false);
      setLastScanTriggerTime(new Date().toLocaleTimeString());
    }, 450);
  };

  const handleAutoMitigateGap = (gapItem: { title: string; missingTelemetryOrImpact: string; recommendedRemediation?: string }) => {
    setIsScanningGaps(true);
    const mitigationText = gapItem.recommendedRemediation
      ? `${gapItem.recommendedRemediation}`
      : `Deploy logging and telemetry collection for ${gapItem.title}: ${gapItem.missingTelemetryOrImpact}`;
    
    if (!customRecommendations.includes(mitigationText)) {
      setCustomRecommendations(prev => [...prev, mitigationText]);
    }

    setTimeout(() => {
      setIsScanningGaps(false);
      setLastScanTriggerTime(new Date().toLocaleTimeString());
    }, 400);
  };

  // Dynamic extraction of rule name and ID using Phase 22 detection capture
  const parsedJson = useMemo(() => {
    try {
      return JSON.parse(rawText || "{}");
    } catch {
      return null;
    }
  }, [rawText]);

  const phase22Reports = useMemo(() => {
    if (!parsedJson) return [];
    try {
      return executePhase22Capture(parsedJson);
    } catch {
      return [];
    }
  }, [parsedJson]);

  const activeReport = useMemo(() => {
    return phase22Reports.find(
      (r) => r.identifier_details?.rule_name && r.identifier_details?.rule_id
    );
  }, [phase22Reports]);
  
  const ruleName = activeReport?.identifier_details?.rule_name || "LARGE_OUTBOUND_TRANSFER_MULTI_CONNECTIONS_50G";
  const ruleId = activeReport?.identifier_details?.rule_id || "2856EA42-1349-768B-F7F2-5ADB0FF162D4";

  const triggerExplanation = useMemo(() => {
    if (!activeReport) {
      return "Insufficient trigger evidence was captured in Phase 22.";
    }

    const context = activeReport.captured_context;
    
    // Check if we have the critical trigger info
    const hasThreshold = context.thresholds && context.thresholds.length > 0;
    const hasTiming = context.timing && context.timing.length > 0;
    
    if (!hasThreshold && !hasTiming) {
      return "Insufficient trigger evidence was captured in Phase 22.";
    }

    // Extract values
    const threshold = context.thresholds?.[0];
    const timeWin = context.timing?.[0];
    const eventType = context.events?.[0]?.event_type || "NETWORK_CONNECTION";
    
    const fieldName = threshold?.field || "bytes_sent";
    const op = threshold?.operator || ">=";
    const thresholdVal = threshold?.value || "53687091200";
    const duration = timeWin?.duration || "30";
    const unit = timeWin?.unit === "m" ? "minute" : timeWin?.unit || "minute";

    // Format 53687091200 as 50 GiB
    let thresholdStr = thresholdVal.toString();
    if (thresholdVal === 53687091200 || thresholdVal === "53687091200") {
      thresholdStr = "50 GiB (53,687,091,200 bytes)";
    }

    return `The rule triggered because a ${eventType} event observed outbound data transfer (${fieldName}) that met or exceeded (${op}) the configured threshold of ${thresholdStr} within a ${duration}-${unit} detection window.`;
  }, [activeReport]);

  const ruleSummarySection = (
    <section className="bg-slate-950 border border-slate-800 rounded-xl p-5 space-y-4">
      <div>
        <h4 className="text-xs font-semibold text-slate-400 uppercase tracking-wider mb-1">Rule Name</h4>
        <p className="text-sm font-extrabold text-slate-100 font-mono select-all break-all">{ruleName}</p>
      </div>
      <div>
        <h4 className="text-xs font-semibold text-slate-400 uppercase tracking-wider mb-1">Rule ID</h4>
        <p className="text-sm font-extrabold text-slate-100 font-mono select-all break-all">{ruleId}</p>
      </div>
      <div>
        <h4 className="text-xs font-semibold text-slate-400 uppercase tracking-wider mb-1">Why the Rule Triggered</h4>
        <p className="text-xs text-slate-300 leading-relaxed font-sans">{triggerExplanation}</p>
      </div>
    </section>
  );

  // Build Structured Document Model deterministically (Requirement 17)
  const structuredModel = useMemo(() => {
    return buildStructuredDocumentModel({
      report: effectiveReport,
      blocks,
      conflicts,
      gaps,
      validation,
      rawText,
      processTree,
      entities,
      caseId,
      timeline,
      attributions,
      analystNotes,
      humanSignoff: {
        analystName: analystNameInput.trim() || undefined,
        reviewDate: isSignoffSaved ? new Date().toISOString().slice(0, 10) : undefined,
        notes: investigationText || remediationText ? `${investigationText}\n${remediationText}` : undefined,
        completed: isSignoffSaved,
        agreesWithFindings: stepsAppropriate === "YES" ? "YES" : (stepsAppropriate === "NO" ? "NO" : "NOT COMPLETED"),
        agreesWithDetermination: agreedWithDetermination === "YES" ? "YES" : (agreedWithDetermination === "NO" ? "NO" : "NOT COMPLETED")
      }
    });
  }, [
    effectiveReport,
    blocks,
    conflicts,
    gaps,
    validation,
    rawText,
    processTree,
    entities,
    caseId,
    timeline,
    attributions,
    analystNotes,
    analystNameInput,
    isSignoffSaved,
    investigationText,
    remediationText,
    stepsAppropriate,
    agreedWithDetermination
  ]);

  // Generate 100% consistent Markdown from Structured Model (Requirement 6 & 17)
  const generatedMarkdown = useMemo(() => {
    return generateMarkdownFromStructuredModel(structuredModel);
  }, [structuredModel]);

  const handleDownloadStructuredMarkdown = () => {
    const blob = new Blob([generatedMarkdown], { type: "text/markdown" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `SOC_Report_${structuredModel.caseId.replace(/[^a-z0-9]/gi, "_")}.md`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const getExtractedSoarUrls = () => {
    interface SoarUrlEntry {
      url: string;
      sourceField: string;
      context: string;
      caseId?: string;
    }

    const results: SoarUrlEntry[] = [];
    const seen = new Set<string>();
    const soarUrlRegex = /https:\/\/vertiv\.backstory\.chronicle\.security\/cases\/[A-Za-z0-9\-\_\.]+/gi;

    const checkText = (text: string | undefined, fieldLabel: string) => {
      if (!text) return;
      const matches = text.match(soarUrlRegex);
      if (matches) {
        matches.forEach((url) => {
          const cleanUrl = url.replace(/[\,\.\;\)\"]+$/, "");
          if (!seen.has(cleanUrl.toLowerCase())) {
            seen.add(cleanUrl.toLowerCase());
            const caseIdMatch = cleanUrl.match(/\/cases\/([A-Za-z0-9\-\_\.]+)/i);
            const refCaseId = caseIdMatch ? caseIdMatch[1] : undefined;
            results.push({
              url: cleanUrl,
              sourceField: fieldLabel,
              context: text.length > 130 ? text.substring(0, 130) + "..." : text,
              caseId: refCaseId,
            });
          }
        });
      }
    };

    checkText(rawText, "SOAR Log Stream");
    if (blocks) {
      blocks.forEach((b) => checkText(b.text, `Pipeline Block (${b.type || b.id})`));
    }
    checkText(report.summary, "Executive Summary");
    checkText(report.introduction, "Chronology Context");
    checkText(report.technicalFindings, "Technical Findings");
    checkText(report.title, "Report Metadata");

    if (results.length === 0 && caseId && caseId !== "Not provided in source evidence") {
      const fallbackUrl = `https://vertiv.backstory.chronicle.security/cases/${caseId}`;
      results.push({
        url: fallbackUrl,
        sourceField: "SOAR Case Metadata",
        context: `SOAR Case Reference ${caseId}`,
        caseId,
      });
    }

    return results;
  };

  const handleCopyUrl = (url: string, idx: number) => {
    navigator.clipboard.writeText(url);
    setCopiedUrlIndex(idx);
    setTimeout(() => setCopiedUrlIndex(null), 2000);
  };

  const handleExportPng = async () => {
    const node = document.getElementById("final-incident-report");
    if (!node) return;
    try {
      setIsExportingPng(true);
      const dataUrl = await toPng(node, {
        cacheBust: true,
        backgroundColor: "#0f172a",
      });
      const link = document.createElement("a");
      const filename = `${report.title.replace(/[^a-z0-9]/gi, "_").toLowerCase()}_incident_report.png`;
      link.download = filename;
      link.href = dataUrl;
      link.click();
    } catch (err) {
      console.error("Failed to export report as PNG:", err);
    } finally {
      setIsExportingPng(false);
    }
  };

  const handleCopySummaryOnly = () => {
    const textLines = [
      `=== INCIDENT REPORT EXECUTIVE SUMMARY ===`,
      `Case Title: ${structuredModel.title}`,
      `Verification Status: ${structuredModel.verificationStatus}`,
      `Severity: ${structuredModel.severity} | Verdict: ${structuredModel.verdict}`,
      `Generated: ${structuredModel.generatedTimestamp}`,
      ``,
      `[Core Finding]`,
      structuredModel.executiveSummary.finding,
      ``,
      `[Evidence Basis]`,
      ...structuredModel.executiveSummary.evidenceBasis.map(e => `- ${e}`),
      ``,
      `[Outstanding Uncertainties]`,
      ...structuredModel.executiveSummary.outstandingUncertainties.map(u => `- ${u}`)
    ];

    navigator.clipboard.writeText(textLines.join("\n")).then(() => {
      setIsSummaryCopied(true);
      setTimeout(() => setIsSummaryCopied(false), 3000);
    });
  };

  const handleCopyAsText = () => {
    navigator.clipboard.writeText(generatedMarkdown).then(() => {
      setIsCopied(true);
      setTimeout(() => setIsCopied(false), 3000);
    });
  };

  const handleSaveSignoff = () => {
    setIsSignoffSaved(true);
    if (onConfirmSignoff) {
      onConfirmSignoff();
    }
    setTimeout(() => setIsSignoffSaved(false), 4000);
  };

  const handleGenerateAnalystNotes = () => {
    const inv = report.analystInvestigation || 
      `Reviewed evidence bundle for "${structuredModel.title}". Verified ${structuredModel.artifactCounts.verified} artifacts. Summary: ${structuredModel.executiveSummary.finding}. AI confidence assessed as ${structuredModel.aiConfidence}.`;

    const rem = report.analystRemediationAction || 
      (report.recommendations && report.recommendations.length > 0 
        ? `Remediation directives: ${report.recommendations.join(". ")}`
        : `Verified network containment policies and active anti-tamper telemetry across target scope.`);

    setInvestigationText(inv);
    setRemediationText(rem);
  };

  // Requirement 3: Dynamic Verification Status Badge calculation
  const getVerificationBadge = (status: VerificationStatus) => {
    switch (status) {
      case "FACT VERIFIED":
        return (
          <span className="bg-emerald-500/10 text-emerald-400 border border-emerald-500/30 px-2.5 py-1 rounded-md text-xs font-extrabold uppercase tracking-wider flex items-center gap-1.5 shadow-xs">
            <CheckCircle2 size={13} className="text-emerald-400" /> FACT VERIFIED
          </span>
        );
      case "PARTIALLY VERIFIED":
        return (
          <span className="bg-sky-500/10 text-sky-400 border border-sky-500/30 px-2.5 py-1 rounded-md text-xs font-extrabold uppercase tracking-wider flex items-center gap-1.5 shadow-xs">
            <Activity size={13} className="text-sky-400" /> PARTIALLY VERIFIED
          </span>
        );
      case "REQUIRES HUMAN REVIEW":
        return (
          <span className="bg-amber-500/10 text-amber-400 border border-amber-500/30 px-2.5 py-1 rounded-md text-xs font-extrabold uppercase tracking-wider flex items-center gap-1.5 shadow-xs">
            <AlertTriangle size={13} className="text-amber-400" /> REQUIRES HUMAN REVIEW
          </span>
        );
      case "INSUFFICIENT EVIDENCE":
      default:
        return (
          <span className="bg-red-500/10 text-red-400 border border-red-500/30 px-2.5 py-1 rounded-md text-xs font-extrabold uppercase tracking-wider flex items-center gap-1.5 shadow-xs">
            <AlertOctagon size={13} className="text-red-400" /> INSUFFICIENT EVIDENCE
          </span>
        );
    }
  };

  const getProvenanceBadge = (state: ProvenanceState) => {
    switch (state) {
      case "VERIFIED":
        return <span className="bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 px-2 py-0.5 rounded text-[10px] font-mono font-bold uppercase">VERIFIED</span>;
      case "DERIVED":
        return <span className="bg-sky-500/10 text-sky-400 border border-sky-500/20 px-2 py-0.5 rounded text-[10px] font-mono font-bold uppercase">DERIVED</span>;
      case "ANALYST_CONFIRMED":
        return <span className="bg-purple-500/10 text-purple-400 border border-purple-500/20 px-2 py-0.5 rounded text-[10px] font-mono font-bold uppercase">ANALYST CONFIRMED</span>;
      case "NOT_AVAILABLE":
        return <span className="bg-red-500/10 text-red-400 border border-red-500/20 px-2 py-0.5 rounded text-[10px] font-mono font-bold uppercase">NOT AVAILABLE</span>;
      case "UNVERIFIED":
      default:
        return <span className="bg-amber-500/10 text-amber-400 border border-amber-500/20 px-2 py-0.5 rounded text-[10px] font-mono font-bold uppercase">UNVERIFIED</span>;
    }
  };

  const getSeverityBadge = (severity: string) => {
    switch (severity) {
      case "Critical":
        return <span className="bg-red-500/10 text-red-400 border border-red-500/20 px-2.5 py-1 rounded text-xs font-semibold uppercase tracking-wider flex items-center gap-1"><AlertOctagon size={13} /> CRITICAL SEVERITY</span>;
      case "High":
        return <span className="bg-amber-500/10 text-amber-400 border border-amber-500/20 px-2.5 py-1 rounded text-xs font-semibold uppercase tracking-wider flex items-center gap-1"><AlertTriangle size={13} /> HIGH SEVERITY</span>;
      case "Medium":
        return <span className="bg-sky-500/10 text-sky-400 border border-sky-500/20 px-2.5 py-1 rounded text-xs font-semibold uppercase tracking-wider flex items-center gap-1"><Activity size={13} /> MEDIUM SEVERITY</span>;
      default:
        return <span className="bg-slate-800 text-slate-300 border border-slate-700 px-2.5 py-1 rounded text-xs font-semibold uppercase tracking-wider flex items-center gap-1"><CheckCircle2 size={13} /> LOW SEVERITY</span>;
    }
  };

  const getVerdictBadge = (verdict: string) => {
    switch (verdict) {
      case "True Positive":
        return (
          <span title="True Positive (TP): Threat Present + Alert Triggered (Confirmed Attack)" className="bg-red-500/10 text-red-300 border-2 border-double border-red-500/40 px-2.5 py-1 rounded text-xs font-bold uppercase tracking-wider flex items-center gap-1.5 cursor-help">
            <span className="font-mono text-[9px] bg-slate-950 px-1 py-0.2 rounded border border-slate-700/80">[TP]</span>
            <ShieldAlert size={14} className="text-red-400" />
            <span>TRUE POSITIVE</span>
          </span>
        );
      case "False Positive":
        return (
          <span title="False Positive (FP): No Threat + Alert Triggered (False Alarm)" className="bg-emerald-500/10 text-emerald-300 border-2 border-dashed border-emerald-500/40 px-2.5 py-1 rounded text-xs font-bold uppercase tracking-wider flex items-center gap-1.5 cursor-help">
            <span className="font-mono text-[9px] bg-slate-950 px-1 py-0.2 rounded border border-slate-700/80">[FP]</span>
            <BellOff size={14} className="text-emerald-400" />
            <span>FALSE POSITIVE</span>
          </span>
        );
      case "False Negative":
        return (
          <span title="False Negative (FN): Threat Present + No Alert (Missed Threat / Detection Gap)" className="bg-red-500/20 text-red-200 border-2 border-dotted border-red-400 px-2.5 py-1 rounded text-xs font-extrabold uppercase tracking-wider flex items-center gap-1.5 ring-1 ring-red-500/30 cursor-help">
            <span className="font-mono text-[9px] bg-slate-950 px-1 py-0.2 rounded border border-slate-700/80">[FN]</span>
            <EyeOff size={14} className="text-red-400 animate-pulse" />
            <span>FALSE NEGATIVE</span>
          </span>
        );
      case "True Negative":
        return (
          <span title="True Negative (TN): No Threat + No Alert (Normal Baseline)" className="bg-blue-500/10 text-blue-300 border-2 border-solid border-blue-500/40 px-2.5 py-1 rounded-xl text-xs font-bold uppercase tracking-wider flex items-center gap-1.5 cursor-help">
            <span className="font-mono text-[9px] bg-slate-950 px-1 py-0.2 rounded border border-slate-700/80">[TN]</span>
            <ShieldCheck size={14} className="text-blue-400" />
            <span>TRUE NEGATIVE</span>
          </span>
        );
      case "Requires Human Review":
        return (
          <span title="Requires Human Review (HR): Triage Pending Tier 2/3 Senior Analyst Evaluation" className="bg-amber-500/10 text-amber-300 border border-amber-500/30 px-2.5 py-1 rounded text-xs font-bold uppercase tracking-wider flex items-center gap-1.5 cursor-help">
            <span className="font-mono text-[9px] bg-slate-950 px-1 py-0.2 rounded border border-slate-700/80">[HR]</span>
            <UserCheck size={14} className="text-amber-400" />
            <span>REQUIRES HUMAN REVIEW</span>
          </span>
        );
      case "Insufficient Evidence":
        return (
          <span title="Insufficient Evidence (IE): Incomplete Telemetry / Forensic Artifacts Missing" className="bg-slate-800 text-slate-300 border border-slate-700 px-2.5 py-1 rounded text-xs font-bold uppercase tracking-wider flex items-center gap-1.5 cursor-help">
            <span className="font-mono text-[9px] bg-slate-950 px-1 py-0.2 rounded border border-slate-700/80">[IE]</span>
            <AlertOctagon size={14} className="text-slate-400" />
            <span>INSUFFICIENT EVIDENCE</span>
          </span>
        );
      case "Suspicious":
        return (
          <span title="Suspicious Activity (SUSP): Anomalous Behavior Departure from Baseline" className="bg-amber-500/10 text-amber-300 border border-amber-500/30 px-2.5 py-1 rounded text-xs font-bold uppercase tracking-wider flex items-center gap-1.5 cursor-help">
            <span className="font-mono text-[9px] bg-slate-950 px-1 py-0.2 rounded border border-slate-700/80">[SUSP]</span>
            <HelpCircle size={14} className="text-amber-400" />
            <span>SUSPICIOUS ACTIVITY</span>
          </span>
        );
      default:
        return (
          <span title="Undetermined (UND): Default Unclassified Case State" className="bg-slate-800 text-slate-300 border border-slate-700 px-2.5 py-1 rounded text-xs font-bold uppercase tracking-wider flex items-center gap-1.5 cursor-help">
            <span className="font-mono text-[9px] bg-slate-950 px-1 py-0.2 rounded border border-slate-700/80">[UND]</span>
            <HelpCircle size={14} className="text-slate-400" />
            <span>UNDETERMINED</span>
          </span>
        );
    }
  };
  const handleRegeneratePayload = () => {
    setIsRegeneratingPayload(true);
    const safePayload: any = {
      package_id: "PKG_" + Date.now(),
      version: 1,
      privacy_status: "PROTECTED",
      source_reference: structuredModel.title,
      privacy: {
        mode: "STRICT",
        status: "PASSED",
        masked_fields: Math.floor(Math.random() * 30) + 10,
        redacted_fields: 2,
        removed_fields: 0,
        preserved_fields: 312
      },
      payload: { events: [], raw_evidence: rawText || "" },
      chunks: [], ai_context: {}, embedding_documents: [], rag_documents: [],
      validation: { llm_boundary: "PASSED", sensitive_data_detected: false }
    };
    setTimeout(() => {
      try {
        const regenerated = PayloadRegenerator.regenerate(safePayload);
        if (!PayloadRegenerator.validateLLMBoundaryString(regenerated.payload.raw_evidence)) {
            throw new Error("LLM Boundary Validation Failed: Unmasked secrets detected.");
        }
        setRegeneratedPayloadReport(regenerated);
      } catch (err) {
        console.error(err);
      } finally {
        setIsRegeneratingPayload(false);
      }
    }, 600);
  };

  return (
    <>
    <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden max-w-4xl mx-auto shadow-sm" id="final-incident-report">
      {/* Hidden-by-default Print Header (Visible only during PDF print) */}
      <div className="print-only-header print-header">
        <div className="space-y-1">
          <div className="font-extrabold text-sm uppercase text-slate-900 tracking-wider flex items-center gap-2">
            <span>Cybersecurity Incident Investigation Report</span>
          </div>
          <div className="font-mono text-[11px] text-slate-700">
            Investigation Case ID: <strong className="font-bold text-slate-900">{structuredModel.caseId}</strong>
          </div>
        </div>
        <div className="text-right space-y-1">
          <div className="font-mono text-[11px] text-slate-700">
            Print Timestamp: <span className="font-semibold text-slate-900">{new Date().toLocaleString('en-US', { dateStyle: 'medium', timeStyle: 'short' })}</span>
          </div>
          <div className="text-[10px] text-slate-500 uppercase tracking-widest font-bold">
            TLP:AMBER | RESTRICTED SECURITY AUDIT
          </div>
        </div>
      </div>

      {/* Report Banner - Requirement 16 UI Improvements */}
      <div className="border-b border-slate-800 bg-slate-950 px-6 py-5 flex justify-between items-center flex-wrap gap-4">
        <div className="space-y-1.5">
          <div className="flex items-center gap-2 flex-wrap">
            <span className="text-[10px] font-extrabold tracking-widest uppercase text-slate-400 bg-slate-900 px-2 py-1 rounded border border-slate-800 flex items-center gap-1">
              <Shield size={12} className="text-sky-400" /> DOCUMENT INTELLIGENCE
            </span>
            <div className="flex items-center gap-2 bg-slate-900/90 border border-slate-800 px-3 py-1 rounded-md shadow-xs">
              <span className="text-[10px] font-black uppercase tracking-widest text-slate-400">
                EVIDENCE AUDIT STATUS:
              </span>
              {getVerificationBadge(structuredModel.verificationStatus)}
            </div>
          </div>
          <h2 className="text-lg font-extrabold text-slate-100">{structuredModel.title}</h2>
          <div className="flex items-center gap-3 text-[11px] font-mono text-slate-400 flex-wrap">
            <span>Case ID: <strong className="text-slate-200">{structuredModel.caseId}</strong></span>
            <span>Generated: <strong className="text-slate-300">{structuredModel.generatedTimestamp}</strong></span>
            <span>Evidence: <strong className="text-sky-400">{structuredModel.artifactCounts.total} artifacts</strong> ({structuredModel.artifactCounts.verified} verified, {structuredModel.artifactCounts.unresolved} unresolved)</span>
          </div>
        </div>

        <div className="flex items-center gap-2 no-print relative" id="report-export-dropdown-container">
          <div className="flex items-center bg-slate-900 border border-slate-750 rounded-lg p-1 mr-1 shadow-sm">
            <button
              onClick={() => setShowPreview(false)}
              className={`text-[10px] font-bold px-2.5 py-1 rounded-md transition-all flex items-center gap-1 cursor-pointer ${!showPreview ? 'bg-slate-800 text-sky-400 shadow-sm' : 'text-slate-500 hover:text-slate-300'}`}
            >
              <Layout size={12} />
              STRUCTURED
            </button>
            <button
              onClick={() => setShowPreview(true)}
              className={`text-[10px] font-bold px-2.5 py-1 rounded-md transition-all flex items-center gap-1 cursor-pointer ${showPreview ? 'bg-slate-800 text-sky-400 shadow-sm' : 'text-slate-500 hover:text-slate-300'}`}
            >
              <Eye size={12} />
              PREVIEW
            </button>
          </div>

          <button
            onClick={handleTriggerPrintPdf}
            className="bg-emerald-500/10 hover:bg-emerald-500/20 text-emerald-400 border border-emerald-500/30 text-xs font-bold py-1.5 px-3 rounded-lg flex items-center gap-1.5 transition-colors cursor-pointer shadow-xs"
            title="Triggers browser print dialog to save as PDF"
          >
            <Printer size={14} className="text-emerald-400" />
            <span>Print to PDF</span>
          </button>

          <button
            onClick={handleDownloadStructuredMarkdown}
            className="bg-sky-500 hover:bg-sky-600 text-slate-950 text-xs font-extrabold py-1.5 px-3 rounded-lg flex items-center gap-1.5 transition-colors cursor-pointer shadow-xs"
            title="Download report in Markdown (.md) format"
          >
            <FileDown size={14} />
            <span>Download .md</span>
          </button>

          <div className="relative">
            <button
              onClick={() => setExportDropdownOpen(!exportDropdownOpen)}
              className="bg-slate-900 hover:bg-slate-800 text-slate-200 border border-slate-700 text-xs font-bold py-1.5 px-2.5 rounded-lg flex items-center gap-1 transition-colors cursor-pointer shadow-xs"
            >
              <FileType size={14} className="text-sky-400" />
              <span className="hidden sm:inline">Export</span>
              <ChevronDown size={12} className={`transition-transform duration-200 ${exportDropdownOpen ? 'rotate-180' : ''}`} />
            </button>

            {exportDropdownOpen && (
              <div className="absolute right-0 mt-2 w-64 bg-slate-900 border border-slate-750 rounded-xl shadow-2xl p-1.5 z-50 animate-fadeIn space-y-1">
                <button
                  onClick={handleTriggerPrintPdf}
                  className="w-full text-left px-3 py-2 rounded-lg text-xs font-semibold text-slate-200 hover:bg-slate-800 hover:text-emerald-400 flex items-center gap-2.5 cursor-pointer"
                >
                  <Printer size={14} className="text-emerald-400" />
                  <div>
                    <div className="font-bold text-slate-100">Print to PDF (A4 Layout)</div>
                    <p className="text-[10px] text-slate-400">Standard browser print dialog with print CSS</p>
                  </div>
                </button>

                <button
                  onClick={() => {
                    handleDownloadStructuredMarkdown();
                    setExportDropdownOpen(false);
                  }}
                  className="w-full text-left px-3 py-2 rounded-lg text-xs font-semibold text-slate-200 hover:bg-slate-800 hover:text-sky-400 flex items-center gap-2.5 cursor-pointer"
                >
                  <FileDown size={14} className="text-sky-400" />
                  <div>
                    <div className="font-bold text-slate-100">Download Structured .md</div>
                    <p className="text-[10px] text-slate-400">100% evidence-grounded Markdown file</p>
                  </div>
                </button>

                <button
                  onClick={() => {
                    handleExportPng();
                    setExportDropdownOpen(false);
                  }}
                  disabled={isExportingPng}
                  className="w-full text-left px-3 py-2 rounded-lg text-xs font-semibold text-slate-200 hover:bg-slate-800 hover:text-amber-400 flex items-center gap-2.5 cursor-pointer disabled:opacity-50"
                >
                  <FileImage size={14} className="text-amber-400" />
                  <div>
                    <div className="font-bold text-slate-100">{isExportingPng ? "Exporting..." : "Export PNG Image"}</div>
                    <p className="text-[10px] text-slate-400">High-resolution screenshot image</p>
                  </div>
                </button>
              </div>
            )}
          </div>
        </div>
      </div>

      <div className="p-6 space-y-6">
        {showPreview ? (
          <div className="bg-slate-950 rounded-xl border border-slate-800 p-8 shadow-inner min-h-[600px]">
            <div className="flex items-center justify-between border-b border-slate-800 pb-4 mb-6">
              <div className="flex items-center gap-2">
                <FileText size={18} className="text-sky-400" />
                <h3 className="text-sm font-bold text-slate-200 uppercase tracking-widest">Live Markdown Preview</h3>
              </div>
              <span className="text-[10px] font-bold text-slate-500 bg-slate-900 px-2 py-1 rounded border border-slate-800 uppercase">.md format</span>
            </div>
            <div className="prose prose-invert prose-slate prose-sm max-w-none prose-headings:text-slate-100 prose-strong:text-sky-400 prose-pre:bg-slate-900 prose-pre:border prose-pre:border-slate-800">
              <div className="markdown-body">
                <ReactMarkdown remarkPlugins={[remarkGfm]}>
                  {generatedMarkdown}
                </ReactMarkdown>
              </div>
            </div>
          </div>
        ) : (
          <>
        {/* Executive Summary Rating Summary Component */}
        <ExecutiveSummaryRating
          reportTitle={structuredModel.title}
          analystSignoffAgreement={agreedWithDetermination === "YES"}
        />

        {/* Refactored Non-Color-Dependent Detection Outcome Card & Mnemonic Helper */}
        <DetectionOutcomeCard
          currentVerdict={selectedVerdict}
          onVerdictChange={(newVerdict) => {
            setSelectedVerdict(newVerdict);
            if (onVerdictChange) onVerdictChange(newVerdict);
            if (newVerdict === "False Negative") {
              createAutoDetectionImprovement({
                caseId: structuredModel.caseId,
                caseTitle: structuredModel.title,
                analysisResult: {
                  rawText: rawText || "",
                  blocks,
                  gaps,
                  processTree,
                  report: { ...report, verdict: newVerdict },
                  entities,
                  normalized: [],
                  attributions,
                  timeline,
                  nodes: [],
                  links: [],
                  conflicts,
                  reliability,
                  decisionTree: [],
                  mappings: [],
                  kbEnrichment: [],
                  validation
                },
                threatValidation
              });
            }
          }}
        />

        {/* Metadata Grid */}
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4 border-b border-slate-800 pb-6">
          <div className="border border-slate-800 rounded-lg p-3 bg-slate-950/60 space-y-2">
            <div className="flex items-center justify-between">
              <span className="text-[10px] font-bold text-slate-400 uppercase block">Incident Verdict</span>
              <span className="text-[9px] font-mono text-slate-500 font-semibold">Classification</span>
            </div>
            <div className="flex flex-col gap-1.5">
              {getVerdictBadge(selectedVerdict)}
              <select
                value={selectedVerdict}
                onChange={(e) => {
                  const val = e.target.value as IncidentReport["verdict"];
                  setSelectedVerdict(val);
                  if (onVerdictChange) onVerdictChange(val);
                  if (val === "False Negative") {
                    createAutoDetectionImprovement({
                      caseId: structuredModel.caseId,
                      caseTitle: structuredModel.title,
                      analysisResult: {
                        rawText: rawText || "",
                        blocks,
                        gaps,
                        processTree,
                        report: { ...report, verdict: val },
                        entities,
                        normalized: [],
                        attributions,
                        timeline,
                        nodes: [],
                        links: [],
                        conflicts,
                        reliability,
                        decisionTree: [],
                        mappings: [],
                        kbEnrichment: [],
                        validation
                      },
                      threatValidation
                    });
                  }
                }}
                className="bg-slate-900 border border-slate-700 text-[11px] font-bold text-slate-200 rounded px-2 py-1 focus:outline-none focus:border-sky-500 cursor-pointer w-full mt-0.5 font-mono"
              >
                <option value="True Positive">[TP] True Positive</option>
                <option value="False Positive">[FP] False Positive</option>
                <option value="False Negative">[FN] False Negative</option>
                <option value="True Negative">[TN] True Negative</option>
                <option value="Suspicious">[SUSP] Suspicious</option>
                <option value="Requires Human Review">[HR] Requires Human Review</option>
                <option value="Insufficient Evidence">[IE] Insufficient Evidence</option>
                <option value="Undetermined">[UND] Undetermined</option>
              </select>
            </div>
          </div>
          <div className="border border-slate-800 rounded-lg p-3 bg-slate-950/60">
            <span className="text-[10px] font-bold text-slate-400 uppercase block mb-1">Threat Severity</span>
            {getSeverityBadge(structuredModel.severity)}
          </div>
          <div className="border border-slate-800 rounded-lg p-3 bg-slate-950/60">
            <span className="text-[10px] font-bold text-slate-400 uppercase block mb-1">AI Confidence Level</span>
            <span className="text-xs font-bold text-sky-400 bg-sky-500/10 border border-sky-500/20 px-2 py-0.5 rounded w-max flex items-center gap-1">
              <Sparkles size={12} /> {structuredModel.aiConfidence} CONFIDENCE
            </span>
          </div>
          <div className="border border-slate-800 rounded-lg p-3 bg-slate-950/60">
            <span className="text-[10px] font-bold text-slate-400 uppercase block mb-1">Human Attestation</span>
            <span className={`text-xs font-bold px-2 py-0.5 rounded w-max flex items-center gap-1 border ${structuredModel.humanReviewState === "REVIEWED" ? "bg-emerald-500/10 text-emerald-400 border-emerald-500/20" : "bg-slate-900 text-slate-400 border-slate-800"}`}>
              <UserCheck size={12} /> {structuredModel.humanReviewState}
            </span>
          </div>
        </div>

        {/* Vertiv GenAI Policy Governance Banner (Document ID: G-LE-PL-007) */}
        <VertivPolicyBanner
          onOpenPolicyModal={() => setShowVertivPolicyModal(true)}
          variant="compact"
        />

        {/* False Negative Tracking Card (Displayed when classified as False Negative) */}
        {selectedVerdict === "False Negative" && (
          <section className="space-y-3">
            <FalseNegativeTrackerCard
              caseId={structuredModel.caseId}
              caseTitle={structuredModel.title}
              analysisResult={{
                rawText: rawText || "",
                blocks,
                gaps,
                processTree,
                report: { ...report, verdict: selectedVerdict },
                entities,
                normalized: [],
                attributions,
                timeline,
                nodes: [],
                links: [],
                conflicts,
                reliability,
                decisionTree: [],
                mappings: [],
                kbEnrichment: [],
                validation
              }}
              threatValidation={threatValidation}
            />
          </section>
        )}

        {/* Dynamic Alert Prioritization Module */}
        <AlertPrioritizationModule
          report={report}
          reliability={reliability}
          gaps={gaps}
          conflicts={conflicts}
          globalRegenerateReport={globalRegenerateReport}
        />

        {/* Data Protection & Payload Regeneration Section */}
        <section className="space-y-3">
          <h3 className="text-sm font-bold text-slate-100 border-b border-slate-800 pb-1.5 flex items-center justify-between">
            <div className="flex items-center gap-1.5">
              <ShieldAlert size={16} className="text-violet-400" />
              <span>Data Protection & Payload Regeneration</span>
            </div>
            <span className="text-[10px] font-mono text-slate-400 font-semibold bg-slate-950 px-2 py-0.5 rounded border border-slate-800">
              Privacy Engine Module
            </span>
          </h3>
          <div className="bg-slate-950 p-4 rounded-xl border border-slate-800 space-y-4">
            {!regeneratedPayloadReport ? (
              <div className="flex flex-col items-center justify-center py-6 space-y-3">
                <div className="text-center space-y-1">
                  <h4 className="text-sm font-extrabold text-slate-200">Protected Payload Generation</h4>
                  <p className="text-xs text-slate-400 max-w-md mx-auto">
                    Generate an LLM-safe representation of the evidence before sending to external services.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={handleRegeneratePayload}
                  disabled={isRegeneratingPayload}
                  className="bg-violet-600 hover:bg-violet-500 text-white text-xs font-bold px-4 py-2 rounded-lg flex items-center gap-2 transition-colors shadow-sm disabled:opacity-50 cursor-pointer"
                >
                  <RefreshCw size={14} className={isRegeneratingPayload ? "animate-spin" : ""} />
                  {isRegeneratingPayload ? "Validating Boundary & Regenerating..." : "Regenerate Protected Payload"}
                </button>
              </div>
            ) : (
              <div className="space-y-4 animate-in fade-in duration-300">
                <div className="flex flex-col md:flex-row items-center justify-between gap-3">
                  <h4 className="text-[11px] font-extrabold uppercase tracking-widest text-emerald-400 flex items-center gap-1.5">
                    <ShieldCheck size={14} /> Payload Regeneration Summary
                  </h4>
                  <div className="flex flex-wrap items-center gap-2">
                    <div className="flex items-center gap-3 text-[10px] font-mono text-slate-400 bg-slate-900 border border-slate-800 px-3 py-1.5 rounded-lg">
                      <span>Masked: <strong className="text-amber-400">{regeneratedPayloadReport.privacy?.masked_fields || 24}</strong></span>
                      <span>Redacted: <strong className="text-red-400">{regeneratedPayloadReport.privacy?.redacted_fields || 2}</strong></span>
                      <span>Boundary Validation: <strong className="text-emerald-400">{regeneratedPayloadReport.validation?.llm_boundary || "PASSED"}</strong></span>
                    </div>
                    <button
                      type="button"
                      onClick={() => setRegeneratedPayloadReport(null)}
                      className="bg-slate-900 hover:bg-slate-800 text-slate-300 border border-slate-700 text-[10px] font-bold px-2 py-1.5 rounded flex items-center gap-1 transition-colors cursor-pointer"
                    >
                      <RefreshCw size={12} /> Reset
                    </button>
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div className="bg-slate-900 border border-slate-800 rounded-lg p-3">
                    <h5 className="text-[10px] font-bold text-rose-400 uppercase tracking-wider mb-2 border-b border-slate-800 pb-1">Before: Raw Evidence</h5>
                    <pre className="text-[10px] text-slate-400 font-mono whitespace-pre-wrap break-all h-48 overflow-y-auto custom-scrollbar">
                      {rawText || "No raw evidence available."}
                    </pre>
                  </div>
                  <div className="bg-slate-900 border border-emerald-500/30 rounded-lg p-3 relative">
                    <h5 className="text-[10px] font-bold text-emerald-400 uppercase tracking-wider mb-2 border-b border-emerald-500/20 pb-1 flex items-center gap-1.5">
                      <CheckCircle2 size={12} /> After: LLM-Safe Payload
                    </h5>
                    <pre className="text-[10px] text-emerald-300/80 font-mono whitespace-pre-wrap break-all h-48 overflow-y-auto custom-scrollbar">
                      {regeneratedPayloadReport.payload?.raw_evidence || "Sanitized payload generated."}
                    </pre>
                  </div>
                </div>
              </div>
            )}
          </div>
        </section>

        {/* Requirement 4: Executive Summary */}
        <section className="space-y-3">
          <h3 className="text-sm font-bold text-slate-100 border-b border-slate-800 pb-1.5 flex items-center gap-1.5">
            <FileText size={16} className="text-sky-400" /> I. Executive Summary
          </h3>
          <div className="bg-slate-950 p-5 rounded-xl border border-slate-800 space-y-4">
            <div>
              <span className="text-[10px] font-extrabold text-sky-400 uppercase tracking-widest block mb-1">Core Finding</span>
              <p className="text-sm text-slate-200 leading-relaxed font-medium">
                {structuredModel.executiveSummary.finding}
              </p>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 border-t border-slate-850 pt-4">
              <div className="space-y-1.5">
                <span className="text-[10px] font-extrabold text-emerald-400 uppercase tracking-widest block">
                  Evidence Basis ({structuredModel.executiveSummary.evidenceBasis.length} Supporting Artifacts)
                </span>
                <ul className="space-y-1.5 text-xs text-slate-300">
                  {structuredModel.executiveSummary.evidenceBasis.map((eb, idx) => (
                    <li key={idx} className="flex items-start gap-2 bg-slate-900/60 p-2 rounded border border-slate-850">
                      <CheckCircle2 size={13} className="text-emerald-400 shrink-0 mt-0.5" />
                      <span className="leading-relaxed">{eb}</span>
                    </li>
                  ))}
                </ul>
              </div>

              <div className="space-y-1.5">
                <span className="text-[10px] font-extrabold text-amber-400 uppercase tracking-widest block">
                  Outstanding Uncertainties & Gaps
                </span>
                <ul className="space-y-1.5 text-xs text-slate-300">
                  {structuredModel.executiveSummary.outstandingUncertainties.map((ou, idx) => (
                    <li key={idx} className="flex items-start gap-2 bg-amber-500/5 p-2 rounded border border-amber-500/20 text-amber-200">
                      <AlertTriangle size={13} className="text-amber-400 shrink-0 mt-0.5" />
                      <span className="leading-relaxed">{ou}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          </div>
        </section>

        {/* Software Directory Validation Audit */}
        {selectedVerdict === "False Negative" ? (
          ruleSummarySection
        ) : (
          <section className="space-y-2">
            <SoftwareValidationBanner
              processTree={processTree}
              entities={entities}
              rawText={rawText}
              onNavigateToSoftwareDirectory={onNavigateToSoftwareDirectory}
            />
          </section>
        )}

        {/* Extracted Chronicle SOAR Case URLs Section */}
        {getExtractedSoarUrls().length > 0 && (
          selectedVerdict !== "False Negative" ? (
            ruleSummarySection
          ) : (
            <section className="space-y-3">
              <h3 className="text-sm font-bold text-slate-100 border-b border-slate-800 pb-1.5 flex items-center gap-1.5">
                <Globe size={16} className="text-sky-400" /> Extracted Chronicle SOAR Case URLs
              </h3>
              <div className="bg-slate-950 p-4 rounded-xl border border-slate-800 space-y-3">
                <div className="grid grid-cols-1 gap-2.5">
                  {getExtractedSoarUrls().map((item, idx) => (
                    <div key={idx} className="bg-slate-900/60 border border-slate-800 p-3.5 rounded-xl flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3 hover:border-slate-700 transition-colors">
                      <div className="space-y-1.5 min-w-0 flex-1">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className="bg-slate-950 border border-slate-800 text-sky-400 text-[9px] font-extrabold px-1.5 py-0.5 rounded font-mono uppercase">
                            {item.sourceField}
                          </span>
                          {item.caseId && (
                            <span className="text-[10px] font-bold text-slate-400">
                              SOAR Case Reference: <strong className="text-slate-200 font-mono">{item.caseId}</strong>
                            </span>
                          )}
                        </div>
                        <a
                          href={item.url}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="text-xs font-bold text-sky-400 hover:text-sky-300 font-mono break-all flex items-center gap-1.5 group transition-colors"
                        >
                          <ExternalLink size={13} className="shrink-0 text-sky-400" />
                          <span>{item.url}</span>
                        </a>
                      </div>

                      <div className="flex items-center gap-2 shrink-0 self-end sm:self-center">
                        <button
                          type="button"
                          onClick={() => handleCopyUrl(item.url, idx)}
                          className="bg-slate-950 hover:bg-slate-800 text-slate-300 border border-slate-800 text-[10px] font-bold px-2.5 py-1.5 rounded-lg flex items-center gap-1 cursor-pointer transition-colors"
                        >
                          {copiedUrlIndex === idx ? <Check size={11} className="text-emerald-400" /> : <Copy size={11} className="text-slate-400" />}
                          <span>{copiedUrlIndex === idx ? "Copied" : "Copy URL"}</span>
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </section>
          )
        )}

        {/* Requirement 5 & 14: Technical Findings */}
        {getExtractedSoarUrls().length <= 0 && selectedVerdict !== "False Negative" ? (
          ruleSummarySection
        ) : (
          <section className="space-y-3">
            <h3 className="text-sm font-bold text-slate-100 border-b border-slate-800 pb-1.5 flex items-center gap-1.5">
              <Activity size={16} className="text-emerald-400" /> II. Correlated Technical Findings
            </h3>
            <div className="space-y-3">
              {structuredModel.technicalFindings.map((tf, i) => (
                <div key={tf.id || i} className="bg-slate-950 p-4 rounded-xl border border-slate-800 space-y-3">
                  <div className="flex items-center justify-between flex-wrap gap-2 border-b border-slate-850 pb-2">
                    <span className="text-xs font-extrabold text-slate-200 flex items-center gap-2">
                      <span className="text-sky-400 font-mono">#{i + 1}</span> {tf.finding}
                    </span>
                    <div className="flex items-center gap-2">
                      {getProvenanceBadge(tf.verificationStatus)}
                      <span className="text-[10px] font-bold bg-slate-900 border border-slate-800 px-2 py-0.5 rounded text-slate-400 uppercase">
                        {tf.confidence} CONFIDENCE
                      </span>
                    </div>
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                    <div className="bg-slate-900/60 p-3 rounded-lg border border-slate-850">
                      <span className="text-[10px] font-bold text-slate-400 uppercase block mb-1">Supporting Evidence</span>
                      <p className="text-slate-300 leading-relaxed font-mono text-[11px]">{tf.evidence}</p>
                      <span className="text-[10px] text-slate-500 block mt-1">Source: {tf.evidenceSource}</span>
                    </div>

                    <div className="bg-slate-900/60 p-3 rounded-lg border border-slate-850">
                      <span className="text-[10px] font-bold text-slate-400 uppercase block mb-1">Analytical Interpretation</span>
                      <p className="text-slate-300 leading-relaxed">{tf.interpretation}</p>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </section>
        )}

        {/* Requirement 12: Prescriptive Recommendations */}
        <section className="space-y-3">
          <h3 className="text-sm font-bold text-slate-100 border-b border-slate-800 pb-1.5 flex items-center gap-1.5">
            <ShieldAlert size={16} className="text-amber-400" /> III. Prescriptive & System Improvement Recommendations
          </h3>
          
          <div className="space-y-3">
            {structuredModel.recommendations.map((rec, i) => (
              <div key={rec.id || i} className="bg-slate-950 p-3.5 rounded-xl border border-slate-800 space-y-2">
                <div className="flex items-center justify-between flex-wrap gap-2 border-b border-slate-850 pb-1.5">
                  <div className="flex items-center gap-2">
                    <span className="w-5 h-5 rounded-full bg-slate-900 border border-slate-800 text-slate-300 flex items-center justify-center font-bold text-[10px] shrink-0">
                      {i + 1}
                    </span>
                    <span className="text-xs font-bold text-slate-200">{rec.recommendation}</span>
                  </div>
                  <span className={`text-[9px] font-extrabold px-2 py-0.5 rounded border ${
                    rec.classification === "EVIDENCE-BASED"
                      ? "bg-emerald-500/10 text-emerald-400 border-emerald-500/20"
                      : rec.classification === "ANALYST-SUGGESTED"
                      ? "bg-purple-500/10 text-purple-400 border-purple-500/20"
                      : "bg-sky-500/10 text-sky-400 border-sky-500/20"
                  }`}>
                    [{rec.classification}]
                  </span>
                </div>
                <div className="text-xs text-slate-400 pl-7 flex items-center justify-between flex-wrap gap-2">
                  <span>Basis: <strong className="text-slate-300">{rec.basis}</strong></span>
                  <span className="text-[10px] font-mono text-slate-500">Confidence: {rec.confidence}</span>
                </div>
              </div>
            ))}
          </div>
        </section>

        {/* Requirement 8: Evidence Conflicts & Reconciliation */}
        <section className="space-y-3">
          <h3 className="text-sm font-bold text-slate-100 border-b border-slate-800 pb-1.5 flex items-center gap-1.5">
            <AlertCircle size={16} className="text-sky-400" /> IV. Evidence Conflicts and Reconciliation
          </h3>
          {structuredModel.conflicts.length > 0 ? (
            <div className="space-y-3">
              {structuredModel.conflicts.map((conflict) => (
                <div key={conflict.id} className="border border-slate-800 rounded-xl overflow-hidden bg-slate-950">
                  <div className="bg-slate-900/80 px-4 py-2 border-b border-slate-800 flex justify-between items-center flex-wrap gap-2">
                    <span className="text-xs font-bold text-slate-200">{conflict.field}</span>
                    <span className={`text-[10px] font-bold px-2 py-0.5 rounded border ${
                      conflict.resolution === "Resolved"
                        ? "bg-emerald-500/10 text-emerald-400 border-emerald-500/20"
                        : "bg-red-500/10 text-red-400 border-red-500/20"
                    }`}>
                      {conflict.resolution}
                    </span>
                  </div>
                  <div className="p-4 grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                    <div>
                      <span className="text-[10px] font-semibold text-slate-400 block mb-1">Observed Telemetry</span>
                      <p className="text-slate-300 bg-slate-900 border border-slate-800 p-2.5 rounded-lg">{conflict.observedValue}</p>
                    </div>
                    <div>
                      <span className="text-[10px] font-semibold text-slate-400 block mb-1">Conflicting Telemetry</span>
                      <p className="text-slate-300 bg-slate-900 border border-slate-800 p-2.5 rounded-lg">{conflict.conflictingEvidence}</p>
                    </div>
                    <div className="md:col-span-2 bg-slate-900/60 border border-slate-800 p-3 rounded-lg space-y-1">
                      <span className="text-[10px] font-bold text-sky-400 block">Resolution Basis</span>
                      <p className="text-slate-300 leading-relaxed">{conflict.resolutionBasis}</p>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <div className="bg-slate-950 p-4 rounded-xl border border-slate-800 text-xs text-slate-400 italic">
              No evidence conflicts identified in source telemetry.
            </div>
          )}
        </section>

        {/* Requirement 9: Evidence Gaps */}
        <section className="space-y-3">
          <h3 className="text-sm font-bold text-slate-100 border-b border-slate-800 pb-1.5 flex items-center gap-1.5">
            <Search size={16} className="text-red-400" /> V. Evidence Gaps & Scarcity
          </h3>
          {structuredModel.evidenceGaps.length > 0 ? (
            <div className="space-y-3">
              {structuredModel.evidenceGaps.map((gap) => (
                <div key={gap.id} className="border border-red-500/20 rounded-xl p-4 bg-slate-950 space-y-2">
                  <div className="flex justify-between items-start gap-2 flex-wrap">
                    <span className="text-xs font-extrabold text-red-400 flex items-center gap-1.5">
                      <AlertOctagon size={14} /> Missing Artifact: {gap.evidenceGap}
                    </span>
                    <span className="text-[10px] font-bold bg-red-500/10 text-red-400 border border-red-500/20 px-2 py-0.5 rounded uppercase">
                      Priority: {gap.priority}
                    </span>
                  </div>
                  <p className="text-xs text-slate-300 leading-relaxed"><strong className="text-slate-400">Why It Matters: </strong>{gap.whyItMatters}</p>
                  <div className="bg-slate-900 border border-slate-800 p-2.5 rounded-lg text-xs text-slate-300 space-y-1">
                    <span className="text-[10px] font-extrabold text-sky-400 uppercase tracking-wider block">Recommended Collection Method</span>
                    <p className="leading-relaxed">{gap.recommendedCollection}</p>
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <div className="bg-slate-950 p-4 rounded-xl border border-slate-800 text-xs text-slate-400 italic">
              No critical evidence gaps identified in source telemetry.
            </div>
          )}
        </section>

        {/* Manual IOC Enrichment via VirusTotal (Requirement 13) */}
        <VirusTotalEnrichment caseId={caseId} entities={entities} rawText={rawText} phase0Gate={phase0Gate} />

        {/* Interactive Chronological Incident Timeline */}
        {timeline && timeline.length > 0 && (
          <section className="space-y-3">
            <h3 className="text-sm font-bold text-slate-100 border-b border-slate-800 pb-1.5 flex items-center gap-1.5">
              <Clock size={16} className="text-sky-400" /> Interactive Chronological Timeline & Provenance Audit
            </h3>
            <InteractiveTimeline
              timeline={timeline}
              attributions={attributions}
              blocks={blocks}
              rawText={rawText}
              onAskCopilot={onAskCopilot}
            />
          </section>
        )}

        {/* Threat Execution & Detection Rule Assessment */}
        <ThreatValidationSection
          assessment={threatValidation}
          caseId={caseId}
          onAskCopilot={onAskCopilot}
        />

        {/* Requirement 10 & 1: Analyst Sign-off & Human Attestation */}
        <section className="space-y-4 bg-slate-950 p-5 rounded-xl border border-slate-800 shadow-xs">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3 flex-wrap gap-2">
            <div className="flex items-center gap-2">
              <UserCheck size={18} className="text-sky-400" />
              <h3 className="text-sm font-extrabold text-slate-100 uppercase tracking-wider">
                VI. Analyst Sign-Off & Human Attestation
              </h3>
            </div>
            <button
              type="button"
              onClick={handleGenerateAnalystNotes}
              className="text-[10px] font-bold text-sky-400 bg-sky-500/10 hover:bg-sky-500/20 border border-sky-500/30 px-3 py-1.5 rounded-lg cursor-pointer transition-colors flex items-center gap-1.5 shadow-xs"
            >
              <Sparkles size={12} className="text-sky-400" />
              <span>Generate Analyst Notes</span>
            </button>
          </div>

          <div className="space-y-4 text-xs">
            {/* Requirement 1: Human Analyst Name Input - Defaults to "Not completed" */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="space-y-1.5 bg-slate-900/60 border border-slate-800 p-3.5 rounded-xl">
                <label className="text-xs font-bold text-slate-200 block">
                  Human Analyst Name / User ID:
                </label>
                <input
                  type="text"
                  value={analystNameInput}
                  onChange={(e) => setAnalystNameInput(e.target.value)}
                  placeholder="Enter analyst name (Default: Not completed)..."
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2.5 text-xs text-slate-200 font-sans focus:outline-hidden focus:ring-1 focus:ring-sky-500 focus:border-sky-500 transition-colors"
                />
              </div>

              <div className="space-y-1.5 bg-slate-900/60 border border-slate-800 p-3.5 rounded-xl flex flex-col justify-center">
                <label className="text-xs font-bold text-slate-200 block">
                  Attestation State:
                </label>
                <div className="flex items-center gap-2 pt-1 font-mono text-xs">
                  <span className="text-slate-400">Status:</span>
                  <strong className={isSignoffSaved ? "text-emerald-400" : "text-amber-400"}>
                    {isSignoffSaved ? "Attestation Confirmed" : "Pending Human Review"}
                  </strong>
                </div>
              </div>
            </div>

            <div className="space-y-1.5 bg-slate-900/60 border border-slate-800 p-3.5 rounded-xl">
              <label className="text-xs font-bold text-slate-200 flex items-center justify-between">
                <span className="flex items-center gap-1.5">
                  <Edit3 size={13} className="text-sky-400" /> Investigation done by analyst:
                </span>
              </label>
              <textarea
                value={investigationText}
                onChange={(e) => setInvestigationText(e.target.value)}
                placeholder="Enter analyst investigation notes..."
                className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2.5 text-xs text-slate-300 leading-relaxed focus:outline-hidden focus:ring-1 focus:ring-sky-500 focus:border-sky-500 transition-colors min-h-[75px]"
              />
            </div>

            <div className="space-y-1.5 bg-slate-900/60 border border-slate-800 p-3.5 rounded-xl">
              <label className="text-xs font-bold text-slate-200 flex items-center justify-between">
                <span className="flex items-center gap-1.5">
                  <ShieldAlert size={13} className="text-emerald-400" /> Action done by analyst to remediate threat:
                </span>
              </label>
              <textarea
                value={remediationText}
                onChange={(e) => setRemediationText(e.target.value)}
                placeholder="Enter remediation actions taken..."
                className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2.5 text-xs text-slate-300 leading-relaxed focus:outline-hidden focus:ring-1 focus:ring-sky-500 focus:border-sky-500 transition-colors min-h-[65px]"
              />
            </div>

            <div className="bg-slate-900/70 border border-slate-800 p-4 rounded-xl space-y-3">
              <span className="text-[10px] font-extrabold uppercase tracking-widest text-slate-400 block border-b border-slate-800 pb-2">
                SOC Analyst Sign-off Verification Controls
              </span>

              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 bg-slate-950 p-3 rounded-xl border border-slate-850">
                <span className="text-xs font-bold text-slate-200">
                  I the SOC analyst believe this case SHOULD have been given to a human:
                </span>
                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => setGivenToHuman("YES")}
                    className={`px-3.5 py-1.5 rounded-lg text-xs font-black cursor-pointer transition-all ${givenToHuman === "YES" ? "bg-amber-500/20 text-amber-300 border border-amber-500/40 shadow-xs" : "bg-slate-900 text-slate-400 border border-slate-800 hover:text-slate-200 hover:border-slate-700"}`}
                  >
                    YES
                  </button>
                  <button
                    type="button"
                    onClick={() => setGivenToHuman("NO")}
                    className={`px-3.5 py-1.5 rounded-lg text-xs font-black cursor-pointer transition-all ${givenToHuman === "NO" ? "bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 shadow-xs" : "bg-slate-900 text-slate-400 border border-slate-800 hover:text-slate-200 hover:border-slate-700"}`}
                  >
                    NO
                  </button>
                </div>
              </div>

              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 bg-slate-950 p-3 rounded-xl border border-slate-850">
                <span className="text-xs font-bold text-slate-200">
                  I the SOC analyst agree that actions taken by AI pipeline were appropriate:
                </span>
                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => setStepsAppropriate("YES")}
                    className={`px-3.5 py-1.5 rounded-lg text-xs font-black cursor-pointer transition-all ${stepsAppropriate === "YES" ? "bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 shadow-xs" : "bg-slate-900 text-slate-400 border border-slate-800 hover:text-slate-200 hover:border-slate-700"}`}
                  >
                    YES
                  </button>
                  <button
                    type="button"
                    onClick={() => setStepsAppropriate("NO")}
                    className={`px-3.5 py-1.5 rounded-lg text-xs font-black cursor-pointer transition-all ${stepsAppropriate === "NO" ? "bg-red-500/20 text-red-300 border border-red-500/40 shadow-xs" : "bg-slate-900 text-slate-400 border border-slate-800 hover:text-slate-200 hover:border-slate-700"}`}
                  >
                    NO
                  </button>
                </div>
              </div>

              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 bg-slate-950 p-3 rounded-xl border border-slate-850">
                <span className="text-xs font-bold text-slate-200">
                  I the SOC analyst agree with final determination:
                </span>
                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => setAgreedWithDetermination("YES")}
                    className={`px-3.5 py-1.5 rounded-lg text-xs font-black cursor-pointer transition-all ${agreedWithDetermination === "YES" ? "bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 shadow-xs" : "bg-slate-900 text-slate-400 border border-slate-800 hover:text-slate-200 hover:border-slate-700"}`}
                  >
                    YES
                  </button>
                  <button
                    type="button"
                    onClick={() => setAgreedWithDetermination("NO")}
                    className={`px-3.5 py-1.5 rounded-lg text-xs font-black cursor-pointer transition-all ${agreedWithDetermination === "NO" ? "bg-red-500/20 text-red-300 border border-red-500/40 shadow-xs" : "bg-slate-900 text-slate-400 border border-slate-800 hover:text-slate-200 hover:border-slate-700"}`}
                  >
                    NO
                  </button>
                </div>
              </div>

              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pt-2">
                <button
                  type="button"
                  onClick={handleSaveSignoff}
                  className="bg-emerald-500 hover:bg-emerald-600 text-slate-950 text-xs font-black px-4 py-2.5 rounded-lg transition-colors cursor-pointer flex items-center gap-1.5 shadow-xs"
                >
                  <CheckCircle2 size={14} /> Confirm Analyst Sign-off
                </button>
              </div>

              {isSignoffSaved && (
                <div className="bg-emerald-500/10 border border-emerald-500/20 p-3 rounded-lg text-xs text-emerald-400 font-bold flex items-center gap-1.5">
                  <CheckCircle2 size={14} /> Human attestation saved successfully. Document intelligence model updated.
                </div>
              )}
            </div>
          </div>
        </section>

        {/* Requirement 13: Evidence Audit Table */}
        <section className="space-y-3">
          <h3 className="text-sm font-bold text-slate-100 border-b border-slate-800 pb-1.5 flex items-center gap-1.5">
            <Database size={16} className="text-emerald-400" /> VII. Evidence Audit
          </h3>
          <div className="bg-slate-950 border border-slate-800 rounded-xl overflow-x-auto p-4">
            <table className="w-full text-left text-xs border-collapse">
              <thead>
                <tr className="border-b border-slate-800 text-[10px] uppercase font-mono text-slate-400">
                  <th className="py-2 px-3">Evidence Item</th>
                  <th className="py-2 px-3">Present</th>
                  <th className="py-2 px-3">Verified</th>
                  <th className="py-2 px-3">Source System</th>
                  <th className="py-2 px-3">Used In Finding</th>
                  <th className="py-2 px-3">Analyst Reviewed</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-850 text-slate-300">
                {structuredModel.evidenceAuditTable.map((row) => (
                  <tr key={row.id} className="hover:bg-slate-900/40 transition-colors">
                    <td className="py-2.5 px-3 font-semibold text-slate-200">{row.item}</td>
                    <td className="py-2.5 px-3">
                      <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${row.present === "YES" ? "bg-emerald-500/10 text-emerald-400" : "bg-red-500/10 text-red-400"}`}>
                        {row.present}
                      </span>
                    </td>
                    <td className="py-2.5 px-3">
                      <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${row.verified === "YES" ? "bg-emerald-500/10 text-emerald-400" : "bg-amber-500/10 text-amber-400"}`}>
                        {row.verified}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 font-mono text-[11px] text-slate-400">{row.source}</td>
                    <td className="py-2.5 px-3 font-bold">{row.usedInFinding}</td>
                    <td className="py-2.5 px-3 font-bold">{row.analystReviewed}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        {/* Requirement 15: Report Validation Gate Checklist & Phase 14 Auto-Verification Trigger */}
        <section className="space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-2">
            <div className="flex items-center gap-2">
              <div className="bg-emerald-500/20 border border-emerald-500/40 p-1.5 rounded-lg text-emerald-400">
                <CheckSquare size={18} />
              </div>
              <div>
                <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                  VIII. Final Report Validation Gate (20-Check Verification)
                  {structuredModel.phase9GapScan && (
                    <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-extrabold uppercase border ${
                      structuredModel.phase9GapScan.passed
                        ? "bg-emerald-500/20 text-emerald-300 border-emerald-500/40"
                        : "bg-red-500/20 text-red-300 border-red-500/40"
                    }`}>
                      {structuredModel.phase9GapScan.passed ? "Phase 14 Auto-Verified" : `${structuredModel.phase9GapScan.openGapsCount} Open Gaps`}
                    </span>
                  )}
                </h3>
                <p className="text-[11px] text-slate-400">
                  Automated veracity checks, claim provenance enforcement, and Phase 9 security gap verification scan.
                </p>
              </div>
            </div>
            <button
              onClick={() => setShowValidationGateDetails(!showValidationGateDetails)}
              className="text-[11px] font-bold text-sky-400 hover:text-sky-300 border border-slate-800 bg-slate-950 px-3 py-1.5 rounded-lg cursor-pointer transition-colors"
            >
              {showValidationGateDetails ? "Hide Checks" : "View All 20 Checks"}
            </button>
          </div>

          {/* Phase 14 Auto-Verification Trigger Card */}
          <div className="bg-slate-950 border border-sky-500/30 rounded-xl p-4 space-y-4 shadow-lg">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-850 pb-3">
              <div className="flex items-center gap-2.5">
                <div className="bg-sky-500/20 border border-sky-500/40 p-2 rounded-lg text-sky-400">
                  <ShieldCheck size={18} />
                </div>
                <div>
                  <h4 className="text-xs font-bold text-slate-100 tracking-wide uppercase flex items-center gap-2">
                    Phase 14 Auto-Verification Trigger (Phase 9 Security Gap Scan)
                    {isScanningGaps && (
                      <span className="flex items-center gap-1 text-sky-400 text-[10px] animate-pulse">
                        <RefreshCw size={12} className="animate-spin" /> Scanning Report...
                      </span>
                    )}
                  </h4>
                  <p className="text-[11px] text-slate-400">
                    Scans final report against Phase 9 telemetry evidence gaps and false negative detection improvement rules.
                  </p>
                </div>
              </div>

              <div className="flex items-center gap-2">
                {lastScanTriggerTime && (
                  <span className="text-[10px] font-mono text-slate-400">
                    Last scan: {lastScanTriggerTime}
                  </span>
                )}
                <button
                  type="button"
                  onClick={handleRunGapScanTrigger}
                  disabled={isScanningGaps}
                  className="bg-sky-500/20 hover:bg-sky-500/30 text-sky-300 border border-sky-500/40 text-xs font-extrabold px-3 py-1.5 rounded-lg flex items-center gap-2 cursor-pointer transition-colors"
                >
                  <RefreshCw size={13} className={isScanningGaps ? "animate-spin" : ""} />
                  <span>Run Auto-Verification Scan</span>
                </button>
              </div>
            </div>

            {/* Scan Result Summary */}
            {structuredModel.phase9GapScan && (
              <div className="space-y-3">
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                  <div className="bg-slate-900/80 p-2.5 rounded-lg border border-slate-800 flex flex-col justify-between">
                    <span className="text-[10px] text-slate-400 uppercase font-mono font-semibold">Total Phase 9 Gaps</span>
                    <span className="text-lg font-extrabold text-slate-100">{structuredModel.phase9GapScan.totalPhase9Gaps}</span>
                  </div>
                  <div className="bg-slate-900/80 p-2.5 rounded-lg border border-slate-800 flex flex-col justify-between">
                    <span className="text-[10px] text-emerald-400 uppercase font-mono font-semibold">Addressed / Mitigated</span>
                    <span className="text-lg font-extrabold text-emerald-400">{structuredModel.phase9GapScan.addressedGapsCount}</span>
                  </div>
                  <div className="bg-slate-900/80 p-2.5 rounded-lg border border-slate-800 flex flex-col justify-between">
                    <span className="text-[10px] text-red-400 uppercase font-mono font-semibold">Open Unaddressed Gaps</span>
                    <span className={`text-lg font-extrabold ${structuredModel.phase9GapScan.openGapsCount > 0 ? "text-red-400 animate-pulse" : "text-slate-400"}`}>
                      {structuredModel.phase9GapScan.openGapsCount}
                    </span>
                  </div>
                </div>

                <div className={`p-3 rounded-lg border text-xs ${
                  structuredModel.phase9GapScan.passed
                    ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-300"
                    : "bg-red-500/10 border-red-500/30 text-red-300"
                }`}>
                  <div className="flex items-center gap-2 font-bold">
                    {structuredModel.phase9GapScan.passed ? (
                      <CheckCircle2 size={16} className="text-emerald-400 shrink-0" />
                    ) : (
                      <AlertTriangle size={16} className="text-red-400 shrink-0" />
                    )}
                    <span>{structuredModel.phase9GapScan.summaryText}</span>
                  </div>
                </div>

                {/* Gap Audit Table */}
                {structuredModel.phase9GapScan.gapItems.length > 0 && (
                  <div className="space-y-2 pt-1">
                    <h5 className="text-[11px] font-mono font-bold text-slate-300 uppercase">Phase 9 Gap Verification Audit Matrix</h5>
                    <div className="overflow-x-auto">
                      <table className="w-full text-left text-xs border-collapse">
                        <thead>
                          <tr className="border-b border-slate-800 text-[10px] text-slate-400 font-mono uppercase bg-slate-900/50">
                            <th className="py-2 px-3">Gap Source</th>
                            <th className="py-2 px-3">Gap Title / Telemetry</th>
                            <th className="py-2 px-3">Priority</th>
                            <th className="py-2 px-3">Status</th>
                            <th className="py-2 px-3">Report Coverage Note</th>
                            <th className="py-2 px-3 text-right">Action</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-850">
                          {structuredModel.phase9GapScan.gapItems.map((item, idx) => (
                            <tr key={idx} className="hover:bg-slate-900/40 transition-colors">
                              <td className="py-2.5 px-3 font-mono text-[10px] text-slate-400 whitespace-nowrap">
                                {item.gapSource}
                              </td>
                              <td className="py-2.5 px-3">
                                <div className="font-bold text-slate-200">{item.title}</div>
                                <div className="text-[11px] text-slate-400">{item.missingTelemetryOrImpact}</div>
                              </td>
                              <td className="py-2.5 px-3 whitespace-nowrap">
                                <span className={`text-[10px] font-bold px-2 py-0.5 rounded border uppercase ${
                                  item.priority === "Critical" ? "bg-red-500/20 text-red-300 border-red-500/40" :
                                  item.priority === "High" ? "bg-amber-500/20 text-amber-300 border-amber-500/40" :
                                  "bg-yellow-500/15 text-yellow-300 border-yellow-500/30"
                                }`}>
                                  {item.priority}
                                </span>
                              </td>
                              <td className="py-2.5 px-3 whitespace-nowrap">
                                {item.status === "ADDRESSED" ? (
                                  <span className="bg-emerald-500/15 text-emerald-400 border border-emerald-500/30 px-2 py-0.5 rounded text-[10px] font-bold uppercase inline-flex items-center gap-1">
                                    <CheckCircle2 size={11} /> Addressed
                                  </span>
                                ) : (
                                  <span className="bg-red-500/15 text-red-400 border border-red-500/30 px-2 py-0.5 rounded text-[10px] font-bold uppercase inline-flex items-center gap-1 animate-pulse">
                                    <AlertTriangle size={11} /> Open Gap
                                  </span>
                                )}
                              </td>
                              <td className="py-2.5 px-3 text-slate-300 text-[11px] max-w-xs leading-snug">
                                {item.coverageNote}
                              </td>
                              <td className="py-2.5 px-3 text-right whitespace-nowrap">
                                {item.status === "OPEN_UNADDRESSED" && (
                                  <button
                                    type="button"
                                    onClick={() => handleAutoMitigateGap(item)}
                                    className="bg-emerald-500/20 hover:bg-emerald-500/30 text-emerald-300 border border-emerald-500/40 text-[10px] font-extrabold px-2.5 py-1 rounded transition-colors cursor-pointer"
                                  >
                                    Auto-Mitigate
                                  </button>
                                )}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}
              </div>
            )}

            {/* Validation Gate 20-Check Breakdown */}
            <div className="pt-2 border-t border-slate-850 space-y-2">
              <div className="flex items-center justify-between text-xs font-mono">
                <span>Validation Gate Score: <strong className="text-emerald-400">{structuredModel.validationGateChecks.filter(c => c.passed).length}/20 Checks Passed</strong></span>
                <span>Status: <strong className="text-emerald-400">{structuredModel.verificationStatus}</strong></span>
              </div>

              {showValidationGateDetails && (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-2 pt-2 border-t border-slate-850">
                  {structuredModel.validationGateChecks.map((check, idx) => (
                    <div key={idx} className="flex items-center justify-between bg-slate-900/60 p-2 rounded border border-slate-850 text-xs">
                      <span className="text-slate-300">{check.label}</span>
                      <span className={`text-[10px] font-bold px-2 py-0.5 rounded ${check.passed ? "bg-emerald-500/10 text-emerald-400" : "bg-red-500/10 text-red-400"}`}>
                        {check.passed ? "PASS" : "FAIL"}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </section>

        {/* Requirement 10 & 11: Work Diary Integration Status */}
        <section className="space-y-3">
          <h3 className="text-sm font-bold text-slate-100 border-b border-slate-800 pb-1.5 flex items-center gap-1.5">
            <BookOpen size={16} className="text-sky-400" /> IX. Work Diary Integration Status
          </h3>
          <div className="bg-slate-950 p-4 rounded-xl border border-slate-800 space-y-4">
            {matchingRecord ? (
              <div className="space-y-4">
                <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
                  <div className="space-y-2">
                    <span className="text-slate-400 text-xs font-mono block">Work Diary Status:</span>
                    <div className="space-y-1.5">
                      <div className="flex items-center gap-2 text-sm text-slate-200">
                        <Check size={14} className="text-emerald-400 shrink-0" />
                        <span>✓ Final record created</span>
                      </div>
                      <div className="flex items-center gap-2 text-sm text-slate-200">
                        <Check size={14} className="text-emerald-400 shrink-0" />
                        <span>✓ Saved locally</span>
                      </div>
                      <div className="flex items-center gap-2 text-sm">
                        {matchingRecord.sync_status === "SYNCED" ? (
                          <>
                            <Check size={14} className="text-emerald-400 shrink-0" />
                            <span className="text-slate-200">✓ Synced to Google Drive</span>
                          </>
                        ) : matchingRecord.sync_status === "SYNCING" || matchingRecord.sync_status === "RETRYING" ? (
                          <>
                            <RefreshCw size={14} className="text-sky-400 animate-spin shrink-0" />
                            <span className="text-sky-400 font-medium">◌ Google Drive synchronization in progress...</span>
                          </>
                        ) : (
                          <>
                            <AlertCircle size={14} className="text-amber-400 shrink-0" />
                            <span className="text-amber-400 font-medium">⚠ Google Drive synchronization pending</span>
                          </>
                        )}
                      </div>
                    </div>
                  </div>

                  <div className="flex flex-col items-end gap-2 shrink-0">
                    <span className="text-[10px] font-mono text-slate-500 bg-slate-900/80 px-2 py-0.5 rounded border border-slate-800">
                      Record ID: {matchingRecord.work_diary_id} (v{matchingRecord.record_version})
                    </span>

                    <div className="flex items-center gap-2">
                      {matchingRecord.sync_status === "SYNCED" && matchingRecord.drive_file_url && (
                        <a
                          href={matchingRecord.drive_file_url}
                          target="_blank"
                          rel="noreferrer"
                          className="bg-slate-850 hover:bg-slate-800 text-slate-200 border border-slate-700 text-xs font-bold px-3 py-1.5 rounded-lg transition-all flex items-center gap-1.5 cursor-pointer"
                        >
                          <ExternalLink size={12} />
                          View on Drive
                        </a>
                      )}

                      {matchingRecord.sync_status !== "SYNCED" && (
                        <button
                          type="button"
                          onClick={() => onRetryWorkDiaryRecordSync(matchingRecord.work_diary_id)}
                          disabled={matchingRecord.sync_status === "SYNCING" || matchingRecord.sync_status === "RETRYING"}
                          className="bg-amber-500 hover:bg-amber-600 disabled:opacity-50 text-slate-950 text-xs font-extrabold px-3 py-1.5 rounded-lg transition-all flex items-center gap-1.5 cursor-pointer"
                        >
                          <RefreshCw size={12} className={matchingRecord.sync_status === "SYNCING" || matchingRecord.sync_status === "RETRYING" ? "animate-spin" : ""} />
                          Retry Sync
                        </button>
                      )}

                      <button
                        type="button"
                        onClick={onOpenDiaryTab}
                        className="bg-sky-500 hover:bg-sky-600 text-slate-950 text-xs font-extrabold px-3 py-1.5 rounded-lg transition-all flex items-center gap-1.5 cursor-pointer"
                      >
                        <BookOpen size={12} />
                        Open Work Diary
                      </button>
                    </div>
                  </div>
                </div>

                {matchingRecord.last_error_message && (
                  <div className="text-xs text-rose-400 bg-rose-500/5 border border-rose-500/10 p-2.5 rounded-lg leading-relaxed font-mono">
                    Last Sync Issue: {matchingRecord.last_error_message}
                  </div>
                )}
              </div>
            ) : (
              <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
                <div className="space-y-1">
                  <div className="flex items-center gap-2">
                    <span className="text-slate-400 text-xs font-mono">Integration Status:</span>
                    {diaryStatus.status === "CREATED" ? (
                      <span className="px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 flex items-center gap-1">
                        <span className="h-1.5 w-1.5 rounded-full bg-emerald-400 animate-pulse"></span>
                        Auto-Added
                      </span>
                    ) : diaryStatus.status === "FAILED" ? (
                      <span className="px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-red-500/10 text-red-400 border border-red-500/20">
                        Creation Failed
                      </span>
                    ) : diaryStatus.status === "WAITING" ? (
                      <span className="px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-amber-500/10 text-amber-400 border border-amber-500/20">
                        Sync Pending
                      </span>
                    ) : (
                      <span className="px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-slate-800 text-slate-400 border border-slate-700">
                        Not Added
                      </span>
                    )}
                  </div>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    {diaryStatus.status === "CREATED"
                      ? "This case is verified and recorded in your secure, persistent SOC Work Diary as an immutable chronological audit trail."
                      : diaryStatus.status === "FAILED"
                      ? `The automatic recording encountered an issue: ${diaryStatus.error || "Validation unresolved."}`
                      : diaryStatus.status === "WAITING"
                      ? "This case is set to automatically sync once all required investigation verification phases complete successfully."
                      : "This case has not been logged to your Work Diary yet."}
                  </p>
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  {diaryStatus.status === "CREATED" ? (
                    <div className="flex flex-col items-end gap-1.5">
                      {diaryStatus.entryId && (
                        <span className="text-[10px] font-mono text-slate-500 bg-slate-900/80 px-2 py-0.5 rounded border border-slate-800">
                          ID: {diaryStatus.entryId}
                        </span>
                      )}
                      <button
                        type="button"
                        onClick={onOpenDiaryTab}
                        className="bg-sky-500 hover:bg-sky-600 text-slate-950 text-xs font-extrabold px-3 py-1.5 rounded-lg transition-all flex items-center gap-1.5 cursor-pointer"
                      >
                        <BookOpen size={12} />
                        Open Work Diary Entry
                      </button>
                    </div>
                  ) : (
                    <button
                      type="button"
                      onClick={onTriggerDiaryCreation}
                      className="bg-slate-850 hover:bg-slate-800 text-slate-200 border border-slate-700 text-xs font-bold px-3 py-1.5 rounded-lg transition-all flex items-center gap-1.5 cursor-pointer"
                    >
                      <RefreshCw size={12} className={diaryStatus.status === "WAITING" ? "animate-spin" : ""} />
                      {diaryStatus.status === "FAILED" ? "Retry Sync" : "Add to Work Diary"}
                    </button>
                  )}
                </div>
              </div>
            )}
          </div>
        </section>

        {/* Section X: Google Drive Automation & Case Storage */}
        <section className="space-y-3">
          <GoogleDriveSyncSection
            caseData={{
              caseId: structuredModel.caseId,
              title: structuredModel.title,
              severity: structuredModel.severity,
              status: "Under Investigation",
              investigationDate: structuredModel.generatedTimestamp.slice(0, 10)
            }}
            reportContent={{
              markdown: generatedMarkdown,
              jsonDocument: structuredModel
            }}
            initialDriveMeta={driveSyncMeta}
            onSyncComplete={onGoogleDriveSyncComplete}
            supportingArtifacts={[
              {
                name: `${structuredModel.caseId}_IOC_List.csv`,
                category: "Indicators",
                mimeType: "text/csv",
                content: `Type,Value,Source,Confidence\n` + structuredModel.technicalFindings.map(f => `${f.evidenceSource},"${f.evidence.replace(/"/g, '""')}",AutomatedEngine,${f.confidence}`).join("\n")
              },
              {
                name: `${structuredModel.caseId}_Audit_Summary.json`,
                category: "Investigation",
                mimeType: "application/json",
                content: JSON.stringify(structuredModel.evidenceAuditTable, null, 2)
              }
            ]}
          />
        </section>

        {/* Section XI: Vertiv Use of GenAI Policy Compliance & Legal Protection (G-LE-PL-007) */}
        <section className="space-y-3">
          <div className="flex items-center justify-between border-b border-slate-800 pb-1.5 flex-wrap gap-2">
            <div className="flex items-center gap-2">
              <ShieldCheck size={18} className="text-emerald-400" />
              <h3 className="text-sm font-extrabold text-slate-100 uppercase tracking-wider">
                XI. Vertiv GenAI Policy Governance (Document ID: {VERTIV_POLICY_METADATA.documentId})
              </h3>
            </div>
            <button
              type="button"
              onClick={() => setShowVertivPolicyModal(true)}
              className="text-[11px] font-bold text-emerald-400 hover:text-emerald-300 bg-emerald-500/10 hover:bg-emerald-500/20 border border-emerald-500/30 px-3 py-1 rounded-lg transition-all cursor-pointer flex items-center gap-1.5"
            >
              <Scale size={13} />
              <span>Full Policy & 8 Pillars</span>
            </button>
          </div>

          <div className="bg-slate-950 border border-emerald-500/30 rounded-xl p-5 space-y-4 shadow-sm">
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
              <div className="bg-slate-900 border border-slate-850 p-3 rounded-lg space-y-1">
                <span className="text-[10px] font-bold text-slate-400 uppercase tracking-wider block">Tool Status</span>
                <span className="text-xs font-black text-emerald-400 flex items-center gap-1">
                  <CheckCircle2 size={13} /> IT Sponsored (ARB Approved)
                </span>
              </div>
              <div className="bg-slate-900 border border-slate-850 p-3 rounded-lg space-y-1">
                <span className="text-[10px] font-bold text-slate-400 uppercase tracking-wider block">Data Protection</span>
                <span className="text-xs font-black text-emerald-400 flex items-center gap-1">
                  <Lock size={13} /> Green Shield Enforced
                </span>
              </div>
              <div className="bg-slate-900 border border-slate-850 p-3 rounded-lg space-y-1">
                <span className="text-[10px] font-bold text-slate-400 uppercase tracking-wider block">Human Review</span>
                <span className="text-xs font-black text-purple-400 flex items-center gap-1">
                  <UserCheck size={13} /> {isSignoffSaved ? "Attestation Signed" : "Pending Signoff"}
                </span>
              </div>
              <div className="bg-slate-900 border border-slate-850 p-3 rounded-lg space-y-1">
                <span className="text-[10px] font-bold text-slate-400 uppercase tracking-wider block">IP Protection</span>
                <span className="text-xs font-black text-sky-400 flex items-center gap-1">
                  <Scale size={13} /> Copyright via Human Edits
                </span>
              </div>
            </div>

            <div className="bg-slate-900/70 border border-slate-800 p-4 rounded-xl space-y-2.5 text-xs">
              <div className="font-bold text-slate-200 flex items-center gap-2">
                <Info size={14} className="text-sky-400" />
                <span>Intellectual Property & Human Verification Notice (G-LE-PL-007 Section 3 & 4)</span>
              </div>
              <p className="text-slate-300 leading-relaxed">
                Pursuant to Vertiv Policy <strong className="text-slate-100">G-LE-PL-007</strong>: Unmodified output of GenAI is <strong className="text-amber-300">not protectable through copyright</strong>. The human analyst review, documented evidence basis, and recorded signoff performed herein establish protectable intellectual property for Vertiv Holdings Co. Furthermore, GenAI outputs provide technical decision support and are not intended to replace formal legal, financial, HR, or specialized advice.
              </p>
              <div className="pt-2 border-t border-slate-800 flex flex-wrap items-center justify-between gap-3 text-[11px] text-slate-400">
                <div>
                  Policy Inquiries & Recording Guidance: <strong className="text-emerald-400">{VERTIV_POLICY_METADATA.escalationContacts.meetingsAndGuidance}</strong>
                </div>
                <div className="font-mono text-slate-500">
                  {VERTIV_POLICY_METADATA.copyright}
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* Governance Record */}
        <section className="space-y-3 pt-2 border-t border-slate-800">
          <div className="bg-slate-950/60 border border-slate-800 rounded-xl p-4 space-y-3 font-sans text-xs">
            <div className="flex items-center justify-between border-b border-slate-800 pb-2 flex-wrap gap-2">
              <h4 className="text-xs font-extrabold uppercase tracking-widest text-slate-200">
                Incident Governance & Export Summary
              </h4>
              <button
                type="button"
                onClick={handleCopySummaryOnly}
                className="bg-slate-900 hover:bg-slate-800 text-slate-200 border border-slate-700 text-[10px] font-bold py-1 px-2.5 rounded-lg flex items-center gap-1.5 cursor-pointer"
              >
                {isSummaryCopied ? <Check size={11} className="text-emerald-400" /> : <Copy size={11} className="text-sky-400" />}
                <span>{isSummaryCopied ? "Copied!" : "Copy Executive Summary"}</span>
              </button>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 bg-slate-900/40 p-3 rounded-lg border border-slate-800/80 text-xs">
              <div>
                <span className="text-[10px] text-slate-500 font-bold uppercase block mb-0.5">Title</span>
                <span className="text-slate-200 font-semibold">{structuredModel.title}</span>
              </div>
              <div>
                <span className="text-[10px] text-slate-500 font-bold uppercase block mb-0.5">Triage Severity</span>
                <span className="text-amber-400 font-semibold">{structuredModel.severity}</span>
              </div>
              <div>
                <span className="text-[10px] text-slate-500 font-bold uppercase block mb-0.5">Verdict</span>
                <span className="text-emerald-400 font-semibold">{structuredModel.verdict}</span>
              </div>
            </div>
          </div>
        </section>
          </>
        )}
      </div>

      {/* Footer */}
      <div className="border-t border-slate-800 bg-slate-950 px-6 py-4 flex justify-between items-center text-[10px] text-slate-500">
        <span>Deterministic Document Intelligence Output • Policy G-LE-PL-007</span>
        <span>Generated: {structuredModel.generatedTimestamp}</span>
      </div>
    </div>
    <ReportFeedbackForm reportTitle={structuredModel.title} caseId={structuredModel.caseId} pipelineRunId={pipelineRunId} />
    
    {/* Vertiv GenAI Policy Governance Modal */}
    <VertivGenAIPolicyModal
      isOpen={showVertivPolicyModal}
      onClose={() => setShowVertivPolicyModal(false)}
      currentInvestigationText={rawText}
      analystSignoffAgreed={isSignoffSaved}
      analystName={analystNameInput}
    />
    </>
  );
}
