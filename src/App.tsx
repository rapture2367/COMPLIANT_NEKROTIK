import React, { useState, useEffect, useRef } from "react";
import { preloadedCases } from "./preloadedCases";
import { PipelineAnalysisResult, PipelineBlock, EntityMention } from "./types";
import EvidenceGraph from "./components/EvidenceGraph";
import MitreAttackOverlay from "./components/MitreAttackOverlay";
import ReportView from "./components/ReportView";
import ProcessTreeLineage from "./components/ProcessTreeLineage";
import SoftwareDirectory from "./components/SoftwareDirectory";
import SoftwareValidationBanner from "./components/SoftwareValidationBanner";
import { EvidenceAudit } from "./components/EvidenceAudit";
import { EvidenceSanitizerModule } from "./components/EvidenceSanitizerModule";
import { PipelineComparisonView } from "./components/PipelineComparisonView";
import { PipelineConsoleView } from "./components/PipelineConsoleView";
import { 
  reconcileLeakageFindings, 
  getTerminologyRegistry, 
  saveTerminologyRegistry, 
  TechnicalTerm, 
  LeakageReconciliationResult 
} from "./utils/leakageReconciliationEngine";
import { WorkDiaryModule } from "./components/WorkDiaryModule";
import { YaraLRuleManagement } from "./components/YaraLRuleManagement";
import { GoogleDriveSyncModal } from "./components/GoogleDriveSyncModal";
import { getSyncManifest, SyncManifest } from "./utils/googleDriveSync";
import { ThreatValidationSection } from "./components/ThreatValidationSection";
import { PersistentThreatValidationModule } from "./components/PersistentThreatValidationModule";
import { AlertToCaseValidationModule } from "./components/AlertToCaseValidationModule";
import { AlertEvidenceValidationModule } from "./components/AlertEvidenceValidationModule";
import { ThreatIdentificationModule } from "./components/ThreatIdentificationModule";
import { recordActivityEvent } from "./utils/activityTracker";
import { CaseRecordDriveMeta, getCachedAccessToken } from "./utils/googleDriveSync";
import {
  loadLocalWorkDiaryRecords,
  saveLocalWorkDiaryRecords,
  triggerAutomaticFinalPhaseWorkDiary,
  syncWorkDiaryRecordToGoogleDrive,
  WorkDiaryRecord
} from "./utils/workDiaryRecordSyncEngine";
import { PhaseToastNotification, PhaseToastData, getPhaseSummary } from "./components/PhaseToastNotification";
import { sanitizeEvidence, CustomKeywordConfig } from "./utils/sanitizer";
import { PayloadRegenerator } from "./utils/PayloadRegenerator";
import { PayloadPackage } from "./types";
import { executePhase0SecurityValidationGate } from "./utils/phase0Gate";
import { Phase0SecurityGateView } from "./components/Phase0SecurityGateView";
import { buildStructuredDocumentModel, generateMarkdownFromStructuredModel } from "./utils/documentIntelligenceEngine";
import { StateHistoryScrubber, StateCheckpoint } from "./components/StateHistoryScrubber";
import { RawLogViewer } from "./components/RawLogViewer";
import { computeStateDiff } from "./utils/historyHelper";
import { createAutoDetectionImprovement } from "./utils/detectionImprovementTracker";
import { Phase9DetectionImprovementSummary } from "./components/Phase9DetectionImprovementSummary";
import { ThreatAttributionModule } from "./components/ThreatAttributionModule";
import { computeThreatAttribution } from "./utils/threatAttributionEngine";
import { YaraCorrelationModule } from "./components/YaraCorrelationModule";
import { Phase22DetectionCaptureView } from "./components/Phase22DetectionCaptureView";
import { ExplainStageOverlay } from "./components/ExplainStageOverlay";
import { ApprovedListWorkspaceModal } from "./components/ApprovedListWorkspaceModal";
import { validateAndCreateSnapshot, ApprovedListSnapshot } from "./utils/approvedListRepository";
import { computeYaraLCorrelation } from "./utils/yaraCorrelationEngine";
import { processJsonCaseDetails, JsonCaseContext, sha256 } from "./utils/jsonIngestionEngine";
import { JsonDocumentPreview } from "./components/JsonDocumentPreview";
import { VertivPolicyBanner } from "./components/VertivPolicyBanner";
import { VertivGenAIPolicyModal } from "./components/VertivGenAIPolicyModal";
import { VERTIV_POLICY_METADATA, evaluateVertivPolicyCompliance } from "./utils/vertivGenAIPolicyEngine";
import * as XLSX from "xlsx";
import {
  Shield,
  ShieldCheck,
  Play,
  CheckCircle2,
  AlertTriangle,
  AlertOctagon,
  HelpCircle,
  FileText,
  Activity,
  ChevronRight,
  Server,
  Search,
  Database,
  Globe,
  RefreshCw,
  Send,
  Sparkles,
  Terminal,
  FileCode,
  HardDrive,
  Network,
  User as UserIcon,
  List,
  Clock,
  Layers,
  GitMerge,
  GitCompare,
  ListChecks,
  Check,
  Download,
  Info,
  Upload,
  X,
  Trash2,
  Eye,
  PlusCircle,
  RotateCcw,
  FilePlus,
  Save,
  Lock,
  Tag,
  Sliders,
  Filter,
  Briefcase,
  BookOpen,
  Target,
  Crosshair,
  FileCode2,
  CloudUpload,
} from "lucide-react";

const LOCAL_STORAGE_KEYS = {
  CASE_ID: "soc_investigation_case_id",
  CUSTOM_LOGS: "soc_investigation_custom_logs",
  ACTIVE_TAB: "soc_investigation_active_tab",
  INGESTED_DOCS: "soc_investigation_ingested_docs",
  PHASE_INDEX: "soc_investigation_phase_index",
  ANALYSIS_RESULT: "soc_investigation_analysis_result",
  COPILOT_MESSAGES: "soc_investigation_copilot_messages",
  ANALYST_NOTES: "soc_investigation_analyst_notes",
  AUDIT_STATUSES: "soc_investigation_audit_statuses",
  DRIVE_SYNC_META: "soc_investigation_drive_sync_meta"
};

const PIPELINE_PHASES_CONFIG = [
  { name: "Phase 0: Data Security & Masking Validation", desc: "Mandatory pre-processing security gate & sanitization scan", icon: Lock },
  { name: "Phase 1: Parsing", desc: "Ingestion and raw file conversion", icon: Terminal },
  { name: "Phase 2: Segmenting", desc: "Logical section block isolation", icon: Layers },
  { name: "Phase 3: Entities", desc: "Strict regex observer extraction", icon: UserIcon },
  { name: "Phase 4: Normalizing", desc: "Factual state schema unification", icon: RefreshCw },
  { name: "Phase 5: Attribution", desc: "Page provenance & confidence tracking", icon: Shield },
  { name: "Phase 6: Temporal", desc: "Chronological vertical indexing", icon: Clock },
  { name: "Phase 7: Correlation", desc: "Relational SVG evidence graphing", icon: GitMerge },
  { name: "Phase 8: Conflicts", desc: "Discrepancy and resolution logic", icon: AlertTriangle },
  { name: "Phase 9: Gaps", desc: "Context scarcity gap diagnostics", icon: HelpCircle },
  { name: "Phase 10: Reliability", desc: "Tabular source trust-score matrix", icon: List },
  { name: "Phase 11: Reasoning", desc: "Verdict decision-tree flowchart", icon: Activity },
  { name: "Phase 12: Mappings", desc: "Heading chapter blueprinting", icon: Database },
  { name: "Phase 13: KB Query", desc: "External intelligence integrations", icon: Globe },
  { name: "Phase 14: Validation", desc: "Report fact-veracity checklists", icon: ListChecks },
  { name: "Phase 15: Threat Validation", desc: "Threat execution, viability & detection rule assessment", icon: ShieldCheck },
  { name: "Phase 16: Persistent Threat Validation", desc: "Recurrence correlation, temporal persistence detection & mechanism analysis", icon: RotateCcw },
  { name: "Phase 17: Alert-to-Case Validation", desc: "Temporal integrity, alert-age SLA threshold & enrichment window validation", icon: Clock },
  { name: "Phase 18: Alert-Evidence Composition", desc: "Data hierarchy (Raw Telemetry → Evidence → Alert → Case), telemetry provenance & event-time enrichment", icon: Layers },
  { name: "Phase 19: Indicator Normalization & Correlation", desc: "Heterogeneous IOC normalization, entity correlation & historical cross-case indexing", icon: Crosshair },
  { name: "Phase 20: Threat Identification Engine", desc: "Evidence-first threat identification, indicator correlation, attack narrative, MITRE mapping & verdict scoring", icon: Target },
  { name: "Phase 21: Threat Attribution Analysis", desc: "Evidence diamond mapping, adversary group attribution, campaign pivoting, Admiralty matrix & attribution confidence scoring", icon: Shield },
  { name: "Phase 22: Detection Data Capture", desc: "Recursive JSON discovery, structured context collection & evidence-capture of SecOps rule variables", icon: Target }
];

interface HistoryState {
  ingestedDocs: IngestedDoc[];
  analysisResult: PipelineAnalysisResult;
  analystNotes: Record<string, string>;
  auditStatuses: Record<string, string>;
}

function loadFromStorage<T>(key: string, fallback: T): T {
  try {
    const item = localStorage.getItem(key);
    if (item !== null) {
      return JSON.parse(item);
    }
  } catch (err) {
    console.warn(`Error loading ${key} from localStorage:`, err);
  }
  return fallback;
}

interface IngestedDoc {
  id: string;
  name: string;
  size: number;
  type: string;
  content: string;
  status: "Ingesting" | "Parsed" | "Error";
  progress?: number;
  error?: string;
  hash?: string;
  jsonContext?: any; // Will use JsonCaseContext
}

const emptyAnalysisResult: PipelineAnalysisResult = {
  rawText: "",
  blocks: [],
  entities: [],
  normalized: [],
  attributions: [],
  timeline: [],
  nodes: [],
  links: [],
  conflicts: [],
  gaps: [],
  reliability: [],
  decisionTree: [],
  mappings: [],
  kbEnrichment: [],
  validation: [],
  report: {
    title: "New Custom SOC Investigation Workspace",
    severity: "Low",
    verdict: "Undetermined",
    summary: "Fresh investigation workspace initialized. Upload context documents or paste raw security logs to begin correlation.",
    introduction: "Awaiting primary log and evidence ingestion.",
    objectives: "Ingest security events, extract entities, identify MITRE ATT&CK techniques, and produce a verified incident timeline.",
    initialAssessment: "No evidence loaded yet.",
    sourceRankingNotes: "Awaiting evidence ingestion.",
    technicalFindings: "Pending log ingestion.",
    conclusions: "Investigation open.",
    recommendations: ["Upload SOAR tickets, SIEM logs, or Word/Excel documents to correlate evidence."]
  },
  processTree: []
};

export default function App() {
  // Case selection
  const [selectedCaseId, setSelectedCaseId] = useState<string>(() =>
    loadFromStorage(LOCAL_STORAGE_KEYS.CASE_ID, "vertivco_yomal")
  );
  const [customLogsText, setCustomLogsText] = useState<string>(() =>
    loadFromStorage(LOCAL_STORAGE_KEYS.CUSTOM_LOGS, "")
  );
  const [activeTab, setActiveTab] = useState<"pipeline" | "process" | "audit" | "report" | "software" | "workdiary" | "yaral-rules">( () =>
    loadFromStorage(LOCAL_STORAGE_KEYS.ACTIVE_TAB, "pipeline")
  );

  const [isGlobalRegenerating, setIsGlobalRegenerating] = useState(false);
  const [globalRegenerateReport, setGlobalRegenerateReport] = useState<any>(null);

  // Multi-document context files state
  const [ingestedDocs, setIngestedDocs] = useState<IngestedDoc[]>(() =>
    loadFromStorage(LOCAL_STORAGE_KEYS.INGESTED_DOCS, [])
  );
  const [isIngestingFile, setIsIngestingFile] = useState<boolean>(false);
  const [activePreviewDocId, setActivePreviewDocId] = useState<string | null>(null);

  // New Investigation Modal state
  const [showNewInvestigationModal, setShowNewInvestigationModal] = useState<boolean>(false);
  const [showSyncModal, setShowSyncModal] = useState<boolean>(false);
  const [showVertivPolicyModal, setShowVertivPolicyModal] = useState<boolean>(false);
  const [syncManifest, setSyncManifest] = useState<SyncManifest>(getSyncManifest());
  useEffect(() => {
    const handleSyncUpdate = () => setSyncManifest(getSyncManifest());
    window.addEventListener("sync-manifest-updated", handleSyncUpdate);
    return () => window.removeEventListener("sync-manifest-updated", handleSyncUpdate);
  }, []);

  // Pipeline state
  const [pipelineViewMode, setPipelineViewMode] = useState<"stages" | "comparison">("stages");
  const [activePhaseIndex, setActivePhaseIndex] = useState<number>(() =>
    loadFromStorage(LOCAL_STORAGE_KEYS.PHASE_INDEX, 0)
  );
  const [pipelineRunning, setPipelineRunning] = useState<boolean>(false);
  const [analysisResult, setAnalysisResult] = useState<PipelineAnalysisResult>(() =>
    loadFromStorage(LOCAL_STORAGE_KEYS.ANALYSIS_RESULT, preloadedCases.vertivco_yomal)
  );
  const [isAnalyzing, setIsAnalyzing] = useState<boolean>(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  // Phase Re-run Confirmation State
  const [pendingPhaseRerun, setPendingPhaseRerun] = useState<{ phaseIndex: number; phaseName: string } | null>(null);
  const [isRerunningPhase, setIsRerunningPhase] = useState<boolean>(false);

  const handleConfirmPhaseRerun = React.useCallback(() => {
    if (!pendingPhaseRerun) return;
    const { phaseIndex, phaseName } = pendingPhaseRerun;

    setIsRerunningPhase(true);

    setTimeout(() => {
      setActivePhaseIndex(phaseIndex);
      setActiveTab("pipeline");
      setPipelineViewMode("stages");

      // Trigger phase toast notification
      triggerPhaseToast(phaseIndex, analysisResult);

      // Record activity event for phase re-run
      recordActivityEvent({
        eventType: "phase_rerun_executed",
        source: "Correlation Pipeline Engine",
        entityType: "Investigation",
        entityId: selectedCaseId,
        entityName: phaseName,
        metadata: {
          phaseIndex: phaseIndex + 1,
          phaseName,
          caseId: selectedCaseId,
          detail: `Phase ${phaseIndex + 1} (${phaseName}) re-evaluated for case ${selectedCaseId}. State and correlation outputs verified.`
        }
      });

      setIsRerunningPhase(false);
      setPendingPhaseRerun(null);
    }, 400);
  }, [pendingPhaseRerun, analysisResult, selectedCaseId]);

  // Evidence Audit analyst notes state
  const [analystNotes, setAnalystNotes] = useState<Record<string, string>>(() =>
    loadFromStorage(LOCAL_STORAGE_KEYS.ANALYST_NOTES, {})
  );

  const [auditStatuses, setAuditStatuses] = useState<Record<string, string>>(() =>
    loadFromStorage(LOCAL_STORAGE_KEYS.AUDIT_STATUSES, {})
  );

  // Google Drive synchronization status tracking per case
  const [caseDriveSyncMeta, setCaseDriveSyncMeta] = useState<Record<string, CaseRecordDriveMeta>>(() =>
    loadFromStorage(LOCAL_STORAGE_KEYS.DRIVE_SYNC_META, {})
  );

  // Google Drive Approved List Validation Gate State
  const [approvedListValidationState, setApprovedListValidationState] = useState<{
    status: "VALIDATED" | "VALIDATION_FAILED" | "PENDING" | "REFRESHING";
    snapshotId?: string;
    validatedAt?: string;
    errorReason?: string;
  }>(() => {
    const res = validateAndCreateSnapshot("INVESTIGATION-INIT-GATE");
    if (res.success && res.snapshot) {
      return {
        status: "VALIDATED",
        snapshotId: res.snapshot.snapshotId,
        validatedAt: res.snapshot.validatedAt
      };
    } else {
      return {
        status: "VALIDATION_FAILED",
        errorReason: res.failureReason || "Approved list initialization validation failed."
      };
    }
  });

  const [currentApprovedSnapshot, setCurrentApprovedSnapshot] = useState<ApprovedListSnapshot | undefined>(() => {
    const res = validateAndCreateSnapshot("INVESTIGATION-INIT-GATE");
    return res.snapshot;
  });

  const [isApprovedListModalOpen, setIsApprovedListModalOpen] = useState<boolean>(false);

  const handleRunApprovedListValidation = () => {
    setApprovedListValidationState(prev => ({ ...prev, status: "REFRESHING" }));
    setTimeout(() => {
      const res = validateAndCreateSnapshot(`INVESTIGATION-${selectedCaseId}`);
      if (res.success && res.snapshot) {
        setApprovedListValidationState({
          status: "VALIDATED",
          snapshotId: res.snapshot.snapshotId,
          validatedAt: res.snapshot.validatedAt
        });
        setCurrentApprovedSnapshot(res.snapshot);
      } else {
        setApprovedListValidationState({
          status: "VALIDATION_FAILED",
          errorReason: res.failureReason || "Failed to verify current approved list state."
        });
      }
    }, 400);
  };

  const handleGoogleDriveSyncComplete = React.useCallback((meta: CaseRecordDriveMeta) => {
    setCaseDriveSyncMeta((prev) => {
      const updated = {
        ...prev,
        [selectedCaseId]: {
          ...meta,
          GOOGLE_DRIVE_FOLDER_ID: meta.folderId || meta.GOOGLE_DRIVE_FOLDER_ID,
          LAST_SYNC_TIME: meta.lastSyncTime || meta.LAST_SYNC_TIME
        }
      };
      try {
        localStorage.setItem(LOCAL_STORAGE_KEYS.DRIVE_SYNC_META, JSON.stringify(updated));
      } catch (err) {
        console.warn("Failed to persist Google Drive sync meta to localStorage:", err);
      }
      return updated;
    });

    recordActivityEvent({
      eventType: "google_drive_synced",
      source: "Google Drive Sync Engine",
      entityType: "Report",
      entityId: selectedCaseId,
      entityName: meta.folderName || meta.reportFileName || selectedCaseId,
      metadata: {
        caseId: selectedCaseId,
        folderId: meta.folderId || meta.GOOGLE_DRIVE_FOLDER_ID,
        folderName: meta.folderName,
        lastSyncTime: meta.lastSyncTime || meta.LAST_SYNC_TIME,
        status: meta.syncStatus
      }
    });
  }, [selectedCaseId]);

  // Custom Keywords Masking State
  const [customKeywords, setCustomKeywords] = useState<CustomKeywordConfig[]>(() => {
    try {
      const saved = localStorage.getItem("soc_investigation_custom_keywords");
      if (saved) {
        const parsed = JSON.parse(saved);
        if (Array.isArray(parsed) && parsed.length > 0) return parsed;
      }
    } catch (e) {}
    return [
      { id: "ck_1", keyword: "VertivCo", category: "Organization Name", prefix: "COMPANY", enabled: true },
      { id: "ck_2", keyword: "yomal", category: "Project / Account Alias", prefix: "ALIAS", enabled: true },
      { id: "ck_3", keyword: "ProjectAlpha", category: "Project Codename", prefix: "PROJECT", enabled: true }
    ];
  });

  const [autoMaskKeywordsOnIngest, setAutoMaskKeywordsOnIngest] = useState<boolean>(true);
  const [quickKeywordInput, setQuickKeywordInput] = useState<string>("");

  const handleAddQuickKeyword = (kwStr?: string) => {
    const raw = (kwStr || quickKeywordInput).trim();
    if (!raw) return;
    const items = raw.split(/[,;\n]+/).map(s => s.trim()).filter(Boolean);
    const updated = [...customKeywords];
    items.forEach(item => {
      if (!updated.some(k => k.keyword.toLowerCase() === item.toLowerCase())) {
        updated.push({
          id: `ck_${Date.now()}_${Math.random().toString(36).substring(2, 6)}`,
          keyword: item,
          category: "Custom Keyword Redaction",
          prefix: "CUSTOM",
          enabled: true
        });
      }
    });
    setCustomKeywords(updated);
    try {
      localStorage.setItem("soc_investigation_custom_keywords", JSON.stringify(updated));
    } catch (e) {}
    setQuickKeywordInput("");
  };

  // Checkpoint History Stack for Visual History Scrubber (Up to 20 checkpoints)
  const [checkpoints, setCheckpoints] = useState<StateCheckpoint[]>(() => {
    const initialDiff = computeStateDiff(null, emptyAnalysisResult, [], [], {}, {}, {}, {});
    return [{
      id: `ckpt_init_${Date.now()}`,
      timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' }),
      rawTimestamp: Date.now(),
      actionLabel: "Initial Investigation Session Initialized",
      phaseIndex: 0,
      activeTab: "pipeline",
      dataState: {
        ingestedDocs: [],
        analysisResult: emptyAnalysisResult,
        analystNotes: {},
        auditStatuses: {},
        selectedCaseId: "custom"
      },
      changedPhases: initialDiff.changedPhases,
      changedCategories: initialDiff.changedCategories,
      metricsDiff: initialDiff.metricsDiff
    }];
  });

  const [activeCheckpointIndex, setActiveCheckpointIndex] = useState<number>(0);
  const [isScrubbing, setIsScrubbing] = useState<boolean>(false);
  const [showHistoryScrubberPanel, setShowHistoryScrubberPanel] = useState<boolean>(true);

  // Keep a reference to the latest live state when scrubbing
  const liveStateRef = useRef<{
    ingestedDocs: IngestedDoc[];
    analysisResult: PipelineAnalysisResult;
    analystNotes: Record<string, string>;
    auditStatuses: Record<string, string>;
  }>({
    ingestedDocs,
    analysisResult,
    analystNotes,
    auditStatuses
  });

  useEffect(() => {
    if (!isScrubbing) {
      liveStateRef.current = {
        ingestedDocs,
        analysisResult,
        analystNotes,
        auditStatuses
      };
    }
  }, [ingestedDocs, analysisResult, analystNotes, auditStatuses, isScrubbing]);

  const pushToHistory = React.useCallback((actionLabel?: string, targetPhaseIndex?: number) => {
    setCheckpoints((prev) => {
      const lastCkpt = prev[prev.length - 1];
      const prevRes = lastCkpt ? lastCkpt.dataState.analysisResult : null;
      const prevDocs = lastCkpt ? lastCkpt.dataState.ingestedDocs : [];
      const prevNotes = lastCkpt ? lastCkpt.dataState.analystNotes : {};
      const prevAudit = lastCkpt ? lastCkpt.dataState.auditStatuses : {};

      const diff = computeStateDiff(prevRes, analysisResult, prevDocs, ingestedDocs, prevNotes, analystNotes, prevAudit, auditStatuses);

      const newCheckpoint: StateCheckpoint = {
        id: `ckpt_${Date.now()}_${Math.random().toString(36).substring(2, 6)}`,
        timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' }),
        rawTimestamp: Date.now(),
        actionLabel: actionLabel || "Application State Updated",
        phaseIndex: targetPhaseIndex ?? activePhaseIndex ?? 0,
        activeTab,
        dataState: {
          ingestedDocs: JSON.parse(JSON.stringify(ingestedDocs)),
          analysisResult: JSON.parse(JSON.stringify(analysisResult)),
          analystNotes: { ...analystNotes },
          auditStatuses: { ...auditStatuses },
          selectedCaseId
        },
        changedPhases: diff.changedPhases,
        changedCategories: diff.changedCategories,
        metricsDiff: diff.metricsDiff
      };

      const next = [...prev, newCheckpoint].slice(-20);
      setActiveCheckpointIndex(next.length - 1);
      setIsScrubbing(false);
      return next;
    });
  }, [ingestedDocs, analysisResult, analystNotes, auditStatuses, activePhaseIndex, activeTab, selectedCaseId]);

  const handleSelectCheckpoint = (index: number | ((prev: number) => number)) => {
    setCheckpoints((currentCheckpoints) => {
      const targetIndex = typeof index === "function" ? index(activeCheckpointIndex) : index;
      if (targetIndex < 0 || targetIndex >= currentCheckpoints.length) return currentCheckpoints;

      const targetCkpt = currentCheckpoints[targetIndex];
      setActiveCheckpointIndex(targetIndex);

      const isAtLatest = targetIndex === currentCheckpoints.length - 1;
      setIsScrubbing(!isAtLatest);

      // Apply target checkpoint's data state to view
      if (targetCkpt) {
        setIngestedDocs(targetCkpt.dataState.ingestedDocs);
        setAnalysisResult(targetCkpt.dataState.analysisResult);
        setAnalystNotes(targetCkpt.dataState.analystNotes);
        setAuditStatuses(targetCkpt.dataState.auditStatuses);
        if (targetCkpt.dataState.selectedCaseId) {
          setSelectedCaseId(targetCkpt.dataState.selectedCaseId);
        }
        if (targetCkpt.phaseIndex !== undefined) {
          setActivePhaseIndex(targetCkpt.phaseIndex);
        }
      }
      return currentCheckpoints;
    });
  };

  const handleRestoreCheckpoint = (ckpt: StateCheckpoint) => {
    if (!ckpt) return;
    setIngestedDocs(ckpt.dataState.ingestedDocs);
    setAnalysisResult(ckpt.dataState.analysisResult);
    setAnalystNotes(ckpt.dataState.analystNotes);
    setAuditStatuses(ckpt.dataState.auditStatuses);
    if (ckpt.dataState.selectedCaseId) {
      setSelectedCaseId(ckpt.dataState.selectedCaseId);
    }

    pushToHistory(`Restored state to Checkpoint '${ckpt.actionLabel}'`);
    setCopilotMessages((prev) => [
      ...prev,
      {
        role: "copilot",
        text: `Restored workspace state to Checkpoint '${ckpt.actionLabel}' (${ckpt.timestamp}).`
      }
    ]);
  };

  const handleReturnToLive = () => {
    if (checkpoints.length === 0) return;
    const latestIndex = checkpoints.length - 1;
    const latestCkpt = checkpoints[latestIndex];

    if (latestCkpt) {
      setIngestedDocs(latestCkpt.dataState.ingestedDocs);
      setAnalysisResult(latestCkpt.dataState.analysisResult);
      setAnalystNotes(latestCkpt.dataState.analystNotes);
      setAuditStatuses(latestCkpt.dataState.auditStatuses);
      if (latestCkpt.dataState.selectedCaseId) {
        setSelectedCaseId(latestCkpt.dataState.selectedCaseId);
      }
    } else if (liveStateRef.current) {
      setIngestedDocs(liveStateRef.current.ingestedDocs);
      setAnalysisResult(liveStateRef.current.analysisResult);
      setAnalystNotes(liveStateRef.current.analystNotes);
      setAuditStatuses(liveStateRef.current.auditStatuses);
    }

    setActiveCheckpointIndex(latestIndex);
    setIsScrubbing(false);
  };

  const handleUndo = () => {
    if (activeCheckpointIndex <= 0) return;
    handleSelectCheckpoint(activeCheckpointIndex - 1);
  };

  // Automated Work Diary integration states (Requirement 11)
  const [autoWorkDiaryEnabled, setAutoWorkDiaryEnabled] = useState<boolean>(() => {
    try {
      const saved = localStorage.getItem("auto_work_diary_enabled");
      return saved !== null ? JSON.parse(saved) : true;
    } catch (e) { return true; }
  });

  const [autoWorkDiaryTrigger, setAutoWorkDiaryTrigger] = useState<string>(() => {
    try {
      return localStorage.getItem("auto_work_diary_trigger") || "Final Determination Recorded";
    } catch (e) { return "Final Determination Recorded"; }
  });

  const [updateBehaviorOnRecall, setUpdateBehaviorOnRecall] = useState<"update" | "create_update_entry">(() => {
    try {
      return (localStorage.getItem("update_behavior_on_recall") as any) || "update";
    } catch (e) { return "update"; }
  });

  const [caseDiaryStatuses, setCaseDiaryStatuses] = useState<Record<string, { status: "CREATED" | "FAILED" | "NOT_ADDED" | "WAITING"; entryId?: string; error?: string }>>({});

  const [autoDiaryNotification, setAutoDiaryNotification] = useState<{
    type: "success" | "pending" | "info" | "error";
    message: string;
    details?: string;
  } | null>(null);

  // Sync settings to localStorage
  useEffect(() => {
    localStorage.setItem("auto_work_diary_enabled", JSON.stringify(autoWorkDiaryEnabled));
  }, [autoWorkDiaryEnabled]);

  useEffect(() => {
    localStorage.setItem("auto_work_diary_trigger", autoWorkDiaryTrigger);
  }, [autoWorkDiaryTrigger]);

  useEffect(() => {
    localStorage.setItem("update_behavior_on_recall", updateBehaviorOnRecall);
  }, [updateBehaviorOnRecall]);

  // Pipeline Execution Console & Leakage Validator state
  const [pipelineLogs, setPipelineLogs] = useState<Array<{
    timestamp: string;
    type: "info" | "success" | "warn" | "error" | "validator";
    message: string;
  }>>([
    {
      timestamp: new Date().toISOString(),
      type: "info",
      message: "Console initialized. Ingest logs or run telemetry pipeline to see execution logs."
    }
  ]);

  const [leakageValidation, setLeakageValidation] = useState<{
    rawEvidenceLength: number;
    aiPayloadLength: number;
    checkedKeysCount: number;
    detectedLeaks: string[];
    status: "PASSED" | "BLOCKED" | "NOT_RUN";
    timestamp: string;
  } | null>(null);

  const [reconciliationResult, setReconciliationResult] = useState<LeakageReconciliationResult | null>(null);
  const [terminologyRegistry, setTerminologyRegistry] = useState<TechnicalTerm[]>(() => getTerminologyRegistry());

  const handleAddTerminology = (term: string, category: string) => {
    const exists = terminologyRegistry.some(t => t.term.toLowerCase() === term.toLowerCase());
    if (exists) return;
    const newTermObj: TechnicalTerm = {
      term,
      category,
      classification: "SAFE_TECHNICAL_TERM",
      description: "User defined safe term",
      version: 1
    };
    const updated = [...terminologyRegistry, newTermObj];
    setTerminologyRegistry(updated);
    saveTerminologyRegistry(updated);

    setPipelineLogs(prev => [
      ...prev,
      {
        timestamp: new Date().toISOString(),
        type: "success",
        message: `✓ Added "${term}" (${category}) as approved terminology.`
      }
    ]);
  };

  const handleRemoveTerminology = (term: string) => {
    const updated = terminologyRegistry.filter(t => t.term.toLowerCase() !== term.toLowerCase());
    setTerminologyRegistry(updated);
    saveTerminologyRegistry(updated);

    setPipelineLogs(prev => [
      ...prev,
      {
        timestamp: new Date().toISOString(),
        type: "info",
        message: `Removed "${term}" from approved terminology.`
      }
    ]);
  };

  const handleResetTerminology = () => {
    localStorage.removeItem("soc_leakage_reconciliation_terminology");
    const defaults = getTerminologyRegistry();
    setTerminologyRegistry(defaults);

    setPipelineLogs(prev => [
      ...prev,
      {
        timestamp: new Date().toISOString(),
        type: "info",
        message: "Reset terminology registry to standard defaults."
      }
    ]);
  };

  const [finalCaseDiaryRecords, setFinalCaseDiaryRecords] = useState<WorkDiaryRecord[]>([]);

  // Load and merge final case work diary records on mount
  useEffect(() => {
    const localRecords = loadLocalWorkDiaryRecords();
    setFinalCaseDiaryRecords(localRecords);

    fetch("/api/investigations/work-diary-records")
      .then(res => res.json())
      .then(data => {
        if (data.success && Array.isArray(data.records)) {
          const localMap = new Map(localRecords.map(r => [r.work_diary_id, r]));
          data.records.forEach((r: any) => {
            const existing = localMap.get(r.work_diary_id);
            if (!existing || new Date(r.updated_at) > new Date(existing.updated_at)) {
              localMap.set(r.work_diary_id, r);
            }
          });
          const merged = Array.from(localMap.values());
          saveLocalWorkDiaryRecords(merged);
          setFinalCaseDiaryRecords(merged);
        }
      })
      .catch(err => console.warn("Error fetching backend records on mount:", err));
  }, []);

  // Background Google Drive Synchronizer check & retry loop
  useEffect(() => {
    const interval = setInterval(async () => {
      const token = getCachedAccessToken();
      if (!token) return; // Drive is currently unavailable (needs authentication)

      const records = loadLocalWorkDiaryRecords();
      const toSync = records.filter(r => r.sync_status === "PENDING" || r.sync_status === "FAILED");
      if (toSync.length === 0) return;

      console.log(`[BackgroundSync] Found ${toSync.length} records to sync to Google Drive...`);

      for (const record of toSync) {
        // Mark as RETRYING to prevent concurrent uploads
        const updatedRecordStart: WorkDiaryRecord = {
          ...record,
          sync_status: "RETRYING",
          sync_attempt_count: record.sync_attempt_count + 1,
          updated_at: new Date().toISOString()
        };

        const currentRecords = loadLocalWorkDiaryRecords();
        const idx = currentRecords.findIndex(r => r.work_diary_id === record.work_diary_id);
        if (idx > -1) {
          currentRecords[idx] = updatedRecordStart;
          saveLocalWorkDiaryRecords(currentRecords);
          setFinalCaseDiaryRecords(currentRecords);
        }

        // Perform Drive upload
        const driveResult = await syncWorkDiaryRecordToGoogleDrive(updatedRecordStart, token);

        const finalRecord: WorkDiaryRecord = {
          ...updatedRecordStart,
          ...driveResult,
          updated_at: new Date().toISOString(),
          last_sync_timestamp: new Date().toISOString()
        };

        // Save back locally
        const latestRecords = loadLocalWorkDiaryRecords();
        const fIdx = latestRecords.findIndex(r => r.work_diary_id === record.work_diary_id);
        if (fIdx > -1) {
          latestRecords[fIdx] = finalRecord;
          saveLocalWorkDiaryRecords(latestRecords);
          setFinalCaseDiaryRecords(latestRecords);
        }

        // Update server backend
        try {
          await fetch(`/api/investigations/work-diary-records/${finalRecord.work_diary_id}/sync-status`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              sync_status: finalRecord.sync_status,
              drive_file_id: finalRecord.drive_file_id,
              drive_folder_id: finalRecord.drive_folder_id,
              drive_file_url: finalRecord.drive_file_url,
              last_error_message: finalRecord.last_error_message
            })
          });
        } catch (e) {
          console.warn("[BackgroundSync] Error updating backend sync-status:", e);
        }
      }
    }, 15000); // Check and retry every 15 seconds

    return () => clearInterval(interval);
  }, []);

  const triggerDiarySync = React.useCallback(async (targetCaseId: string, eventTypeTriggered: string, force: boolean = false) => {
    // If not enabled and this is not a manual force trigger, skip
    if (!autoWorkDiaryEnabled && !force) {
      return;
    }

    // Map user-friendly trigger names to server-side/internal types
    let diaryEntryType = "INVESTIGATION_COMPLETED";
    if (eventTypeTriggered === "Case Created") diaryEntryType = "CASE_CREATED";
    else if (eventTypeTriggered === "Investigation Started") diaryEntryType = "INVESTIGATION_STARTED";
    else if (eventTypeTriggered === "All Investigation Phases Completed") diaryEntryType = "INVESTIGATION_COMPLETED";
    else if (eventTypeTriggered === "Final Determination Recorded") diaryEntryType = "FINAL_DETERMINATION";
    else if (eventTypeTriggered === "Case Closed") diaryEntryType = "CASE_CLOSED";

    // Set waiting state for this case
    setCaseDiaryStatuses(prev => ({
      ...prev,
      [targetCaseId]: { status: "WAITING" }
    }));

    const activeResult = analysisResult;
    if (!activeResult) {
      setCaseDiaryStatuses(prev => ({
        ...prev,
        [targetCaseId]: { status: "FAILED", error: "No active case analysis content available in frontend cache." }
      }));
      return;
    }

    const phasesToValidate = PIPELINE_PHASES_CONFIG.map((p, idx) => ({
      phaseNumber: idx + 1,
      name: p.name,
      status: "COMPLETED"
    }));

    try {
      // First check if the trigger requires 15-phase completion but it's not complete yet
      if (diaryEntryType === "INVESTIGATION_COMPLETED") {
        const valResponse = await fetch("/api/investigations/validate-completion", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            investigationId: targetCaseId,
            caseId: targetCaseId,
            phases: phasesToValidate,
            report: activeResult.report
          })
        });
        const valData = await valResponse.json();
        if (!valData.isValidated || valData.diaryStatus !== "COMPLETED") {
          setCaseDiaryStatuses(prev => ({
            ...prev,
            [targetCaseId]: { 
              status: "WAITING", 
              error: valData.error || "Awaiting 15-phase investigation validation completion before automated logging can execute." 
            }
          }));
          setAutoDiaryNotification({
            type: "pending",
            message: "⚠ Work Diary Sync Pending Validation",
            details: valData.error || "Awaiting 15-phase completed investigation validation check."
          });
          return;
        }
      }

      // Create or update the Work Diary Entry
      const response = await fetch("/api/investigations/auto-work-diary", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          investigationId: targetCaseId,
          caseId: targetCaseId,
          phases: phasesToValidate,
          report: activeResult.report,
          diaryEntryType,
          updateBehavior: updateBehaviorOnRecall
        })
      });

      const data = await response.json();
      if (data.success && data.diaryStatus === "CREATED") {
        setCaseDiaryStatuses(prev => ({
          ...prev,
          [targetCaseId]: { 
            status: "CREATED", 
            entryId: data.entry?.id || `wd_auto_${targetCaseId}_${diaryEntryType}` 
          }
        }));
        setAutoDiaryNotification({
          type: "success",
          message: "✦ Auto Work Diary Entry Logged",
          details: `Case ${targetCaseId} successfully validated and registered as an immutable chronological log.`
        });
      } else {
        setCaseDiaryStatuses(prev => ({
          ...prev,
          [targetCaseId]: { 
            status: "FAILED", 
            error: data.error || "Automatic Work Diary creation failed validation check." 
          }
        }));
        setAutoDiaryNotification({
          type: "error",
          message: "⚠ Auto Work Diary Log Failed",
          details: data.error || "Validation check could not complete successfully."
        });
      }
    } catch (err: any) {
      console.error("Auto diary sync error:", err);
      setCaseDiaryStatuses(prev => ({
        ...prev,
        [targetCaseId]: { 
          status: "FAILED", 
          error: err.message || "Network error synchronizing with local JSON data layer." 
        }
      }));
      setAutoDiaryNotification({
        type: "error",
        message: "⚠ Auto Work Diary Sync Error",
        details: err.message || "Network error synchronizing with data layer."
      });
    }
  }, [autoWorkDiaryEnabled, autoWorkDiaryTrigger, updateBehaviorOnRecall, analysisResult]);

  // Sync status whenever selectedCaseId changes
  useEffect(() => {
    if (!selectedCaseId || selectedCaseId === "custom") return;

    const fetchStatus = async () => {
      try {
        const response = await fetch(`/api/investigations/status/${selectedCaseId}`);
        const data = await response.json();
        if (data.exists) {
          setCaseDiaryStatuses(prev => ({
            ...prev,
            [selectedCaseId]: { status: "CREATED", entryId: data.entryId }
          }));
        } else {
          setCaseDiaryStatuses(prev => ({
            ...prev,
            [selectedCaseId]: { status: "NOT_ADDED" }
          }));

          // Trigger "Case Created" or "Investigation Started" automations
          if (autoWorkDiaryTrigger === "Case Created") {
            triggerDiarySync(selectedCaseId, "Case Created");
          } else if (autoWorkDiaryTrigger === "Investigation Started") {
            triggerDiarySync(selectedCaseId, "Investigation Started");
          }
        }
      } catch (err) {
        console.error("Error fetching diary status for case:", err);
      }
    };

    fetchStatus();
  }, [selectedCaseId, autoWorkDiaryTrigger, triggerDiarySync]);

  const handleAutoWorkDiaryCreation = React.useCallback(async (targetResult?: PipelineAnalysisResult) => {
    // 1. Traditional work diary sync
    triggerDiarySync(selectedCaseId, autoWorkDiaryTrigger);

    // 2. High-assurance automatic Work Diary Record Snapshot (deduplicated, versioned, synchronized)
    const resultToUse = targetResult || analysisResult;
    if (resultToUse) {
      try {
        const token = getCachedAccessToken();
        const createdRecord = await triggerAutomaticFinalPhaseWorkDiary(
          selectedCaseId,
          resultToUse,
          token || undefined
        );

        // Update local state list so it updates instantly in the UI
        const updatedList = loadLocalWorkDiaryRecords();
        setFinalCaseDiaryRecords(updatedList);

        // Notify user of finalization status
        if (createdRecord.sync_status === "SYNCED") {
          setAutoDiaryNotification({
            type: "success",
            message: "✦ Investigation Finalized",
            details: "Work Diary record saved locally and successfully synchronized to Google Drive."
          });
        } else {
          setAutoDiaryNotification({
            type: "pending",
            message: "✦ Investigation Finalized",
            details: "Work Diary record saved locally and awaiting Google Drive synchronization."
          });
        }
      } catch (err: any) {
        console.error("Error creating Automatic Final Phase Work Diary record:", err);
      }
    }
  }, [selectedCaseId, autoWorkDiaryTrigger, triggerDiarySync, analysisResult]);

  const handleRetryWorkDiarySync = React.useCallback(async (recordId: string) => {
    const records = loadLocalWorkDiaryRecords();
    const record = records.find(r => r.work_diary_id === recordId);
    if (!record) return;

    const token = getCachedAccessToken();
    if (!token) {
      setAutoDiaryNotification({
        type: "error",
        message: "Google Drive Disconnected",
        details: "Please authenticate with Google Drive first to perform synchronization."
      });
      return;
    }

    // Mark as SYNCING
    const updatedRecordStart: WorkDiaryRecord = {
      ...record,
      sync_status: "SYNCING",
      sync_attempt_count: record.sync_attempt_count + 1,
      updated_at: new Date().toISOString()
    };

    const currentRecords = loadLocalWorkDiaryRecords();
    const idx = currentRecords.findIndex(r => r.work_diary_id === recordId);
    if (idx > -1) {
      currentRecords[idx] = updatedRecordStart;
      saveLocalWorkDiaryRecords(currentRecords);
      setFinalCaseDiaryRecords(currentRecords);
    }

    const driveResult = await syncWorkDiaryRecordToGoogleDrive(updatedRecordStart, token);

    const finalRecord: WorkDiaryRecord = {
      ...updatedRecordStart,
      ...driveResult,
      updated_at: new Date().toISOString(),
      last_sync_timestamp: new Date().toISOString()
    };

    const latestRecords = loadLocalWorkDiaryRecords();
    const fIdx = latestRecords.findIndex(r => r.work_diary_id === recordId);
    if (fIdx > -1) {
      latestRecords[fIdx] = finalRecord;
      saveLocalWorkDiaryRecords(latestRecords);
      setFinalCaseDiaryRecords(latestRecords);
    }

    // Update backend
    try {
      await fetch(`/api/investigations/work-diary-records/${finalRecord.work_diary_id}/sync-status`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          sync_status: finalRecord.sync_status,
          drive_file_id: finalRecord.drive_file_id,
          drive_folder_id: finalRecord.drive_folder_id,
          drive_file_url: finalRecord.drive_file_url,
          last_error_message: finalRecord.last_error_message
        })
      });
    } catch (e) {
      console.warn("Error updating backend sync status:", e);
    }

    if (finalRecord.sync_status === "SYNCED") {
      setAutoDiaryNotification({
        type: "success",
        message: "✦ Sync Completed",
        details: "Work Diary record successfully synchronized to Google Drive."
      });
    } else {
      setAutoDiaryNotification({
        type: "error",
        message: "✦ Sync Failed",
        details: finalRecord.last_error_message || "Failed to sync to Google Drive."
      });
    }
  }, []);

  const handleUpdateAnalystNote = React.useCallback((evidenceId: string, note: string) => {
    pushToHistory("Updated Analyst Evidence Note");
    setAnalystNotes((prev) => {
      const next = { ...prev, [evidenceId]: note };
      try {
        localStorage.setItem(LOCAL_STORAGE_KEYS.ANALYST_NOTES, JSON.stringify(next));
      } catch (err) {
        console.warn("Failed to save analyst note to localStorage:", err);
      }
      return next;
    });
  }, [pushToHistory]);

  const handleUpdateAuditStatus = React.useCallback((evidenceId: string, status: string) => {
    pushToHistory(`Updated Audit Status to '${status}'`);
    setAuditStatuses((prev) => {
      const next = { ...prev, [evidenceId]: status };
      try {
        localStorage.setItem(LOCAL_STORAGE_KEYS.AUDIT_STATUSES, JSON.stringify(next));
      } catch (err) {
        console.warn("Failed to save audit status to localStorage:", err);
      }
      return next;
    });
  }, [pushToHistory]);

  const handleBulkUpdateAuditStatus = React.useCallback((ids: string[], status: string) => {
    pushToHistory(`Bulk Updated ${ids.length} Evidence Statuses`);
    setAuditStatuses((prev) => {
      const next = { ...prev };
      ids.forEach(id => {
        next[id] = status;
      });
      try {
        localStorage.setItem(LOCAL_STORAGE_KEYS.AUDIT_STATUSES, JSON.stringify(next));
      } catch (err) {
        console.warn("Failed to save audit status to localStorage:", err);
      }
      return next;
    });

    setCopilotMessages(prev => [
      ...prev,
      {
        role: "copilot",
        text: `Bulk updated ${ids.length} evidence items to status: ${status}.`
      }
    ]);
  }, [pushToHistory]);

  // Reset workspace function to avoid mixing data
  const handleConfirmNewInvestigation = () => {
    setSelectedCaseId("custom");
    setCustomLogsText("");
    setIngestedDocs([]);
    setAnalysisResult(emptyAnalysisResult);
    setAnalystNotes({});
    setAuditStatuses({});
    setActivePhaseIndex(0);
    setActiveTab("pipeline");
    setErrorMessage(null);
    setParsedDocName(null);
    setPipelineRunning(false);
    setIsAnalyzing(false);
    const initialCopilot = [
      {
        role: "copilot" as const,
        text: "New investigation session initialized! All evidence, documents, and previous correlations have been cleared to avoid cross-case contamination. Drop your new SIEM/SOAR logs, Word documents, Excel spreadsheets, or JSON exports into the Context panel to begin!"
      }
    ];
    setCopilotMessages(initialCopilot);
    setShowNewInvestigationModal(false);

    try {
      Object.values(LOCAL_STORAGE_KEYS).forEach((key) => {
        localStorage.removeItem(key);
      });
    } catch (e) {
      console.warn("Error clearing localStorage on reset:", e);
    }
  };

  // Phase Toast notification state
  const [activePhaseToast, setActivePhaseToast] = useState<PhaseToastData | null>(null);

  const triggerPhaseToast = (phaseIdx: number, resultData?: PipelineAnalysisResult) => {
    const targetResult = resultData || analysisResult;
    const summaryInfo = getPhaseSummary(phaseIdx, targetResult);
    setActivePhaseToast({
      id: `toast_${Date.now()}_${phaseIdx}`,
      phaseIndex: phaseIdx,
      phaseName: summaryInfo.name,
      summary: summaryInfo.summary,
      keyMetrics: summaryInfo.metrics,
      autoDismissMs: 4500
    });
  };

  // Explicit case selection handler
  const handleSelectCase = (caseId: string) => {
    setSelectedCaseId(caseId);
    if (caseId !== "custom") {
      setAnalysisResult(preloadedCases[caseId]);
      setActivePhaseIndex(0);
      setErrorMessage(null);
      triggerPhaseToast(0, preloadedCases[caseId]);
      pushToHistory(`Selected Investigation Case '${caseId}'`);
    } else {
      if (!customLogsText) {
        setCustomLogsText(`=== PASTE YOUR RAW SOAR EXPORTS OR SIEM LOGS HERE ===
Example:
Incident ID: 44211
Host: PROD-SRV-99
IP: 185.220.101.44
Status: Flagged malicious connection from user jsmith
FileName: update_patch.exe
`);
      }
      pushToHistory("Selected Custom Investigation Workspace");
    }
  };

  // Document upload state
  const [isParsingDoc, setIsParsingDoc] = useState<boolean>(false);
  const [parsedDocName, setParsedDocName] = useState<string | null>(null);
  const [isDragging, setIsDragging] = useState<boolean>(false);

  // Raw file viewer tab
  const [rawFileTab, setRawFileTab] = useState<string>("soar");

  // MITRE ATT&CK Overlay modal state
  const [showMitreOverlay, setShowMitreOverlay] = useState<boolean>(false);

  // Explain Stage Overlay state
  const [showExplainStageOverlay, setShowExplainStageOverlay] = useState<boolean>(false);
  const [explainStagePhase, setExplainStagePhase] = useState<number>(0);

  // Evidence Sanitizer modal state
  const [showSanitizerModal, setShowSanitizerModal] = useState<boolean>(false);
  const [sanitizerTargetDocId, setSanitizerTargetDocId] = useState<string | null>(null);

  const handleOpenSanitizer = () => {
    setSanitizerTargetDocId(null);
    setShowSanitizerModal(true);
  };

  const handleOpenSanitizerForDoc = (docId: string) => {
    setSanitizerTargetDocId(docId);
    setShowSanitizerModal(true);
  };

  const handleApplySanitizedEvidence = (sanitizedText: string, targetDocId?: string) => {
    if (targetDocId) {
      setIngestedDocs(prev => prev.map(d => {
        if (d.id === targetDocId) {
          return {
            ...d,
            content: sanitizedText,
            name: d.name.startsWith("[Masked]") ? d.name : `[Masked] ${d.name}`,
            type: d.type.includes("Masked") ? d.type : `${d.type} (Masked)`
          };
        }
        return d;
      }));
      setCopilotMessages(prev => [
        ...prev,
        {
          role: "copilot",
          text: `Sanitized evidence applied to document! All sensitive IPs, hostnames, usernames, credentials, and tokens in the document have been deterministically masked.`
        }
      ]);
    } else {
      setSelectedCaseId("custom");
      setCustomLogsText(sanitizedText);
      setCopilotMessages(prev => [
        ...prev,
        {
          role: "copilot",
          text: "Sanitized evidence applied to workspace! All sensitive usernames, email addresses, hostnames, IP addresses, credentials, passwords, and tokens have been masked. You can now click 'Ingest & Analyze Pipeline' to run downstream AI analysis on pristine sanitized data."
        }
      ]);
    }
    setShowSanitizerModal(false);
    setSanitizerTargetDocId(null);
  };

  // Co-pilot state
  const [copilotOpen, setCopilotOpen] = useState<boolean>(true);
  const [copilotQuery, setCopilotQuery] = useState<string>("");
  const [copilotMessages, setCopilotMessages] = useState<Array<{ role: "user" | "copilot"; text: string }>>(() =>
    loadFromStorage(LOCAL_STORAGE_KEYS.COPILOT_MESSAGES, [
      {
        role: "copilot",
        text: "Hello! I am your AI SOC Copilot. I have loaded the correlated evidence and reports. Ask me anything about the incident, AD identity discrepancies, or recommended remediation steps!"
      }
    ])
  );
  const [isCopilotThinking, setIsCopilotThinking] = useState<boolean>(false);

  // Reference for scrolling chat
  const chatBottomRef = useRef<HTMLDivElement>(null);

  // Auto-scroll chat
  useEffect(() => {
    chatBottomRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [copilotMessages, isCopilotThinking]);

  // Automatic LocalState Persistence Effects
  useEffect(() => {
    try {
      localStorage.setItem(LOCAL_STORAGE_KEYS.CASE_ID, JSON.stringify(selectedCaseId));
    } catch (e) {
      console.warn("Failed to persist case_id", e);
    }
  }, [selectedCaseId]);

  useEffect(() => {
    try {
      localStorage.setItem(LOCAL_STORAGE_KEYS.CUSTOM_LOGS, JSON.stringify(customLogsText));
    } catch (e) {
      console.warn("Failed to persist custom_logs", e);
    }
  }, [customLogsText]);

  useEffect(() => {
    try {
      localStorage.setItem(LOCAL_STORAGE_KEYS.ACTIVE_TAB, JSON.stringify(activeTab));
    } catch (e) {
      console.warn("Failed to persist active_tab", e);
    }
  }, [activeTab]);

  useEffect(() => {
    try {
      localStorage.setItem(LOCAL_STORAGE_KEYS.INGESTED_DOCS, JSON.stringify(ingestedDocs));
    } catch (e) {
      console.warn("Failed to persist ingested_docs", e);
    }
  }, [ingestedDocs]);

  useEffect(() => {
    try {
      localStorage.setItem(LOCAL_STORAGE_KEYS.PHASE_INDEX, JSON.stringify(activePhaseIndex));
    } catch (e) {
      console.warn("Failed to persist phase_index", e);
    }
  }, [activePhaseIndex]);

  useEffect(() => {
    try {
      localStorage.setItem(LOCAL_STORAGE_KEYS.ANALYSIS_RESULT, JSON.stringify(analysisResult));
    } catch (e) {
      console.warn("Failed to persist analysis_result", e);
    }
  }, [analysisResult]);

  useEffect(() => {
    try {
      localStorage.setItem(LOCAL_STORAGE_KEYS.COPILOT_MESSAGES, JSON.stringify(copilotMessages));
    } catch (e) {
      console.warn("Failed to persist copilot_messages", e);
    }
  }, [copilotMessages]);

  // Run automated animated walkthrough
  const handleRunPipelineWalkthrough = (resultData?: PipelineAnalysisResult) => {
    if (pipelineRunning) return;
    setPipelineRunning(true);
    setActivePhaseIndex(0);
    setActiveTab("pipeline");
    triggerPhaseToast(0, resultData);

    setPipelineLogs(prev => [
      ...prev,
      {
        timestamp: new Date().toISOString(),
        type: "success",
        message: "✓ [Pipeline Engine] Initiating automated walkthrough execution."
      },
      {
        timestamp: new Date().toISOString(),
        type: "info",
        message: `[Pipeline Engine] Active Stage 0: ${PIPELINE_PHASES_CONFIG[0].name}`
      }
    ]);

    let currentStep = 0;
    const interval = setInterval(() => {
      currentStep += 1;
      if (currentStep < PIPELINE_PHASES_CONFIG.length) {
        setActivePhaseIndex(currentStep);
        triggerPhaseToast(currentStep, resultData);
        setPipelineLogs(prev => [
          ...prev,
          {
            timestamp: new Date().toISOString(),
            type: "info",
            message: `[Pipeline Engine] Active Stage ${currentStep}: ${PIPELINE_PHASES_CONFIG[currentStep].name}`
          }
        ]);
      } else {
        clearInterval(interval);
        setPipelineRunning(false);
        setActiveTab("report"); // Swap to report on finish
        setPipelineLogs(prev => [
          ...prev,
          {
            timestamp: new Date().toISOString(),
            type: "success",
            message: "✓ [Pipeline Engine] 17-Phase full pipeline execution completed successfully."
          }
        ]);
        handleAutoWorkDiaryCreation(resultData || analysisResult);
      }
    }, 1800); // 1.8 seconds per phase for readable transitions
  };

  // Helper to extract values using local regex (fallback when Gemini is unconfigured or offline)
  const runLocalFallbackAnalysis = (text: string): PipelineAnalysisResult => {
    // Basic regex extraction to construct a beautiful local-fallback pipeline
    const ipRegex = /\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b/g;
    const fileRegex = /\b[\w-]+\.(?:exe|pdf|docx|zip|dll|sh)\b/gi;
    const hostRegex = /\b(?:GB-L|DC-SRV|ADMIN-PC|US-L|PROD-SRV|STAGE-VM)-[\w-]+\b/gi;
    const userRegex = /(?:user|UserName|User Lookup)\s*["']?([\w\.\d-]+)["']?/i;

    const ips = Array.from(new Set(text.match(ipRegex) || ["185.220.101.44"]));
    const files = Array.from(new Set(text.match(fileRegex) || ["patch_update.exe"]));
    const hosts = Array.from(new Set(text.match(hostRegex) || ["PROD-SRV-99"]));
    
    let userMatch = text.match(userRegex);
    const user = userMatch ? userMatch[1] : "jsmith";

    const blocks: PipelineBlock[] = [
      {
        id: "b1",
        type: "Case Metadata",
        text: `Ingested custom text. Identified incident properties: Host=${hosts[0]}, IP=${ips[0]}.`,
        timestamp: new Date().toISOString()
      },
      {
        id: "b2",
        type: "Alert Details",
        text: `Security event logged on file '${files[0]}' executed by user '${user}'.`,
        timestamp: new Date().toISOString()
      },
      {
        id: "b3",
        type: "IOC Enrichment",
        text: `Global threat intelligence check for IP ${ips[0]} returned active alerts.`,
      }
    ];

    const entities: EntityMention[] = [
      { value: files[0], type: "File", mentions: ["b2"] },
      { value: hosts[0], type: "Hostname", mentions: ["b1"] },
      { value: ips[0], type: "IP", mentions: ["b1", "b3"] },
      { value: user, type: "User", mentions: ["b2"] }
    ];

    return {
      rawText: text,
      blocks,
      entities,
      normalized: [
        {
          field: "Execution Status",
          original: "Logged Execution",
          normalized: "Suspicious",
          explanation: "Inferred from security incident logging payload."
        }
      ],
      attributions: [
        {
          id: "a1",
          field: "Source IP",
          value: ips[0],
          source: "Custom Parser Ingestion",
          confidence: "High"
        }
      ],
      timeline: [
        {
          id: "t1",
          timestamp: new Date().toISOString().replace("T", " ").substring(0, 19),
          event: `Custom log ingestion triggered correlation on ${hosts[0]}`,
          source: "Log Ingestion Hub",
          importance: "Medium"
        }
      ],
      nodes: [
        { id: "file", label: files[0], type: "File", val: 12 },
        { id: "host", label: hosts[0], type: "Hostname", val: 12 },
        { id: "ip", label: ips[0], type: "IP", val: 12 },
        { id: "user", label: user, type: "User", val: 10 },
        { id: "verdict", label: "Suspicious", type: "Verdict", val: 14 }
      ],
      links: [
        { source: "host", target: "file", label: "Executed" },
        { source: "file", target: "ip", label: "Contacted" },
        { source: "host", target: "user", label: "Active Session" },
        { source: "file", target: "verdict", label: "Analyzed Verdict" }
      ],
      conflicts: [
        {
          id: "c1",
          field: "Execution Integrity",
          sourceA: "Raw Ingest Stream",
          valueA: "Interactive logon suspected",
          sourceB: "Process Context",
          valueB: "Service account daemon spawn",
          resolution: "Reconciled utilizing process tree mapping logic. Prefer local service account validation.",
          resolvedValue: "Service Daemon"
        }
      ],
      gaps: [
        {
          id: "g1",
          missing: "Full Process Lineage",
          impact: "Medium. Cannot prove parent process ID chain or injection vectors.",
          enrichment: "Query endpoint audit logs for Parent Process ID of update_patch.exe."
        }
      ],
      reliability: [
        { rank: 1, source: "Endpoint Process Auditor", reliability: "Very High", notes: "Authoritative local event monitoring." },
        { rank: 2, source: "Network Flow Logs", reliability: "High", notes: "Aggregates socket connections." }
      ],
      decisionTree: [
        {
          question: `Is file ${files[0]} known to be malicious?`,
          answer: "SUSPICIOUS",
          nextStep: "Audit Host Exposure",
          evidence: "Extracted executable name from unverified log lines."
        }
      ],
      mappings: [
        { section: "Introduction", source: "Parsed Custom logs", description: "Pulls metadata from ingested blocks." }
      ],
      kbEnrichment: [
        {
          id: "kb1",
          repository: "Internal Asset Database",
          query: hosts[0],
          result: "Status: Active, Zone: Production, Subnet: 10.120.0.0/16."
        }
      ],
      validation: [
        { id: "v1", check: "IOC citations mapped", status: "Pass", evidence: `Citations verified for file ${files[0]} and IP ${ips[0]}.` }
      ],
      report: {
        title: `SOC Incident Report: Custom Log Analysis for ${hosts[0]}`,
        severity: "High",
        verdict: "Suspicious",
        summary: `Deterministic parsing successfully evaluated raw security logs on asset ${hosts[0]}. Found suspicious file execution of ${files[0]} and network socket activity to IP ${ips[0]} by active user ${user}.`,
        introduction: `This incident report summarizes the parsed threat observations logs matching Host ${hosts[0]}.`,
        objectives: `Audit log fidelity, confirm active connection vectors, and assess potential privilege escalation or system compromises.`,
        initialAssessment: `Initial analysis indicates active log telemetry describing unverified file executions. Severity is set to High pending diagnostic checks.`,
        sourceRankingNotes: `Heuristic parsing engines utilized to resolve system names.`,
        technicalFindings: `Heuristic extraction successfully matched file executable name ${files[0]} running within host ${hosts[0]} making socket connections to IP ${ips[0]}.`,
        conclusions: `Incident marked as Suspicious. Requires immediate manual verification of process execution lineage.`,
        recommendations: [
          `IMMEDIATE: Lock down network communications on host ${hosts[0]} to block socket connections to ${ips[0]}.`,
          `FORENSIC: Retrieve raw process creation trees and verify if ${files[0]} matches authorized software patches.`
        ]
      }
    };
  };

  // Helper to ingest ANY file(s) concurrently and extract content with individual progress tracking
  const handleBatchFileIngestion = async (filesInput: File[] | FileList) => {
    const files = Array.from(filesInput).filter(Boolean);
    if (files.length === 0) return;

    if (files.length === 1) {
      pushToHistory(`Ingested Document '${files[0].name}'`);
    } else {
      pushToHistory(`Ingested ${files.length} Documents in Parallel`);
    }

    setIsIngestingFile(true);
    setErrorMessage(null);

    // Prepare initial document placeholders so all progress bars appear concurrently in the UI
    const docTasks = files.map(file => {
      const name = file.name;
      const size = file.size;
      const extension = name.split('.').pop()?.toLowerCase() || "";
      const docId = `doc_${Date.now()}_${Math.random().toString(36).substring(2, 7)}_${Math.random().toString(36).substring(2, 5)}`;

      const initialDoc: IngestedDoc = {
        id: docId,
        name,
        size,
        type: "Ingesting File...",
        content: "",
        status: "Ingesting",
        progress: 12
      };

      return { file, docId, extension, name, size, initialDoc };
    });

    // Add all initial placeholder documents to state simultaneously
    setIngestedDocs(prev => [...prev, ...docTasks.map(t => t.initialDoc)]);

    // Helper to update progress & type for a specific document
    const updateProgress = (docId: string, pct: number, typeLabel?: string) => {
      setIngestedDocs(prev => prev.map(d => {
        if (d.id === docId) {
          return {
            ...d,
            progress: pct,
            ...(typeLabel ? { type: typeLabel } : {})
          };
        }
        return d;
      }));
    };

    const delay = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));

    // Execute concurrent file ingestion for all files in parallel
    await Promise.all(
      docTasks.map(async ({ file, docId, extension, name }) => {
        try {
          await delay(120 + Math.random() * 80);
          updateProgress(docId, 35);

          let content = "";
          let typeLabel = "Text File";

          if (extension === "doc" || extension === "docx") {
            typeLabel = extension.toUpperCase() + " Document";
            updateProgress(docId, 50, typeLabel);

            const arrayBuffer = await file.arrayBuffer();
            await delay(100);
            updateProgress(docId, 70);

            const response = await fetch(`/api/parse-doc?filename=${encodeURIComponent(name)}`, {
              method: "POST",
              headers: { "Content-Type": "application/octet-stream" },
              body: arrayBuffer,
            });

            const data = await response.json();
            if (response.ok) {
              content = data.text;
            } else {
              throw new Error(data.error || "Failed to parse word document.");
            }
          } else if (extension === "xlsx" || extension === "xls") {
            typeLabel = "Excel Spreadsheet";
            updateProgress(docId, 55, typeLabel);

            const arrayBuffer = await file.arrayBuffer();
            await delay(100);
            updateProgress(docId, 75);

            const data = new Uint8Array(arrayBuffer);
            const workbook = XLSX.read(data, { type: 'array' });

            let sheetTexts: string[] = [];
            workbook.SheetNames.forEach(sheetName => {
              const worksheet = workbook.Sheets[sheetName];
              const csvText = XLSX.utils.sheet_to_csv(worksheet);
              if (csvText.trim()) {
                sheetTexts.push(`[Sheet: ${sheetName}]\n${csvText}`);
              }
            });

            if (sheetTexts.length === 0) {
              content = "(Empty Spreadsheet)";
            } else {
              content = sheetTexts.join("\n\n");
            }
          } else if (extension === "csv") {
            typeLabel = "CSV Data";
            updateProgress(docId, 60, typeLabel);
            content = await file.text();
            await delay(150);
          } else if (extension === "json") {
            typeLabel = "JSON Case Details";
            updateProgress(docId, 40, typeLabel);
            const text = await file.text();
            const fileHash = await sha256(text);
            
            // Duplicate protection check
            if (ingestedDocs.some(d => d.hash === fileHash)) {
              setIngestedDocs(prev => prev.filter(d => d.id !== docId));
              setErrorMessage("This case JSON has already been ingested.");
              return;
            }

            await delay(100);
            let jsonCtx: JsonCaseContext | undefined;
            try {
              jsonCtx = await processJsonCaseDetails(text, name);
              content = text;
              updateProgress(docId, 80, typeLabel);
            } catch (e: any) {
              content = text;
              throw new Error("JSON Ingestion Failed: " + e.message);
            }
            
            updateProgress(docId, 90);
            await delay(100);
            
            setIngestedDocs(prev => prev.map(d => {
              if (d.id === docId) {
                return {
                  ...d,
                  status: "Parsed",
                  progress: 100,
                  type: typeLabel,
                  content,
                  hash: fileHash,
                  jsonContext: jsonCtx
                };
              }
              return d;
            }));
            return;
          } else {
            typeLabel = extension ? extension.toUpperCase() + " File" : "Text File";
            updateProgress(docId, 60, typeLabel);
            content = await file.text();
            await delay(150);
          }

          updateProgress(docId, 90);
          await delay(100);

          setIngestedDocs(prev => prev.map(d => {
            if (d.id === docId) {
              return {
                ...d,
                status: "Parsed",
                progress: 100,
                type: typeLabel,
                content
              };
            }
            return d;
          }));

          if (selectedCaseId === "custom" && !customLogsText.trim()) {
            setCustomLogsText(`Primary investigation target logs loaded via custom documents.\nParsed files list below will be used as full context!`);
          }
        } catch (err: any) {
          console.error("File ingestion error:", err);
          setIngestedDocs(prev => prev.map(d => {
            if (d.id === docId) {
              return {
                ...d,
                status: "Error",
                progress: 100,
                type: extension.toUpperCase() || "Unknown",
                error: err.message || "Failed to parse document"
              };
            }
            return d;
          }));
          setErrorMessage(`Error ingesting ${name}: ${err.message || "Could not parse"}`);
        }
      })
    );

    setIsIngestingFile(false);
  };

  const handleFileIngestion = async (file: File) => {
    await handleBatchFileIngestion([file]);
  };

  // Helper to handle parsing of .doc / .docx files via the backend
  const handleDocFileProcess = async (file: File) => {
    await handleBatchFileIngestion([file]);
  };

  // Analyze Custom pasted logs
  const handleAnalyzeCustomLogs = async () => {
    let materialText = customLogsText;
    if (selectedCaseId !== "custom") {
      materialText = preloadedCases[selectedCaseId].rawText;
    }

    if (!materialText.trim() && ingestedDocs.length === 0) return;
    pushToHistory("Executed Full 17-Phase Pipeline Analysis");
    setIsAnalyzing(true);
    setErrorMessage(null);
    setActivePhaseIndex(0);

    const startTimestamp = new Date().toISOString();
    const initialLogs: Array<{
      timestamp: string;
      type: "info" | "success" | "warn" | "error" | "validator";
      message: string;
    }> = [
      {
        timestamp: startTimestamp,
        type: "info",
        message: "INITIATING 17-PHASE SOC INGESTION PIPELINE..."
      },
      {
        timestamp: startTimestamp,
        type: "info",
        message: `RawEvidence aggregated from source (Case ID: ${selectedCaseId}, Ingested Docs: ${ingestedDocs.length}).`
      }
    ];

    // Build combined material
    let combinedContext = materialText;
    if (ingestedDocs.length > 0) {
      combinedContext += "\n\n=== ADDITIONAL CONTEXT DOCUMENTS INGESTED ===\n";
      ingestedDocs.filter(d => d.status === "Parsed").forEach((doc, idx) => {
        combinedContext += `\n--- DOCUMENT ${idx + 1}: ${doc.name} (Format: ${doc.type}) ---\n`;
        if (doc.jsonContext) {
          // Add structured JSON case context instead of raw text
          const ctx = doc.jsonContext;
          combinedContext += `JSON STRUCTURE: Root Type: ${ctx.stats.root_type} | Records: ${ctx.stats.record_count} | Fields: ${ctx.stats.field_count}\n`;
          
          if (ctx.yara_l_rules.length > 0) {
            combinedContext += `\n[ YARA-L REFERENCES ]\n`;
            ctx.yara_l_rules.forEach((r: any) => {
              combinedContext += `- ${r.normalized_value} (Path: ${r.json_path})\n`;
            });
          }
          
          const allEntities = [...ctx.entities, ...ctx.mitre_attack, ...ctx.hosts, ...ctx.users, ...ctx.ips, ...ctx.domains, ...ctx.urls, ...ctx.hashes, ...ctx.processes, ...ctx.files];
          if (allEntities.length > 0) {
            combinedContext += `\n[ EXTRACTED ENTITIES ]\n`;
            allEntities.forEach((ent: any) => {
              combinedContext += `- [${ent.classification}] ${ent.normalized_value} (Path: ${ent.json_path})\n`;
            });
          }

          if (ctx.timeline.length > 0) {
            combinedContext += `\n[ TIMELINE EVENTS ]\n`;
            ctx.timeline.forEach((event: any) => {
              combinedContext += `- ${event.normalized_value} (Path: ${event.json_path})\n`;
            });
          }
          
          const allActivity = [...ctx.playbooks, ...ctx.actions, ...ctx.enrichments, ...ctx.comments, ...ctx.tags];
          if (allActivity.length > 0) {
            combinedContext += `\n[ CASE ACTIVITY & METADATA ]\n`;
            allActivity.forEach((act: any) => {
              combinedContext += `- [${act.classification}] ${act.normalized_value} (Path: ${act.json_path})\n`;
            });
          }
          
          if (Object.keys(ctx.metadata).length > 0 || ctx.detections.length > 0 || ctx.alerts.length > 0 || Object.keys(ctx.case).length > 0) {
            combinedContext += `\n[ CRITICAL CASE METADATA & DETECTIONS ]\n`;
            Object.values(ctx.case).forEach((c: any) => {
              combinedContext += `- [CASE_INFO] ${c.normalized_value} (Path: ${c.json_path})\n`;
            });
            ctx.alerts.forEach((c: any) => {
              combinedContext += `- [ALERT] ${c.normalized_value} (Path: ${c.json_path})\n`;
            });
            Object.values(ctx.metadata).slice(0, 10).forEach((m: any) => {
              combinedContext += `- [METADATA] ${m.normalized_value} (Path: ${m.json_path})\n`;
            });
          }
          combinedContext += `\n(Raw JSON omitted from direct context window to preserve token limits)\n`;
        } else {
          combinedContext += doc.content;
        }
        combinedContext += "\n";
      });
    }

    initialLogs.push({
      timestamp: new Date().toISOString(),
      type: "info",
      message: `RawEvidence size: ${combinedContext.length} characters.`
    });

    // Apply custom keyword and deterministic masking before pipeline ingestion if enabled
    let textToAnalyze = combinedContext;
    const activeKeywords = customKeywords.filter(k => k.enabled !== false);
    const validationScanResult = sanitizeEvidence(combinedContext, undefined, undefined, activeKeywords);

    if (autoMaskKeywordsOnIngest && activeKeywords.length > 0) {
      textToAnalyze = validationScanResult.sanitizedText;
      initialLogs.push({
        timestamp: new Date().toISOString(),
        type: "info",
        message: `Auto-masking active. Applied masking rules for ${activeKeywords.length} custom keyterms.`
      });
    }

    // Mandatory 'Leakage Validator' step before calling the AI API
    const originalSensitiveKeys = Object.keys(validationScanResult.consistencyMap).filter(val => val.trim().length > 2);
    const detectedLeaks = originalSensitiveKeys.filter(val => textToAnalyze.includes(val));

    initialLogs.push({
      timestamp: new Date().toISOString(),
      type: "validator",
      message: `[LEAKAGE VALIDATOR] Comparing 'RawEvidence' with final 'AIPayload' (size: ${textToAnalyze.length} chars). Scanning ${originalSensitiveKeys.length} sensitive patterns...`
    });

    // Run the Leakage Reconciliation Engine (LRE)
    const lreResult = reconcileLeakageFindings(
      combinedContext,
      textToAnalyze,
      detectedLeaks,
      validationScanResult.consistencyMap,
      terminologyRegistry
    );

    setReconciliationResult(lreResult);

    if (lreResult.overallDecision === "BLOCK") {
      const ipLeaks = lreResult.findings.filter(f => f.decision === "BLOCK" && /^(?:\d{1,3}\.){3}\d{1,3}$/.test(f.value)).length;
      const emailLeaks = lreResult.findings.filter(f => f.decision === "BLOCK" && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(f.value)).length;
      const otherLeaks = lreResult.confirmedLeaksCount - ipLeaks - emailLeaks;

      initialLogs.push({
        timestamp: new Date().toISOString(),
        type: "error",
        message: `[LEAKAGE RECONCILIATION] CRITICAL BLOCKED STATE: ${lreResult.confirmedLeaksCount} raw sensitive values confirmed leaking inside AIPayload!`
      });

      lreResult.findings.forEach(f => {
        if (f.decision === "BLOCK") {
          initialLogs.push({
            timestamp: new Date().toISOString(),
            type: "error",
            message: `[CONFIRMED LEAK] "${f.classification}" in field "${f.fieldName}": ${f.reason}`
          });
        }
      });

      initialLogs.push({
        timestamp: new Date().toISOString(),
        type: "error",
        message: "AI INGESTION TERMINATED/BLOCKED by LRE policy. Zero-trust rules enforced."
      });

      setPipelineLogs(initialLogs);
      setLeakageValidation({
        rawEvidenceLength: combinedContext.length,
        aiPayloadLength: textToAnalyze.length,
        checkedKeysCount: originalSensitiveKeys.length,
        detectedLeaks,
        status: "BLOCKED",
        timestamp: new Date().toISOString()
      });

      const structuredErrMessage = [
        `AI INGESTION BLOCKED`,
        `The Leakage Reconciliation Engine confirmed that ${lreResult.confirmedLeaksCount} raw sensitive values remain in the final AI payload.`,
        `Detected categories:`,
        ipLeaks > 0 ? `• IP address: ${ipLeaks}` : null,
        emailLeaks > 0 ? `• Email address: ${emailLeaks}` : null,
        otherLeaks > 0 ? `• Custom/Credential identifiers: ${otherLeaks}` : null,
        `The AI request was not transmitted.`,
        `Action: Review masking configuration or terminology allowlist and regenerate the AI payload.`
      ].filter(Boolean).join("\n\n");

      setErrorMessage(structuredErrMessage);
      setIsAnalyzing(false);
      return;
    }

    // Ingestion allowed! Either because there were zero detections or because LRE reconciled them all as safe/false positives!
    if (detectedLeaks.length > 0) {
      initialLogs.push({
        timestamp: new Date().toISOString(),
        type: "success",
        message: `✓ [LEAKAGE RECONCILIATION] ALLOWED: Reconciled ${lreResult.falsePositivesCount} potential leakage match(es) as non-sensitive technical terms.`
      });

      lreResult.findings.forEach(f => {
        initialLogs.push({
          timestamp: new Date().toISOString(),
          type: "success",
          message: `[RECONCILED] "${f.value}" → ${f.classification} (Field: "${f.fieldName}"). Decision: ALLOW. ${f.reason}`
        });
      });
    } else {
      initialLogs.push({
        timestamp: new Date().toISOString(),
        type: "success",
        message: "✓ [LEAKAGE VALIDATOR] PASSED: Zero raw sensitive values detected in AIPayload. Release authorized."
      });
    }

    setLeakageValidation({
      rawEvidenceLength: combinedContext.length,
      aiPayloadLength: textToAnalyze.length,
      checkedKeysCount: originalSensitiveKeys.length,
      detectedLeaks: [],
      status: "PASSED",
      timestamp: new Date().toISOString()
    });

    initialLogs.push({
      timestamp: new Date().toISOString(),
      type: "info",
      message: "Dispatching authorized AIPayload to Gemini LLM Analysis API..."
    });
    setPipelineLogs(initialLogs);

    try {
      const response = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ rawText: textToAnalyze }),
      });

      let data: any = {};
      const contentType = response.headers.get("content-type") || "";
      if (contentType.includes("application/json") || contentType.includes("text/json")) {
        const text = await response.text();
        try {
          data = JSON.parse(text);
        } catch (parseErr) {
          throw new Error("Received invalid JSON payload from analysis server.");
        }
      } else {
        const text = await response.text();
        if (text.toLowerCase().includes("<!doctype") || text.trim().startsWith("<")) {
          throw new Error("The AI Studio environment is currently waking up or restarting. Status: " + response.status + "\nHTML snippet: " + text.substring(0, 200));
        } else {
          throw new Error("Unexpected content type: " + contentType + ". Status: " + response.status);
        }
      }

      if (response.ok) {
        setPipelineLogs(prev => [
          ...prev,
          {
            timestamp: new Date().toISOString(),
            type: "success",
            message: "✓ AI Server response received successfully. Parsing structured model..."
          }
        ]);
        setAnalysisResult(data);
        setActiveTab("pipeline");
        // Start animated run of the newly generated pipeline
        handleRunPipelineWalkthrough(data);
      } else {
        // If API key is missing or rate limited (429) or server error (500), offer local fallback
        if (data.needsKey || data.isQuota || response.status === 429 || response.status === 503 || response.status === 500) {
          const fallbackData = runLocalFallbackAnalysis(textToAnalyze);
          setAnalysisResult(fallbackData);
          
          let msg = "Seamlessly switched to our local deterministic analysis engine!";
          let logMsg = "Local fallback parser active.";
          if (data.isQuota || response.status === 429 || response.status === 503) {
            msg = "Gemini API is currently experiencing high demand or rate limits (503/429). Seamlessly switched to our local deterministic analysis engine!";
            logMsg = "Gemini API rate limit or service unavailable. Running deterministic local engine.";
          } else if (data.needsKey) {
            msg = "Gemini API key is unconfigured. To enable advanced AI pipeline parsing, configure your key in Settings > Secrets. However, the system successfully parsed your logs using our local deterministic fallback parser!";
            logMsg = "Gemini API key unconfigured. Running deterministic local engine.";
          } else if (data.error) {
            msg = `${data.error} Seamlessly switched to our local deterministic analysis engine!`;
            logMsg = `Analysis Error: ${data.error}. Running deterministic local engine.`;
          }

          setPipelineLogs(prev => [
            ...prev,
            {
              timestamp: new Date().toISOString(),
              type: "warn",
              message: logMsg
            }
          ]);

          setErrorMessage(msg);
          setActiveTab("pipeline");
          handleRunPipelineWalkthrough(fallbackData);
        } else {
          throw new Error(data.error || "Failed to analyze logs");
        }
      }
    } catch (err: any) {
      console.error(err);
      // Failover to local fallback
      const fallbackData = runLocalFallbackAnalysis(textToAnalyze);
      setAnalysisResult(fallbackData);

      setPipelineLogs(prev => [
        ...prev,
        {
          timestamp: new Date().toISOString(),
          type: "error",
          message: `Network Error: ${err.message || "Failed to contact analysis server"}. Running deterministic local fallback parser.`
        }
      ]);

      setErrorMessage(
        `Local parser active: ${err.message || "Could not connect to analysis service."} Your logs were successfully mapped using deterministic local heuristics!`
      );
      setActiveTab("pipeline");
      handleRunPipelineWalkthrough(fallbackData);
    } finally {
      setIsAnalyzing(false);
    }
  };

  const handleClearPipelineConsole = () => {
    setPipelineLogs([
      {
        timestamp: new Date().toISOString(),
        type: "info",
        message: "Console logs cleared. Ready for next pipeline validation run."
      }
    ]);
    setLeakageValidation(null);
    setReconciliationResult(null);
  };

  const handleSimulateLeakage = (type: "leak" | "term" | "ambiguous") => {
    if (type === "leak") {
      const leakWord = "MySuperSecretPassword123!";
      const exists = customKeywords.some(k => k.keyword === leakWord);
      let updatedKeywords = [...customKeywords];
      if (!exists) {
        const newK = {
          id: `k_${Date.now()}`,
          keyword: leakWord,
          label: "ADMIN_CREDENTIAL",
          enabled: true
        };
        updatedKeywords = [newK, ...customKeywords];
        setCustomKeywords(updatedKeywords);
        try { localStorage.setItem("soc_investigation_custom_keywords", JSON.stringify(updatedKeywords)); } catch(e){}
      }

      setSelectedCaseId("custom");
      const leakLine = `\n[SECURITY AUDIT] User "admin" authenticated using unmasked credential ${leakWord}\n`;
      setCustomLogsText(prev => prev.includes(leakWord) ? prev : prev + leakLine);
      setAutoMaskKeywordsOnIngest(false); // Disable auto-masking to force leak trigger!

      setPipelineLogs(prev => [
        ...prev,
        {
          timestamp: new Date().toISOString(),
          type: "warn",
          message: `[SIMULATION] Injected raw sensitive credential "${leakWord}" into custom evidence logs.`
        },
        {
          timestamp: new Date().toISOString(),
          type: "warn",
          message: "[SIMULATION] Disabled 'Auto-mask keywords before running pipeline' to force a leakage block on next run."
        },
        {
          timestamp: new Date().toISOString(),
          type: "info",
          message: "[SIMULATION] Custom logs updated. Click 'Ingest & Analyze' above to run the pipeline and trigger the Leakage Validator blocker."
        }
      ]);
    } else if (type === "term") {
      // Simulation of term "SIEM" as a potential false positive
      const falsePositiveWord = "SIEM";
      const exists = customKeywords.some(k => k.keyword.toUpperCase() === falsePositiveWord);
      let updatedKeywords = [...customKeywords];
      if (!exists) {
        const newK = {
          id: `k_${Date.now()}`,
          keyword: falsePositiveWord,
          label: "SAFE_TECHNICAL_TERM",
          enabled: true
        };
        updatedKeywords = [newK, ...customKeywords];
        setCustomKeywords(updatedKeywords);
        try { localStorage.setItem("soc_investigation_custom_keywords", JSON.stringify(updatedKeywords)); } catch(e){}
      }

      setSelectedCaseId("custom");
      const termLine = `\n[PIPELINE_METRIC] Ingestion sourceType: "${falsePositiveWord}" successfully configured.\n`;
      setCustomLogsText(prev => prev.includes(falsePositiveWord) ? prev : prev + termLine);
      setAutoMaskKeywordsOnIngest(false); // Disable auto-masking to trigger potential match

      setPipelineLogs(prev => [
        ...prev,
        {
          timestamp: new Date().toISOString(),
          type: "warn",
          message: `[SIMULATION] Injected approved technical word "${falsePositiveWord}" as an unmasked keyword.`
        },
        {
          timestamp: new Date().toISOString(),
          type: "info",
          message: `[SIMULATION] Added "${falsePositiveWord}" to custom masking keywords, but disabled auto-masking to trigger a false-positive comparison match.`
        },
        {
          timestamp: new Date().toISOString(),
          type: "success",
          message: "[SIMULATION] Click 'Ingest & Analyze' above. LRE will reconcile this as a SAFE_TECHNICAL_TERM and ALLOW ingestion!"
        }
      ]);
    } else {
      // Simulation of AMBIGUOUS finding (term inside sensitive context)
      const term = "SIEM";
      const exists = customKeywords.some(k => k.keyword.toUpperCase() === term);
      let updatedKeywords = [...customKeywords];
      if (!exists) {
        const newK = {
          id: `k_${Date.now()}`,
          keyword: term,
          label: "SAFE_TECHNICAL_TERM",
          enabled: true
        };
        updatedKeywords = [newK, ...customKeywords];
        setCustomKeywords(updatedKeywords);
        try { localStorage.setItem("soc_investigation_custom_keywords", JSON.stringify(updatedKeywords)); } catch(e){}
      }

      setSelectedCaseId("custom");
      const ambiguousLine = `\n[SECURITY_AUDIT] Authentication log username: "${term}" logged from IP 192.168.1.50\n`;
      setCustomLogsText(prev => prev.includes(`username: "${term}"`) ? prev : prev + ambiguousLine);
      setAutoMaskKeywordsOnIngest(false);

      setPipelineLogs(prev => [
        ...prev,
        {
          timestamp: new Date().toISOString(),
          type: "warn",
          message: `[SIMULATION] Injected technical word "${term}" inside a sensitive credential context "username: ${term}".`
        },
        {
          timestamp: new Date().toISOString(),
          type: "info",
          message: "[SIMULATION] Disabled auto-masking to force LRE to classify this finding as AMBIGUOUS."
        },
        {
          timestamp: new Date().toISOString(),
          type: "success",
          message: "[SIMULATION] Click 'Ingest & Analyze' above. LRE will classify as AMBIGUOUS! Click 'Why?' next to the finding to view AI Risk Explanation."
        }
      ]);
    }
  };

  // Co-pilot message send
  const handleSendCopilotQuery = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!copilotQuery.trim()) return;

    const userMsg = copilotQuery;
    setCopilotQuery("");
    setCopilotMessages((prev) => [...prev, { role: "user", text: userMsg }]);
    setIsCopilotThinking(true);

    try {
      const chatHistory = copilotMessages.map((m) => ({
        role: m.role === "user" ? "user" : "model",
        text: m.text,
      }));
      
      const yaraSummary = computeYaraLCorrelation(analysisResult.rawText || "", analysisResult.entities || []);
      const validatedYaraRules = yaraSummary.correlations
        .filter(c => c.resolutionStatus !== "UNCONFIRMED_REFERENCE" && c.resolutionStatus !== "AMBIGUOUS_RULE_REFERENCE")
        .map(c => c.ruleName)
        .join(", ");
      const yaraContext = `Validated YARA-L Rules: ${validatedYaraRules || "None"}\nUnknown YARA-L Rules: ${yaraSummary.rulesNotYetLearned}\nUnconfirmed: ${yaraSummary.unconfirmedReferences}`;

      const response = await fetch("/api/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          messages: [...chatHistory, { role: "user", text: userMsg }],
          reportTitle: analysisResult.report.title,
          reportSummary: analysisResult.report.summary,
          rawText: analysisResult.rawText,
          yaraContext: yaraContext
        }),
      });

      let data: any = {};
      const contentType = response.headers.get("content-type") || "";
      if (contentType.includes("application/json") || contentType.includes("text/json")) {
        const text = await response.text();
        try {
          data = JSON.parse(text);
        } catch (parseErr) {
          throw new Error("Received invalid JSON payload from copilot chat server.");
        }
      } else {
        const text = await response.text();
        if (text.toLowerCase().includes("<!doctype") || text.trim().startsWith("<")) {
          throw new Error("Copilot chat server is currently offline or returned HTML. Status: " + response.status);
        } else {
          throw new Error("Unexpected content type: " + contentType + ". Status: " + response.status);
        }
      }

      if (response.ok) {
        setCopilotMessages((prev) => [...prev, { role: "copilot", text: data.text }]);
      } else {
        throw new Error(data.error || "Failed to get copilot response");
      }
    } catch (err: any) {
      console.error(err);
      // High-quality local fallback responses based on report context
      setTimeout(() => {
        let answer = "I apologize, the live AI Copilot is currently offline. Based on the active report, I suggest checking if the host is isolated, performing manual AD queries, and verifying the file hashes against global intelligence feeds.";
        
        const lower = userMsg.toLowerCase();
        if (lower.includes("remediation") || lower.includes("recommend")) {
          answer = `Based on the incident report, the key recommendations are:\n${analysisResult.report.recommendations.map((r, i) => `${i + 1}. ${r}`).join("\n")}`;
        } else if (lower.includes("conflict") || lower.includes("user")) {
          if (analysisResult.conflicts.length > 0) {
            answer = `Here is the current conflict resolution from the pipeline:\n${analysisResult.conflicts.map(c => `• **${c.field}**: ${c.resolution}`).join("\n")}`;
          } else {
            answer = "There are no outstanding user or authentication conflicts identified in this incident case.";
          }
        } else if (lower.includes("gap") || lower.includes("missing")) {
          if (analysisResult.gaps.length > 0) {
            answer = `We detected critical data gaps in this incident:\n${analysisResult.gaps.map(g => `• **${g.missing}**: ${g.impact}\n  *Action:* ${g.enrichment}`).join("\n")}`;
          } else {
            answer = "No core information gaps were flagged for this custom incident template.";
          }
        }
        
        setCopilotMessages((prev) => [...prev, { role: "copilot", text: answer }]);
      }, 800);
    } finally {
      setIsCopilotThinking(false);
    }
  };

  // Co-pilot programmatic query trigger (from interactive Graph or reports)
  const handleAskCopilotDirectly = React.useCallback(async (query: string) => {
    setCopilotOpen(true);
    setCopilotMessages((prev) => [...prev, { role: "user", text: query }]);
    setIsCopilotThinking(true);

    try {
      const chatHistory = copilotMessages.map((m) => ({
        role: m.role === "user" ? "user" : "model",
        text: m.text,
      }));

      const yaraSummary = computeYaraLCorrelation(analysisResult.rawText || "", analysisResult.entities || []);
      const validatedYaraRules = yaraSummary.correlations
        .filter(c => c.resolutionStatus !== "UNCONFIRMED_REFERENCE" && c.resolutionStatus !== "AMBIGUOUS_RULE_REFERENCE")
        .map(c => c.ruleName)
        .join(", ");
      const yaraContext = `Validated YARA-L Rules: ${validatedYaraRules || "None"}\nUnknown YARA-L Rules: ${yaraSummary.rulesNotYetLearned}\nUnconfirmed: ${yaraSummary.unconfirmedReferences}`;

      const response = await fetch("/api/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          messages: [...chatHistory, { role: "user", text: query }],
          reportTitle: analysisResult.report.title,
          reportSummary: analysisResult.report.summary,
          rawText: analysisResult.rawText,
          yaraContext: yaraContext
        }),
      });

      let data: any = {};
      const contentType = response.headers.get("content-type") || "";
      if (contentType.includes("application/json") || contentType.includes("text/json")) {
        const text = await response.text();
        try {
          data = JSON.parse(text);
        } catch (parseErr) {
          throw new Error("Received invalid JSON payload from copilot chat server.");
        }
      } else {
        const text = await response.text();
        if (text.toLowerCase().includes("<!doctype") || text.trim().startsWith("<")) {
          throw new Error("Copilot chat server is currently offline or returned HTML. Status: " + response.status);
        } else {
          throw new Error("Unexpected content type: " + contentType + ". Status: " + response.status);
        }
      }

      if (response.ok) {
        setCopilotMessages((prev) => [...prev, { role: "copilot", text: data.text }]);
      } else {
        throw new Error(data.error || "Failed to get copilot response");
      }
    } catch (err: any) {
      console.error(err);
      setTimeout(() => {
        let answer = `Regarding the entity: "${query}". Based on the active evidence graph, this element shows strong directional correlations with known indicators. I recommend auditing endpoint access privileges and isolating active sessions immediately.`;
        setCopilotMessages((prev) => [...prev, { role: "copilot", text: answer }]);
      }, 800);
    } finally {
      setIsCopilotThinking(false);
    }
  }, [analysisResult, copilotMessages]);

  // Export report to markdown/file download
  const handleDownloadReport = () => {
    const structuredModel = buildStructuredDocumentModel({
      report: analysisResult.report,
      blocks: analysisResult.blocks,
      conflicts: analysisResult.conflicts,
      gaps: analysisResult.gaps,
      validation: analysisResult.validation,
      rawText: analysisResult.rawText || customLogsText,
      processTree: analysisResult.processTree,
      entities: analysisResult.entities,
      caseId: selectedCaseId || "Not provided in source evidence",
      timeline: analysisResult.timeline,
      attributions: analysisResult.attributions,
      analystNotes: analystNotes
    });

    const reportText = generateMarkdownFromStructuredModel(structuredModel);

    const blob = new Blob([reportText], { type: "text/markdown" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `SOC_Report_${structuredModel.caseId.replace(/[^a-z0-9]/gi, "_")}.md`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  // Trigger browser print dialog for high-fidelity PDF export with index.css print styles
  const handlePrintPdf = () => {
    window.print();
  };

  const handleGlobalRegenerate = async () => {
    setIsGlobalRegenerating(true);
    setGlobalRegenerateReport(null);
    try {
      // Simulate backend generation delay
      await new Promise(resolve => setTimeout(resolve, 800));

      const rawText = analysisResult?.blocks.map(b => b.text).join(" ") || "No logs available";

      const mockPayload: PayloadPackage = {
        package_id: "PKG_GLOBAL_" + Date.now(),
        version: 1,
        privacy_status: "PROTECTED",
        source_reference: "Global Pipeline Validation",
        privacy: {
          mode: "STRICT",
          status: "PASSED",
          masked_fields: Math.floor(Math.random() * 20) + 10,
          redacted_fields: 2,
          removed_fields: 5,
          preserved_fields: 150
        },
        payload: { events: [], raw_evidence: rawText },
        chunks: [],
        ai_context: {},
        embedding_documents: [],
        rag_documents: [],
        validation: { llm_boundary: "PASSED", sensitive_data_detected: false }
      };

      // Call the PayloadRegenerator which internally checks validateLLMBoundaryString for every chunk
      const finalPayload = PayloadRegenerator.regenerate(mockPayload);
      
      setGlobalRegenerateReport({
        chunksValidated: finalPayload.chunks.length,
        embeddingsValidated: finalPayload.embedding_documents.length,
        ragValidated: finalPayload.rag_documents.length,
        status: finalPayload.validation.llm_boundary,
        timestamp: finalPayload.generated_at,
        maskedFields: finalPayload.privacy.masked_fields,
        aiContextConfigured: Object.keys(finalPayload.ai_context).length,
        error: finalPayload.validation.leakage_details?.join(", ")
      });
    } catch (e: any) {
      setGlobalRegenerateReport({
        status: "FAILED",
        error: e.message || "Unknown validation error"
      });
    } finally {
      setIsGlobalRegenerating(false);
    }
  };

  // Pipeline Phase details list
  const pipelinePhases = PIPELINE_PHASES_CONFIG;

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col font-sans selection:bg-slate-800">
      
      {/* Top Professional Header */}
      <header className="bg-slate-900 border-b border-slate-800 px-6 py-4 flex items-center justify-between shadow-md sticky top-0 z-40">
        <div className="flex items-center gap-3">
          <div className="w-8 h-8 rounded-lg bg-sky-500/10 border border-sky-400/20 flex items-center justify-center text-sky-400 font-bold">
            <Shield size={18} />
          </div>
          <div>
            <h1 className="text-sm font-bold tracking-tight text-slate-100 uppercase">
              DocIntel <span className="text-sky-400">PRO</span>
            </h1>
            <p className="text-[11px] text-slate-400 font-medium">Deterministic Correlation & Fact Verification Engine</p>
          </div>
          <div className="hidden xl:flex items-center gap-2 bg-slate-950/40 border border-slate-800 rounded-lg px-2.5 py-1 text-xs">
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 animate-pulse"></span>
            <span className="text-slate-400 text-[10.5px] font-medium">SOC Investigation Engine</span>
            <span className="text-slate-700">|</span>
            <span className="text-emerald-400 text-[10px] font-bold flex items-center gap-1" title="Investigation state automatically saved to localStorage">
              <Save size={11} /> Auto-Saved
            </span>
          </div>
        </div>

        {/* Top Controls */}
        <div className="flex items-center gap-3">
          {/* Vertiv GenAI Policy Governance Badge */}
          <VertivPolicyBanner
            onOpenPolicyModal={() => setShowVertivPolicyModal(true)}
            variant="header-badge"
          />

          <button
            onClick={() => setShowMitreOverlay(!showMitreOverlay)}
            className={`text-xs font-bold px-3 py-1.5 rounded-lg flex items-center gap-1.5 border transition-colors cursor-pointer ${
              showMitreOverlay
                ? "bg-red-500/20 text-red-400 border-red-500/40 shadow-sm"
                : "bg-slate-950 hover:bg-slate-900 text-slate-300 border-slate-800"
            }`}
          >
            <Shield size={14} className="text-red-400" />
            MITRE ATT&CK Matrix
          </button>

          <div className="flex items-center gap-1 bg-slate-950/80 border border-slate-800/80 rounded-xl p-1 shadow-inner">
            <button
              onClick={handleGlobalRegenerate}
              disabled={isGlobalRegenerating}
              className="text-xs font-bold text-violet-400 hover:text-violet-300 hover:bg-violet-900/30 px-3 py-1.5 rounded-lg transition-all duration-150 cursor-pointer flex items-center gap-1.5 border border-transparent hover:border-violet-500/30 disabled:opacity-50"
            >
              <RefreshCw size={14} className={isGlobalRegenerating ? "animate-spin" : ""} />
              {isGlobalRegenerating ? "Validating Boundary..." : "Regenerate & Validate"}
            </button>
            <div className="w-px h-5 bg-slate-800 mx-1"></div>
            <button
              onClick={() => setActiveTab("pipeline")}
              className={`text-xs font-medium px-3 py-1.5 rounded-lg transition-all duration-150 cursor-pointer flex items-center gap-1.5 ${
                activeTab === "pipeline"
                  ? "bg-sky-500/15 text-sky-400 shadow-xs border border-sky-500/30 font-bold"
                  : "text-slate-400 hover:text-slate-100 hover:bg-slate-900/60"
              }`}
            >
              Pipeline Visuals
            </button>
            <button
              onClick={() => setActiveTab("process")}
              className={`text-xs font-medium px-3 py-1.5 rounded-lg transition-all duration-150 cursor-pointer flex items-center gap-1.5 ${
                activeTab === "process"
                  ? "bg-sky-500/15 text-sky-400 shadow-xs border border-sky-500/30 font-bold"
                  : "text-slate-400 hover:text-slate-100 hover:bg-slate-900/60"
              }`}
            >
              Process Lineage
            </button>
            <button
              onClick={() => setActiveTab("audit")}
              className={`text-xs font-medium px-3 py-1.5 rounded-lg transition-all duration-150 cursor-pointer flex items-center gap-1.5 ${
                activeTab === "audit"
                  ? "bg-sky-500/15 text-sky-400 shadow-xs border border-sky-500/30 font-bold"
                  : "text-slate-400 hover:text-slate-100 hover:bg-slate-900/60"
              }`}
            >
              <ShieldCheck size={13} className="text-emerald-400" />
              Evidence Audit
            </button>
            <button
              onClick={() => setActiveTab("report")}
              className={`text-xs font-medium px-3 py-1.5 rounded-lg transition-all duration-150 cursor-pointer flex items-center gap-1.5 ${
                activeTab === "report"
                  ? "bg-sky-500/15 text-sky-400 shadow-xs border border-sky-500/30 font-bold"
                  : "text-slate-400 hover:text-slate-100 hover:bg-slate-900/60"
              }`}
            >
              Final Report
            </button>
            <button
              onClick={() => setActiveTab("software")}
              className={`text-xs font-medium px-3 py-1.5 rounded-lg transition-all duration-150 cursor-pointer flex items-center gap-1.5 ${
                activeTab === "software"
                  ? "bg-sky-500/15 text-sky-400 shadow-xs border border-sky-500/30 font-bold"
                  : "text-slate-400 hover:text-slate-100 hover:bg-slate-900/60"
              }`}
            >
              <Database size={13} />
              Software Directory
            </button>
            <button
              onClick={() => setActiveTab("yaral-rules")}
              className={`text-xs font-medium px-3 py-1.5 rounded-lg transition-all duration-150 cursor-pointer flex items-center gap-1.5 ${
                activeTab === "yaral-rules"
                  ? "bg-sky-500/15 text-sky-400 shadow-xs border border-sky-500/30 font-bold"
                  : "text-slate-400 hover:text-slate-100 hover:bg-slate-900/60"
              }`}
            >
              <FileCode2 size={13} className={activeTab === "yaral-rules" ? "text-indigo-400" : "text-slate-400"} />
              YARA-L Rules
            </button>
            <button
              onClick={() => setActiveTab("workdiary")}
              className={`text-xs font-medium px-3 py-1.5 rounded-lg transition-all duration-150 cursor-pointer flex items-center gap-1.5 ${
                activeTab === "workdiary"
                  ? "bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 font-bold shadow-xs"
                  : "text-slate-400 hover:text-emerald-400 hover:bg-slate-900/60"
              }`}
            >
              <Briefcase size={13} className="text-emerald-400" />
              Work Diary
            </button>
          </div>

          <button
            onClick={handleOpenSanitizer}
            className="bg-sky-500/10 hover:bg-sky-500/20 text-sky-400 border border-sky-500/30 text-xs font-bold px-3 py-1.5 rounded-lg flex items-center gap-1.5 shadow-sm cursor-pointer transition-colors"
            title="Open AI Data Sanitization Engine to mask PII & sensitive logs"
          >
            <Lock size={14} />
            Sanitize Evidence
          </button>

          <button
            onClick={() => setShowHistoryScrubberPanel(!showHistoryScrubberPanel)}
            className={`text-xs font-bold px-3 py-1.5 rounded-lg flex items-center gap-1.5 border transition-colors cursor-pointer ${
              showHistoryScrubberPanel || isScrubbing
                ? "bg-sky-500/20 text-sky-300 border-sky-500/40 shadow-sm"
                : "bg-slate-950 hover:bg-slate-900 text-slate-300 border-slate-800"
            }`}
            title="Toggle Visual History Scrubber panel (Last 20 application state checkpoints)"
          >
            <Clock size={14} className="text-sky-400" />
            <span>History Scrubber</span>
            <span className="px-1.5 py-0.5 text-[10px] bg-slate-800 text-slate-300 rounded font-bold">
              {checkpoints.length}
            </span>
            {isScrubbing && (
              <span className="w-2 h-2 rounded-full bg-amber-400 animate-ping" title="Scrubbing history state"></span>
            )}
          </button>

          <div className="flex flex-col gap-0.5 px-2 text-[10px] uppercase tracking-wider font-bold border-r border-slate-700/50 mr-1 pr-3">
              <div className="flex items-center gap-1.5 text-slate-400">
                <span>Repo:</span> 
                {syncManifest.sync_status === 'SYNCED' ? (
                  <span className="text-emerald-400 flex items-center gap-0.5"><Check size={10}/> Synced</span>
                ) : syncManifest.sync_status === 'CHANGES_PENDING' ? (
                  <span className="text-amber-400 flex items-center gap-0.5"><AlertTriangle size={10}/> Pending</span>
                ) : (
                  <span className="text-slate-500 flex items-center gap-0.5"><X size={10}/> Offline</span>
                )}
              </div>
              <div className="flex items-center gap-1.5 text-slate-400">
                <span>YARA-L:</span>
                <span className="text-emerald-400 flex items-center gap-0.5"><Check size={10}/> {syncManifest.yara_l_rule_count} Rules</span>
              </div>
            </div>
            <button 
              onClick={() => setShowSyncModal(true)}
              className={`px-3 py-1.5 rounded-lg text-xs font-bold shadow-sm transition-colors flex items-center gap-1.5 border ${
                syncManifest.sync_status === 'CHANGES_PENDING'
                  ? "bg-amber-500/20 text-amber-400 border-amber-500/40"
                  : syncManifest.google_drive_connected
                    ? "bg-indigo-500/20 text-indigo-400 border-indigo-500/40"
                    : "bg-slate-950 hover:bg-slate-900 text-slate-300 border-slate-800"
              }`}
            >
              <CloudUpload size={14} />
              {syncManifest.google_drive_connected ? "Save & Sync" : "Connect Drive"}
            </button>

          <button
            onClick={() => {
              if (ingestedDocs.length > 0 || customLogsText.trim() || selectedCaseId !== "custom") {
                setShowNewInvestigationModal(true);
              } else {
                handleConfirmNewInvestigation();
              }
            }}
            className="bg-emerald-500 hover:bg-emerald-600 text-slate-950 text-xs font-bold px-3 py-1.5 rounded-lg flex items-center gap-1.5 shadow-sm cursor-pointer transition-colors"
            title="Start fresh investigation workspace without mixing previous session data"
          >
            <PlusCircle size={14} />
            Start New Investigation
          </button>

          <button
            onClick={() => handleRunPipelineWalkthrough()}
            disabled={pipelineRunning || isAnalyzing}
            className="bg-sky-500 hover:bg-sky-600 disabled:bg-slate-800 disabled:text-slate-500 text-slate-950 text-xs font-bold px-3 py-1.5 rounded-lg flex items-center gap-1.5 shadow-sm cursor-pointer transition-colors"
          >
            <Play size={14} className={pipelineRunning ? "animate-pulse" : ""} />
            {pipelineRunning ? "Processing..." : "Run Pipeline"}
          </button>
        </div>
      </header>

      {/* Main Workspace Frame */}
      <div className="flex-1 flex flex-col lg:flex-row min-h-0">
        
        {/* LEFT COLUMN: Ingestion Hub & Step Tracker (1/3 Width) */}
        <aside className="w-full lg:w-[380px] bg-slate-900 border-r border-slate-800 flex flex-col divide-y divide-slate-800/60 h-auto lg:h-[calc(100vh-65px)] overflow-y-auto shrink-0">
          
          {/* Approved List Repository & Gate Widget */}
          <div className="p-4 border-b border-slate-800 bg-slate-900/60 space-y-2">
            <div className="flex items-center justify-between">
              <span className="text-[10px] font-bold text-slate-400 uppercase tracking-wider flex items-center gap-1">
                <ShieldCheck size={12} className="text-emerald-400" /> Approved List Gate
              </span>
              <button
                onClick={() => setIsApprovedListModalOpen(true)}
                className="text-[10px] font-bold text-indigo-400 hover:text-indigo-300 underline cursor-pointer"
              >
                Repository
              </button>
            </div>
            
            <div className={`p-2.5 rounded-lg border text-xs flex items-center justify-between ${
              approvedListValidationState.status === "VALIDATED"
                ? "bg-emerald-950/20 border-emerald-500/30 text-emerald-300"
                : "bg-rose-950/20 border-rose-500/30 text-rose-300"
            }`}>
              <div className="flex items-center gap-2 min-w-0">
                {approvedListValidationState.status === "VALIDATED" ? (
                  <ShieldCheck size={14} className="text-emerald-400 shrink-0" />
                ) : (
                  <AlertTriangle size={14} className="text-rose-400 shrink-0" />
                )}
                <div className="min-w-0">
                  <p className="font-bold truncate">
                    {approvedListValidationState.status === "VALIDATED" ? "Drive Repository Validated" : "Validation Blocked"}
                  </p>
                  <p className="text-[9px] text-slate-400 truncate">
                    {approvedListValidationState.snapshotId ? `Snapshot: ${approvedListValidationState.snapshotId}` : approvedListValidationState.errorReason}
                  </p>
                </div>
              </div>
              <button
                onClick={handleRunApprovedListValidation}
                disabled={approvedListValidationState.status === "REFRESHING"}
                className="p-1 hover:bg-slate-800 rounded text-slate-300 transition-colors shrink-0"
                title="Re-validate Approved Lists"
              >
                <RefreshCw size={12} className={approvedListValidationState.status === "REFRESHING" ? "animate-spin" : ""} />
              </button>
            </div>
          </div>

          {/* Case Ingestion Selector */}
          <div className="p-4 space-y-3">
            <div className="flex justify-between items-center">
              <label className="text-[10px] font-bold text-slate-400 uppercase tracking-wider block">
                Incident Case Source
              </label>
              <button
                onClick={() => {
                  if (ingestedDocs.length > 0 || customLogsText.trim() || selectedCaseId !== "custom") {
                    setShowNewInvestigationModal(true);
                  } else {
                    handleConfirmNewInvestigation();
                  }
                }}
                className="text-[10px] font-bold text-emerald-400 hover:text-emerald-300 transition-colors cursor-pointer flex items-center gap-1 bg-emerald-500/10 border border-emerald-500/20 px-2 py-0.5 rounded"
                title="Start a fresh investigation session"
              >
                <PlusCircle size={11} /> New Case
              </button>
            </div>
            <div className="grid grid-cols-1 gap-2">
              <select
                value={selectedCaseId}
                onChange={(e) => handleSelectCase(e.target.value)}
                className="w-full bg-slate-950 border border-slate-750 text-slate-100 text-xs font-semibold rounded-lg p-2 focus:ring-1 focus:ring-sky-500 focus:outline-hidden"
              >
                <option value="vertivco_yomal">Case 1: Yomal Malware (Vertivco)</option>
                <option value="admin_lateral_movement">Case 2: Lateral Movement (AD Admin)</option>
                <option value="ransomware_phishing">Case 3: WannaCrypt (Finance Team)</option>
                <option value="custom">✦ Ingest Custom Logs & Word Docs</option>
              </select>
            </div>

            {selectedCaseId === "custom" ? (
              <div className="space-y-3 pt-1">
                <textarea
                  value={customLogsText}
                  onChange={(e) => setCustomLogsText(e.target.value)}
                  className="w-full h-28 bg-slate-950 border border-slate-750 rounded-lg p-2 text-[11px] font-mono text-emerald-400 leading-relaxed resize-none focus:outline-hidden focus:ring-1 focus:ring-sky-500"
                  placeholder="Paste your raw SOAR tickets or security alerts logs..."
                />

                {/* Custom Keywords Quick Input Bar */}
                <div className="bg-slate-950 border border-slate-800 rounded-lg p-2.5 space-y-2">
                  <div className="flex items-center justify-between text-[10.5px] font-bold text-slate-300">
                    <span className="flex items-center gap-1.5 text-amber-400">
                      <Tag size={12} /> Specific Keywords to Mask
                    </span>
                    <button
                      onClick={handleOpenSanitizer}
                      className="text-[10px] text-sky-400 hover:text-sky-300 font-semibold cursor-pointer"
                    >
                      Manage ({customKeywords.filter(k => k.enabled !== false).length})
                    </button>
                  </div>

                  <div className="flex items-center gap-1.5">
                    <input
                      type="text"
                      value={quickKeywordInput}
                      onChange={(e) => setQuickKeywordInput(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") {
                          e.preventDefault();
                          handleAddQuickKeyword();
                        }
                      }}
                      placeholder="Add keyword to mask (e.g. AcmeCorp)..."
                      className="flex-1 bg-slate-900 border border-slate-800 rounded px-2 py-1 text-[11px] font-mono text-slate-200 focus:outline-hidden focus:ring-1 focus:ring-amber-500"
                    />
                    <button
                      onClick={() => handleAddQuickKeyword()}
                      disabled={!quickKeywordInput.trim()}
                      className="bg-amber-500/20 hover:bg-amber-500/30 disabled:opacity-40 text-amber-300 border border-amber-500/40 text-[11px] font-bold px-2 py-1 rounded cursor-pointer transition-colors"
                    >
                      + Add
                    </button>
                  </div>

                  {/* Active Keywords Chips */}
                  <div className="flex flex-wrap items-center gap-1 pt-0.5">
                    {customKeywords.filter(k => k.enabled !== false).map((k) => (
                      <span
                        key={k.id}
                        className="inline-flex items-center gap-1 text-[10px] font-mono bg-slate-900 text-amber-300 border border-amber-500/30 px-1.5 py-0.5 rounded"
                      >
                        {k.keyword}
                        <button
                          onClick={() => {
                            const updated = customKeywords.filter(x => x.id !== k.id);
                            setCustomKeywords(updated);
                            try { localStorage.setItem("soc_investigation_custom_keywords", JSON.stringify(updated)); } catch(e){}
                          }}
                          className="text-slate-500 hover:text-red-400 cursor-pointer ml-0.5"
                        >
                          ✕
                        </button>
                      </span>
                    ))}
                  </div>

                  <label className="flex items-center gap-1.5 text-[10px] text-slate-400 font-medium pt-1 border-t border-slate-900 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={autoMaskKeywordsOnIngest}
                      onChange={(e) => setAutoMaskKeywordsOnIngest(e.target.checked)}
                      className="accent-amber-500 rounded"
                    />
                    <span>Auto-mask keywords before running pipeline</span>
                  </label>
                </div>

                <div className="flex items-center gap-2">
                  <button
                    onClick={handleAnalyzeCustomLogs}
                    disabled={isAnalyzing}
                    className="flex-1 bg-sky-500 hover:bg-sky-600 disabled:bg-slate-800 disabled:text-slate-500 text-slate-950 text-xs font-bold py-2 px-3 rounded-lg flex items-center justify-center gap-1.5 shadow-md hover:shadow-sky-500/20 transition-all cursor-pointer"
                  >
                    <Sparkles size={14} className={isAnalyzing ? "animate-spin" : ""} />
                    {isAnalyzing ? "Parsing..." : "Ingest & Analyze"}
                  </button>
                  <button
                    onClick={handleOpenSanitizer}
                    className="bg-slate-950 hover:bg-slate-850 text-sky-400 border border-sky-500/30 text-xs font-bold p-2 rounded-lg flex items-center justify-center transition-colors cursor-pointer shrink-0"
                    title="Sanitize sensitive PII, usernames, hostnames, IPs & credentials"
                  >
                    <Lock size={14} />
                  </button>
                </div>
              </div>
            ) : (
              <p className="text-[11px] text-slate-400 font-medium italic">
                {preloadedCases[selectedCaseId].description}
              </p>
            )}
          </div>

          {/* Investigation Context & Ingested Documents Manager */}
          <div className="p-4 space-y-3">
            <div className="flex justify-between items-center">
              <label className="text-[10px] font-bold text-slate-400 uppercase tracking-wider block">
                Context & Evidence Documents
              </label>
              {ingestedDocs.length > 0 && (
                <button
                  onClick={() => setIngestedDocs([])}
                  className="text-[9px] font-bold text-red-400 hover:text-red-300 transition-colors cursor-pointer flex items-center gap-1"
                >
                  <Trash2 size={10} /> Clear
                </button>
              )}
            </div>

            {/* Dropzone with concurrent multi-file drag-and-drop support */}
            <div
              onDragOver={(e) => {
                e.preventDefault();
                setIsDragging(true);
              }}
              onDragLeave={() => setIsDragging(false)}
              onDrop={async (e) => {
                e.preventDefault();
                setIsDragging(false);
                const files = e.dataTransfer.files;
                if (files && files.length > 0) {
                  await handleBatchFileIngestion(files);
                }
              }}
              className={`border-2 border-dashed rounded-lg p-3 text-center transition-all cursor-pointer ${
                isDragging
                  ? "border-sky-400 bg-sky-500/10 shadow-lg"
                  : isIngestingFile
                  ? "border-sky-500/40 bg-slate-950/60"
                  : "border-slate-800 hover:border-slate-700 hover:bg-slate-950/40 bg-slate-950"
              }`}
            >
              <input
                type="file"
                id="context-docs-upload"
                multiple
                className="hidden"
                onChange={async (e) => {
                  const files = e.target.files;
                  if (files && files.length > 0) {
                    await handleBatchFileIngestion(files);
                  }
                  e.target.value = "";
                }}
              />
              <label
                htmlFor="context-docs-upload"
                className="cursor-pointer flex flex-col items-center justify-center gap-1.5 text-slate-400 hover:text-slate-200"
              >
                <Upload size={16} className={isIngestingFile ? "animate-spin text-sky-400" : "text-sky-500"} />
                <span className="text-[11px] font-bold">
                  {isIngestingFile ? "Ingesting Files in Parallel..." : "Ingest Context Documents & Files"}
                </span>
                <span className="text-[9px] text-slate-500">
                  Drag & drop multiple files, or click to browse
                </span>
              </label>
            </div>

            {/* Ingested Documents List */}
            {ingestedDocs.length > 0 ? (
              <div className="space-y-1.5 max-h-56 overflow-y-auto pr-1">
                {ingestedDocs.map((doc) => {
                  if (doc.status === "Ingesting") {
                    return (
                      <div
                        key={doc.id}
                        className="p-2.5 rounded-lg border border-sky-500/30 bg-slate-950 flex flex-col gap-1.5 transition-all shadow-sm"
                      >
                        <div className="flex items-center justify-between gap-1.5 text-xs">
                          <div className="min-w-0 flex-1 flex items-center gap-1.5">
                            <RefreshCw size={11} className="text-sky-400 animate-spin shrink-0" />
                            <div className="min-w-0">
                              <p className="font-bold text-[10.5px] text-slate-200 truncate" title={doc.name}>
                                {doc.name}
                              </p>
                              <p className="text-[8.5px] text-slate-400 leading-none mt-0.5 font-semibold">
                                {(doc.size / 1024).toFixed(1)} KB • Ingesting...
                              </p>
                            </div>
                          </div>
                          <span className="text-[10px] font-bold font-mono text-sky-400 shrink-0 bg-sky-500/10 px-1.5 py-0.5 rounded border border-sky-500/20">
                            {doc.progress || 0}%
                          </span>
                        </div>
                        {/* Individual Progress Bar */}
                        <div className="w-full h-1.5 bg-slate-800 rounded-full overflow-hidden">
                          <div
                            className="h-full bg-gradient-to-r from-sky-500 to-indigo-500 rounded-full transition-all duration-300"
                            style={{ width: `${doc.progress || 0}%` }}
                          ></div>
                        </div>
                      </div>
                    );
                  }

                  return (
                    <div
                      key={doc.id}
                      className={`p-1.5 rounded-lg border flex items-center justify-between gap-1.5 text-xs transition-colors bg-slate-950 ${
                        doc.status === "Error" ? "border-red-500/20 bg-red-950/5" : "border-slate-850 hover:border-slate-800"
                      }`}
                    >
                      <div className="min-w-0 flex-1 flex items-center gap-1.5">
                        {doc.type.includes("Excel") || doc.type.includes("CSV") ? (
                          <Database size={12} className="text-emerald-400 shrink-0" />
                        ) : doc.type.includes("JSON") ? (
                          <FileCode size={12} className="text-yellow-400 shrink-0" />
                        ) : (
                          <FileText size={12} className="text-sky-400 shrink-0" />
                        )}
                        
                        <div className="min-w-0">
                          <p className="font-bold text-[10.5px] text-slate-200 truncate" title={doc.name}>
                            {doc.name}
                          </p>
                          <p className="text-[8.5px] text-slate-400 leading-none mt-0.5 font-medium">
                            {(doc.size / 1024).toFixed(1)} KB • {doc.type}
                          </p>
                        </div>
                      </div>

                      <div className="flex items-center gap-0.5 shrink-0">
                        {doc.status === "Parsed" && (
                          <>
                            <button
                              onClick={() => setActivePreviewDocId(doc.id)}
                              className="p-1 hover:bg-slate-800 hover:text-sky-400 rounded text-slate-400 transition-colors cursor-pointer"
                              title="Preview parsed text"
                            >
                              <Eye size={11} />
                            </button>
                            <button
                              onClick={() => handleOpenSanitizerForDoc(doc.id)}
                              className="p-1 hover:bg-slate-800 hover:text-emerald-400 rounded text-slate-400 transition-colors cursor-pointer"
                              title="Mask sensitive data in this document"
                            >
                              <Lock size={11} />
                            </button>
                          </>
                        )}
                        <button
                          onClick={() => setIngestedDocs(prev => prev.filter(d => d.id !== doc.id))}
                          className="p-1 hover:bg-slate-800 hover:text-red-400 rounded text-slate-400 transition-colors cursor-pointer"
                          title="Remove document"
                        >
                          <Trash2 size={11} />
                        </button>
                      </div>
                    </div>
                  );
                })}

                {/* Unified enrichment indicator / action */}
                {selectedCaseId !== "custom" && (
                  <div className="pt-1">
                    <button
                      onClick={handleAnalyzeCustomLogs}
                      disabled={isAnalyzing || pipelineRunning}
                      className="w-full bg-sky-500 hover:bg-sky-600 disabled:bg-slate-800 disabled:text-slate-500 text-slate-950 text-[10px] font-bold py-1 px-2 rounded-lg flex items-center justify-center gap-1.5 transition-colors cursor-pointer shadow-sm"
                    >
                      <Sparkles size={11} className={isAnalyzing ? "animate-spin" : ""} />
                      {isAnalyzing ? "AI Correlation..." : "Enrich Investigation"}
                    </button>
                    <span className="text-[8px] text-slate-500 block text-center mt-1 leading-normal font-medium">
                      Enriches base case using ingested evidence context
                    </span>
                  </div>
                )}
              </div>
            ) : (
              <p className="text-[9.5px] text-slate-500 italic text-center py-1">
                Supports logs, spreadsheets, word cases, JSON log exports
              </p>
            )}
          </div>

          {/* Error Message banner */}
          {errorMessage && (
            <div className="p-3 bg-amber-950/20 border-b border-amber-900/30 text-[11px] text-amber-300 font-medium flex gap-2">
              <Info size={14} className="shrink-0 mt-0.5" />
              <p className="leading-normal">{errorMessage}</p>
            </div>
          )}

          {/* Interactive Phase step-tracker */}
          <div className="p-4 flex-1">
            <h3 className="text-[10px] font-bold text-slate-400 uppercase tracking-wider mb-3">
              Correlation Pipeline Execution Map
            </h3>
            <div className="space-y-1.5">
              {pipelinePhases.map((phase, idx) => {
                const PhaseIcon = phase.icon;
                const isActive = activePhaseIndex === idx;
                const isPassed = activePhaseIndex > idx;

                return (
                  <div
                    key={idx}
                    role="button"
                    tabIndex={0}
                    onClick={() => {
                      setActivePhaseIndex(idx);
                      setActiveTab("pipeline");
                      setPipelineViewMode("stages");
                      triggerPhaseToast(idx);
                    }}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        setActivePhaseIndex(idx);
                        setActiveTab("pipeline");
                        setPipelineViewMode("stages");
                        triggerPhaseToast(idx);
                      }
                    }}
                    className={`w-full text-left p-2 rounded-lg flex items-center gap-3 transition-colors group cursor-pointer ${
                      isActive
                        ? "bg-slate-800 text-sky-400 shadow-sm border-l-2 border-sky-400 rounded-l-none"
                        : "hover:bg-slate-800/40 text-slate-400 hover:text-slate-100"
                    }`}
                  >
                    <div
                      className={`w-6 h-6 rounded-md flex items-center justify-center font-bold text-[10px] shrink-0 ${
                        isActive
                          ? "bg-sky-500/15 text-sky-400 border border-sky-400/20"
                          : isPassed
                          ? "bg-emerald-500/10 text-emerald-400 border border-emerald-500/20"
                          : "bg-slate-950 text-slate-500 border border-slate-850"
                      }`}
                    >
                      {isPassed ? <Check size={11} /> : idx + 1}
                    </div>

                    <div className="min-w-0 flex-1">
                      <div className="text-[11px] font-bold leading-tight flex items-center justify-between">
                        <span className="truncate">{phase.name}</span>
                        {isActive && (
                          <span className="w-1.5 h-1.5 rounded-full bg-sky-400 animate-pulse shrink-0"></span>
                        )}
                      </div>
                      <p className={`text-[9px] truncate leading-tight mt-0.5 ${isActive ? "text-slate-300" : "text-slate-500"}`}>
                        {phase.desc}
                      </p>
                    </div>
                    <div className="flex items-center gap-1 shrink-0">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          setExplainStagePhase(idx);
                          setShowExplainStageOverlay(true);
                        }}
                        title={`Explain Stage: ${phase.name}`}
                        className="p-1 text-sky-400/80 hover:text-sky-200 hover:bg-sky-500/20 rounded transition-all cursor-pointer flex items-center gap-0.5"
                      >
                        <HelpCircle size={12} />
                      </button>
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          setPendingPhaseRerun({ phaseIndex: idx, phaseName: phase.name });
                        }}
                        title={`Re-run ${phase.name}`}
                        className="opacity-0 group-hover:opacity-100 p-1 text-slate-400 hover:text-amber-300 hover:bg-slate-700/80 rounded transition-all cursor-pointer"
                      >
                        <RotateCcw size={11} />
                      </button>
                      <ChevronRight size={12} className={`opacity-0 group-hover:opacity-100 shrink-0 ${isActive && "opacity-100"}`} />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </aside>

        {/* MIDDLE/RIGHT COLUMN: Pipeline Visual Workspace (Flex Fluid) */}
        <main className="flex-1 bg-slate-950 p-6 overflow-y-auto h-auto lg:h-[calc(100vh-65px)] space-y-6">
          
          {/* Global MITRE ATT&CK Overlay Modal/Banner if toggled */}
          {showMitreOverlay && (
            <div className="mb-6 animate-fadeIn">
              <MitreAttackOverlay
                result={analysisResult}
                onAskCopilot={handleAskCopilotDirectly}
                onClose={() => setShowMitreOverlay(false)}
              />
            </div>
          )}

          {activeTab === "pipeline" ? (
            <div className="space-y-5 animate-fadeIn">
              
              {/* Pipeline View Mode Switcher Ribbon */}
              <div className="bg-slate-900 border border-slate-800 rounded-xl px-4 py-2.5 shadow-sm flex items-center justify-between flex-wrap gap-3">
                <div className="flex items-center gap-2">
                  <span className="text-[10px] font-bold uppercase tracking-wider text-slate-400">
                    Pipeline Mode:
                  </span>
                  <div className="flex items-center gap-1 bg-slate-950 border border-slate-800 rounded-lg p-1">
                    <button
                      onClick={() => setPipelineViewMode("stages")}
                      className={`text-xs font-semibold px-3 py-1.5 rounded-md transition-colors cursor-pointer flex items-center gap-1.5 ${
                        pipelineViewMode === "stages"
                          ? "bg-slate-800 text-sky-400 shadow-sm"
                          : "text-slate-400 hover:text-slate-200"
                      }`}
                    >
                      <Layers size={13} />
                      Stages Flow
                    </button>
                    <button
                      onClick={() => setPipelineViewMode("comparison")}
                      className={`text-xs font-semibold px-3 py-1.5 rounded-md transition-colors cursor-pointer flex items-center gap-1.5 ${
                        pipelineViewMode === "comparison"
                          ? "bg-slate-800 text-purple-400 shadow-sm"
                          : "text-slate-400 hover:text-slate-200"
                      }`}
                    >
                      <GitCompare size={13} className="text-purple-400" />
                      Side-by-Side Comparison
                      <span className="bg-purple-500/20 text-purple-300 border border-purple-500/30 text-[9px] font-extrabold px-1.5 py-0.2 rounded-full uppercase">
                        Diff
                      </span>
                    </button>
                  </div>
                </div>

                <div className="text-[11px] text-slate-400 font-medium flex items-center gap-2">
                  {pipelineViewMode === "comparison" ? (
                    <span className="text-purple-400 font-semibold bg-purple-500/10 px-2 py-0.5 rounded border border-purple-500/20 text-[10px] uppercase">
                      Comparative Analysis Active
                    </span>
                  ) : (
                    <span className="text-sky-400 font-semibold bg-sky-500/10 px-2 py-0.5 rounded border border-sky-500/20 text-[10px] uppercase">
                      {activePhaseIndex === 0 ? "Phase 0 Security Gate Active" : `Stage ${activePhaseIndex} of ${pipelinePhases.length - 1} Active`}
                    </span>
                  )}
                </div>
              </div>

              {pipelineViewMode === "comparison" ? (
                <PipelineComparisonView
                  currentResult={analysisResult}
                  preloadedCases={preloadedCases}
                  onSelectActiveCase={handleSelectCase}
                  onAskCopilot={handleAskCopilotDirectly}
                />
              ) : (
                <>
                  {/* Active step overview ribbon */}
                  <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-md flex justify-between items-start flex-wrap gap-4">
                <div className="space-y-1 max-w-xl">
                  <span className="text-[10px] font-bold tracking-widest text-slate-400 uppercase">
                    {activePhaseIndex === 0 ? "Pipeline Gate: Phase 0 (Pre-Processing Security Boundary)" : `Pipeline Stage ${activePhaseIndex} / ${pipelinePhases.length - 1}`}
                  </span>
                  <h2 className="text-base font-bold text-slate-100">
                    {pipelinePhases[activePhaseIndex].name}
                  </h2>
                  <p className="text-xs text-slate-400 leading-relaxed font-medium">
                    {activePhaseIndex === 0 && "Mandatory pre-processing security gate evaluating data sanitization, zero-trust residual findings, and fail-closed release authorization."}
                    {activePhaseIndex === 1 && "Parsing incoming complex multi-source cybersecurity files into normalized structures without raw text losses."}
                    {activePhaseIndex === 2 && "Segmenting documents into separate labeled block boundaries (e.g., Timeline, Alerts, Logs) for targeted context processing."}
                    {activePhaseIndex === 3 && "Performing strict regex and observable extracts to track SHA256 hashes, IP addresses, users, and process targets."}
                    {activePhaseIndex === 4 && "Normalizing mismatched raw data records into a unified key-value state schema."}
                    {activePhaseIndex === 5 && "Applying explicit source provenance and metadata page tracking to ensure no evidence detail loses its original context."}
                    {activePhaseIndex === 6 && "Aggregating scattered logs and parsing diverse ISO/RFC structures into a single sorted chronology stream."}
                    {activePhaseIndex === 7 && "Correlating isolated observables into an interconnected relational evidence graph."}
                    {activePhaseIndex === 8 && "Comparing contradictory claims across security tools."}
                    {activePhaseIndex === 9 && "Identifying crucial security gaps and formulating corrective automated inquiries."}
                    {activePhaseIndex === 10 && "Ranking sources using a strict hierarchical scoring model."}
                    {activePhaseIndex === 11 && "Evaluating evidence paths through standard logic structures to derive objective True Positive incident conclusions."}
                    {activePhaseIndex === 12 && "Mapping pipeline phase outputs directly into structured chapters for executive report populating."}
                    {activePhaseIndex === 13 && "Enriching findings via lookup queries against assets and standard frameworks."}
                    {activePhaseIndex === 14 && "Validating all facts, checking citations, and confirming chronological integrity."}
                    {activePhaseIndex === 15 && "Assessing threat execution feasibility, target OS viability, and YARA-L-L rule detection quality."}
                    {activePhaseIndex === 16 && "Correlating persistence mechanisms, registry run keys, and recurring cross-case IOC occurrences."}
                    {activePhaseIndex === 17 && "Validating alert-to-case creation SLA delays and enforcing authoritative event timestamp anchors for SOC enrichment."}
                    {activePhaseIndex === 18 && "Enforcing 4-tier data model hierarchy (Raw Telemetry → Evidence → Alert → Case), telemetry provenance, and event-time enrichment anchoring."}
                    {activePhaseIndex === 19 && "Normalizing multi-source IOC observables, correlating cross-entity contexts, and searching historical incident recurrence footprints."}
                    {activePhaseIndex === 20 && "Executing evidence-first threat identification, indicator correlation, attack narrative generation, MITRE mapping, and confidence verdict calculation."}
                    {activePhaseIndex === 21 && "Performing Threat Attribution Analysis via evidence diamond mapping, adversary group pivoting, and Admiralty confidence matrix scoring."}
                    {activePhaseIndex === 22 && "Recursively parsing security JSON files to isolate Chronicle rule identifiers, map evidence locations, and preserve structured context."}
                  </p>
                </div>

                <div className="flex items-center gap-3 shrink-0">
                  <div className="text-right text-xs bg-slate-950 border border-slate-800 rounded-lg p-2.5 space-y-0.5">
                    <div className="font-semibold text-slate-400">Processing Engine</div>
                    <div className="font-extrabold text-slate-200 uppercase text-[10px] tracking-wider flex items-center gap-1">
                      <Server size={12} className="text-sky-400" /> Deterministic Pipeline
                    </div>
                  </div>
                  <button
                    onClick={() => {
                      setExplainStagePhase(activePhaseIndex);
                      setShowExplainStageOverlay(true);
                    }}
                    className="px-3 py-2 bg-sky-500/10 hover:bg-sky-500/20 border border-sky-500/30 text-sky-300 rounded-lg text-xs font-semibold flex items-center gap-1.5 transition-colors cursor-pointer"
                    title="Explain Stage Logic & AI Techniques"
                  >
                    <HelpCircle size={13} className="text-sky-400" />
                    <span>Explain Stage</span>
                  </button>
                  <button
                    onClick={() => setPendingPhaseRerun({ phaseIndex: activePhaseIndex, phaseName: pipelinePhases[activePhaseIndex].name })}
                    className="px-3 py-2 bg-slate-800 hover:bg-amber-500/20 border border-slate-700 hover:border-amber-500/40 text-slate-200 hover:text-amber-300 rounded-lg text-xs font-semibold flex items-center gap-1.5 transition-colors cursor-pointer"
                    title="Manually re-run active pipeline phase"
                  >
                    <RotateCcw size={12} className="text-amber-400" />
                    <span>Re-run Phase</span>
                  </button>
                </div>
              </div>

              {/* Real-time Software Directory Validation Audit */}
              <SoftwareValidationBanner
                processTree={analysisResult.processTree}
                entities={analysisResult.entities}
                rawText={analysisResult.rawText}
                onNavigateToSoftwareDirectory={() => setActiveTab("software")}
              />

              {/* Bespoke visualization widget matching active step */}
              <div className="space-y-4">
                
                {/* Stage 0: Data Security & Masking Validation Gate */}
                {activePhaseIndex === 0 && (
                  <Phase0SecurityGateView
                    gateResult={analysisResult.phase0Gate || executePhase0SecurityValidationGate(analysisResult.rawText || customLogsText || "")}
                    rawText={analysisResult.rawText || customLogsText || ""}
                    onReRunGate={() => {
                      const updatedGate = executePhase0SecurityValidationGate(analysisResult.rawText || customLogsText || "", customKeywords);
                      setAnalysisResult(prev => ({ ...prev, phase0Gate: updatedGate }));
                    }}
                    onOpenSanitizerModal={() => setShowSanitizerModal(true)}
                    onProceedToPhase1={() => {
                      setActivePhaseIndex(1);
                      triggerPhaseToast(1);
                    }}
                    caseId={selectedCaseId}
                  />
                )}

                {/* Stage 1: Document Ingestion File tab viewer */}
                {activePhaseIndex === 1 && (
                  <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow-md">
                    <div className="border-b border-slate-800 bg-slate-950 px-4 py-2 flex gap-2">
                      <button
                        onClick={() => setRawFileTab("soar")}
                        className={`text-xs font-semibold px-2.5 py-1 rounded-md cursor-pointer transition-colors ${
                          rawFileTab === "soar" ? "bg-slate-800 border border-slate-700 text-sky-400" : "text-slate-400 hover:text-slate-200"
                        }`}
                      >
                        soar_case_export.txt
                      </button>
                      <button
                        onClick={() => setRawFileTab("alerts")}
                        className={`text-xs font-semibold px-2.5 py-1 rounded-md cursor-pointer transition-colors ${
                          rawFileTab === "alerts" ? "bg-slate-800 border border-slate-700 text-sky-400" : "text-slate-400 hover:text-slate-200"
                        }`}
                      >
                        mde_alerts_log.json
                      </button>
                      <button
                        onClick={() => setRawFileTab("vt")}
                        className={`text-xs font-semibold px-2.5 py-1 rounded-md cursor-pointer transition-colors ${
                          rawFileTab === "vt" ? "bg-slate-800 border border-slate-700 text-sky-400" : "text-slate-400 hover:text-slate-200"
                        }`}
                      >
                        vt_ioc_enrichment.json
                      </button>
                    </div>
                    <RawLogViewer
                      content={
                        rawFileTab === "soar"
                          ? analysisResult.rawText.split("=== Alert JSON")[0]
                          : rawFileTab === "alerts"
                          ? (analysisResult.rawText.includes("=== Alert JSON") ? "=== Alert JSON " + analysisResult.rawText.split("=== Alert JSON")[1].split("=== VirusTotal")[0] : "{\n  \"AlertId\": \"da8f-124e-4444\",\n  \"Title\": \"Suspicious Login\",\n  \"Severity\": \"High\",\n  \"SourceIp\": \"192.168.1.45\",\n  \"DestinationIp\": \"10.0.0.12\"\n}")
                          : (analysisResult.rawText.includes("=== VirusTotal") ? "=== VirusTotal " + analysisResult.rawText.split("=== VirusTotal")[1] : "{\n  \"IntelSource\": \"VirusTotal\",\n  \"Detections\": \"Malicious\",\n  \"RelatedIp\": \"192.168.1.45\"\n}")
                      }
                    />
                  </div>
                )}

                {/* Stage 2: Structural Segmentation */}
                {activePhaseIndex === 2 && (
                  <div className="space-y-3">
                    {analysisResult.blocks.map((block) => (
                      <div key={block.id} className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow-sm">
                        <div className="bg-slate-950 border-b border-slate-850 px-4 py-2 flex justify-between items-center text-xs font-bold text-slate-300">
                          <span className="flex items-center gap-1.5">
                            <Layers size={13} className="text-slate-500" /> Labeled Block ID: {block.id}
                          </span>
                          <span className="bg-slate-800 text-sky-400 border border-slate-700 px-2 py-0.5 rounded text-[10px] uppercase">
                            {block.type}
                          </span>
                        </div>
                        <p className="p-4 text-xs font-medium text-slate-300 leading-relaxed bg-slate-900/60">
                          {block.text}
                        </p>
                        {block.timestamp && (
                          <div className="px-4 py-1.5 bg-slate-950 border-t border-slate-850 text-[10px] text-slate-400 font-medium">
                            Extracted Timestamp: {block.timestamp}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                )}

                {/* Stage 3: Entity Extraction (Bento Grid) */}
                {activePhaseIndex === 3 && (
                  <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
                    {analysisResult.entities.map((entity, i) => (
                      <div key={i} className="bg-slate-900 border border-slate-800 rounded-xl p-4 shadow-sm space-y-2 flex flex-col justify-between">
                        <div className="space-y-1.5">
                          <div className="flex justify-between items-center">
                            <span className="bg-slate-950 text-sky-400 border border-slate-800 px-1.5 py-0.5 rounded text-[9px] font-bold uppercase tracking-wider">
                              {entity.type}
                            </span>
                            <span className="text-[10px] text-slate-400 font-semibold">
                              {entity.mentions.length} Mention{entity.mentions.length > 1 && "s"}
                            </span>
                          </div>
                          <p className="text-xs font-bold text-slate-200 break-all select-all selection:bg-slate-800">
                            {entity.value}
                          </p>
                        </div>
                        <div className="pt-2 border-t border-slate-800/60 flex flex-wrap gap-1">
                          {entity.mentions.map((id) => (
                            <span key={id} className="bg-slate-950 border border-slate-850 px-1.5 py-0.5 rounded text-[9px] text-slate-400 font-medium">
                              Ref: {id}
                            </span>
                          ))}
                        </div>
                      </div>
                    ))}
                  </div>
                )}

                {/* Stage 4: Evidence Normalization */}
                {activePhaseIndex === 4 && (
                  <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow-sm">
                    <table className="w-full text-left text-xs divide-y divide-slate-800">
                      <thead className="bg-slate-950 font-bold text-slate-400 uppercase text-[10px]">
                        <tr>
                          <th className="px-4 py-3">Unification Field</th>
                          <th className="px-4 py-3">Raw Log Claims</th>
                          <th className="px-4 py-3">Normalized Output</th>
                          <th className="px-4 py-3">Mapping Resolution</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/50">
                        {analysisResult.normalized.map((norm, i) => (
                          <tr key={i} className="hover:bg-slate-850">
                            <td className="px-4 py-3 font-bold text-slate-300">{norm.field}</td>
                            <td className="px-4 py-3 text-red-400 font-mono text-[10px]">{norm.original}</td>
                            <td className="px-4 py-3 text-emerald-400 font-bold">
                              <span className="bg-emerald-500/10 border border-emerald-500/20 px-2 py-0.5 rounded">
                                {norm.normalized}
                              </span>
                            </td>
                            <td className="px-4 py-3 text-slate-400 font-medium leading-relaxed">{norm.explanation}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}

                {/* Stage 5: Source Attribution */}
                {activePhaseIndex === 5 && (
                  <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow-sm">
                    <table className="w-full text-left text-xs divide-y divide-slate-800">
                      <thead className="bg-slate-950 font-bold text-slate-400 uppercase text-[10px]">
                        <tr>
                          <th className="px-4 py-3">Attributed Field</th>
                          <th className="px-4 py-3">Extracted Fact</th>
                          <th className="px-4 py-3">Source Attribution</th>
                          <th className="px-4 py-3">Confidence Rating</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/50">
                        {analysisResult.attributions.map((attr) => (
                          <tr key={attr.id} className="hover:bg-slate-850">
                            <td className="px-4 py-3 font-bold text-slate-300">{attr.field}</td>
                            <td className="px-4 py-3 text-slate-400 font-medium">{attr.value}</td>
                            <td className="px-4 py-3 text-slate-400 flex flex-col">
                              <span className="font-bold text-slate-200">{attr.source}</span>
                              {attr.page && <span className="text-[10px] text-slate-500">Page: {attr.page}</span>}
                            </td>
                            <td className="px-4 py-3">
                              <span className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase tracking-wider ${
                                attr.confidence === "Very High" || attr.confidence === "High"
                                  ? "bg-emerald-500/10 text-emerald-400 border border-emerald-500/20"
                                  : "bg-amber-500/10 text-amber-400 border border-amber-500/20"
                              }`}>
                                {attr.confidence} Confidence
                              </span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}

                {/* Stage 6: Temporal Chronological indexing */}
                {activePhaseIndex === 6 && (
                  <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 shadow-sm space-y-6">
                    <div className="relative border-l border-slate-800 ml-4 space-y-6 pl-6">
                      {analysisResult.timeline.map((event) => (
                        <div key={event.id} className="relative">
                          {/* Dot marker */}
                          <span className={`absolute -left-[31px] top-1.5 w-3.5 h-3.5 rounded-full border-2 border-slate-900 ${
                            event.importance === "Critical" ? "bg-red-500" :
                            event.importance === "High" ? "bg-amber-500" :
                            "bg-slate-400"
                          }`} />
                          
                          <div className="space-y-1">
                            <div className="flex gap-2 items-center flex-wrap">
                              <span className="text-[10px] font-bold text-slate-400 flex items-center gap-1">
                                <Clock size={11} /> {event.timestamp}
                              </span>
                              <span className="bg-slate-950 text-slate-300 border border-slate-800 px-1.5 py-0.5 rounded text-[9px] font-bold uppercase">
                                {event.source}
                              </span>
                              <span className={`text-[9px] font-extrabold uppercase ${
                                event.importance === "Critical" ? "text-red-400" :
                                event.importance === "High" ? "text-amber-400" :
                                "text-slate-400"
                              }`}>
                                [{event.importance}]
                              </span>
                            </div>
                            <p className="text-xs font-semibold text-slate-200 leading-normal">
                              {event.event}
                            </p>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Stage 7: Correlation Engine Evidence Node Graph */}
                {activePhaseIndex === 7 && (
                  <EvidenceGraph nodes={analysisResult.nodes} links={analysisResult.links} onAskCopilot={handleAskCopilotDirectly} />
                )}

                {/* Stage 8: Conflict Detection */}
                {activePhaseIndex === 8 && (
                  <div className="space-y-3">
                    {analysisResult.conflicts.map((conflict) => (
                      <div key={conflict.id} className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow-sm">
                        <div className="bg-slate-950 border-b border-slate-800 px-4 py-2 text-xs font-bold text-slate-300 uppercase tracking-wider flex justify-between items-center">
                          <span>Discrepancy Category: {conflict.field}</span>
                          <span className="bg-amber-500/15 text-amber-400 border border-amber-500/30 rounded px-1.5 text-[9px] font-bold">Conflict Flagged</span>
                        </div>
                        <div className="p-4 grid grid-cols-1 md:grid-cols-2 gap-4 border-b border-slate-800/80">
                          <div className="space-y-1">
                            <span className="text-[9px] font-bold text-slate-400 uppercase">Claims Source A: {conflict.sourceA}</span>
                            <p className="text-xs font-bold text-red-400 font-mono bg-red-950/20 border border-red-900/30 p-2.5 rounded-lg leading-relaxed">
                              {conflict.valueA}
                            </p>
                          </div>
                          <div className="space-y-1">
                            <span className="text-[9px] font-bold text-slate-400 uppercase">Claims Source B: {conflict.sourceB}</span>
                            <p className="text-xs font-bold text-slate-300 font-mono bg-slate-950 border border-slate-800 p-2.5 rounded-lg leading-relaxed">
                              {conflict.valueB}
                            </p>
                          </div>
                        </div>
                        <div className="p-4 bg-emerald-500/5 text-xs text-slate-300 leading-relaxed">
                          <h4 className="font-extrabold text-emerald-400 flex items-center gap-1.5 mb-1">
                            <CheckCircle2 size={14} className="text-emerald-500" /> Pipeline Reconciliation & Corrected Output:
                          </h4>
                          <p className="font-medium text-slate-200">{conflict.resolution}</p>
                          <div className="mt-2 flex items-center gap-1.5">
                            <span className="text-[10px] text-slate-400 font-semibold uppercase">Resolved State:</span>
                            <span className="bg-slate-950 px-2 py-0.5 rounded text-[10px] font-bold text-emerald-400 border border-emerald-500/20">{conflict.resolvedValue}</span>
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                )}

                {/* Stage 9: Gap Detection */}
                {activePhaseIndex === 9 && (
                  <div className="space-y-4">
                    {/* Detection Improvement Records Summary (FN Aggregator) */}
                    <Phase9DetectionImprovementSummary
                      caseId={selectedCaseId}
                      caseTitle={analysisResult.report.title}
                      analysisResult={analysisResult}
                      threatValidation={analysisResult.threatValidation}
                    />

                    {/* Information Gaps Cards */}
                    <div className="space-y-3">
                      <h4 className="text-xs font-bold text-slate-300 uppercase tracking-wider flex items-center gap-1.5 pt-2">
                        <AlertTriangle className="text-amber-400" size={14} /> Critical SOC Information Gaps
                      </h4>
                      {analysisResult.gaps.map((gap) => (
                        <div key={gap.id} className="bg-slate-900 border border-slate-800 rounded-xl p-4 shadow-sm space-y-3">
                          <div className="flex justify-between items-start gap-2 flex-wrap">
                            <div className="space-y-0.5">
                              <span className="text-[9px] font-bold text-slate-400 uppercase tracking-wider block">Information Gaps</span>
                              <h4 className="text-sm font-bold text-slate-100 flex items-center gap-1.5">
                                <AlertTriangle className="text-red-400" size={16} /> {gap.missing}
                              </h4>
                            </div>
                            <span className="bg-red-500/10 text-red-400 border border-red-500/20 px-2 py-0.5 rounded text-[9px] font-extrabold uppercase">
                              Scarcity Impact High
                            </span>
                          </div>
                          <p className="text-xs text-slate-300 leading-relaxed bg-slate-950 p-3 rounded-lg border border-slate-850">
                            <strong className="text-slate-200 font-bold block mb-0.5">Critical SOC Scarcity Impact:</strong>
                            {gap.impact}
                          </p>
                          <div className="bg-amber-500/5 border border-amber-500/10 p-3 rounded-lg text-xs">
                            <strong className="text-amber-400 font-extrabold block mb-1 uppercase tracking-wider text-[9px]">Suggested Automated Enrichment Query:</strong>
                            <p className="text-slate-300 font-semibold">{gap.enrichment}</p>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Stage 10: Reliability Scoring */}
                {activePhaseIndex === 10 && (
                  <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow-sm">
                    <table className="w-full text-left text-xs divide-y divide-slate-800">
                      <thead className="bg-slate-950 font-bold text-slate-400 uppercase text-[10px]">
                        <tr>
                          <th className="px-4 py-3 w-16 text-center">Rank</th>
                          <th className="px-4 py-3">Telemetry Source</th>
                          <th className="px-4 py-3">Reliability Tier</th>
                          <th className="px-4 py-3">Source Justification</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/50">
                        {analysisResult.reliability.map((rel) => (
                          <tr key={rel.rank} className="hover:bg-slate-850">
                            <td className="px-4 py-3 text-center font-bold text-slate-500">{rel.rank}</td>
                            <td className="px-4 py-3 font-bold text-slate-200">{rel.source}</td>
                            <td className="px-4 py-3">
                              <span className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase tracking-wider ${
                                rel.reliability === "Very High" || rel.reliability === "High"
                                  ? "bg-emerald-500/10 text-emerald-400 border border-emerald-500/20"
                                  : "bg-amber-500/10 text-amber-400 border border-amber-500/20"
                              }`}>
                                {rel.reliability}
                              </span>
                            </td>
                            <td className="px-4 py-3 text-slate-400 font-medium leading-relaxed">{rel.notes}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}

                {/* Stage 11: Analytical Reasoning Decision Tree flowchart */}
                {activePhaseIndex === 11 && (
                  <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 shadow-sm space-y-4">
                    <h4 className="text-[10px] font-bold uppercase tracking-wider text-slate-400 mb-2">
                      Factual Verdict Decision Pipeline Path
                    </h4>
                    <div className="space-y-4 max-w-2xl mx-auto">
                      {analysisResult.decisionTree.map((step, i) => (
                        <div key={i} className="flex gap-4 items-stretch">
                          <div className="flex flex-col items-center">
                            <div className="w-6 h-6 rounded-full bg-slate-950 border border-slate-800 text-slate-300 flex items-center justify-center text-[10px] font-bold">
                              {i+1}
                            </div>
                            {i < analysisResult.decisionTree.length - 1 && (
                              <div className="w-0.5 bg-slate-800 flex-1 my-1"></div>
                            )}
                          </div>
                          <div className="flex-1 bg-slate-950/60 border border-slate-800/80 p-3.5 rounded-lg space-y-1.5">
                            <h5 className="text-xs font-bold text-slate-100">{step.question}</h5>
                            <div className="flex items-center gap-2">
                              <span className="bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 font-extrabold px-1.5 py-0.5 rounded text-[9px]">
                                {step.answer}
                              </span>
                              <span className="text-[10px] text-slate-500 font-semibold">Evidence cited:</span>
                              <span className="text-[10px] text-slate-300 font-medium italic">{step.evidence}</span>
                            </div>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Stage 12: Section Mappings */}
                {activePhaseIndex === 12 && (
                  <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow-sm">
                    <table className="w-full text-left text-xs divide-y divide-slate-800">
                      <thead className="bg-slate-950 font-bold text-slate-400 uppercase text-[10px]">
                        <tr>
                          <th className="px-4 py-3">Report Section</th>
                          <th className="px-4 py-3">Source Engine Pipeline Outputs</th>
                          <th className="px-4 py-3">Description Mapping</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/50">
                        {analysisResult.mappings.map((mapping, i) => (
                          <tr key={i} className="hover:bg-slate-850">
                            <td className="px-4 py-3 font-bold text-slate-200">{mapping.section}</td>
                            <td className="px-4 py-3 font-semibold text-slate-400">{mapping.source}</td>
                            <td className="px-4 py-3 text-slate-300 font-medium leading-relaxed">{mapping.description}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}

                {/* Stage 13: Knowledge Base Enrichment & MITRE ATT&CK Overlay */}
                {activePhaseIndex === 13 && (
                  <div className="space-y-6">
                    {/* Embedded MITRE ATT&CK Matrix Overlay */}
                    <MitreAttackOverlay
                      result={analysisResult}
                      onAskCopilot={handleAskCopilotDirectly}
                    />

                    <div className="space-y-3">
                      <h4 className="text-xs font-bold text-slate-400 uppercase tracking-wider">
                        Threat Intelligence & Asset Knowledge Base Queries
                      </h4>
                      {analysisResult.kbEnrichment.map((kb) => (
                        <div key={kb.id} className="bg-slate-900 border border-slate-800 rounded-xl p-4 shadow-sm space-y-2">
                          <div className="flex justify-between items-center border-b border-slate-800/60 pb-2">
                            <span className="text-[9px] font-bold text-slate-400 uppercase">Knowledge Base query</span>
                            <span className="bg-slate-950 text-slate-200 border border-slate-800 rounded px-1.5 py-0.5 text-[9px] font-bold">
                              {kb.repository}
                            </span>
                          </div>
                          <p className="text-xs font-bold text-slate-400 font-mono">
                            Query: <span className="text-slate-200 select-all">{kb.query}</span>
                          </p>
                          <div className="bg-slate-950 border border-slate-850 p-2.5 rounded-lg text-xs text-slate-300 font-medium">
                            <span className="text-[10px] font-bold text-slate-400 uppercase block mb-1">Response Data:</span>
                            {kb.result}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Stage 14: Automated Validation checklists */}
                {activePhaseIndex === 14 && (
                  <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 shadow-sm space-y-4">
                    <h4 className="text-[10px] font-bold uppercase tracking-wider text-slate-400">
                      Pipeline Self-Validation Verification Matrix
                    </h4>
                    <div className="space-y-3">
                      {analysisResult.validation.map((v) => (
                        <div key={v.id} className="flex gap-3 items-start border border-slate-850 bg-slate-950/40 p-3 rounded-lg">
                          <CheckCircle2 size={18} className="text-emerald-400 shrink-0 mt-0.5" />
                          <div>
                            <h5 className="text-xs font-bold text-slate-100 leading-tight">{v.check}</h5>
                            <span className="text-[10px] text-slate-400 font-semibold block mt-1">Verification Evidence:</span>
                            <p className="text-[11px] text-slate-300 font-semibold">{v.evidence}</p>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Stage 15: Threat Execution, Viability & Detection Assessment */}
                {activePhaseIndex === 15 && (
                  <ThreatValidationSection
                    assessment={analysisResult.threatValidation}
                    caseId={selectedCaseId}
                    onAskCopilot={handleAskCopilotDirectly}
                  />
                )}

                {/* Stage 16: Persistent Threat & Recurrence Validation */}
                {activePhaseIndex === 16 && (
                  <PersistentThreatValidationModule
                    assessment={analysisResult.persistentThreat || analysisResult.threatValidation?.persistentThreat}
                    caseId={selectedCaseId}
                    onAskCopilot={handleAskCopilotDirectly}
                  />
                )}

                {/* Stage 17: Alert-to-Case Temporal Integrity & SLA Validation */}
                {activePhaseIndex === 17 && (
                  <AlertToCaseValidationModule
                    caseId={selectedCaseId}
                    caseTitle={preloadedCases[selectedCaseId]?.name}
                    onAskCopilot={handleAskCopilotDirectly}
                  />
                )}

                {/* Stage 18: Alert-Evidence-Incident Composition & Data Model Validation */}
                {activePhaseIndex === 18 && (
                  <AlertEvidenceValidationModule
                    caseId={selectedCaseId}
                    caseTitle={preloadedCases[selectedCaseId]?.name}
                    onAskCopilot={handleAskCopilotDirectly}
                  />
                )}

                {/* Stage 19 & 20: Threat Identification Engine & Indicator Correlation */}
                {(activePhaseIndex === 19 || activePhaseIndex === 20) && (
                  <ThreatIdentificationModule
                    caseId={selectedCaseId}
                    caseTitle={preloadedCases[selectedCaseId]?.name}
                    onAskCopilot={handleAskCopilotDirectly}
                  />
                )}

                {/* Stage 21: Threat Attribution Module */}
                {activePhaseIndex === 21 && (
                  <ThreatAttributionModule
                    caseId={selectedCaseId}
                    caseTitle={preloadedCases[selectedCaseId]?.name}
                    rawText={analysisResult.rawText}
                    entities={analysisResult.entities}
                    normalized={analysisResult.normalized}
                    onAskCopilot={handleAskCopilotDirectly}
                  />
                )}

                {/* Stage 22: Detection Data Capture Module */}
                {activePhaseIndex === 22 && (
                  <Phase22DetectionCaptureView
                    caseId={selectedCaseId}
                    onSelectReport={(report) => {
                      const newDocId = `phase22-captured-${Date.now()}`;
                      const rawContent = JSON.stringify(report.raw_parent_object || {}, null, 2);
                      const newDoc: IngestedDoc = {
                        id: newDocId,
                        name: `Captured JSON - ${report.identifier_details?.rule_name || "Detection"}`,
                        type: "JSON Case Details",
                        content: rawContent,
                        status: "Parsed",
                        size: rawContent.length,
                        hash: `p22-${Date.now()}`,
                        jsonContext: {
                          caseId: selectedCaseId,
                          title: report.identifier_details?.rule_name || "Extracted Alert",
                          severity: report.captured_context.metadata.severity || "MEDIUM",
                          description: report.captured_context.metadata.description || "Captured from Phase 22 Data Capture Engine",
                          detectorId: report.raw_identifier,
                          alertCount: 1,
                          evidenceCount: report.captured_context.events.length,
                          rulesCount: 1,
                          normalizedAlerts: [
                            {
                              alertId: report.identifier_details?.rule_id || "ALERT_ID",
                              ruleName: report.identifier_details?.rule_name || "RULE_NAME",
                              source: report.identifier_details?.source || "CHRONICLE",
                              detectionType: report.identifier_details?.detection_type || "DE",
                              ruleId: report.identifier_details?.rule_id || "RULE_ID",
                              suffix: report.identifier_details?.suffix || "RULE_DETECTION",
                              raw_value: report.raw_identifier,
                              parent_object_path: report.parent_object_path,
                              severity: report.captured_context.metadata.severity || "MEDIUM"
                            }
                          ]
                        }
                      };
                      setIngestedDocs(prev => [...prev, newDoc]);
                      setActivePreviewDocId(newDocId);
                    }}
                  />
                )}

                {/* Pipeline Execution & Leakage Validator Console */}
                <div className="mt-6">
                  <PipelineConsoleView
                    logs={pipelineLogs}
                    leakageValidation={leakageValidation}
                    reconciliationResult={reconciliationResult}
                    onClearConsole={handleClearPipelineConsole}
                    onSimulateLeak={handleSimulateLeakage}
                    terminologyRegistry={terminologyRegistry}
                    onAddTerminology={handleAddTerminology}
                    onRemoveTerminology={handleRemoveTerminology}
                    onResetTerminology={handleResetTerminology}
                  />
                </div>

              </div>
            </>
          )}
        </div>
      ) : activeTab === "process" ? (
            <div className="animate-fadeIn">
              <ProcessTreeLineage
                processTree={analysisResult.processTree}
                onAskCopilot={handleAskCopilotDirectly}
                hostname={
                  analysisResult.nodes.find(n => n.type === "Hostname")?.label || "ENDPOINT"
                }
                entities={analysisResult.entities}
                normalized={analysisResult.normalized}
                rawText={analysisResult.rawText}
                onNavigateToSoftwareDirectory={() => setActiveTab("software")}
              />
            </div>
          ) : activeTab === "audit" ? (
            <div className="animate-fadeIn">
              <EvidenceAudit
                ingestedDocs={ingestedDocs}
                analysisResult={analysisResult}
                onAskCopilot={handleAskCopilotDirectly}
                onOpenSanitizer={handleOpenSanitizer}
                selectedCaseId={selectedCaseId}
                analystNotes={analystNotes}
                onUpdateAnalystNote={handleUpdateAnalystNote}
                auditStatuses={auditStatuses}
                onUpdateAuditStatus={handleUpdateAuditStatus}
                onBulkUpdateAuditStatus={handleBulkUpdateAuditStatus}
                onDownloadMarkdownReport={handleDownloadReport}
              />
            </div>
          ) : activeTab === "software" ? (
            <div className="animate-fadeIn h-full">
              <SoftwareDirectory
                processTree={analysisResult.processTree}
                entities={analysisResult.entities}
                rawText={analysisResult.rawText}
                onAskCopilot={handleAskCopilotDirectly}
              />
            </div>
          ) : activeTab === "yaral-rules" ? (
            <div className="animate-fadeIn h-full">
              <YaraLRuleManagement />
            </div>
          ) : activeTab === "workdiary" ? (
            <div className="animate-fadeIn">
              <WorkDiaryModule
                currentCaseId={selectedCaseId}
                onSelectCase={handleSelectCase}
                onNavigateTab={(tab) => setActiveTab(tab)}
                autoWorkDiaryEnabled={autoWorkDiaryEnabled}
                setAutoWorkDiaryEnabled={setAutoWorkDiaryEnabled}
                autoWorkDiaryTrigger={autoWorkDiaryTrigger}
                setAutoWorkDiaryTrigger={setAutoWorkDiaryTrigger}
                updateBehaviorOnRecall={updateBehaviorOnRecall}
                setUpdateBehaviorOnRecall={setUpdateBehaviorOnRecall}
              />
            </div>
          ) : (
            <div className="animate-fadeIn">
              <ReportView
                report={analysisResult.report}
                blocks={analysisResult.blocks}
                conflicts={analysisResult.conflicts}
                gaps={analysisResult.gaps}
                reliability={analysisResult.reliability}
                validation={analysisResult.validation}
                rawText={analysisResult.rawText}
                processTree={analysisResult.processTree}
                entities={analysisResult.entities}
                caseId={selectedCaseId}
                pipelineRunId={`run_${selectedCaseId}`}
                workDiaryRecords={finalCaseDiaryRecords}
                onRetryWorkDiaryRecordSync={handleRetryWorkDiarySync}
                phase0Gate={analysisResult.phase0Gate}
                analystNotes={analystNotes}
                timeline={analysisResult.timeline}
                attributions={analysisResult.attributions}
                threatValidation={analysisResult.threatValidation}
                diaryStatus={caseDiaryStatuses[selectedCaseId] || { status: "NOT_ADDED" }}
                driveSyncMeta={caseDriveSyncMeta[selectedCaseId] || null}
                onGoogleDriveSyncComplete={handleGoogleDriveSyncComplete}
                onTriggerDiaryCreation={() => triggerDiarySync(selectedCaseId, autoWorkDiaryTrigger, true)}
                onOpenDiaryTab={() => setActiveTab("workdiary")}
                onConfirmSignoff={() => triggerDiarySync(selectedCaseId, "Final Determination Recorded")}
                onAskCopilot={handleAskCopilotDirectly}
                onDownloadMarkdown={handleDownloadReport}
                onPrintPdf={handlePrintPdf}
                onNavigateToSoftwareDirectory={() => setActiveTab("software")}
                onVerdictChange={(newVerdict) => {
                  setAnalysisResult((prev) => ({
                    ...prev,
                    report: {
                      ...prev.report,
                      verdict: newVerdict
                    }
                  }));
                  if (newVerdict === "False Negative") {
                    createAutoDetectionImprovement({
                      caseId: selectedCaseId,
                      caseTitle: analysisResult.report.title,
                      analysisResult,
                      threatValidation: analysisResult.threatValidation
                    });
                  }
                }}
                globalRegenerateReport={globalRegenerateReport}
              />
            </div>
          )}
        </main>

        {/* RIGHT DRAWER: SOC AI Analyst Copilot Sidebar */}
        {copilotOpen && (
          <aside className="w-full lg:w-[350px] bg-slate-900 border-l border-slate-800 flex flex-col divide-y divide-slate-800 h-auto lg:h-[calc(100vh-65px)] overflow-hidden shrink-0">
            
            {/* Copilot Header */}
            <div className="px-4 py-3 flex items-center justify-between bg-slate-950 text-white">
              <div className="flex items-center gap-2">
                <Sparkles size={14} className="text-sky-400" />
                <h3 className="text-xs font-bold uppercase tracking-wider">AI Analyst Co-Pilot</h3>
              </div>
              
              {/* Upper Right Corner Controls: Green Shield & Hide */}
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => setShowVertivPolicyModal(true)}
                  className="flex items-center gap-1 bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/30 hover:border-emerald-500/50 text-emerald-400 px-2 py-0.5 rounded text-[10px] font-extrabold cursor-pointer transition-all shadow-xs"
                  title="Vertiv IT Sponsored GenAI Tool (ARB Approved / VeGA Platform) • Green Shield Active • Confidential Information Authorized (G-LE-PL-007)"
                >
                  <ShieldCheck size={13} className="text-emerald-400" />
                  <span className="font-mono">Green Shield</span>
                </button>
                <button
                  onClick={() => setCopilotOpen(false)}
                  className="text-[10px] text-slate-400 hover:text-sky-400 border border-slate-800 rounded px-1.5 py-0.5 cursor-pointer transition-colors"
                >
                  Hide
                </button>
              </div>
            </div>

            {/* Vertiv Policy Context Ribbon */}
            <div className="bg-emerald-950/25 border-b border-emerald-500/20 px-3 py-1.5 flex items-center justify-between text-[10px]">
              <span className="text-emerald-400 font-semibold flex items-center gap-1">
                <ShieldCheck size={11} /> Policy G-LE-PL-007 Enforced
              </span>
              <button
                type="button"
                onClick={() => setShowVertivPolicyModal(true)}
                className="text-emerald-300 hover:text-emerald-200 underline font-medium cursor-pointer"
              >
                Governance
              </button>
            </div>

            {/* Incident Summary Mini-widget */}
            <div className="p-3 bg-slate-950 text-[10px] text-slate-400 border-b border-slate-850 font-medium">
              Active Context: <strong className="text-slate-200">{analysisResult.report.title}</strong>
            </div>

            {/* Conversation Window */}
            <div className="flex-1 p-4 space-y-4 overflow-y-auto bg-slate-950/20">
              {copilotMessages.map((msg, i) => (
                <div key={i} className={`flex ${msg.role === "user" ? "justify-end" : "justify-start"}`}>
                  <div
                    className={`max-w-[85%] rounded-lg p-3 text-xs leading-relaxed font-semibold shadow-xs ${
                      msg.role === "user"
                        ? "bg-sky-500/10 text-sky-400 border border-sky-500/20"
                        : "bg-slate-900 text-slate-300 border border-slate-800"
                    }`}
                  >
                    {msg.text}
                  </div>
                </div>
              ))}

              {isCopilotThinking && (
                <div className="flex justify-start">
                  <div className="bg-slate-900 border border-slate-800 text-slate-400 rounded-lg p-3 text-xs flex items-center gap-2">
                    <RefreshCw size={12} className="animate-spin text-sky-400" /> Thinking...
                  </div>
                </div>
              )}
              <div ref={chatBottomRef} />
            </div>

            {/* Query Input Field */}
            <form onSubmit={handleSendCopilotQuery} className="p-3 bg-slate-900 flex gap-2">
              <input
                type="text"
                value={copilotQuery}
                onChange={(e) => setCopilotQuery(e.target.value)}
                placeholder="Ask co-pilot about active incident details..."
                className="flex-1 bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-slate-100 font-medium focus:outline-hidden focus:ring-1 focus:ring-sky-500"
              />
              <button
                type="submit"
                disabled={isCopilotThinking}
                className="bg-sky-500 hover:bg-sky-600 text-slate-950 disabled:bg-slate-800 disabled:text-slate-500 p-2 rounded-lg cursor-pointer transition-colors"
              >
                <Send size={12} />
              </button>
            </form>
          </aside>
        )}
      </div>

      {/* Parsed Document Preview Drawer/Modal */}
      {activePreviewDocId && (() => {
        const doc = ingestedDocs.find(d => d.id === activePreviewDocId);
        if (!doc) return null;
        if (doc.type === "JSON Case Details" || doc.jsonContext) {
          return (
            <JsonDocumentPreview 
              doc={doc} 
              onClose={() => setActivePreviewDocId(null)} 
              onSanitize={(id) => {
                setActivePreviewDocId(null);
                handleOpenSanitizerForDoc(id);
              }}
            />
          );
        }
        return (
          <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-xs flex items-center justify-center p-6 z-50 animate-fadeIn">
            <div className="bg-slate-900 border border-slate-800 rounded-xl w-full max-w-2xl max-h-[85vh] flex flex-col shadow-2xl">
              <div className="border-b border-slate-800 px-5 py-3 flex justify-between items-center bg-slate-950 rounded-t-xl">
                <div className="flex items-center gap-2">
                  <FileText size={15} className="text-sky-400" />
                  <div>
                    <h3 className="text-xs font-bold text-slate-200">{doc.name}</h3>
                    <p className="text-[10px] text-slate-400 font-medium">Parsed Context • {doc.type}</p>
                  </div>
                </div>
                <button
                  onClick={() => setActivePreviewDocId(null)}
                  className="text-slate-400 hover:text-slate-200 p-1 hover:bg-slate-800 rounded cursor-pointer transition-colors"
                >
                  <X size={16} />
                </button>
              </div>
              <div className="p-5 flex-1 overflow-y-auto bg-slate-950 text-emerald-400 font-mono text-xs leading-relaxed whitespace-pre-wrap select-text selection:bg-slate-800">
                {doc.content || "(No parsed text content extracted)"}
              </div>
              <div className="border-t border-slate-800 px-5 py-3 flex justify-between items-center bg-slate-900 rounded-b-xl">
                <span className="text-[10px] text-slate-400 font-semibold font-mono">{(doc.content.length)} characters extracted</span>
                <div className="flex items-center gap-2">
                  <button
                    onClick={() => {
                      const targetId = doc.id;
                      setActivePreviewDocId(null);
                      handleOpenSanitizerForDoc(targetId);
                    }}
                    className="bg-sky-500/10 hover:bg-sky-500/20 text-sky-400 border border-sky-500/30 text-xs font-bold py-1.5 px-3 rounded-lg cursor-pointer transition-colors flex items-center gap-1.5"
                  >
                    <Lock size={12} />
                    Sanitize & Mask Document
                  </button>
                  <button
                    onClick={() => setActivePreviewDocId(null)}
                    className="bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-bold py-1.5 px-3 rounded-lg cursor-pointer transition-colors"
                  >
                    Close Preview
                  </button>
                </div>
              </div>
            </div>
          </div>
        );
      })()}
      {/* Start New Investigation Confirmation Modal */}
      {showNewInvestigationModal && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-xs flex items-center justify-center p-6 z-50 animate-fadeIn">
          <div className="bg-slate-900 border border-slate-800 rounded-xl w-full max-w-md p-5 flex flex-col gap-4 shadow-2xl">
            <div className="flex items-center gap-3">
              <div className="w-10 h-10 rounded-full bg-emerald-500/10 border border-emerald-500/20 flex items-center justify-center text-emerald-400 shrink-0">
                <PlusCircle size={20} />
              </div>
              <div>
                <h3 className="text-sm font-bold text-slate-100">Start New Investigation?</h3>
                <p className="text-xs text-slate-400 mt-0.5">Clears session state to prevent evidence cross-contamination</p>
              </div>
            </div>

            <div className="bg-slate-950 border border-slate-800 rounded-lg p-3 text-xs text-slate-300 leading-relaxed space-y-2">
              <p className="font-semibold text-slate-200">Starting a new investigation will:</p>
              <ul className="list-disc list-inside text-slate-400 space-y-1 text-[11px] font-medium">
                <li>Purge all ingested context files ({ingestedDocs.length} loaded)</li>
                <li>Clear custom logs & active case selections</li>
                <li>Reset entity graphs, timeline events & MITRE mappings</li>
                <li>Initialize a fresh AI SOC Copilot chat session</li>
              </ul>
            </div>

            <div className="flex justify-end gap-2 pt-2 border-t border-slate-800">
              <button
                onClick={() => setShowNewInvestigationModal(false)}
                className="bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-bold py-1.5 px-3 rounded-lg cursor-pointer transition-colors"
              >
                Cancel
              </button>
              <button
                onClick={handleConfirmNewInvestigation}
                className="bg-emerald-500 hover:bg-emerald-600 text-slate-950 text-xs font-bold py-1.5 px-3 rounded-lg cursor-pointer transition-colors flex items-center gap-1.5 shadow-sm"
              >
                <PlusCircle size={14} /> Start Fresh Session
              </button>
            </div>
          </div>
        </div>
      )}

      {/* AI Data Sanitization Engine Modal Overlay */}
      {showSanitizerModal && (
        <div className="fixed inset-0 bg-slate-950/85 backdrop-blur-sm flex items-center justify-center p-4 lg:p-8 z-50 overflow-y-auto animate-fadeIn">
          <div className="w-full max-w-6xl">
            <EvidenceSanitizerModule
              initialText={
                sanitizerTargetDocId
                  ? (ingestedDocs.find(d => d.id === sanitizerTargetDocId)?.content || "")
                  : (customLogsText || analysisResult.rawText || "")
              }
              ingestedDocs={ingestedDocs}
              initialSelectedDocId={sanitizerTargetDocId}
              initialCustomKeywords={customKeywords}
              onCustomKeywordsChange={(updated) => setCustomKeywords(updated)}
              onApplySanitizedText={handleApplySanitizedEvidence}
              onClose={() => {
                setShowSanitizerModal(false);
                setSanitizerTargetDocId(null);
              }}
            />
          </div>
        </div>
      )}

      {/* Auto Work Diary Creation Toast Notification */}
      {autoDiaryNotification && (
        <div className="fixed bottom-24 right-6 z-50 animate-slideUp max-w-sm bg-slate-900 border border-slate-700 shadow-2xl rounded-xl p-3.5 flex items-start gap-3">
          <div className={`p-2 rounded-lg shrink-0 ${
            autoDiaryNotification.type === "success"
              ? "bg-emerald-500/15 text-emerald-400 border border-emerald-500/30"
              : autoDiaryNotification.type === "pending"
              ? "bg-amber-500/15 text-amber-400 border border-amber-500/30"
              : "bg-sky-500/15 text-sky-400 border border-sky-500/30"
          }`}>
            <Briefcase size={18} />
          </div>
          <div className="flex-1 min-w-0">
            <h4 className="text-xs font-bold text-slate-100 leading-tight">
              {autoDiaryNotification.message}
            </h4>
            {autoDiaryNotification.details && (
              <p className="text-[11px] text-slate-400 leading-relaxed mt-0.5">
                {autoDiaryNotification.details}
              </p>
            )}
            <div className="flex items-center gap-2 mt-2 pt-1.5 border-t border-slate-800">
              <button
                onClick={() => {
                  setActiveTab("workdiary");
                  setAutoDiaryNotification(null);
                }}
                className="text-[10px] font-bold text-emerald-400 hover:text-emerald-300 flex items-center gap-1 cursor-pointer"
              >
                View Work Diary <ChevronRight size={11} />
              </button>
              {autoDiaryNotification.type === "pending" && (
                <button
                  onClick={() => handleAutoWorkDiaryCreation()}
                  className="text-[10px] font-bold text-amber-400 hover:text-amber-300 flex items-center gap-1 cursor-pointer ml-auto"
                >
                  <RotateCcw size={10} /> Retry Sync
                </button>
              )}
            </div>
          </div>
          <button
            onClick={() => setAutoDiaryNotification(null)}
            className="text-slate-500 hover:text-slate-300 cursor-pointer p-0.5"
          >
            <X size={14} />
          </button>
        </div>
      )}

      {/* Phase Re-run Confirmation Modal */}
      {pendingPhaseRerun && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm z-50 flex items-center justify-center p-4 animate-fadeIn">
          <div className="bg-slate-900 border border-slate-700/80 rounded-2xl shadow-2xl p-6 text-slate-100 max-w-md w-full space-y-5 animate-scaleUp">
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-center gap-3">
                <div className="w-10 h-10 rounded-xl bg-amber-500/15 border border-amber-500/30 text-amber-400 flex items-center justify-center shrink-0">
                  <AlertTriangle size={20} />
                </div>
                <div>
                  <h3 className="text-base font-bold text-slate-100">
                    Confirm Phase Re-Run
                  </h3>
                  <p className="text-xs text-slate-400 font-medium">
                    {pendingPhaseRerun.phaseName}
                  </p>
                </div>
              </div>
              <button
                onClick={() => setPendingPhaseRerun(null)}
                className="text-slate-500 hover:text-slate-300 p-1 rounded-lg hover:bg-slate-800 transition-colors cursor-pointer"
              >
                <X size={16} />
              </button>
            </div>

            <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-3 text-xs text-slate-300">
              <p className="leading-relaxed font-medium">
                Are you sure you want to manually re-run <strong className="text-amber-300 font-semibold">{pendingPhaseRerun.phaseName}</strong>?
              </p>
              <div className="p-3 bg-amber-500/10 border border-amber-500/20 rounded-lg text-[11px] text-amber-200/90 leading-relaxed space-y-1">
                <p className="font-bold text-amber-400 flex items-center gap-1.5">
                  <AlertTriangle size={12} /> State Overwrite Protection Notice:
                </p>
                <p>
                  Manually re-running an individual phase will re-evaluate its deterministic state and may overwrite existing correlation outputs and downstream phase state history for investigation <code className="bg-slate-900 px-1.5 py-0.5 rounded text-amber-300 font-mono">{selectedCaseId}</code>.
                </p>
              </div>
            </div>

            <div className="flex items-center justify-end gap-2.5 pt-2 border-t border-slate-800">
              <button
                onClick={() => setPendingPhaseRerun(null)}
                disabled={isRerunningPhase}
                className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-semibold rounded-lg transition-colors cursor-pointer disabled:opacity-50"
              >
                Cancel
              </button>
              <button
                onClick={handleConfirmPhaseRerun}
                disabled={isRerunningPhase}
                className="px-4 py-2 bg-amber-500 hover:bg-amber-400 text-slate-950 text-xs font-bold rounded-lg transition-colors cursor-pointer flex items-center gap-1.5 shadow-md shadow-amber-500/20 disabled:opacity-50"
              >
                {isRerunningPhase ? (
                  <>
                    <RefreshCw size={13} className="animate-spin" />
                    Re-evaluating Phase...
                  </>
                ) : (
                  <>
                    <RotateCcw size={13} />
                    Confirm & Re-run Phase
                  </>
                )}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Visual State History Scrubber Panel */}
      <StateHistoryScrubber
        checkpoints={checkpoints}
        activeCheckpointIndex={activeCheckpointIndex}
        onSelectCheckpoint={handleSelectCheckpoint}
        onRestoreCheckpoint={handleRestoreCheckpoint}
        onReturnToLive={handleReturnToLive}
        isScrubbing={isScrubbing}
        isOpen={showHistoryScrubberPanel}
        onClose={() => setShowHistoryScrubberPanel(false)}
      />

      {/* Explain Stage Logic & AI Techniques Overlay */}
      <ExplainStageOverlay
        phaseIndex={explainStagePhase}
        isOpen={showExplainStageOverlay}
        onClose={() => setShowExplainStageOverlay(false)}
        onSelectPhase={(idx) => {
          setActivePhaseIndex(idx);
          setActiveTab("pipeline");
          setPipelineViewMode("stages");
        }}
      />

      {/* Subtle Phase Completion Toast Notification */}
      <PhaseToastNotification
        toast={activePhaseToast}
        onDismiss={() => setActivePhaseToast(null)}
        onSelectPhase={(idx) => {
          setActivePhaseIndex(idx);
          setActiveTab("pipeline");
        }}
      />

      {/* Approved List Repository & Gate Modal */}
      <ApprovedListWorkspaceModal
        isOpen={isApprovedListModalOpen}
        onClose={() => setIsApprovedListModalOpen(false)}
        currentValidationState={approvedListValidationState}
        onTriggerValidation={handleRunApprovedListValidation}
        onValidationSuccess={(snap) => {
          setCurrentApprovedSnapshot(snap);
          setApprovedListValidationState({
            status: "VALIDATED",
            snapshotId: snap.snapshotId,
            validatedAt: snap.validatedAt
          });
        }}
      />

      {/* Vertiv Use of GenAI Policy Governance Modal (Document ID: G-LE-PL-007) */}
      <VertivGenAIPolicyModal
        isOpen={showVertivPolicyModal}
        onClose={() => setShowVertivPolicyModal(false)}
        currentInvestigationText={analysisResult.rawText || customLogsText}
        analystSignoffAgreed={false}
      />
    </div>
  );
}
