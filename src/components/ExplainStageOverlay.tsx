import React, { useState } from "react";
import {
  X,
  Sparkles,
  Cpu,
  Database,
  ShieldCheck,
  CheckCircle2,
  ArrowRight,
  ArrowLeft,
  Copy,
  Check,
  Terminal,
  Layers,
  User as UserIcon,
  RefreshCw,
  Shield,
  Clock,
  GitMerge,
  AlertTriangle,
  HelpCircle,
  List,
  Activity,
  Globe,
  ListChecks,
  RotateCcw,
  Lock,
  Zap,
  FileCode
} from "lucide-react";

export interface PhaseExplanationDetail {
  phaseIndex: number;
  name: string;
  shortDesc: string;
  category: "Security Gate" | "Ingestion & Structure" | "Correlation & Analysis" | "Reasoning & Report";
  logicDescription: string;
  aiTechniques: string[];
  inputs: string[];
  outputs: string[];
  veracityAndSecurity: string;
  sampleCodeOrRule?: string;
}

export const PHASE_EXPLANATION_DATA: Record<number, PhaseExplanationDetail> = {
  0: {
    phaseIndex: 0,
    name: "Phase 0: Data Security & Masking Validation",
    shortDesc: "Mandatory pre-processing security gate & zero-trust sanitization scan.",
    category: "Security Gate",
    logicDescription:
      "Executes fail-closed pre-processing sanitization before any data reaches downstream pipeline phases or external AI models. Scans raw text for PII, high-entropy API keys, internal credentials, IP addresses, and private domain structures using deterministic AST tokenization and regex matching.",
    aiTechniques: [
      "Zero-Trust Guardrail Enforcement: Pre-LLM deterministic token masking.",
      "High-Entropy Secret Detection: Mathematical Shannon entropy scoring to flag raw credentials.",
      "Fail-Closed Authorization: Downstream pipeline halts automatically if residual leak threshold > 0."
    ],
    inputs: ["Raw ingested telemetry files", "Unsanitized security logs", "Analyst uploaded PCAP/Text dumps"],
    outputs: ["Phase0GateResult (PASS/FAIL)", "Residual Leak Score (0.00)", "Consistency Mapping Table ([IP_001], [EMAIL_MASKED])"],
    veracityAndSecurity: "Guarantees zero raw secrets or unmasked PII leak to cloud LLM endpoints.",
    sampleCodeOrRule: "const maskIP = (ip) => isPrivate(ip) ? '[PRIVATE_IP]' : `[IP_${hash(ip)}]`;"
  },
  1: {
    phaseIndex: 1,
    name: "Phase 1: Parsing",
    shortDesc: "Multi-format ingestion and raw file conversion into clean data streams.",
    category: "Ingestion & Structure",
    logicDescription:
      "Normalizes heterogeneous input formats—such as Syslog, Windows EVTX XML, CSV, MDE JSON alerts, and firewall text dumps—into a canonical document model while preserving 100% of original character offsets.",
    aiTechniques: [
      "Multi-Schema AST Parsing: Dynamic structural extraction across non-standard vendor log formats.",
      "Zero-Loss Ingestion: Guarantees raw log bytes are indexed and traceable without truncation.",
      "LLM-Assisted Ambiguity Resolution: Resolves truncated headers or nested JSON payloads."
    ],
    inputs: ["Multi-vendor security logs", "Raw EVTX XML", "Syslog streams", "JSON alerts"],
    outputs: ["Canonical IngestedDoc AST", "Normalized document blocks", "Offset boundary index"],
    veracityAndSecurity: "Prevents data corruption or silent log truncation during multi-format ingestion."
  },
  2: {
    phaseIndex: 2,
    name: "Phase 2: Segmenting",
    shortDesc: "Logical section block isolation and semantic document partitioning.",
    category: "Ingestion & Structure",
    logicDescription:
      "Partitions parsed document streams into discrete, semantically labeled structural blocks (e.g. Timeline Table, Alert Summary, Process Lineage, Command Execution History) to optimize context window efficiency.",
    aiTechniques: [
      "Semantic Block Boundary Classification: Identifies natural document breaks and table bounds.",
      "Context Window Chunking: Optimizes token density per section for high-precision LLM reasoning.",
      "Section Labeling: Classifies blocks into standard SOC evidence categories."
    ],
    inputs: ["Canonical IngestedDoc AST"],
    outputs: ["Segmented DocumentBlocks[]", "Block type tags (ALERT, LOG, TIMELINE, NARRATIVE)"],
    veracityAndSecurity: "Ensures isolated context processing, preventing cross-section noise contamination."
  },
  3: {
    phaseIndex: 3,
    name: "Phase 3: Entities",
    shortDesc: "Strict regex and observable extraction for file hashes, IPs, and process targets.",
    category: "Ingestion & Structure",
    logicDescription:
      "Runs high-throughput regex observers over document blocks to extract technical Indicators of Compromise (IOCs)—including IPv4/IPv6 addresses, MD5/SHA1/SHA256 hashes, domain names, user accounts, and process IDs (PIDs).",
    aiTechniques: [
      "Deterministic Regex Observers: High-speed pattern matchers for network & file artifacts.",
      "LLM Contextual Disambiguation: Distinguishes process command-line flags from executable file paths.",
      "Entity Deduplication: Merges identical observables across multiple document blocks."
    ],
    inputs: ["Segmented DocumentBlocks[]"],
    outputs: ["Extracted EntitiesList[] (IPs, Hashes, Users, Domains, PIDs)", "Demasked IOC map"],
    veracityAndSecurity: "Eliminates phantom entity extraction by cross-checking regex hits against raw text offsets."
  },
  4: {
    phaseIndex: 4,
    name: "Phase 4: Normalizing",
    shortDesc: "Factual state schema unification across vendor log fields.",
    category: "Ingestion & Structure",
    logicDescription:
      "Maps disparate vendor field names (e.g. `src_ip`, `SourceAddress`, `c-ip`, `RemoteIP`) into unified Open Cybersecurity Schema Framework (OCSF) key-value records.",
    aiTechniques: [
      "Zero-Shot Schema Alignment: LLM maps vendor-specific field names to unified OCSF key-values.",
      "Type Casting & Standardizing: Converts string integers, timestamps, and hex codes into strictly typed fields.",
      "Taxonomy Mapping: Aligns process execution verbs (e.g. `created`, `spawned`, `exec`) to standard OCSF actions."
    ],
    inputs: ["Extracted EntitiesList[]", "Raw Field Key-Values"],
    outputs: ["Unified OCSF State Record", "Normalized Schema Dictionary"],
    veracityAndSecurity: "Strict schema constraints prevent halluncinated field attributes."
  },
  5: {
    phaseIndex: 5,
    name: "Phase 5: Attribution",
    shortDesc: "Page provenance & cryptographic confidence tracking.",
    category: "Ingestion & Structure",
    logicDescription:
      "Binds every extracted claim, finding, and observable directly to its originating document source name, page number, and offset line. Tracks cryptographic provenance states (VERIFIED, UNVERIFIED, DERIVED).",
    aiTechniques: [
      "Cryptographic Citation Binding: Links claims to exact source line coordinates.",
      "Provenance State Machine: Assigns VERIFIED, DERIVED, or UNVERIFIED flags to every assertion.",
      "Evidence Attribution Graphing: Maintains bidirectional pointers between findings and source files."
    ],
    inputs: ["Normalized State Record", "Raw Log Offsets"],
    outputs: ["EvidenceAttribution Map", "Source Line Provenance Index"],
    veracityAndSecurity: "Eliminates ungrounded assertions by flagging any unbacked claim as UNVERIFIED."
  },
  6: {
    phaseIndex: 6,
    name: "Phase 6: Temporal",
    shortDesc: "Chronological vertical indexing and unified timeline reconstruction.",
    category: "Correlation & Analysis",
    logicDescription:
      "Parses heterogeneous date formats (ISO 8601, Epoch Unix, Windows FileTime, RFC 2822) across scattered log sources and sorts all recorded events into a unified, high-precision chronological timeline.",
    aiTechniques: [
      "Multi-Format Date Normalizer: Converts arbitrary vendor timestamps into UTC ISO 8601.",
      "Relative Time Resolution: LLM infers exact timestamps for relative references (e.g., '10 seconds after initial beacon').",
      "Timeline Anomaly Detection: Highlights timestamp skew or out-of-sequence log events."
    ],
    inputs: ["Segmented DocumentBlocks[]", "Extracted Timestamp Records"],
    outputs: ["Chronological TimelineEvent[] Stream", "Time-Delta Analysis"],
    veracityAndSecurity: "Strict UTC sorting prevents temporal inversion errors during attack killchain analysis."
  },
  7: {
    phaseIndex: 7,
    name: "Phase 7: Correlation",
    shortDesc: "Relational SVG evidence graphing and attack graph synthesis.",
    category: "Correlation & Analysis",
    logicDescription:
      "Constructs a directed acyclic graph (DAG) linking threat actors, compromised host entities, malicious processes, network sockets, and file system modifications into a coherent attack story.",
    aiTechniques: [
      "Relational Graph Neural Reasoning: Discovers hidden links between isolated IP addresses and process executions.",
      "Attack Path Clustering: Groups related events into unified threat campaign clusters.",
      "Interactive SVG Visualizer Generation: Renders dynamic node-edge relationship diagrams."
    ],
    inputs: ["TimelineEvent[] Stream", "Extracted EntitiesList[]"],
    outputs: ["Relational EvidenceGraph (Nodes & Edges)", "Attack Campaign Clusters"],
    veracityAndSecurity: "Graph edges require verified co-occurrence or process parent-child relationships."
  },
  8: {
    phaseIndex: 8,
    name: "Phase 8: Conflicts",
    shortDesc: "Discrepancy identification and automated conflict resolution logic.",
    category: "Correlation & Analysis",
    logicDescription:
      "Compares contradictory statements across security tools (e.g. EDR reports process blocked while Firewall log shows active outbound TCP transmission) and generates structured resolution bases.",
    aiTechniques: [
      "Multi-Perspective Conflict Arbitration: LLM analyzes competing evidence sources.",
      "Resolution Basis Synthesis: Formulates objective explanations for observed discrepancies.",
      "Unresolved Discrepancy Flagging: Escalates unresolvable contradictions to Analyst Review."
    ],
    inputs: ["Relational EvidenceGraph", "Multi-Source Log Assertions"],
    outputs: ["StructuredConflict[] (Observed, Conflicting, Resolution, Basis)", "Conflict Audit Status"],
    veracityAndSecurity: "Forces explicit documentation of conflicting evidence rather than ignoring discrepancies."
  },
  9: {
    phaseIndex: 9,
    name: "Phase 9: Gaps",
    shortDesc: "Context scarcity gap diagnostics and False Negative tracking.",
    category: "Correlation & Analysis",
    logicDescription:
      "Identifies missing evidence artifacts (e.g. missing command-line logging, truncated PowerShell audit logs) and tracks False Negative detection rules that failed to trigger during the incident.",
    aiTechniques: [
      "Context Scarcity Reasoning: LLM identifies missing telemetry required to prove attack stages.",
      "Automated Collection Query Generation: Formulates exact KQL/Splunk/YARA queries to retrieve missing logs.",
      "False Negative Detection Aggregation: Tracks rule gaps for SOC engineering backlog."
    ],
    inputs: ["Relational EvidenceGraph", "TimelineEvent[] Stream"],
    outputs: ["StructuredGap[] (Gap, Impact, Recommended Collection)", "False Negative Rule Backlog"],
    veracityAndSecurity: "Directly links to Phase 14 Auto-Verification Trigger to ensure no open gaps are left unaddressed."
  },
  10: {
    phaseIndex: 10,
    name: "Phase 10: Reliability",
    shortDesc: "Tabular source trust-score matrix and multi-factor evaluation.",
    category: "Correlation & Analysis",
    logicDescription:
      "Ranks each data source, log provider, and threat intelligence feed using a multi-factor scoring model based on historical accuracy, tamper-resistance, and evidence completeness.",
    aiTechniques: [
      "Multi-Factor Bayesian Reliability Model: Evaluates source fidelity across 4 core dimensions.",
      "Dynamic Trust Weighting: Down-weights low-fidelity or unauthenticated syslog inputs.",
      "Source Provenance Score Matrix: Generates visual trust scores (0-100) per log file."
    ],
    inputs: ["IngestedDoc Metadata", "Source Provenance Index"],
    outputs: ["ReliabilityRecord[]", "Weighted Trust Score Matrix"],
    veracityAndSecurity: "Prevents rogue or unauthenticated log lines from overriding verified EDR telemetry."
  },
  11: {
    phaseIndex: 11,
    name: "Phase 11: Reasoning",
    shortDesc: "Verdict decision-tree flowchart and CoT reasoning engine.",
    category: "Reasoning & Report",
    logicDescription:
      "Evaluates incident evidence paths through a deterministic decision tree flowchart to classify the event as True Positive Malicious, False Positive, or Suspicious Activity.",
    aiTechniques: [
      "Chain-of-Thought (CoT) Logic Bounds: Evaluates threat claims against objective evidence rules.",
      "Decision Node Flowchart Engine: Generates step-by-step logic nodes (Condition -> Verdict).",
      "Confidence Score Calibration: Assigns HIGH, MEDIUM, or LOW confidence based on evidence density."
    ],
    inputs: ["EvidenceGraph", "ReliabilityRecord[]", "Conflict Resolutions"],
    outputs: ["Verdict (True Positive / False Positive)", "DecisionNode[] Flowchart", "AI Confidence Score"],
    veracityAndSecurity: "CoT decision nodes require explicit evidence citations for every logic step."
  },
  12: {
    phaseIndex: 12,
    name: "Phase 12: Mappings",
    shortDesc: "Heading chapter blueprinting & MITRE ATT&CK tactic alignment.",
    category: "Reasoning & Report",
    logicDescription:
      "Maps all pipeline phase outputs directly into structured executive report chapters and correlates observed attacker actions to MITRE ATT&CK Enterprise Tactics & Techniques.",
    aiTechniques: [
      "MITRE ATT&CK Matrix Alignment: Matches command-line patterns & IOC behaviors to ATT&CK Technique IDs.",
      "Chapter Blueprinting: Formats findings into standardized executive report sections.",
      "Confidence Weighting: Tags mappings with high/medium/low technique fidelity."
    ],
    inputs: ["DecisionNode[] Flowchart", "TimelineEvent[] Stream"],
    outputs: ["SectionMappingRecord[]", "MITRE ATT&CK Overlay Data"],
    veracityAndSecurity: "Technique IDs require direct command-line or observable alignment."
  },
  13: {
    phaseIndex: 13,
    name: "Phase 13: KB Query",
    shortDesc: "External intelligence integrations & VirusTotal/MDE enrichment.",
    category: "Reasoning & Report",
    logicDescription:
      "Enriches technical findings via automated lookup queries against Microsoft Defender for Endpoint (MDE) reference databases, VirusTotal API, and internal SOC Knowledge Bases.",
    aiTechniques: [
      "Retrieval-Augmented Generation (RAG): Queries threat knowledge bases for context.",
      "Automated VirusTotal IOC Enrichment: Queries IP/hash reputation while respecting privacy boundaries.",
      "MDE Reference Resolver: Maps MDE alert IDs to official Microsoft remediation documentation."
    ],
    inputs: ["Extracted EntitiesList[]", "Case Severity Metrics"],
    outputs: ["KBRecord[]", "VirusTotal Enrichment Summaries", "MDE Reference Resolvers"],
    veracityAndSecurity: "Strictly filters internal/private IPs before making external API queries."
  },
  14: {
    phaseIndex: 14,
    name: "Phase 14: Validation",
    shortDesc: "Report fact-veracity checklists & Phase 9 security gap verification scan.",
    category: "Reasoning & Report",
    logicDescription:
      "Executes a 20-check report validation gate covering analyst signoff separation, hallucination prevention, citation completeness, and an automated Phase 9 Security Gap Scan to ensure all identified gaps have corresponding mitigations.",
    aiTechniques: [
      "Self-Consistency Veracity Checking: Cross-validates report text against raw pipeline artifacts.",
      "Phase 9 Security Gap Auto-Verification Trigger: Scans recommendations against Phase 9 gaps.",
      "20-Check Fact Verification Gate: Enforces 100% pass on critical veracity rules."
    ],
    inputs: ["StructuredDocumentModel", "Phase 9 Gap Records"],
    outputs: ["ValidationGateCheck[] (20/20 Checks)", "Phase 14 Gap Scan Result (Passed/Failed)", "VerificationStatus"],
    veracityAndSecurity: "Final safety gate before report export or executive distribution."
  },
  15: {
    phaseIndex: 15,
    name: "Phase 15: Threat Validation",
    shortDesc: "Threat execution, target OS viability & YARA-L rule assessment.",
    category: "Reasoning & Report",
    logicDescription:
      "Assesses whether observed threat payloads were actually capable of executing on the target host OS architecture, evaluates exploit viability, and drafts/validates YARA-L detection rules.",
    aiTechniques: [
      "Target OS Architecture Viability Scoring: Evaluates x86/x64/ARM and OS version compatibility.",
      "Exploit Viability Assessment: Determines if target host vulnerabilities were patch-protected.",
      "YARA-L Rule Synthesis & Quality Check: Synthesizes detection rules with quality validation."
    ],
    inputs: ["EvidenceGraph", "Host Telemetry Metadata"],
    outputs: ["ThreatValidationAssessment", "Target OS Viability Score", "YARA-L Detection Rules"],
    veracityAndSecurity: "Prevents false alarms caused by non-viable cross-platform payloads."
  },
  16: {
    phaseIndex: 16,
    name: "Phase 16: Persistent Threat Validation",
    shortDesc: "Recurrence correlation, persistence mechanism & temporal persistence analysis.",
    category: "Reasoning & Report",
    logicDescription:
      "Analyzes host persistence mechanisms (e.g. Windows Registry Run keys, Scheduled Tasks, WMI event subscriptions, startup services) and correlates IOCs across historical cases to detect recurring adversary activity.",
    aiTechniques: [
      "Longitudinal Cross-Case IOC Correlation: Identifies recurring threat actors across time.",
      "Persistence Mechanism Pattern Recognition: Categorizes MITRE T1547 / T1053 techniques.",
      "Temporal Persistence Risk Scoring: Calculates recurrence probability and host dwell time."
    ],
    inputs: ["Host Persistence Artifacts", "Historical Incident Records"],
    outputs: ["PersistentThreatAssessment", "Persistence Mechanism Inventory", "Cross-Case Correlation Map"],
    veracityAndSecurity: "Cross-checks persistence registry keys against clean baseline OS images."
  },
  17: {
    phaseIndex: 17,
    name: "Phase 17: Alert-to-Case Validation",
    shortDesc: "Temporal integrity, alert-age SLA validation & enrichment reference window verification.",
    category: "Reasoning & Report",
    logicDescription:
      "Validates the temporal integrity of every alert-to-case transition by calculating case_creation_time minus alert_generation_time against user-configurable thresholds (default 9h). Enforces the original Alert Generation Timestamp as the authoritative anchor for SOC enrichment and historical telemetry queries.",
    aiTechniques: [
      "Temporal SLA Integrity Calculation: Evaluates transition delay and detects clock skew or timestamp inversion.",
      "Authoritative Event Timestamp Preservation: Prevents delayed case creation from corrupting historical telemetry queries.",
      "Multi-Alert Case SLA Decomposition: Evaluates individual alert delays for consolidated cases."
    ],
    inputs: ["Alert Generation Timestamp", "Case Creation Timestamp", "SOAR Ingestion Logs", "SOC Enrichment Reference Timestamps"],
    outputs: ["AlertToCaseValidationResult", "SLA Status (PASS/WARNING/HIGH_DELAY/CRITICAL_DELAY)", "Enrichment Window Verification", "Immutable Audit Record"],
    veracityAndSecurity: "Maintains strict distinction between event occurrence time and case creation time to prevent missing critical evidence."
  },
  18: {
    phaseIndex: 18,
    name: "Phase 18: Alert–Evidence–Incident Composition",
    shortDesc: "Structured hierarchy (Raw Telemetry → Evidence → Alert → Case), telemetry provenance & event-time enrichment anchoring.",
    category: "Reasoning & Report",
    logicDescription:
      "Enforces a strict 4-tier data hierarchy (Raw Telemetry → Alert Evidence → Alert Object → Incident/Case Container). Guarantees that original telemetry occurrence timestamps remain immutable and authoritative, prevents administrative case creation timestamps from redefining event timing, anchors SIEM/EDR enrichments to the detection window, and forbids converting AI conclusions into evidence.",
    aiTechniques: [
      "Hierarchical Telemetry Provenance Graph: Traces Case → Alert → Evidence → Raw Telemetry Payload without data loss.",
      "Event-Time Contextual Enrichment Anchoring: Calculates exact observation time bounds (±15m/60m) for SIEM/EDR queries.",
      "Strict AI Inference Boundary Enforcement: Verifies that evidence records represent strictly observed raw telemetry facts."
    ],
    inputs: ["Raw Security Telemetry Logs", "Alert Evidence Records", "SIEM/EDR Detection Objects", "SOAR Case Containers"],
    outputs: ["AlertEvidenceValidationResult", "Hierarchy Provenance Tree", "Enrichment Time Anchor Bounds", "Data Integrity Audit"],
    veracityAndSecurity: "Protects against evidence fabrication and prevents administrative SOAR timestamps from distorting threat timelines."
  },
  19: {
    phaseIndex: 19,
    name: "Phase 19: Contextual Enrichment & Indicator Correlation",
    shortDesc: "Multi-source IOC normalization, entity correlation & historical cross-case indexing.",
    category: "Correlation & Analysis",
    logicDescription:
      "Normalizes heterogeneous IOC observables (IPs, domains, hashes, process names) into canonical formats and correlates indicators across hosts, users, network connections, and historical incidents.",
    aiTechniques: [
      "Heterogeneous IOC Normalization Engine: Standardizes timestamps, paths, and hashes.",
      "Cross-Entity Graph Correlation: Connects isolated indicators across host, user, and process boundaries.",
      "Historical Recurrence Indexing: Searches past incidents for matching IOC footprints."
    ],
    inputs: ["Raw Evidence Objects", "Normalizer Rules", "Historical Case Indices"],
    outputs: ["Normalized Indicators", "Correlated Indicator Clusters"],
    veracityAndSecurity: "Preserves raw source pointers while creating clean, normalized search keys."
  },
  20: {
    phaseIndex: 20,
    name: "Phase 20: Threat Identification Engine",
    shortDesc: "Evidence-first threat identification, indicator correlation, attack narrative, MITRE mapping & verdict scoring.",
    category: "Reasoning & Report",
    logicDescription:
      "Analyzes security alerts, cases, telemetry, and associated evidence to determine whether observed activity represents a potential threat. Identifies indicators, constructs chronological attack narratives, maps MITRE ATT&CK tactics, evaluates contradictory evidence, and calculates calibrated threat confidence scores.",
    aiTechniques: [
      "Evidence-Grounded Threat Verdict Scoring: Calculates 0-100% confidence scores based on corroborating vs. contradictory evidence.",
      "Chronological Attack Narrative Construction: Builds linear evidence chains across kill-chain stages without inventing unobserved steps.",
      "MITRE ATT&CK Evidence Mapping: Binds ATT&CK tactics & techniques directly to verified raw telemetry observations."
    ],
    inputs: ["Alert Metadata", "Normalized Telemetry", "Host/User Context", "Enrichment Records", "Contradictory Evidence"],
    outputs: ["ThreatVerdict (Confirmed / High-Confidence / Suspicious / Benign / Inconclusive)", "Threat Category", "Attack Narrative Chain", "Fact vs. Inference Audit"],
    veracityAndSecurity: "Guarantees zero evidence fabrication, accounts for benign administrative tools, and explicitly reports conflicting evidence."
  }
};

interface ExplainStageOverlayProps {
  phaseIndex: number;
  isOpen: boolean;
  onClose: () => void;
  onSelectPhase?: (phaseIndex: number) => void;
}

export const ExplainStageOverlay: React.FC<ExplainStageOverlayProps> = ({
  phaseIndex,
  isOpen,
  onClose,
  onSelectPhase
}) => {
  const [activeTab, setActiveTab] = useState<"overview" | "logic" | "ai" | "io">("overview");
  const [copied, setCopied] = useState<boolean>(false);
  const [selectedPhase, setSelectedPhase] = useState<number>(phaseIndex);

  // Sync selected phase when prop changes
  React.useEffect(() => {
    setSelectedPhase(phaseIndex);
  }, [phaseIndex]);

  if (!isOpen) return null;

  const detail = PHASE_EXPLANATION_DATA[selectedPhase] || PHASE_EXPLANATION_DATA[0];

  const handleCopySummary = () => {
    const text = `
Phase ${detail.phaseIndex}: ${detail.name}
Category: ${detail.category}
Overview: ${detail.shortDesc}

Logic Applied:
${detail.logicDescription}

AI & ML Techniques:
${detail.aiTechniques.map(t => `- ${t}`).join("\n")}

Inputs: ${detail.inputs.join(", ")}
Outputs: ${detail.outputs.join(", ")}
Veracity & Security Assurance: ${detail.veracityAndSecurity}
    `.trim();

    navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const handlePrevPhase = () => {
    const newIdx = selectedPhase > 0 ? selectedPhase - 1 : 16;
    setSelectedPhase(newIdx);
  };

  const handleNextPhase = () => {
    const newIdx = selectedPhase < 16 ? selectedPhase + 1 : 0;
    setSelectedPhase(newIdx);
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-md animate-fadeIn">
      <div
        className="bg-slate-900 border border-slate-750 w-full max-w-3xl rounded-2xl shadow-2xl overflow-hidden flex flex-col max-h-[90vh] text-slate-100"
        role="dialog"
        aria-modal="true"
        aria-labelledby="explain-stage-modal-title"
      >
        {/* Header Ribbon */}
        <div className="bg-slate-950 px-6 py-4 border-b border-slate-800 flex items-center justify-between shrink-0">
          <div className="flex items-center gap-3">
            <div className="p-2.5 bg-sky-500/10 border border-sky-500/30 text-sky-400 rounded-xl">
              <Sparkles size={20} />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="text-[10px] font-mono font-bold uppercase tracking-widest text-sky-400 bg-sky-500/10 px-2 py-0.5 rounded border border-sky-500/20">
                  Explain Stage • Phase {detail.phaseIndex}
                </span>
                <span className="text-[10px] font-mono font-semibold text-slate-400 bg-slate-800 px-2 py-0.5 rounded border border-slate-700">
                  {detail.category}
                </span>
              </div>
              <h3 id="explain-stage-modal-title" className="text-base font-bold text-slate-100 mt-1">
                {detail.name}
              </h3>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={handleCopySummary}
              className="p-2 text-slate-400 hover:text-sky-300 hover:bg-slate-800 rounded-lg border border-slate-800 transition-colors cursor-pointer flex items-center gap-1 text-xs font-semibold"
              title="Copy phase explanation to clipboard"
            >
              {copied ? <Check size={14} className="text-emerald-400" /> : <Copy size={14} />}
              <span className="hidden sm:inline">{copied ? "Copied" : "Copy"}</span>
            </button>
            <button
              onClick={onClose}
              className="p-2 text-slate-400 hover:text-slate-100 hover:bg-slate-800 rounded-lg border border-slate-800 transition-colors cursor-pointer"
              title="Close overlay"
            >
              <X size={18} />
            </button>
          </div>
        </div>

        {/* Phase Selector & Tabs Navigation Bar */}
        <div className="bg-slate-950/60 px-6 py-2.5 border-b border-slate-850 flex flex-wrap items-center justify-between gap-3 shrink-0">
          <div className="flex items-center gap-1">
            <button
              onClick={handlePrevPhase}
              className="p-1.5 text-slate-400 hover:text-slate-200 hover:bg-slate-800 rounded-lg transition-colors cursor-pointer text-xs font-mono flex items-center gap-1"
              title="Previous Phase"
            >
              <ArrowLeft size={13} />
              <span className="hidden sm:inline">Prev</span>
            </button>

            <select
              value={selectedPhase}
              onChange={(e) => {
                const idx = parseInt(e.target.value, 10);
                setSelectedPhase(idx);
              }}
              className="bg-slate-900 text-slate-200 border border-slate-750 text-xs font-semibold px-2.5 py-1.5 rounded-lg focus:outline-none focus:border-sky-500 cursor-pointer"
            >
              {Object.values(PHASE_EXPLANATION_DATA).map((p) => (
                <option key={p.phaseIndex} value={p.phaseIndex}>
                  Phase {p.phaseIndex}: {p.name.replace(`Phase ${p.phaseIndex}: `, "")}
                </option>
              ))}
            </select>

            <button
              onClick={handleNextPhase}
              className="p-1.5 text-slate-400 hover:text-slate-200 hover:bg-slate-800 rounded-lg transition-colors cursor-pointer text-xs font-mono flex items-center gap-1"
              title="Next Phase"
            >
              <span className="hidden sm:inline">Next</span>
              <ArrowRight size={13} />
            </button>
          </div>

          <div className="flex items-center gap-1 bg-slate-950 border border-slate-800 rounded-lg p-1">
            <button
              onClick={() => setActiveTab("overview")}
              className={`text-xs font-semibold px-3 py-1 rounded-md transition-colors cursor-pointer ${
                activeTab === "overview"
                  ? "bg-slate-800 text-sky-400 shadow-sm"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              Overview
            </button>
            <button
              onClick={() => setActiveTab("logic")}
              className={`text-xs font-semibold px-3 py-1 rounded-md transition-colors cursor-pointer ${
                activeTab === "logic"
                  ? "bg-slate-800 text-purple-400 shadow-sm"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              Pipeline Logic
            </button>
            <button
              onClick={() => setActiveTab("ai")}
              className={`text-xs font-semibold px-3 py-1 rounded-md transition-colors cursor-pointer ${
                activeTab === "ai"
                  ? "bg-slate-800 text-emerald-400 shadow-sm"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              AI Techniques
            </button>
            <button
              onClick={() => setActiveTab("io")}
              className={`text-xs font-semibold px-3 py-1 rounded-md transition-colors cursor-pointer ${
                activeTab === "io"
                  ? "bg-slate-800 text-amber-400 shadow-sm"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              Inputs & Outputs
            </button>
          </div>
        </div>

        {/* Modal Scrollable Body */}
        <div className="p-6 overflow-y-auto space-y-6 flex-1 text-sm leading-relaxed">
          {activeTab === "overview" && (
            <div className="space-y-5 animate-fadeIn">
              <div className="bg-slate-950 p-4 rounded-xl border border-slate-800 space-y-2">
                <span className="text-[10px] font-mono font-bold uppercase tracking-wider text-sky-400">
                  Phase Overview
                </span>
                <p className="text-slate-200 font-medium text-sm leading-snug">
                  {detail.shortDesc}
                </p>
                <p className="text-slate-400 text-xs">
                  {detail.logicDescription}
                </p>
              </div>

              {/* Key Highlights Grid */}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className="bg-slate-950/80 p-4 rounded-xl border border-slate-800 space-y-2">
                  <div className="flex items-center gap-2 text-purple-400 font-bold text-xs uppercase tracking-wider">
                    <Cpu size={14} /> Deterministic Pipeline Logic
                  </div>
                  <p className="text-xs text-slate-300">
                    High-performance deterministic algorithms process raw cybersecurity telemetry without relying solely on generative model outputs.
                  </p>
                </div>

                <div className="bg-slate-950/80 p-4 rounded-xl border border-slate-800 space-y-2">
                  <div className="flex items-center gap-2 text-emerald-400 font-bold text-xs uppercase tracking-wider">
                    <Sparkles size={14} /> Applied AI & ML
                  </div>
                  <ul className="text-xs text-slate-300 space-y-1">
                    {detail.aiTechniques.map((tech, i) => (
                      <li key={i} className="flex items-start gap-1.5">
                        <span className="text-emerald-400 font-bold">•</span>
                        <span>{tech}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              </div>

              {/* Veracity & Security Guarantee */}
              <div className="bg-emerald-500/10 border border-emerald-500/30 p-4 rounded-xl space-y-1.5">
                <div className="flex items-center gap-2 text-emerald-400 font-bold text-xs uppercase tracking-wider">
                  <ShieldCheck size={15} /> Veracity & Safety Assurance
                </div>
                <p className="text-xs text-emerald-300 font-medium">
                  {detail.veracityAndSecurity}
                </p>
              </div>
            </div>
          )}

          {activeTab === "logic" && (
            <div className="space-y-5 animate-fadeIn">
              <div className="bg-slate-950 p-4 rounded-xl border border-slate-800 space-y-3">
                <div className="flex items-center gap-2 text-purple-400 font-bold text-xs uppercase tracking-wider">
                  <Terminal size={16} /> Algorithmic Execution Breakdown
                </div>
                <p className="text-xs text-slate-300 leading-relaxed">
                  {detail.logicDescription}
                </p>
              </div>

              {detail.sampleCodeOrRule && (
                <div className="bg-slate-950 p-4 rounded-xl border border-slate-800 space-y-2 font-mono text-xs">
                  <span className="text-[10px] text-slate-400 uppercase tracking-wider">
                    Implementation Snippet / Pattern
                  </span>
                  <pre className="p-3 bg-slate-900 rounded-lg text-sky-300 overflow-x-auto border border-slate-850">
                    <code>{detail.sampleCodeOrRule}</code>
                  </pre>
                </div>
              )}

              <div className="bg-slate-950/80 p-4 rounded-xl border border-slate-800 space-y-2 text-xs">
                <h4 className="font-bold text-slate-200">Execution Guarantees</h4>
                <ul className="space-y-1.5 text-slate-400">
                  <li className="flex items-start gap-2">
                    <CheckCircle2 size={13} className="text-emerald-400 shrink-0 mt-0.5" />
                    <span>Deterministic reproducibility across re-runs.</span>
                  </li>
                  <li className="flex items-start gap-2">
                    <CheckCircle2 size={13} className="text-emerald-400 shrink-0 mt-0.5" />
                    <span>Cryptographic offset preservation for source line auditing.</span>
                  </li>
                  <li className="flex items-start gap-2">
                    <CheckCircle2 size={13} className="text-emerald-400 shrink-0 mt-0.5" />
                    <span>Fail-closed validation bounds preventing corrupt state propagation.</span>
                  </li>
                </ul>
              </div>
            </div>
          )}

          {activeTab === "ai" && (
            <div className="space-y-5 animate-fadeIn">
              <div className="bg-slate-950 p-4 rounded-xl border border-slate-800 space-y-3">
                <div className="flex items-center gap-2 text-emerald-400 font-bold text-xs uppercase tracking-wider">
                  <Sparkles size={16} /> Advanced AI Techniques & Prompt Architecture
                </div>
                <div className="space-y-3">
                  {detail.aiTechniques.map((tech, idx) => (
                    <div key={idx} className="bg-slate-900 p-3 rounded-lg border border-slate-850 space-y-1">
                      <div className="text-xs font-bold text-slate-200 flex items-center gap-2">
                        <span className="w-5 h-5 rounded-full bg-emerald-500/20 text-emerald-400 flex items-center justify-center text-[10px] font-mono">
                          {idx + 1}
                        </span>
                        <span>{tech.split(":")[0]}</span>
                      </div>
                      <p className="text-[11px] text-slate-400 pl-7">
                        {tech.split(":")[1] || tech}
                      </p>
                    </div>
                  ))}
                </div>
              </div>

              <div className="bg-slate-950/80 p-4 rounded-xl border border-slate-800 space-y-2">
                <h4 className="text-xs font-bold text-slate-200">Zero-Hallucination Guardrails</h4>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Generative model calls in Phase {detail.phaseIndex} operate within strict json_schema validation constraints.
                  Unbacked model assertions are automatically rejected during the Phase 14 veracity verification scan.
                </p>
              </div>
            </div>
          )}

          {activeTab === "io" && (
            <div className="space-y-5 animate-fadeIn">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className="bg-slate-950 p-4 rounded-xl border border-slate-800 space-y-3">
                  <div className="flex items-center gap-2 text-amber-400 font-bold text-xs uppercase tracking-wider">
                    <Database size={15} /> Ingested Phase Inputs
                  </div>
                  <ul className="space-y-2 text-xs text-slate-300">
                    {detail.inputs.map((inp, idx) => (
                      <li key={idx} className="flex items-start gap-2 bg-slate-900/60 p-2 rounded border border-slate-850">
                        <ArrowRight size={13} className="text-amber-400 shrink-0 mt-0.5" />
                        <span>{inp}</span>
                      </li>
                    ))}
                  </ul>
                </div>

                <div className="bg-slate-950 p-4 rounded-xl border border-slate-800 space-y-3">
                  <div className="flex items-center gap-2 text-sky-400 font-bold text-xs uppercase tracking-wider">
                    <CheckCircle2 size={15} /> Generated Phase Outputs
                  </div>
                  <ul className="space-y-2 text-xs text-slate-300">
                    {detail.outputs.map((out, idx) => (
                      <li key={idx} className="flex items-start gap-2 bg-slate-900/60 p-2 rounded border border-slate-850">
                        <Check size={13} className="text-emerald-400 shrink-0 mt-0.5" />
                        <span>{out}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              </div>
            </div>
          )}
        </div>

        {/* Footer Navigation & Actions */}
        <div className="bg-slate-950 px-6 py-3 border-t border-slate-800 flex items-center justify-between shrink-0">
          <button
            onClick={() => {
              if (onSelectPhase) {
                onSelectPhase(selectedPhase);
              }
              onClose();
            }}
            className="px-4 py-2 bg-sky-500/20 hover:bg-sky-500/30 text-sky-300 border border-sky-500/40 text-xs font-bold rounded-xl transition-colors cursor-pointer flex items-center gap-2"
          >
            <span>Jump to Phase {selectedPhase} Workspace</span>
            <ArrowRight size={14} />
          </button>

          <button
            onClick={onClose}
            className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-semibold rounded-xl transition-colors cursor-pointer"
          >
            Close
          </button>
        </div>
      </div>
    </div>
  );
};
