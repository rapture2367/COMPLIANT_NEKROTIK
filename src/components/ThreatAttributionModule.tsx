import React, { useState, useMemo } from "react";
import {
  DiamondNode,
  AttributionEvidenceItem,
  AdmiraltyReliability,
  AdmiraltyCredibility,
  AttributionLifecycleStatus,
  CandidateActorScorecard,
  HypothesisEvaluation,
  BiasAuditItem,
  ConfidenceDriver,
  ConfidenceMilestone,
  NextBestEvidenceRecommendation,
  ExternalAttributionClaim,
  KnownActorProfile,
  ThreatAttributionAssessment,
  AnalystAttributionOverride,
  DEFAULT_EVIDENCE_BASELINES,
  EvidenceBaselineConfig,
  RELIABILITY_DEFINITIONS,
  CREDIBILITY_DEFINITIONS,
  KNOWN_ACTORS_KB,
  computeThreatAttribution,
  generateStructuredAttributionMarkdown
} from "../utils/threatAttributionEngine";
import { recordActivityEvent } from "../utils/activityTracker";
import {
  Shield,
  ShieldCheck,
  Target,
  Crosshair,
  Activity,
  GitMerge,
  Layers,
  AlertTriangle,
  CheckCircle2,
  HelpCircle,
  Info,
  Search,
  Filter,
  RotateCcw,
  FileText,
  Database,
  Globe,
  Terminal,
  Lock,
  Eye,
  Clock,
  ArrowRight,
  ChevronRight,
  ChevronDown,
  Sliders,
  Sparkles,
  Plus,
  Trash2,
  Edit3,
  User,
  Server,
  Cpu,
  Building,
  Award,
  AlertOctagon,
  Compass,
  Network,
  Scale,
  Share2,
  FileCheck,
  Download,
  Copy,
  Check,
  X
} from "lucide-react";

interface ThreatAttributionModuleProps {
  caseId: string;
  caseTitle?: string;
  rawText?: string;
  entities?: Array<{ value: string; type: string }>;
  normalized?: Array<{ field: string; original: string; normalized: string }>;
  initialAssessment?: ThreatAttributionAssessment;
  onAskCopilot?: (query: string) => void;
  onUpdateAssessment?: (assessment: ThreatAttributionAssessment) => void;
}

export const ThreatAttributionModule: React.FC<ThreatAttributionModuleProps> = ({
  caseId,
  caseTitle,
  rawText = "",
  entities = [],
  normalized = [],
  initialAssessment,
  onAskCopilot,
  onUpdateAssessment
}) => {
  // Main Assessment State
  const [assessment, setAssessment] = useState<ThreatAttributionAssessment>(() => {
    if (initialAssessment) return initialAssessment;
    return computeThreatAttribution(caseId, rawText, entities, normalized);
  });

  // Active Sub-tab
  const [activeTab, setActiveTab] = useState<
    "overview" | "diamond" | "evidence" | "graph" | "clusters" | "ach" | "bias" | "actors" | "override" | "report"
  >("overview");

  // Selected Evidence Item for Deep-Dive Inspector Modal
  const [selectedEvidence, setSelectedEvidence] = useState<AttributionEvidenceItem | null>(null);

  // Selected Diamond Node Filter
  const [diamondFilter, setDiamondFilter] = useState<DiamondNode | "ALL">("ALL");

  // Baseline Configurations State
  const [baselines, setBaselines] = useState<EvidenceBaselineConfig[]>(DEFAULT_EVIDENCE_BASELINES);
  const [showBaselineModal, setShowBaselineModal] = useState<boolean>(false);

  // Search & Filter
  const [searchTerm, setSearchTerm] = useState<string>("");

  // Analyst Override Form Modal State
  const [showOverrideModal, setShowOverrideModal] = useState<boolean>(false);
  const [overrideVerdict, setOverrideVerdict] = useState<AttributionLifecycleStatus>(assessment.lifecycleStatus);
  const [overrideCandidate, setOverrideCandidate] = useState<string>(assessment.leadingCandidateActor || "");
  const [overrideReason, setOverrideReason] = useState<string>("");
  const [overrideAnalystName, setOverrideAnalystName] = useState<string>("Lead SOC Threat Intel Analyst");

  // Copy Feedback State
  const [copiedReport, setCopiedReport] = useState<boolean>(false);

  // Graph interactive state
  const [graphZoom, setGraphZoom] = useState<number>(1);
  const [selectedGraphNode, setSelectedGraphNode] = useState<string | null>(null);

  // Helper to re-evaluate AI assessment
  const handleRecomputeAssessment = () => {
    const updated = computeThreatAttribution(caseId, rawText, entities, normalized, assessment.analystOverride);
    setAssessment(updated);
    if (onUpdateAssessment) onUpdateAssessment(updated);
    recordActivityEvent({
      eventType: "investigation_updated",
      source: "Threat Attribution Engine",
      entityType: "Investigation",
      entityId: caseId,
      entityName: "Threat Attribution Re-evaluated",
      metadata: { caseId, clusterId: updated.clusterId, confidence: updated.overallConfidence }
    });
  };

  // Helper to submit Analyst Override
  const handleSubmitOverride = () => {
    if (!overrideReason.trim()) return;

    const overrideObj: AnalystAttributionOverride = {
      overrideTimestamp: new Date().toISOString(),
      analystName: overrideAnalystName,
      previousVerdict: assessment.lifecycleStatus,
      newVerdict: overrideVerdict,
      previousCandidate: assessment.leadingCandidateActor,
      newCandidate: overrideCandidate,
      justification: overrideReason,
      referencedEvidenceIds: assessment.evidenceItems.map((e) => e.id)
    };

    const updatedAssessment: ThreatAttributionAssessment = {
      ...assessment,
      lifecycleStatus: overrideVerdict,
      leadingCandidateActor: overrideCandidate,
      isAnalystConfirmed: overrideVerdict === "ANALYST_CONFIRMED",
      analystOverride: overrideObj,
      auditTrail: [
        ...assessment.auditTrail,
        {
          timestamp: new Date().toISOString(),
          action: `Analyst Override: Status changed to ${overrideVerdict}`,
          author: overrideAnalystName,
          details: `Candidate: ${overrideCandidate}. Justification: ${overrideReason}`
        }
      ]
    };

    setAssessment(updatedAssessment);
    if (onUpdateAssessment) onUpdateAssessment(updatedAssessment);
    setShowOverrideModal(false);
    setOverrideReason("");

    recordActivityEvent({
      eventType: "investigation_updated",
      source: "Threat Attribution Engine",
      entityType: "Investigation",
      entityId: caseId,
      entityName: "Analyst Attribution Override Applied",
      metadata: { caseId, overrideVerdict, overrideCandidate, analyst: overrideAnalystName }
    });
  };

  // Filtered Evidence Items
  const filteredEvidence = useMemo(() => {
    return assessment.evidenceItems.filter((item) => {
      const matchesDiamond = diamondFilter === "ALL" || item.diamondNode === diamondFilter;
      const matchesSearch =
        !searchTerm.trim() ||
        item.title.toLowerCase().includes(searchTerm.toLowerCase()) ||
        item.rawArtifact.toLowerCase().includes(searchTerm.toLowerCase()) ||
        item.admiralty.composite.toLowerCase().includes(searchTerm.toLowerCase()) ||
        item.source.toLowerCase().includes(searchTerm.toLowerCase());
      return matchesDiamond && matchesSearch;
    });
  }, [assessment.evidenceItems, diamondFilter, searchTerm]);

  // Lifecycle Color Helper
  const getLifecycleBadge = (status: AttributionLifecycleStatus) => {
    switch (status) {
      case "ANALYST_CONFIRMED":
        return { bg: "bg-emerald-500/20 text-emerald-300 border-emerald-500/40", label: "Analyst Confirmed" };
      case "HIGH_CONFIDENCE_ATTRIBUTION":
        return { bg: "bg-sky-500/20 text-sky-300 border-sky-500/40", label: "High Confidence Attribution" };
      case "PROBABLE_ATTRIBUTION":
        return { bg: "bg-indigo-500/20 text-indigo-300 border-indigo-500/40", label: "Probable Attribution" };
      case "CANDIDATE_ATTRIBUTION":
        return { bg: "bg-amber-500/20 text-amber-300 border-amber-500/40", label: "Candidate Attribution" };
      case "ACTIVITY_CLUSTER":
        return { bg: "bg-purple-500/20 text-purple-300 border-purple-500/40", label: "Activity Cluster (Unattributed)" };
      case "UNDETERMINED":
      default:
        return { bg: "bg-slate-800 text-slate-400 border-slate-700", label: "Attribution Undetermined" };
    }
  };

  const lifecycleBadgeInfo = getLifecycleBadge(assessment.lifecycleStatus);

  return (
    <div className="space-y-4">
      {/* 1. TOP ATTRIBUTION HEADER BANNER */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-lg relative overflow-hidden">
        {/* Subtle accent glow */}
        <div className="absolute top-0 right-0 w-96 h-32 bg-sky-500/5 rounded-full blur-3xl pointer-events-none"></div>

        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          <div className="space-y-1.5">
            <div className="flex items-center gap-2.5 flex-wrap">
              <span className="text-[11px] font-mono font-bold bg-slate-950 text-sky-400 border border-slate-800 px-2.5 py-1 rounded-lg flex items-center gap-1.5 shadow-xs">
                <Target size={13} className="text-sky-400" />
                Cluster: {assessment.clusterId}
              </span>
              <span className={`text-[11px] font-bold px-2.5 py-1 rounded-lg border flex items-center gap-1.5 shadow-xs ${lifecycleBadgeInfo.bg}`}>
                <ShieldCheck size={13} />
                {lifecycleBadgeInfo.label}
              </span>
              {assessment.isAnalystConfirmed && (
                <span className="text-[10px] font-bold bg-emerald-500/10 text-emerald-400 border border-emerald-500/30 px-2 py-0.5 rounded flex items-center gap-1">
                  <CheckCircle2 size={11} /> Verified by SOC Lead
                </span>
              )}
            </div>

            <h2 className="text-lg font-bold text-slate-100 tracking-tight flex items-center gap-2">
              Structured Threat Attribution & Activity Clustering
              <span className="text-xs font-normal text-slate-400">| Diamond Model & Competing Hypotheses</span>
            </h2>

            <p className="text-xs text-slate-300 max-w-3xl leading-relaxed">
              <strong className="text-amber-400">Principle:</strong> Evidence first. Attribution second. Never infer an actor merely because an IOC or malware resembles known tradecraft without demonstrable cross-campaign persistence and hypothesis validation.
            </p>
          </div>

          {/* Right Metrics & Quick Actions */}
          <div className="flex items-center gap-3 shrink-0 flex-wrap">
            {/* Overall Confidence Gauge */}
            <div className="bg-slate-950 border border-slate-800 rounded-xl p-3 flex items-center gap-3.5 shadow-inner">
              <div className="relative w-12 h-12 flex items-center justify-center">
                <svg className="w-12 h-12 transform -rotate-90">
                  <circle cx="24" cy="24" r="20" stroke="currentColor" strokeWidth="4" className="text-slate-800" fill="transparent" />
                  <circle
                    cx="24"
                    cy="24"
                    r="20"
                    stroke="currentColor"
                    strokeWidth="4"
                    className={
                      assessment.overallConfidence >= 75
                        ? "text-emerald-400"
                        : assessment.overallConfidence >= 50
                        ? "text-sky-400"
                        : assessment.overallConfidence >= 30
                        ? "text-amber-400"
                        : "text-slate-500"
                    }
                    fill="transparent"
                    strokeDasharray={125.6}
                    strokeDashoffset={125.6 - (125.6 * assessment.overallConfidence) / 100}
                    strokeLinecap="round"
                  />
                </svg>
                <span className="absolute text-xs font-mono font-bold text-slate-100">
                  {assessment.overallConfidence}%
                </span>
              </div>
              <div className="text-left">
                <span className="text-[10px] font-bold uppercase tracking-wider text-slate-400 block">Attribution Confidence</span>
                <span className="text-xs font-bold text-slate-200 block truncate max-w-[140px]" title={assessment.leadingCandidateActor}>
                  {assessment.leadingCandidateActor || "Undetermined"}
                </span>
              </div>
            </div>

            {/* Quick Action Buttons */}
            <div className="flex items-center gap-1.5">
              <button
                onClick={() => setShowOverrideModal(true)}
                className="bg-amber-500/10 hover:bg-amber-500/20 text-amber-400 border border-amber-500/30 text-xs font-bold px-3 py-2 rounded-lg flex items-center gap-1.5 shadow-sm cursor-pointer transition-colors"
                title="Override attribution verdict or candidate actor with mandatory audit reasoning"
              >
                <Edit3 size={13} />
                <span>Analyst Override</span>
              </button>

              <button
                onClick={handleRecomputeAssessment}
                className="bg-slate-950 hover:bg-slate-800 text-slate-300 border border-slate-800 text-xs font-bold px-3 py-2 rounded-lg flex items-center gap-1.5 shadow-sm cursor-pointer transition-colors"
                title="Re-run deterministic attribution pipeline"
              >
                <RotateCcw size={13} className="text-sky-400" />
                <span>Re-Evaluate</span>
              </button>
            </div>
          </div>
        </div>

        {/* Navigation Sub-Tabs */}
        <div className="flex items-center gap-1 overflow-x-auto pt-4 mt-4 border-t border-slate-800/80 no-scrollbar">
          {[
            { id: "overview", label: "Overview & Assessment", icon: Compass },
            { id: "diamond", label: "Diamond Model (4-Node)", icon: Crosshair },
            { id: "evidence", label: "Admiralty Scoring & Lineage", icon: Scale },
            { id: "graph", label: "Relationship Graph", icon: GitMerge },
            { id: "clusters", label: "Activity Clusters", icon: Layers },
            { id: "ach", label: "Competing Hypotheses (ACH)", icon: Activity },
            { id: "bias", label: "Bias & Independence Audit", icon: AlertTriangle },
            { id: "actors", label: "Candidate Comparison & KB", icon: Database },
            { id: "override", label: "Overrides & Audit Trail", icon: ShieldCheck },
            { id: "report", label: "Attribution Report", icon: FileText }
          ].map((tab) => {
            const Icon = tab.icon;
            const isActive = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                onClick={() => setActiveTab(tab.id as any)}
                className={`text-xs font-medium px-3 py-1.5 rounded-lg transition-all duration-150 cursor-pointer flex items-center gap-1.5 whitespace-nowrap ${
                  isActive
                    ? "bg-sky-500/20 text-sky-300 border border-sky-500/40 font-bold shadow-xs"
                    : "text-slate-400 hover:text-slate-200 hover:bg-slate-800/60 border border-transparent"
                }`}
              >
                <Icon size={13} className={isActive ? "text-sky-400" : "text-slate-500"} />
                {tab.label}
              </button>
            );
          })}
        </div>
      </div>

      {/* 2. SUB-TAB CONTENT PANELS */}

      {/* TAB 1: OVERVIEW & ATTRIBUTION ASSESSMENT */}
      {activeTab === "overview" && (
        <div className="space-y-4 animate-fadeIn">
          {/* Executive Verdict Card */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-sm space-y-4">
            <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-3 border-b border-slate-800 pb-3">
              <div className="flex items-center gap-2.5">
                <div className="w-9 h-9 rounded-lg bg-sky-500/10 border border-sky-500/20 flex items-center justify-center text-sky-400">
                  <Award size={18} />
                </div>
                <div>
                  <span className="text-[10px] font-bold uppercase tracking-wider text-slate-400">SOC Analytical Conclusion</span>
                  <h3 className="text-sm font-bold text-slate-100">{assessment.attributionVerdictLabel}</h3>
                </div>
              </div>

              <div className="flex items-center gap-2">
                <span className="text-[11px] font-mono text-slate-400">Evaluated: {new Date(assessment.evaluatedTimestamp).toLocaleTimeString()}</span>
                {onAskCopilot && (
                  <button
                    onClick={() =>
                      onAskCopilot(
                        `Explain the threat attribution reasoning for Activity Cluster ${assessment.clusterId} and candidate actor ${assessment.leadingCandidateActor || "Undetermined"}.`
                      )
                    }
                    className="text-[11px] font-bold text-sky-400 hover:text-sky-300 bg-sky-500/10 hover:bg-sky-500/20 border border-sky-500/30 px-2.5 py-1 rounded-lg flex items-center gap-1 cursor-pointer transition-colors"
                  >
                    <Sparkles size={12} /> Ask Copilot Why
                  </button>
                )}
              </div>
            </div>

            <p className="text-xs text-slate-200 leading-relaxed font-medium bg-slate-950/60 border border-slate-850 p-3.5 rounded-lg">
              {assessment.executiveAssessment}
            </p>

            {/* High-Level 4-Dimension Metric Bars */}
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 pt-1">
              <div className="bg-slate-950 border border-slate-800/80 rounded-lg p-3 space-y-1.5">
                <div className="flex justify-between text-[11px]">
                  <span className="text-slate-400 font-medium">Evidence Strength</span>
                  <span className="font-mono font-bold text-sky-400">{assessment.evidenceStrengthScore}%</span>
                </div>
                <div className="w-full h-1.5 bg-slate-800 rounded-full overflow-hidden">
                  <div className="h-full bg-sky-500 rounded-full" style={{ width: `${assessment.evidenceStrengthScore}%` }}></div>
                </div>
              </div>

              <div className="bg-slate-950 border border-slate-800/80 rounded-lg p-3 space-y-1.5">
                <div className="flex justify-between text-[11px]">
                  <span className="text-slate-400 font-medium">Diamond Coverage</span>
                  <span className="font-mono font-bold text-indigo-400">{assessment.diamondCoverage.overallCoveragePct}%</span>
                </div>
                <div className="w-full h-1.5 bg-slate-800 rounded-full overflow-hidden">
                  <div className="h-full bg-indigo-500 rounded-full" style={{ width: `${assessment.diamondCoverage.overallCoveragePct}%` }}></div>
                </div>
              </div>

              <div className="bg-slate-950 border border-slate-800/80 rounded-lg p-3 space-y-1.5">
                <div className="flex justify-between text-[11px]">
                  <span className="text-slate-400 font-medium">Corroboration</span>
                  <span className="font-mono font-bold text-emerald-400">{assessment.corroborationScore}%</span>
                </div>
                <div className="w-full h-1.5 bg-slate-800 rounded-full overflow-hidden">
                  <div className="h-full bg-emerald-500 rounded-full" style={{ width: `${assessment.corroborationScore}%` }}></div>
                </div>
              </div>

              <div className="bg-slate-950 border border-slate-800/80 rounded-lg p-3 space-y-1.5">
                <div className="flex justify-between text-[11px]">
                  <span className="text-slate-400 font-medium">Alternative Conflict</span>
                  <span className="font-mono font-bold text-amber-400">{assessment.alternativeConflictScore}%</span>
                </div>
                <div className="w-full h-1.5 bg-slate-800 rounded-full overflow-hidden">
                  <div className="h-full bg-amber-500 rounded-full" style={{ width: `${assessment.alternativeConflictScore}%` }}></div>
                </div>
              </div>
            </div>
          </div>

          {/* Candidate Actors Probability Breakdown */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-sm space-y-3">
            <h4 className="text-xs font-bold uppercase tracking-wider text-slate-400 flex items-center justify-between">
              <span>Candidate Threat Actors Probability Assessment</span>
              <span className="text-[10px] font-normal text-slate-500">Deterministic Confidence Distribution</span>
            </h4>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              {assessment.candidateActors.map((actor, idx) => (
                <div
                  key={actor.actorId}
                  className={`bg-slate-950 rounded-xl p-4 border transition-all space-y-2.5 flex flex-col justify-between ${
                    idx === 0
                      ? "border-sky-500/40 shadow-sm"
                      : "border-slate-800/80 hover:border-slate-700"
                  }`}
                >
                  <div className="space-y-1.5">
                    <div className="flex items-center justify-between">
                      <span className="text-[10px] font-bold font-mono text-slate-400 uppercase tracking-wider">
                        {idx === 0 ? "Leading Candidate" : `Candidate ${String.fromCharCode(65 + idx)}`}
                      </span>
                      <span
                        className={`text-xs font-mono font-bold px-2 py-0.5 rounded ${
                          actor.overallConfidence >= 60
                            ? "bg-sky-500/20 text-sky-300 border border-sky-500/40"
                            : actor.overallConfidence >= 30
                            ? "bg-amber-500/20 text-amber-300 border border-amber-500/40"
                            : "bg-slate-800 text-slate-400 border border-slate-700"
                        }`}
                      >
                        {actor.overallConfidence}%
                      </span>
                    </div>

                    <h5 className="text-sm font-bold text-slate-100">{actor.actorName}</h5>
                    <p className="text-[11px] text-slate-400 leading-relaxed italic">{actor.originOrMotivation}</p>
                  </div>

                  <div className="pt-2 border-t border-slate-850 space-y-1 text-[10.5px]">
                    <div className="text-slate-300 font-medium">
                      <strong className="text-slate-400">Differentiator:</strong> {actor.keyDifferentiator}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Key Supporting vs Key Contradicting Evidence */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {/* Supporting Card */}
            <div className="bg-slate-900 border border-emerald-500/20 rounded-xl p-4 shadow-sm space-y-3">
              <h4 className="text-xs font-bold uppercase tracking-wider text-emerald-400 flex items-center gap-1.5">
                <CheckCircle2 size={14} /> Key Supporting Attribution Evidence
              </h4>
              <div className="space-y-2">
                {assessment.confidenceDrivers
                  .filter((d) => d.type === "POSITIVE")
                  .map((driver) => (
                    <div key={driver.id} className="bg-slate-950/80 border border-emerald-500/20 rounded-lg p-3 space-y-1">
                      <div className="flex items-center justify-between text-xs">
                        <span className="font-bold text-slate-200 flex items-center gap-1.5">
                          <span className="bg-emerald-500/20 text-emerald-300 px-1.5 py-0.5 rounded font-mono font-bold text-[10px]">
                            +{driver.delta}%
                          </span>
                          {driver.label}
                        </span>
                        <span className="text-[10px] font-mono text-slate-400 bg-slate-900 px-1.5 py-0.5 rounded">
                          {driver.diamondNode}
                        </span>
                      </div>
                      <p className="text-[11px] text-slate-400 leading-relaxed font-medium">{driver.description}</p>
                    </div>
                  ))}
              </div>
            </div>

            {/* Contradicting / Confidence-Reducing Card */}
            <div className="bg-slate-900 border border-amber-500/20 rounded-xl p-4 shadow-sm space-y-3">
              <h4 className="text-xs font-bold uppercase tracking-wider text-amber-400 flex items-center gap-1.5">
                <AlertTriangle size={14} /> Key Contradicting & Discounting Evidence
              </h4>
              <div className="space-y-2">
                {assessment.confidenceDrivers
                  .filter((d) => d.type === "NEGATIVE")
                  .map((driver) => (
                    <div key={driver.id} className="bg-slate-950/80 border border-amber-500/20 rounded-lg p-3 space-y-1">
                      <div className="flex items-center justify-between text-xs">
                        <span className="font-bold text-slate-200 flex items-center gap-1.5">
                          <span className="bg-amber-500/20 text-amber-300 px-1.5 py-0.5 rounded font-mono font-bold text-[10px]">
                            {driver.delta}%
                          </span>
                          {driver.label}
                        </span>
                        <span className="text-[10px] font-mono text-slate-400 bg-slate-900 px-1.5 py-0.5 rounded">
                          {driver.diamondNode}
                        </span>
                      </div>
                      <p className="text-[11px] text-slate-400 leading-relaxed font-medium">{driver.description}</p>
                    </div>
                  ))}
              </div>
            </div>
          </div>

          {/* Next Best Evidence Recommendations */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-sm space-y-3">
            <h4 className="text-xs font-bold uppercase tracking-wider text-sky-400 flex items-center gap-1.5">
              <Compass size={14} /> Recommended Next Best Evidence Collection (Ranked by Confidence Impact)
            </h4>
            <div className="space-y-2.5">
              {assessment.nextBestEvidence.map((rec) => (
                <div key={rec.id} className="bg-slate-950 border border-slate-850 rounded-lg p-3 flex flex-col md:flex-row md:items-center justify-between gap-3">
                  <div className="flex items-start gap-3">
                    <span className="w-6 h-6 rounded-full bg-slate-800 text-sky-400 font-mono font-bold text-xs flex items-center justify-center shrink-0">
                      {rec.rank}
                    </span>
                    <div className="space-y-0.5">
                      <h5 className="text-xs font-bold text-slate-100">{rec.action}</h5>
                      <p className="text-[11px] text-slate-400 font-medium">{rec.expectedOutcome}</p>
                    </div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0 self-end md:self-center">
                    <span className="text-[10px] font-mono bg-slate-900 text-slate-300 border border-slate-800 px-2 py-0.5 rounded">
                      {rec.targetTelemetry}
                    </span>
                    <span
                      className={`text-[10px] font-bold px-2 py-0.5 rounded ${
                        rec.expectedConfidenceImpact === "HIGH"
                          ? "bg-emerald-500/20 text-emerald-300 border border-emerald-500/40"
                          : "bg-sky-500/20 text-sky-300 border border-sky-500/40"
                      }`}
                    >
                      {rec.expectedConfidenceImpact} Impact
                    </span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: DIAMOND MODEL (4-NODE ANALYTICAL CANVAS) */}
      {activeTab === "diamond" && (
        <div className="space-y-4 animate-fadeIn">
          {/* Diamond Model Header with Filter */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                <Crosshair size={16} className="text-sky-400" />
                The Diamond Model of Threat Attribution
              </h3>
              <p className="text-xs text-slate-400 mt-0.5">
                4-Node analytical correlation matrix balancing Adversary, Capability, Infrastructure, and Victim.
              </p>
            </div>

            <div className="flex items-center gap-1.5 bg-slate-950 border border-slate-800 rounded-lg p-1">
              {(["ALL", "Adversary", "Capability", "Infrastructure", "Victim"] as const).map((node) => (
                <button
                  key={node}
                  onClick={() => setDiamondFilter(node)}
                  className={`text-[11px] font-semibold px-2.5 py-1 rounded cursor-pointer transition-colors ${
                    diamondFilter === node
                      ? "bg-sky-500/20 text-sky-300 border border-sky-500/40"
                      : "text-slate-400 hover:text-slate-200"
                  }`}
                >
                  {node}
                </button>
              ))}
            </div>
          </div>

          {/* 4 Quadrants Grid Layout */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {/* 1. ADVERSARY QUADRANT */}
            <div className={`bg-slate-900 border rounded-xl p-4 space-y-3 ${diamondFilter === "Adversary" || diamondFilter === "ALL" ? "border-purple-500/40" : "border-slate-800 opacity-40"}`}>
              <div className="flex items-center justify-between border-b border-slate-800 pb-2.5">
                <div className="flex items-center gap-2">
                  <div className="w-7 h-7 rounded-md bg-purple-500/10 border border-purple-500/30 flex items-center justify-center text-purple-400">
                    <User size={14} />
                  </div>
                  <div>
                    <h4 className="text-xs font-bold text-slate-100 uppercase tracking-wide">Adversary</h4>
                    <p className="text-[10px] text-slate-400">Actor handles, personas, motivation, campaign history</p>
                  </div>
                </div>
                <span className="text-xs font-mono font-bold text-purple-400 bg-purple-500/10 px-2 py-0.5 rounded border border-purple-500/20">
                  {assessment.diamondCoverage.adversaryScore}% Coverage
                </span>
              </div>

              <div className="space-y-2">
                {assessment.evidenceItems
                  .filter((e) => e.diamondNode === "Adversary")
                  .map((item) => (
                    <div
                      key={item.id}
                      onClick={() => setSelectedEvidence(item)}
                      className="bg-slate-950 hover:bg-slate-850 border border-slate-800 hover:border-purple-500/40 rounded-lg p-3 cursor-pointer transition-all space-y-1.5"
                    >
                      <div className="flex items-center justify-between text-xs">
                        <span className="font-bold text-slate-200">{item.title}</span>
                        <span className="text-[10px] font-mono font-bold bg-slate-900 text-sky-400 border border-slate-800 px-1.5 py-0.5 rounded">
                          Admiralty [{item.admiralty.composite}]
                        </span>
                      </div>
                      <p className="text-[11px] font-mono text-purple-300 truncate">{item.rawArtifact}</p>
                    </div>
                  ))}
              </div>
            </div>

            {/* 2. CAPABILITY QUADRANT */}
            <div className={`bg-slate-900 border rounded-xl p-4 space-y-3 ${diamondFilter === "Capability" || diamondFilter === "ALL" ? "border-emerald-500/40" : "border-slate-800 opacity-40"}`}>
              <div className="flex items-center justify-between border-b border-slate-800 pb-2.5">
                <div className="flex items-center gap-2">
                  <div className="w-7 h-7 rounded-md bg-emerald-500/10 border border-emerald-500/30 flex items-center justify-center text-emerald-400">
                    <Cpu size={14} />
                  </div>
                  <div>
                    <h4 className="text-xs font-bold text-slate-100 uppercase tracking-wide">Capability</h4>
                    <p className="text-[10px] text-slate-400">Malware, loaders, compiler artifacts, TTPs, scripts</p>
                  </div>
                </div>
                <span className="text-xs font-mono font-bold text-emerald-400 bg-emerald-500/10 px-2 py-0.5 rounded border border-emerald-500/20">
                  {assessment.diamondCoverage.capabilityScore}% Coverage
                </span>
              </div>

              <div className="space-y-2">
                {assessment.evidenceItems
                  .filter((e) => e.diamondNode === "Capability")
                  .map((item) => (
                    <div
                      key={item.id}
                      onClick={() => setSelectedEvidence(item)}
                      className="bg-slate-950 hover:bg-slate-850 border border-slate-800 hover:border-emerald-500/40 rounded-lg p-3 cursor-pointer transition-all space-y-1.5"
                    >
                      <div className="flex items-center justify-between text-xs">
                        <span className="font-bold text-slate-200">{item.title}</span>
                        <span className="text-[10px] font-mono font-bold bg-slate-900 text-sky-400 border border-slate-800 px-1.5 py-0.5 rounded">
                          Admiralty [{item.admiralty.composite}]
                        </span>
                      </div>
                      <p className="text-[11px] font-mono text-emerald-300 truncate">{item.rawArtifact}</p>
                    </div>
                  ))}
              </div>
            </div>

            {/* 3. INFRASTRUCTURE QUADRANT */}
            <div className={`bg-slate-900 border rounded-xl p-4 space-y-3 ${diamondFilter === "Infrastructure" || diamondFilter === "ALL" ? "border-sky-500/40" : "border-slate-800 opacity-40"}`}>
              <div className="flex items-center justify-between border-b border-slate-800 pb-2.5">
                <div className="flex items-center gap-2">
                  <div className="w-7 h-7 rounded-md bg-sky-500/10 border border-sky-500/30 flex items-center justify-center text-sky-400">
                    <Server size={14} />
                  </div>
                  <div>
                    <h4 className="text-xs font-bold text-slate-100 uppercase tracking-wide">Infrastructure</h4>
                    <p className="text-[10px] text-slate-400">IPs, domains, certificates, ASN, VPS, C2 topologies</p>
                  </div>
                </div>
                <span className="text-xs font-mono font-bold text-sky-400 bg-sky-500/10 px-2 py-0.5 rounded border border-sky-500/20">
                  {assessment.diamondCoverage.infrastructureScore}% Coverage
                </span>
              </div>

              <div className="space-y-2">
                {assessment.evidenceItems
                  .filter((e) => e.diamondNode === "Infrastructure")
                  .map((item) => (
                    <div
                      key={item.id}
                      onClick={() => setSelectedEvidence(item)}
                      className="bg-slate-950 hover:bg-slate-850 border border-slate-800 hover:border-sky-500/40 rounded-lg p-3 cursor-pointer transition-all space-y-1.5"
                    >
                      <div className="flex items-center justify-between text-xs">
                        <span className="font-bold text-slate-200">{item.title}</span>
                        <span className="text-[10px] font-mono font-bold bg-slate-900 text-sky-400 border border-slate-800 px-1.5 py-0.5 rounded">
                          Admiralty [{item.admiralty.composite}]
                        </span>
                      </div>
                      <p className="text-[11px] font-mono text-sky-300 truncate">{item.rawArtifact}</p>
                    </div>
                  ))}
              </div>
            </div>

            {/* 4. VICTIM QUADRANT */}
            <div className={`bg-slate-900 border rounded-xl p-4 space-y-3 ${diamondFilter === "Victim" || diamondFilter === "ALL" ? "border-amber-500/40" : "border-slate-800 opacity-40"}`}>
              <div className="flex items-center justify-between border-b border-slate-800 pb-2.5">
                <div className="flex items-center gap-2">
                  <div className="w-7 h-7 rounded-md bg-amber-500/10 border border-amber-500/30 flex items-center justify-center text-amber-400">
                    <Building size={14} />
                  </div>
                  <div>
                    <h4 className="text-xs font-bold text-slate-100 uppercase tracking-wide">Victim</h4>
                    <p className="text-[10px] text-slate-400">Organization, sector, geography, role, target tech stack</p>
                  </div>
                </div>
                <span className="text-xs font-mono font-bold text-amber-400 bg-amber-500/10 px-2 py-0.5 rounded border border-amber-500/20">
                  {assessment.diamondCoverage.victimScore}% Coverage
                </span>
              </div>

              <div className="space-y-2">
                {assessment.evidenceItems
                  .filter((e) => e.diamondNode === "Victim")
                  .map((item) => (
                    <div
                      key={item.id}
                      onClick={() => setSelectedEvidence(item)}
                      className="bg-slate-950 hover:bg-slate-850 border border-slate-800 hover:border-amber-500/40 rounded-lg p-3 cursor-pointer transition-all space-y-1.5"
                    >
                      <div className="flex items-center justify-between text-xs">
                        <span className="font-bold text-slate-200">{item.title}</span>
                        <span className="text-[10px] font-mono font-bold bg-slate-900 text-sky-400 border border-slate-800 px-1.5 py-0.5 rounded">
                          Admiralty [{item.admiralty.composite}]
                        </span>
                      </div>
                      <p className="text-[11px] font-mono text-amber-300 truncate">{item.rawArtifact}</p>
                    </div>
                  ))}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* TAB 3: EVIDENCE & ADMIRALTY SCORING */}
      {activeTab === "evidence" && (
        <div className="space-y-4 animate-fadeIn">
          {/* Controls Bar */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-col md:flex-row md:items-center justify-between gap-3">
            <div className="flex items-center gap-2 flex-1">
              <div className="relative flex-1 max-w-md">
                <Search size={14} className="absolute left-3 top-3 text-slate-500" />
                <input
                  type="text"
                  placeholder="Filter by artifact, Admiralty code (e.g. A2, D4), or title..."
                  value={searchTerm}
                  onChange={(e) => setSearchTerm(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-9 pr-3 py-2 text-xs text-slate-200 focus:outline-hidden focus:border-sky-500 font-mono"
                />
              </div>
            </div>

            <button
              onClick={() => setShowBaselineModal(true)}
              className="bg-slate-950 hover:bg-slate-800 text-sky-400 border border-sky-500/30 text-xs font-bold px-3 py-2 rounded-lg flex items-center gap-1.5 transition-colors cursor-pointer"
            >
              <Sliders size={13} />
              <span>Configure Evidence Baselines</span>
            </button>
          </div>

          {/* Evidence Table */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow-sm">
            <table className="w-full text-left text-xs divide-y divide-slate-800">
              <thead className="bg-slate-950 font-bold text-slate-400 uppercase text-[10px]">
                <tr>
                  <th className="px-4 py-3">Admiralty</th>
                  <th className="px-4 py-3">Evidence Artifact</th>
                  <th className="px-4 py-3">Diamond Node</th>
                  <th className="px-4 py-3">Relevance</th>
                  <th className="px-4 py-3">Persistence</th>
                  <th className="px-4 py-3">Independence</th>
                  <th className="px-4 py-3 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/50">
                {filteredEvidence.map((item) => (
                  <tr key={item.id} className="hover:bg-slate-850/80 transition-colors">
                    <td className="px-4 py-3 font-mono font-bold">
                      <span className="bg-slate-950 text-sky-400 border border-slate-800 px-2 py-1 rounded text-xs">
                        {item.admiralty.composite}
                      </span>
                    </td>
                    <td className="px-4 py-3 space-y-0.5">
                      <p className="font-bold text-slate-100">{item.title}</p>
                      <p className="font-mono text-[10px] text-slate-400 truncate max-w-md">{item.rawArtifact}</p>
                    </td>
                    <td className="px-4 py-3">
                      <span className="bg-slate-950 text-slate-300 border border-slate-800 px-2 py-0.5 rounded text-[10px] font-semibold">
                        {item.diamondNode}
                      </span>
                    </td>
                    <td className="px-4 py-3">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                          item.relevance === "CRITICAL" || item.relevance === "HIGH"
                            ? "bg-emerald-500/10 text-emerald-400 border border-emerald-500/20"
                            : "bg-slate-800 text-slate-400"
                        }`}
                      >
                        {item.relevance}
                      </span>
                    </td>
                    <td className="px-4 py-3">
                      <span className="text-[11px] font-mono text-slate-300">{item.persistence}</span>
                    </td>
                    <td className="px-4 py-3">
                      <span className="text-[10px] text-slate-400 font-medium flex items-center gap-1">
                        <CheckCircle2 size={11} className="text-emerald-400" />
                        {item.independence.lineageChain.join(" → ")}
                      </span>
                    </td>
                    <td className="px-4 py-3 text-right">
                      <button
                        onClick={() => setSelectedEvidence(item)}
                        className="text-xs font-bold text-sky-400 hover:text-sky-300 bg-sky-500/10 hover:bg-sky-500/20 border border-sky-500/30 px-2.5 py-1 rounded cursor-pointer transition-colors"
                      >
                        Inspect
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 4: RELATIONSHIP GRAPH */}
      {activeTab === "graph" && (
        <div className="space-y-4 animate-fadeIn">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                <GitMerge size={16} className="text-sky-400" />
                Multi-Entity Attribution Relationship Graph
              </h3>
              <p className="text-xs text-slate-400">
                Traceable analytical edges linking normalized observables, IOCs, campaigns, and actor hypotheses.
              </p>
            </div>

            <div className="flex items-center gap-2">
              <button
                onClick={() => setGraphZoom((z) => Math.max(0.7, z - 0.1))}
                className="bg-slate-950 hover:bg-slate-800 text-slate-300 border border-slate-800 px-2.5 py-1 rounded text-xs font-bold"
              >
                -
              </button>
              <span className="text-xs font-mono text-slate-400">{Math.round(graphZoom * 100)}%</span>
              <button
                onClick={() => setGraphZoom((z) => Math.min(1.5, z + 0.1))}
                className="bg-slate-950 hover:bg-slate-800 text-slate-300 border border-slate-800 px-2.5 py-1 rounded text-xs font-bold"
              >
                +
              </button>
            </div>
          </div>

          {/* Interactive SVG Graph Canvas */}
          <div className="bg-slate-950 border border-slate-800 rounded-xl p-6 overflow-hidden min-h-[420px] flex items-center justify-center relative shadow-inner">
            <div
              className="w-full max-w-3xl flex flex-col items-center gap-8 transition-transform duration-200"
              style={{ transform: `scale(${graphZoom})` }}
            >
              {/* Actor Tier */}
              {assessment.leadingCandidateActor && (
                <div className="flex flex-col items-center">
                  <div
                    onClick={() => setSelectedGraphNode("node_actor")}
                    className="bg-purple-950/80 border-2 border-purple-500 text-purple-200 px-4 py-2.5 rounded-xl text-xs font-bold shadow-lg flex items-center gap-2 cursor-pointer"
                  >
                    <User size={14} className="text-purple-400" />
                    <span>Adversary: {assessment.leadingCandidateActor}</span>
                    <span className="bg-purple-900 text-purple-300 px-1.5 py-0.5 rounded text-[10px]">
                      {assessment.overallConfidence}% Conf.
                    </span>
                  </div>
                  <div className="w-0.5 h-6 bg-purple-500/60 my-1"></div>
                </div>
              )}

              {/* Cluster Tier */}
              <div className="flex flex-col items-center">
                <div
                  onClick={() => setSelectedGraphNode("node_cluster")}
                  className="bg-slate-900 border-2 border-sky-500 text-sky-200 px-5 py-2.5 rounded-xl text-xs font-bold shadow-md flex items-center gap-2 cursor-pointer"
                >
                  <Layers size={14} className="text-sky-400" />
                  <span>Activity Cluster: {assessment.clusterId}</span>
                  <span className="bg-sky-950 text-sky-400 px-1.5 py-0.5 rounded text-[10px]">
                    {assessment.activityCluster.status}
                  </span>
                </div>
                <div className="w-0.5 h-6 bg-sky-500/60 my-1"></div>
              </div>

              {/* Evidence Leaves Grid */}
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3 w-full">
                {assessment.evidenceItems.map((ev, i) => (
                  <div
                    key={ev.id}
                    onClick={() => setSelectedEvidence(ev)}
                    className="bg-slate-900 hover:bg-slate-850 border border-slate-800 hover:border-sky-500/40 p-3 rounded-lg text-left cursor-pointer transition-all space-y-1"
                  >
                    <div className="flex items-center justify-between text-[10.5px]">
                      <span className="font-mono font-bold text-sky-400">{ev.diamondNode}</span>
                      <span className="text-[9px] font-mono bg-slate-950 text-slate-300 px-1 rounded">
                        [{ev.admiralty.composite}]
                      </span>
                    </div>
                    <p className="text-xs font-bold text-slate-100 truncate">{ev.title}</p>
                    <p className="text-[10px] font-mono text-slate-400 truncate">{ev.rawArtifact}</p>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* TAB 5: ACTIVITY CLUSTERS & LIFECYCLE */}
      {activeTab === "clusters" && (
        <div className="space-y-4 animate-fadeIn">
          {/* Cluster Details Card */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-sm space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-800 pb-3">
              <div className="space-y-1">
                <span className="text-[10px] font-bold font-mono text-sky-400 uppercase tracking-wider">
                  Temporary Cluster Management
                </span>
                <h3 className="text-base font-bold text-slate-100 flex items-center gap-2">
                  <Layers size={16} className="text-sky-400" />
                  Cluster ID: {assessment.activityCluster.clusterId}
                </h3>
              </div>
              <span className="text-xs font-mono font-bold bg-slate-950 text-slate-300 border border-slate-800 px-3 py-1 rounded-lg">
                Status: {assessment.activityCluster.status}
              </span>
            </div>

            <p className="text-xs text-slate-300 leading-relaxed font-medium bg-slate-950/60 border border-slate-850 p-3 rounded-lg">
              {assessment.activityCluster.clusterReason}
            </p>

            {/* Cluster Signals Grid */}
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
              <div className="bg-slate-950 border border-slate-800/80 rounded-lg p-3 space-y-1.5">
                <h5 className="text-[10.5px] font-bold uppercase tracking-wider text-slate-400">Infrastructure Signals</h5>
                <ul className="text-xs text-slate-200 space-y-1">
                  {assessment.activityCluster.clusterSignals.infrastructure.map((s, i) => (
                    <li key={i} className="font-mono text-[11px] text-sky-300 flex items-center gap-1.5">
                      <Server size={11} className="text-sky-400" /> {s}
                    </li>
                  ))}
                </ul>
              </div>

              <div className="bg-slate-950 border border-slate-800/80 rounded-lg p-3 space-y-1.5">
                <h5 className="text-[10.5px] font-bold uppercase tracking-wider text-slate-400">Malware & Tooling</h5>
                <ul className="text-xs text-slate-200 space-y-1">
                  {assessment.activityCluster.clusterSignals.malware.map((s, i) => (
                    <li key={i} className="font-mono text-[11px] text-emerald-300 flex items-center gap-1.5">
                      <Cpu size={11} className="text-emerald-400" /> {s}
                    </li>
                  ))}
                </ul>
              </div>

              <div className="bg-slate-950 border border-slate-800/80 rounded-lg p-3 space-y-1.5">
                <h5 className="text-[10.5px] font-bold uppercase tracking-wider text-slate-400">Victimology & Timing</h5>
                <ul className="text-xs text-slate-200 space-y-1">
                  {assessment.activityCluster.clusterSignals.victimology.map((s, i) => (
                    <li key={i} className="text-[11px] text-amber-300 flex items-center gap-1.5">
                      <Building size={11} className="text-amber-400" /> {s}
                    </li>
                  ))}
                  <li className="text-[10px] text-slate-400 pt-1 border-t border-slate-900">
                    Timing: {assessment.activityCluster.clusterSignals.operationalTiming}
                  </li>
                </ul>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* TAB 6: ANALYSIS OF COMPETING HYPOTHESES (ACH) */}
      {activeTab === "ach" && (
        <div className="space-y-4 animate-fadeIn">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
            <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
              <Activity size={16} className="text-sky-400" />
              Analysis of Competing Hypotheses (ACH) Matrix
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              The AI actively evaluates alternative explanations and searches for evidence that could DISPROVE its leading hypothesis.
            </p>
          </div>

          <div className="space-y-3">
            {assessment.competingHypotheses.map((h) => (
              <div
                key={h.hypothesisId}
                className={`bg-slate-900 border rounded-xl p-4 shadow-sm space-y-3 ${
                  h.isLeading ? "border-sky-500/40" : "border-slate-800"
                }`}
              >
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-slate-850 pb-2.5">
                  <div className="flex items-center gap-2">
                    <span className="font-mono font-bold text-xs bg-slate-950 text-sky-400 border border-slate-800 px-2 py-0.5 rounded">
                      {h.hypothesisId}
                    </span>
                    <h4 className="text-xs font-bold text-slate-100">{h.title}</h4>
                    {h.isLeading && (
                      <span className="text-[10px] font-bold bg-sky-500/10 text-sky-400 border border-sky-500/30 px-2 py-0.5 rounded">
                        Leading Hypothesis
                      </span>
                    )}
                  </div>
                  <div className="flex items-center gap-2 text-xs font-mono">
                    <span className="text-slate-400">Score: <strong className="text-slate-200">{h.calculatedScore}%</strong></span>
                    <span className="text-slate-500">|</span>
                    <span className="text-amber-400">Disconfirming: <strong>{h.disconfirmingStrength}%</strong></span>
                  </div>
                </div>

                <p className="text-xs text-slate-300">{h.description}</p>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-[11px] pt-1">
                  <div className="bg-slate-950 p-2.5 rounded-lg border border-slate-850 space-y-1">
                    <span className="font-bold text-emerald-400 block">Supporting Evidence IDs:</span>
                    <span className="font-mono text-slate-300">{h.supportingEvidenceIds.join(", ") || "None"}</span>
                  </div>
                  <div className="bg-slate-950 p-2.5 rounded-lg border border-slate-850 space-y-1">
                    <span className="font-bold text-amber-400 block">Contradicting Evidence IDs:</span>
                    <span className="font-mono text-slate-300">{h.contradictingEvidenceIds.join(", ") || "None"}</span>
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* TAB 7: BIAS & INDEPENDENCE AUDIT */}
      {activeTab === "bias" && (
        <div className="space-y-4 animate-fadeIn">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                <AlertTriangle size={16} className="text-amber-400" />
                Automated Analytical Bias & Cognitive Checks
              </h3>
              <p className="text-xs text-slate-400">
                Audits against IOC over-weighting, circular vendor intelligence, and premature closure.
              </p>
            </div>
            <span
              className={`text-xs font-mono font-bold px-3 py-1 rounded-lg border ${
                assessment.biasReport.overallStatus === "PASS"
                  ? "bg-emerald-500/20 text-emerald-300 border-emerald-500/40"
                  : "bg-amber-500/20 text-amber-300 border-amber-500/40"
              }`}
            >
              {assessment.biasReport.overallStatus} ({assessment.biasReport.totalPenaltyApplied}% Total Penalty)
            </span>
          </div>

          <div className="space-y-2.5">
            {assessment.biasReport.checks.map((check) => (
              <div key={check.id} className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-1.5">
                <div className="flex items-center justify-between">
                  <h4 className="text-xs font-bold text-slate-100 flex items-center gap-2">
                    {check.status === "PASS" ? (
                      <CheckCircle2 size={14} className="text-emerald-400" />
                    ) : (
                      <AlertTriangle size={14} className="text-amber-400" />
                    )}
                    {check.name}
                  </h4>
                  <span
                    className={`text-[10px] font-bold px-2 py-0.5 rounded ${
                      check.status === "PASS"
                        ? "bg-emerald-500/10 text-emerald-400 border border-emerald-500/20"
                        : "bg-amber-500/10 text-amber-400 border border-amber-500/20"
                    }`}
                  >
                    {check.status} {check.impactPenalty !== 0 && `(${check.impactPenalty}%)`}
                  </span>
                </div>
                <p className="text-xs text-slate-300 leading-relaxed font-medium">{check.finding}</p>
                <p className="text-[11px] text-slate-400 italic">Guidance: {check.recommendation}</p>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* TAB 8: CANDIDATE ACTOR COMPARISON & KNOWLEDGE BASE */}
      {activeTab === "actors" && (
        <div className="space-y-4 animate-fadeIn">
          {/* Comparison Matrix */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow-sm">
            <div className="bg-slate-950 px-4 py-3 border-b border-slate-800">
              <h3 className="text-xs font-bold text-slate-100 uppercase tracking-wider">
                Candidate Actor Comparison Matrix
              </h3>
            </div>
            <table className="w-full text-left text-xs divide-y divide-slate-800">
              <thead className="bg-slate-950/80 font-bold text-slate-400 uppercase text-[10px]">
                <tr>
                  <th className="px-4 py-3">Evidence Dimension</th>
                  {assessment.candidateActors.map((ca) => (
                    <th key={ca.actorId} className="px-4 py-3 text-center">
                      {ca.actorName}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/50">
                <tr>
                  <td className="px-4 py-3 font-bold text-slate-300">Adversary</td>
                  {assessment.candidateActors.map((ca) => (
                    <td key={ca.actorId} className="px-4 py-3 text-center font-mono">
                      {ca.adversaryStrength}
                    </td>
                  ))}
                </tr>
                <tr>
                  <td className="px-4 py-3 font-bold text-slate-300">Capability</td>
                  {assessment.candidateActors.map((ca) => (
                    <td key={ca.actorId} className="px-4 py-3 text-center font-mono">
                      {ca.capabilityStrength}
                    </td>
                  ))}
                </tr>
                <tr>
                  <td className="px-4 py-3 font-bold text-slate-300">Infrastructure</td>
                  {assessment.candidateActors.map((ca) => (
                    <td key={ca.actorId} className="px-4 py-3 text-center font-mono">
                      {ca.infrastructureStrength}
                    </td>
                  ))}
                </tr>
                <tr>
                  <td className="px-4 py-3 font-bold text-slate-300">Victimology</td>
                  {assessment.candidateActors.map((ca) => (
                    <td key={ca.actorId} className="px-4 py-3 text-center font-mono">
                      {ca.victimologyStrength}
                    </td>
                  ))}
                </tr>
                <tr>
                  <td className="px-4 py-3 font-bold text-slate-300">Overall Score</td>
                  {assessment.candidateActors.map((ca) => (
                    <td key={ca.actorId} className="px-4 py-3 text-center font-mono font-bold text-sky-400">
                      {ca.overallConfidence}%
                    </td>
                  ))}
                </tr>
              </tbody>
            </table>
          </div>

          {/* Known Actors KB */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-sm space-y-3">
            <h4 className="text-xs font-bold uppercase tracking-wider text-slate-400 flex items-center gap-2">
              <Database size={14} className="text-sky-400" />
              Known Threat Actor Knowledge Layer (Aliases & TTP Profiles)
            </h4>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              {KNOWN_ACTORS_KB.map((actor) => (
                <div key={actor.id} className="bg-slate-950 border border-slate-850 rounded-xl p-4 space-y-2">
                  <div className="flex items-center justify-between">
                    <h5 className="text-xs font-bold text-slate-100">{actor.name}</h5>
                    <span className="text-[10px] font-mono text-slate-400 bg-slate-900 px-1.5 py-0.5 rounded">
                      {actor.countryOrRegion}
                    </span>
                  </div>
                  <p className="text-[10px] font-mono text-slate-400">Aliases: {actor.aliases.join(", ")}</p>
                  <p className="text-[11px] text-slate-300 font-medium">{actor.motivation}</p>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* TAB 9: ANALYST OVERRIDE & AUDIT TRAIL */}
      {activeTab === "override" && (
        <div className="space-y-4 animate-fadeIn">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-sm space-y-4">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div>
                <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                  <ShieldCheck size={16} className="text-emerald-400" />
                  Analyst Attribution Overrides & Immutable Audit Trail
                </h3>
                <p className="text-xs text-slate-400">
                  Record analytical overrides with mandatory justifications. Original AI assessments are never overwritten.
                </p>
              </div>
              <button
                onClick={() => setShowOverrideModal(true)}
                className="bg-amber-500/20 hover:bg-amber-500/30 text-amber-300 border border-amber-500/40 text-xs font-bold px-3 py-1.5 rounded-lg flex items-center gap-1.5 cursor-pointer transition-colors"
              >
                <Plus size={13} />
                <span>New Override</span>
              </button>
            </div>

            {/* Active Override Banner if present */}
            {assessment.analystOverride && (
              <div className="bg-amber-950/20 border border-amber-500/40 rounded-lg p-4 space-y-2">
                <div className="flex items-center justify-between text-xs font-bold text-amber-400">
                  <span>Active Analyst Override Applied</span>
                  <span className="font-mono text-[10px] text-slate-400">{new Date(assessment.analystOverride.overrideTimestamp).toLocaleString()}</span>
                </div>
                <div className="text-xs text-slate-200">
                  <strong>Analyst:</strong> {assessment.analystOverride.analystName} | <strong>New Status:</strong> {assessment.analystOverride.newVerdict} | <strong>Candidate:</strong> {assessment.analystOverride.newCandidate}
                </div>
                <p className="text-xs text-slate-300 italic bg-slate-950/60 p-2.5 rounded">
                  "{assessment.analystOverride.justification}"
                </p>
              </div>
            )}

            {/* Audit Trail List */}
            <div className="space-y-2">
              <h4 className="text-xs font-bold uppercase tracking-wider text-slate-400">Audit History Logs</h4>
              {assessment.auditTrail.map((log, i) => (
                <div key={i} className="bg-slate-950 border border-slate-850 rounded-lg p-3 text-xs space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="font-bold text-slate-200">{log.action}</span>
                    <span className="text-[10px] font-mono text-slate-400">{new Date(log.timestamp).toLocaleTimeString()}</span>
                  </div>
                  <p className="text-[11px] text-slate-400">Author: {log.author}</p>
                  <p className="text-[11px] text-slate-300 font-medium">{log.details}</p>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* TAB 10: STRUCTURED REPORT */}
      {activeTab === "report" && (
        <div className="space-y-4 animate-fadeIn">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                <FileText size={16} className="text-sky-400" />
                Structured Threat Attribution Report
              </h3>
              <p className="text-xs text-slate-400">
                Formal intelligence report formatted for incident tickets and case escalation.
              </p>
            </div>

            <div className="flex items-center gap-2">
              <button
                onClick={() => {
                  const md = generateStructuredAttributionMarkdown(assessment);
                  navigator.clipboard.writeText(md);
                  setCopiedReport(true);
                  setTimeout(() => setCopiedReport(false), 2000);
                }}
                className="bg-sky-500/10 hover:bg-sky-500/20 text-sky-400 border border-sky-500/30 text-xs font-bold px-3 py-1.5 rounded-lg flex items-center gap-1.5 cursor-pointer transition-colors"
              >
                {copiedReport ? <Check size={13} /> : <Copy size={13} />}
                <span>{copiedReport ? "Copied!" : "Copy Markdown"}</span>
              </button>
            </div>
          </div>

          <div className="bg-slate-950 border border-slate-800 rounded-xl p-5 font-mono text-xs text-slate-200 leading-relaxed whitespace-pre-wrap select-text selection:bg-slate-800">
            {generateStructuredAttributionMarkdown(assessment)}
          </div>
        </div>
      )}

      {/* DEEP-DIVE EVIDENCE INSPECTOR MODAL */}
      {selectedEvidence && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-xs flex items-center justify-center p-4 z-50 animate-fadeIn">
          <div className="bg-slate-900 border border-slate-800 rounded-xl w-full max-w-2xl max-h-[85vh] flex flex-col shadow-2xl">
            <div className="border-b border-slate-800 px-5 py-3.5 flex justify-between items-center bg-slate-950 rounded-t-xl">
              <div className="flex items-center gap-2">
                <span className="bg-slate-900 text-sky-400 border border-slate-800 px-2 py-0.5 rounded font-mono font-bold text-xs">
                  Admiralty [{selectedEvidence.admiralty.composite}]
                </span>
                <h3 className="text-sm font-bold text-slate-100">{selectedEvidence.title}</h3>
              </div>
              <button
                onClick={() => setSelectedEvidence(null)}
                className="text-slate-400 hover:text-slate-200 p-1 rounded cursor-pointer"
              >
                <X size={16} />
              </button>
            </div>

            <div className="p-5 overflow-y-auto space-y-4 text-xs">
              <div className="space-y-1">
                <span className="text-[10px] font-bold uppercase tracking-wider text-slate-400">Raw Artifact</span>
                <p className="bg-slate-950 p-3 rounded-lg border border-slate-800 font-mono text-emerald-400 break-all select-all">
                  {selectedEvidence.rawArtifact}
                </p>
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 text-[11px]">
                <div className="bg-slate-950 p-2.5 rounded-lg border border-slate-850">
                  <span className="text-slate-400 block text-[10px]">Diamond Node:</span>
                  <span className="font-bold text-slate-200">{selectedEvidence.diamondNode}</span>
                </div>
                <div className="bg-slate-950 p-2.5 rounded-lg border border-slate-850">
                  <span className="text-slate-400 block text-[10px]">Relevance:</span>
                  <span className="font-bold text-sky-400">{selectedEvidence.relevance}</span>
                </div>
                <div className="bg-slate-950 p-2.5 rounded-lg border border-slate-850">
                  <span className="text-slate-400 block text-[10px]">Persistence:</span>
                  <span className="font-bold text-indigo-400">{selectedEvidence.persistence}</span>
                </div>
                <div className="bg-slate-950 p-2.5 rounded-lg border border-slate-850">
                  <span className="text-slate-400 block text-[10px]">Reliability (A-F):</span>
                  <span className="font-bold text-slate-200">{selectedEvidence.admiralty.reliabilityLabel}</span>
                </div>
                <div className="bg-slate-950 p-2.5 rounded-lg border border-slate-850">
                  <span className="text-slate-400 block text-[10px]">Credibility (1-6):</span>
                  <span className="font-bold text-slate-200">{selectedEvidence.admiralty.credibilityLabel}</span>
                </div>
                <div className="bg-slate-950 p-2.5 rounded-lg border border-slate-850">
                  <span className="text-slate-400 block text-[10px]">Observed Campaigns:</span>
                  <span className="font-mono font-bold text-amber-400">{selectedEvidence.campaignCount}</span>
                </div>
              </div>

              {selectedEvidence.analystNotes && (
                <div className="space-y-1">
                  <span className="text-[10px] font-bold uppercase tracking-wider text-slate-400">Analyst Commentary</span>
                  <p className="bg-slate-950/80 p-3 rounded-lg border border-slate-850 text-slate-300 italic">
                    {selectedEvidence.analystNotes}
                  </p>
                </div>
              )}
            </div>

            <div className="border-t border-slate-800 px-5 py-3 flex justify-end bg-slate-950 rounded-b-xl">
              <button
                onClick={() => setSelectedEvidence(null)}
                className="bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-bold py-1.5 px-4 rounded-lg cursor-pointer"
              >
                Close Inspector
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ANALYST OVERRIDE FORM MODAL */}
      {showOverrideModal && (
        <div className="fixed inset-0 bg-slate-950/85 backdrop-blur-xs flex items-center justify-center p-4 z-50 animate-fadeIn">
          <div className="bg-slate-900 border border-slate-800 rounded-xl w-full max-w-lg p-5 space-y-4 shadow-2xl">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                <Edit3 size={15} className="text-amber-400" />
                Analyst Attribution Override
              </h3>
              <button onClick={() => setShowOverrideModal(false)} className="text-slate-400 hover:text-slate-200">
                <X size={16} />
              </button>
            </div>

            <div className="space-y-3 text-xs">
              <div className="space-y-1">
                <label className="text-[10px] font-bold uppercase tracking-wider text-slate-400">Target Lifecycle Status</label>
                <select
                  value={overrideVerdict}
                  onChange={(e) => setOverrideVerdict(e.target.value as any)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2 text-slate-200 font-semibold"
                >
                  <option value="ANALYST_CONFIRMED">ANALYST CONFIRMED</option>
                  <option value="HIGH_CONFIDENCE_ATTRIBUTION">HIGH CONFIDENCE ATTRIBUTION</option>
                  <option value="PROBABLE_ATTRIBUTION">PROBABLE ATTRIBUTION</option>
                  <option value="CANDIDATE_ATTRIBUTION">CANDIDATE ATTRIBUTION</option>
                  <option value="ACTIVITY_CLUSTER">ACTIVITY CLUSTER (UNATTRIBUTED)</option>
                  <option value="UNDETERMINED">ATTRIBUTION UNDETERMINED</option>
                </select>
              </div>

              <div className="space-y-1">
                <label className="text-[10px] font-bold uppercase tracking-wider text-slate-400">Candidate Threat Actor</label>
                <input
                  type="text"
                  value={overrideCandidate}
                  onChange={(e) => setOverrideCandidate(e.target.value)}
                  placeholder="e.g. Aqua Blizzard (Gamaredon Group)"
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2 text-slate-200 font-semibold"
                />
              </div>

              <div className="space-y-1">
                <label className="text-[10px] font-bold uppercase tracking-wider text-slate-400">Mandatory Analytical Justification</label>
                <textarea
                  value={overrideReason}
                  onChange={(e) => setOverrideReason(e.target.value)}
                  rows={3}
                  placeholder="State the evidence-first rationale for overriding the AI attribution assessment..."
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2 text-slate-200 resize-none font-medium"
                />
              </div>

              <div className="space-y-1">
                <label className="text-[10px] font-bold uppercase tracking-wider text-slate-400">Analyst Sign-off Name</label>
                <input
                  type="text"
                  value={overrideAnalystName}
                  onChange={(e) => setOverrideAnalystName(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2 text-slate-200 font-semibold"
                />
              </div>
            </div>

            <div className="flex justify-end gap-2 pt-2 border-t border-slate-800">
              <button
                onClick={() => setShowOverrideModal(false)}
                className="bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-bold py-1.5 px-3 rounded-lg cursor-pointer"
              >
                Cancel
              </button>
              <button
                onClick={handleSubmitOverride}
                disabled={!overrideReason.trim()}
                className="bg-amber-500 hover:bg-amber-600 disabled:opacity-40 text-slate-950 text-xs font-bold py-1.5 px-4 rounded-lg cursor-pointer transition-colors shadow-sm"
              >
                Apply Override
              </button>
            </div>
          </div>
        </div>
      )}

      {/* EVIDENCE BASELINES MODAL */}
      {showBaselineModal && (
        <div className="fixed inset-0 bg-slate-950/85 backdrop-blur-xs flex items-center justify-center p-4 z-50 animate-fadeIn">
          <div className="bg-slate-900 border border-slate-800 rounded-xl w-full max-w-3xl max-h-[85vh] flex flex-col shadow-2xl">
            <div className="border-b border-slate-800 px-5 py-3.5 flex justify-between items-center bg-slate-950 rounded-t-xl">
              <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                <Sliders size={16} className="text-sky-400" />
                Organizational Evidence Scoring Baselines
              </h3>
              <button onClick={() => setShowBaselineModal(false)} className="text-slate-400 hover:text-slate-200">
                <X size={16} />
              </button>
            </div>

            <div className="p-5 overflow-y-auto space-y-3 text-xs">
              <p className="text-slate-400">
                Configurable defaults ensure IP addresses, commodity LOLBins, and bespoke loaders receive realistic attribution weighting.
              </p>
              <div className="space-y-2">
                {baselines.map((b, idx) => (
                  <div key={idx} className="bg-slate-950 p-3 rounded-lg border border-slate-850 space-y-1">
                    <div className="flex items-center justify-between">
                      <span className="font-bold text-slate-200">{b.evidenceType}</span>
                      <span className="text-[10px] font-mono text-sky-400 bg-slate-900 px-1.5 py-0.5 rounded">
                        Default Admiralty: [{b.defaultReliability}{b.defaultCredibility}]
                      </span>
                    </div>
                    <p className="text-[11px] text-slate-400">{b.justification}</p>
                  </div>
                ))}
              </div>
            </div>

            <div className="border-t border-slate-800 px-5 py-3 flex justify-end bg-slate-950 rounded-b-xl">
              <button
                onClick={() => setShowBaselineModal(false)}
                className="bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-bold py-1.5 px-4 rounded-lg cursor-pointer"
              >
                Close Baselines
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
