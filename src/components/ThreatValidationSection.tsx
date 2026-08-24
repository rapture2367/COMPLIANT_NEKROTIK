import React, { useState } from "react";
import {
  ShieldAlert,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  HelpCircle,
  Cpu,
  Terminal,
  Code2,
  GitCompare,
  Copy,
  Check,
  Zap,
  ArrowRight,
  Layers,
  FileSearch,
  Sparkles,
  Shield,
  Activity,
  AlertOctagon,
  ChevronRight
} from "lucide-react";
import {
  ThreatValidationAssessment,
  ExecutionVerdict,
  ViabilityVerdict,
  DetectionRuleQuality
} from "../types";
import { createAutoDetectionImprovement } from "../utils/detectionImprovementTracker";

interface ThreatValidationSectionProps {
  assessment?: ThreatValidationAssessment;
  caseId?: string;
  onAskCopilot?: (question: string) => void;
}

export const ThreatValidationSection: React.FC<ThreatValidationSectionProps> = ({
  assessment,
  caseId = "CAS-INVESTIGATION",
  onAskCopilot
}) => {
  const [activeTab, setActiveTab] = useState<"execution" | "viability" | "detection" | "reasoning">("execution");
  const [showRuleCode, setShowRuleCode] = useState<boolean>(true);
  const [copiedSummary, setCopiedSummary] = useState<boolean>(false);

  if (!assessment) {
    return null;
  }

  const data = assessment;

  // Helper formatting for verdicts
  const getExecutionBadge = (verdict: ExecutionVerdict) => {
    switch (verdict) {
      case "EXECUTED_SUCCESSFULLY":
        return {
          label: "EXECUTED SUCCESSFULLY",
          bg: "bg-red-500/15 border-red-500/40 text-red-400",
          icon: <XCircle size={14} className="text-red-400 shrink-0" />
        };
      case "EXECUTION_ATTEMPTED":
        return {
          label: "EXECUTION ATTEMPTED",
          bg: "bg-amber-500/15 border-amber-500/40 text-amber-400",
          icon: <AlertTriangle size={14} className="text-amber-400 shrink-0" />
        };
      case "EXECUTION_BLOCKED":
        return {
          label: "EXECUTION BLOCKED / PREVENTED",
          bg: "bg-emerald-500/15 border-emerald-500/40 text-emerald-400",
          icon: <CheckCircle2 size={14} className="text-emerald-400 shrink-0" />
        };
      case "EXECUTION_FAILED":
        return {
          label: "EXECUTION FAILED",
          bg: "bg-sky-500/15 border-sky-500/40 text-sky-400",
          icon: <Shield size={14} className="text-sky-400 shrink-0" />
        };
      case "NO_EXECUTION_EVIDENCE":
        return {
          label: "NO EXECUTION EVIDENCE",
          bg: "bg-slate-800 border-slate-700 text-slate-300",
          icon: <FileSearch size={14} className="text-slate-400 shrink-0" />
        };
      default:
        return {
          label: "INSUFFICIENT EVIDENCE",
          bg: "bg-slate-800 border-slate-700 text-slate-400",
          icon: <HelpCircle size={14} className="text-slate-400 shrink-0" />
        };
    }
  };

  const getViabilityBadge = (verdict: ViabilityVerdict) => {
    switch (verdict) {
      case "VIABLE":
        return {
          label: "THREAT IS VIABLE",
          bg: "bg-amber-500/15 border-amber-500/40 text-amber-400",
          icon: <Zap size={14} className="text-amber-400 shrink-0" />
        };
      case "PARTIALLY_VIABLE":
        return {
          label: "PARTIALLY VIABLE",
          bg: "bg-sky-500/15 border-sky-500/40 text-sky-400",
          icon: <AlertOctagon size={14} className="text-sky-400 shrink-0" />
        };
      case "NOT_VIABLE":
        return {
          label: "NOT VIABLE ON TARGET",
          bg: "bg-emerald-500/15 border-emerald-500/40 text-emerald-400",
          icon: <CheckCircle2 size={14} className="text-emerald-400 shrink-0" />
        };
      default:
        return {
          label: "UNKNOWN / INSUFFICIENT EVIDENCE",
          bg: "bg-slate-800 border-slate-700 text-slate-400",
          icon: <HelpCircle size={14} className="text-slate-400 shrink-0" />
        };
    }
  };

  const getRuleQualityBadge = (quality: DetectionRuleQuality) => {
    switch (quality) {
      case "EFFECTIVE":
        return {
          label: "EFFECTIVE & WELL-SCOPED",
          bg: "bg-emerald-500/15 border-emerald-500/40 text-emerald-400"
        };
      case "NEEDS_IMPROVEMENT":
        return {
          label: "NEEDS IMPROVEMENT",
          bg: "bg-amber-500/15 border-amber-500/40 text-amber-400"
        };
      case "TOO_BROAD":
        return {
          label: "TOO BROAD (FP RISK)",
          bg: "bg-red-500/15 border-red-500/40 text-red-400"
        };
      case "TOO_NARROW":
        return {
          label: "TOO NARROW (FN RISK)",
          bg: "bg-purple-500/15 border-purple-500/40 text-purple-400"
        };
      default:
        return {
          label: "HIGH FP RISK",
          bg: "bg-amber-500/15 border-amber-500/40 text-amber-400"
        };
    }
  };

  const execBadge = getExecutionBadge(data.execution.verdict);
  const viabBadge = getViabilityBadge(data.viability.verdict);
  const ruleBadge = getRuleQualityBadge(data.detection.current_rule_quality);

  const handleCopySummary = () => {
    const text = `Threat Validation:
Execution: ${data.execution.verdict} (Confidence: ${Math.round(data.execution.confidence * 100)}%)
Viability: ${data.viability.verdict} (Confidence: ${Math.round(data.viability.confidence * 100)}%)
Detection Rule: ${data.detection.current_rule_quality}

Primary recommendation:
${data.detection.recommendations?.[0]?.recommendation || "Correlate process execution status with alert creation."}

Evidence gaps:
${data.evidence_gaps.length > 0 ? data.evidence_gaps.join("; ") : "None identified."}`;

    navigator.clipboard.writeText(text);
    setCopiedSummary(true);
    setTimeout(() => setCopiedSummary(false), 2000);
  };

  return (
    <section className="space-y-5 bg-slate-950/40 border border-slate-800 rounded-2xl p-6 shadow-xs text-slate-200">
      {/* Header Banner */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-800/60 pb-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <span className="text-[10px] font-black tracking-widest uppercase text-sky-400 bg-sky-500/10 border border-sky-500/20 px-2 py-0.5 rounded">
              DETERMINISTIC SOC PIPELINE
            </span>
            <span className="text-[10px] font-semibold text-slate-400 flex items-center gap-1 font-mono">
              <Sparkles size={11} className="text-amber-400" /> Evidence → Analysis → Verdict
            </span>
          </div>
          <h3 className="text-base font-extrabold text-slate-100 flex items-center gap-2">
            <ShieldAlert size={18} className="text-amber-400 shrink-0" />
            Detection Validation & Threat Viability Assessment
          </h3>
          <p className="text-xs text-slate-400">
            Three independent, evidence-driven assessments (Execution, Viability, YARA-L Rule) to determine true impact without alert bias.
          </p>
        </div>

        <button
          onClick={handleCopySummary}
          className="self-start sm:self-center bg-slate-900 hover:bg-slate-850 text-slate-200 border border-slate-850 text-xs font-bold px-3 py-1.5 rounded-lg flex items-center gap-1.5 transition-colors cursor-pointer shrink-0"
          title="Copy concise threat validation summary for Work Diary"
        >
          {copiedSummary ? <Check size={14} className="text-emerald-400" /> : <Copy size={14} className="text-sky-400" />}
          <span>{copiedSummary ? "Copied Summary!" : "Copy Work Diary Summary"}</span>
        </button>
      </div>

      {/* Safety Directive Banner */}
      <div className="bg-amber-500/5 border border-amber-500/10 p-3.5 rounded-xl flex items-start gap-2.5 text-xs">
        <AlertTriangle size={16} className="text-amber-400 shrink-0 mt-0.5" />
        <div className="space-y-0.5 text-slate-300 leading-relaxed font-mono">
          <strong className="text-amber-300 font-bold">Evidence-Driven Constraint: </strong>
          Alert existence ≠ Threat execution. Malware presence ≠ Target compromise. All conclusions strictly require observed telemetry proof.
        </div>
      </div>

      {/* 3 Independent Assessment Top Grid */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
        {/* Card 1: Execution */}
        <div
          onClick={() => setActiveTab("execution")}
          className={`p-4 rounded-xl border transition-all cursor-pointer ${
            activeTab === "execution"
              ? "bg-slate-900/80 border-sky-500/30 shadow-xs ring-1 ring-sky-500/10"
              : "bg-slate-950/50 border-slate-800/80 hover:border-slate-700/80"
          }`}
        >
          <div className="flex items-center justify-between mb-2">
            <span className="text-[10px] font-extrabold uppercase tracking-wider text-slate-400 flex items-center gap-1">
              <Terminal size={12} className="text-sky-400" /> 1. Threat Execution
            </span>
            <span className="text-[10px] font-mono text-slate-400 font-bold bg-slate-950 px-1.5 py-0.5 rounded border border-slate-850">
              Conf: {Math.round(data.execution.confidence * 100)}%
            </span>
          </div>
          <div className={`text-xs font-extrabold px-2.5 py-1 rounded border flex items-center gap-1.5 mb-2 ${execBadge.bg}`}>
            {execBadge.icon}
            <span className="truncate">{execBadge.label}</span>
          </div>
          <p className="text-[11px] text-slate-400 line-clamp-2 leading-relaxed italic font-mono">
            &quot;{data.execution.reasoning}&quot;
          </p>
        </div>

        {/* Card 2: Viability */}
        <div
          onClick={() => setActiveTab("viability")}
          className={`p-4 rounded-xl border transition-all cursor-pointer ${
            activeTab === "viability"
              ? "bg-slate-900/80 border-sky-500/30 shadow-xs ring-1 ring-sky-500/10"
              : "bg-slate-950/50 border-slate-800/80 hover:border-slate-700/80"
          }`}
        >
          <div className="flex items-center justify-between mb-2">
            <span className="text-[10px] font-extrabold uppercase tracking-wider text-slate-400 flex items-center gap-1">
              <Cpu size={12} className="text-amber-400" /> 2. Target Viability
            </span>
            <span className="text-[10px] font-mono text-slate-400 font-bold bg-slate-950 px-1.5 py-0.5 rounded border border-slate-850">
              Conf: {Math.round(data.viability.confidence * 100)}%
            </span>
          </div>
          <div className={`text-xs font-extrabold px-2.5 py-1 rounded border flex items-center gap-1.5 mb-2 ${viabBadge.bg}`}>
            {viabBadge.icon}
            <span className="truncate">{viabBadge.label}</span>
          </div>
          <p className="text-[11px] text-slate-400 line-clamp-2 leading-relaxed italic font-mono">
            &quot;{data.viability.reasoning}&quot;
          </p>
        </div>

        {/* Card 3: Detection Rule */}
        <div
          onClick={() => setActiveTab("detection")}
          className={`p-4 rounded-xl border transition-all cursor-pointer ${
            activeTab === "detection"
              ? "bg-slate-900/80 border-sky-500/30 shadow-xs ring-1 ring-sky-500/10"
              : "bg-slate-950/50 border-slate-800/80 hover:border-slate-700/80"
          }`}
        >
          <div className="flex items-center justify-between mb-2">
            <span className="text-[10px] font-extrabold uppercase tracking-wider text-slate-400 flex items-center gap-1">
              <Code2 size={12} className="text-emerald-400" /> 3. YARA-L Rule
            </span>
            <span className="text-[10px] font-mono text-slate-400 font-bold bg-slate-950 px-1.5 py-0.5 rounded border border-slate-850">
              FP: {data.detection.false_positive_risk}
            </span>
          </div>
          <div className={`text-xs font-extrabold px-2.5 py-1 rounded border flex items-center gap-1.5 mb-2 ${ruleBadge.bg}`}>
            <ShieldAlert size={14} className="shrink-0" />
            <span className="truncate">{ruleBadge.label}</span>
          </div>
          <p className="text-[11px] text-slate-400 line-clamp-2 leading-relaxed italic font-mono">
            &quot;Rule: {data.detection.rule_name}&quot;
          </p>
        </div>
      </div>

      {/* Tabs Navigation (Segmented Control) */}
      <div className="bg-slate-900/40 p-1 rounded-xl flex items-center gap-1 overflow-x-auto max-w-full border border-slate-800/60 mt-1 mb-2">
        <button
          onClick={() => setActiveTab("execution")}
          className={`text-xs font-bold px-3.5 py-1.5 rounded-lg transition-all cursor-pointer flex items-center gap-1.5 whitespace-nowrap ${
            activeTab === "execution"
              ? "bg-slate-850 text-sky-400 shadow-xs border border-slate-750/30"
              : "text-slate-400 hover:text-slate-200"
          }`}
        >
          <Terminal size={13} /> Threat Execution
        </button>
        <button
          onClick={() => setActiveTab("viability")}
          className={`text-xs font-bold px-3.5 py-1.5 rounded-lg transition-all cursor-pointer flex items-center gap-1.5 whitespace-nowrap ${
            activeTab === "viability"
              ? "bg-slate-850 text-amber-400 shadow-xs border border-slate-750/30"
              : "text-slate-400 hover:text-slate-200"
          }`}
        >
          <Cpu size={13} /> Target Viability
        </button>
        <button
          onClick={() => setActiveTab("detection")}
          className={`text-xs font-bold px-3.5 py-1.5 rounded-lg transition-all cursor-pointer flex items-center gap-1.5 whitespace-nowrap ${
            activeTab === "detection"
              ? "bg-slate-850 text-emerald-400 shadow-xs border border-slate-750/30"
              : "text-slate-400 hover:text-slate-200"
          }`}
        >
          <Code2 size={13} /> YARA-L Rule
        </button>
        <button
          onClick={() => setActiveTab("reasoning")}
          className={`text-xs font-bold px-3.5 py-1.5 rounded-lg transition-all cursor-pointer flex items-center gap-1.5 whitespace-nowrap ${
            activeTab === "reasoning"
              ? "bg-slate-850 text-purple-400 shadow-xs border border-slate-750/30"
              : "text-slate-400 hover:text-slate-200"
          }`}
        >
          <Layers size={13} /> Evidence & Gaps
        </button>
      </div>

      {/* Tab 1: Execution Assessment */}
      {activeTab === "execution" && (
        <div className="space-y-4 pt-1 animate-fadeIn">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {/* Verdict Box */}
            <div className="bg-slate-900/40 border border-slate-800/80 p-4 rounded-xl space-y-3">
              <span className="text-[10px] font-extrabold uppercase tracking-wider text-slate-400 block">
                Execution Verdict Determination
              </span>
              <div className="flex items-center gap-3">
                <div className={`text-xs font-extrabold px-3 py-1.5 rounded-lg border flex items-center gap-2 ${execBadge.bg}`}>
                  {execBadge.icon}
                  <span>{execBadge.label}</span>
                </div>
                <div className="text-xs font-mono text-slate-300">
                  Confidence Score: <strong className="text-sky-400 font-bold">{Math.round(data.execution.confidence * 100)}%</strong>
                </div>
              </div>

              <div className="border-t border-slate-800 pt-3 space-y-1.5 text-xs">
                <div className="flex justify-between">
                  <span className="text-slate-400">Executing Process:</span>
                  <span className="font-mono text-slate-200 font-semibold">{data.execution.executing_process || "N/A"}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">Parent Process:</span>
                  <span className="font-mono text-slate-200">{data.execution.parent_process || "N/A"}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">Execution Time:</span>
                  <span className="font-mono text-slate-300">{data.execution.execution_time || "N/A"}</span>
                </div>
                {data.execution.command_line && (
                  <div className="pt-1">
                    <span className="text-slate-400 block mb-1">Observed Command Line:</span>
                    <code className="block bg-slate-950 p-2 rounded border border-slate-800 font-mono text-[11px] text-amber-300 break-all">
                      {data.execution.command_line}
                    </code>
                  </div>
                )}
              </div>
            </div>

            {/* Execution Chain Visual */}
            <div className="bg-slate-900/60 border border-slate-800 p-4 rounded-xl space-y-3">
              <span className="text-[10px] font-extrabold uppercase tracking-wider text-slate-400 block">
                Observed Execution Chain Sequence
              </span>
              {data.execution.execution_chain && data.execution.execution_chain.length > 0 ? (
                <div className="space-y-2 pt-1">
                  {data.execution.execution_chain.map((step, idx) => (
                    <div key={idx} className="flex items-center gap-2 text-xs">
                      <span className="w-5 h-5 rounded-full bg-slate-950 border border-slate-800 text-sky-400 font-mono font-bold text-[10px] flex items-center justify-center shrink-0">
                        {idx + 1}
                      </span>
                      <div className="bg-slate-950 border border-slate-800 p-2 rounded-lg flex-1 text-slate-300 font-mono text-[11px]">
                        {step}
                      </div>
                      {idx < data.execution.execution_chain!.length - 1 && (
                        <ChevronRight size={12} className="text-slate-600 shrink-0" />
                      )}
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-xs text-slate-500 italic">No execution chain recorded.</p>
              )}
            </div>
          </div>

          {/* Reasoning & Telemetry Evidence */}
          <div className="bg-slate-900/40 border border-slate-800 p-4 rounded-xl space-y-3">
            <span className="text-[10px] font-extrabold uppercase tracking-wider text-slate-400 block">
              Evidence-Based Execution Analysis
            </span>
            <p className="text-xs text-slate-300 leading-relaxed font-mono bg-slate-950 p-3 rounded-lg border border-slate-800">
              {data.execution.reasoning}
            </p>

            <div className="space-y-2 pt-1">
              <span className="text-[10px] font-bold uppercase text-slate-400 block">
                Supporting Telemetry Proofs ({data.execution.evidence.length})
              </span>
              <ul className="space-y-1.5">
                {data.execution.evidence.map((ev, i) => (
                  <li key={i} className="text-xs text-slate-300 bg-slate-950/80 border border-slate-800 p-2 rounded-lg flex items-start gap-2 font-mono">
                    <CheckCircle2 size={13} className="text-emerald-400 shrink-0 mt-0.5" />
                    <span>{ev}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </div>
      )}

      {/* Tab 2: Threat Viability Assessment */}
      {activeTab === "viability" && (
        <div className="space-y-4 pt-1 animate-fadeIn">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {/* Viability Status & OS Environment */}
            <div className="bg-slate-900/60 border border-slate-800 p-4 rounded-xl space-y-3">
              <span className="text-[10px] font-extrabold uppercase tracking-wider text-slate-400 block">
                Target Environment Prerequisites
              </span>
              <div className="flex items-center gap-3">
                <div className={`text-xs font-extrabold px-3 py-1.5 rounded-lg border flex items-center gap-2 ${viabBadge.bg}`}>
                  {viabBadge.icon}
                  <span>{viabBadge.label}</span>
                </div>
                <div className="text-xs font-mono text-slate-300">
                  Confidence Score: <strong className="text-amber-400 font-bold">{Math.round(data.viability.confidence * 100)}%</strong>
                </div>
              </div>

              <div className="border-t border-slate-800 pt-3 space-y-2 text-xs">
                <div className="bg-slate-950 p-2.5 rounded-lg border border-slate-800 space-y-1">
                  <span className="text-[10px] text-slate-400 font-bold uppercase block">Target Host Environment:</span>
                  <p className="font-mono text-slate-200 font-bold text-xs">{data.viability.target_os || "Windows Host"}</p>
                  <p className="text-[11px] text-slate-400 font-mono">
                    Required Privileges: <strong className="text-amber-300">{data.viability.required_privileges || "Standard User"}</strong>
                  </p>
                </div>
              </div>
            </div>

            {/* Satisfied vs Missing Conditions */}
            <div className="bg-slate-900/60 border border-slate-800 p-4 rounded-xl space-y-3">
              <span className="text-[10px] font-extrabold uppercase tracking-wider text-slate-400 block">
                Prerequisite Validation Matrix
              </span>

              <div className="space-y-2">
                <span className="text-[10px] font-bold text-emerald-400 uppercase block">Satisfied / Matching Conditions</span>
                <div className="space-y-1">
                  {data.viability.satisfied_conditions.map((sc, i) => (
                    <div key={i} className="text-[11px] bg-slate-950 border border-emerald-500/20 p-2 rounded text-slate-300 flex items-center gap-2 font-mono">
                      <CheckCircle2 size={12} className="text-emerald-400 shrink-0" />
                      <span>{sc}</span>
                    </div>
                  ))}
                </div>

                {data.viability.missing_conditions.length > 0 && (
                  <>
                    <span className="text-[10px] font-bold text-red-400 uppercase block pt-1">Missing Prerequisites / Evasion Failures</span>
                    <div className="space-y-1">
                      {data.viability.missing_conditions.map((mc, i) => (
                        <div key={i} className="text-[11px] bg-slate-950 border border-red-500/20 p-2 rounded text-slate-300 flex items-center gap-2 font-mono">
                          <XCircle size={12} className="text-red-400 shrink-0" />
                          <span>{mc}</span>
                        </div>
                      ))}
                    </div>
                  </>
                )}
              </div>
            </div>
          </div>

          {/* Viability Narrative */}
          <div className="bg-slate-900/40 border border-slate-800 p-4 rounded-xl space-y-2">
            <span className="text-[10px] font-extrabold uppercase tracking-wider text-slate-400 block">
              Threat Viability Determination Narrative
            </span>
            <p className="text-xs text-slate-300 leading-relaxed font-mono bg-slate-950 p-3 rounded-lg border border-slate-800">
              {data.viability.reasoning}
            </p>
          </div>
        </div>
      )}

      {/* Tab 3: Detection Rule Improvement & Proposed Rule Proposal */}
      {activeTab === "detection" && (
        <div className="space-y-4 pt-1 animate-fadeIn">
          {/* Rule Quality Summary */}
          <div className="bg-slate-900/60 border border-slate-800 p-4 rounded-xl space-y-3">
            <div className="flex items-center justify-between flex-wrap gap-2">
              <div>
                <span className="text-[10px] font-extrabold uppercase tracking-wider text-slate-400 block">Current Rule Assessment</span>
                <h4 className="text-sm font-bold text-slate-100 font-mono mt-0.5">{data.detection.rule_name}</h4>
              </div>
              <div className="flex items-center gap-2">
                <span className="text-[10px] font-mono font-bold bg-slate-950 text-sky-400 px-2 py-1 rounded border border-slate-800">
                  Lang: {data.detection.rule_language}
                </span>
                <div className={`text-xs font-extrabold px-3 py-1 rounded border ${ruleBadge.bg}`}>
                  {ruleBadge.label}
                </div>
              </div>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 pt-2 border-t border-slate-800">
              <div className="bg-slate-950 p-2.5 rounded border border-slate-800 text-center">
                <span className="text-[9px] font-bold text-slate-500 uppercase block">False Positive Risk</span>
                <span className="text-xs font-extrabold text-amber-400 font-mono">{data.detection.false_positive_risk}</span>
              </div>
              <div className="bg-slate-950 p-2.5 rounded border border-slate-800 text-center flex flex-col justify-between">
                <div>
                  <span className="text-[9px] font-bold text-slate-500 uppercase block">False Negative Risk</span>
                  <span className="text-xs font-extrabold text-red-400 font-mono">{data.detection.false_negative_risk}</span>
                </div>
              </div>
              <div className="bg-slate-950 p-2.5 rounded border border-slate-800 text-center">
                <span className="text-[9px] font-bold text-slate-500 uppercase block">Rule Specificity</span>
                <span className="text-xs font-extrabold text-sky-400 font-mono">Moderate</span>
              </div>
              <div className="bg-slate-950 p-2.5 rounded border border-slate-800 text-center">
                <span className="text-[9px] font-bold text-slate-500 uppercase block">Historical Metric</span>
                <span className="text-xs font-extrabold text-slate-400 font-mono">NOT_MEASURED</span>
              </div>
            </div>

            <div className="pt-2 border-t border-slate-800 flex justify-end">
              <button
                type="button"
                onClick={() => {
                  createAutoDetectionImprovement({
                    caseId: caseId || "CAS_DETECTION",
                    caseTitle: "Threat Validation Detection Gap Review",
                    threatValidation: data
                  });
                  alert("FN Detection Improvement record generated for this case! View it in the Final Report tab.");
                }}
                className="bg-red-500/20 hover:bg-red-500/30 text-red-300 border border-red-500/40 text-xs font-bold px-3 py-1.5 rounded-lg flex items-center gap-1.5 transition-colors cursor-pointer"
              >
                <ShieldAlert size={13} className="text-red-400" />
                <span>Create Detection Improvement Entry (FN Record)</span>
              </button>
            </div>
          </div>

          {/* Recommendations List */}
          <div className="bg-slate-900/60 border border-slate-800 p-4 rounded-xl space-y-3">
            <span className="text-[10px] font-extrabold uppercase tracking-wider text-slate-400 block">
              Detection Improvement Recommendations
            </span>

            <div className="space-y-2">
              {data.detection.recommendations.map((rec, i) => (
                <div key={i} className="bg-slate-950 border border-slate-800 p-3 rounded-lg space-y-1 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-bold text-slate-200">{rec.recommendation}</span>
                    <span className={`text-[9px] font-extrabold px-2 py-0.5 rounded font-mono ${
                      rec.priority === "HIGH"
                        ? "bg-red-500/15 border border-red-500/30 text-red-400"
                        : "bg-amber-500/15 border border-amber-500/30 text-amber-400"
                    }`}>
                      {rec.priority} PRIORITY
                    </span>
                  </div>
                  <p className="text-slate-400 text-[11px]">{rec.reason}</p>
                  <p className="text-emerald-400 text-[10px] font-mono font-semibold pt-0.5">
                    Expected Effect: {rec.expected_effect}
                  </p>
                </div>
              ))}
            </div>
          </div>

          {/* Proposed Rule Improvement Pipeline & Syntax Comparison */}
          <div className="bg-slate-900/80 border border-emerald-500/30 p-4 rounded-xl space-y-4">
            {/* Visual Workflow Flow */}
            <div className="flex items-center justify-between bg-slate-950 p-3 rounded-lg border border-slate-800 overflow-x-auto gap-2">
              <div className="text-[10px] font-extrabold font-mono text-slate-400 bg-slate-900 px-2 py-1 rounded border border-slate-800 shrink-0">
                CURRENT RULE
              </div>
              <ArrowRight size={14} className="text-slate-600 shrink-0" />
              <div className="text-[10px] font-extrabold font-mono text-amber-400 bg-amber-500/10 px-2 py-1 rounded border border-amber-500/20 shrink-0">
                ANALYSIS
              </div>
              <ArrowRight size={14} className="text-slate-600 shrink-0" />
              <div className="text-[10px] font-extrabold font-mono text-red-400 bg-red-500/10 px-2 py-1 rounded border border-red-500/20 shrink-0">
                IDENTIFIED WEAKNESSES
              </div>
              <ArrowRight size={14} className="text-slate-600 shrink-0" />
              <div className="text-[10px] font-extrabold font-mono text-emerald-400 bg-emerald-500/10 px-2 py-1 rounded border border-emerald-500/20 shrink-0">
                PROPOSED IMPROVEMENT
              </div>
              <ArrowRight size={14} className="text-slate-600 shrink-0" />
              <div className="text-[10px] font-extrabold font-mono text-sky-400 bg-sky-500/10 px-2 py-1 rounded border border-sky-500/20 shrink-0">
                VALIDATION REQUIRED
              </div>
            </div>

            {/* Code Comparison Toggle */}
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-bold text-emerald-400 flex items-center gap-1.5">
                  <GitCompare size={14} /> Proposed YARA-L Rule Logic Improvement
                </span>
                <button
                  onClick={() => setShowRuleCode(!showRuleCode)}
                  className="text-[10px] font-bold text-sky-400 hover:text-sky-300 font-mono cursor-pointer"
                >
                  {showRuleCode ? "Hide Rule Syntax" : "Show YARA-L Rule Syntax"}
                </button>
              </div>

              {showRuleCode && (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-1">
                  {/* Current Rule Code */}
                  <div className="space-y-1">
                    <span className="text-[10px] font-bold text-slate-400 uppercase font-mono block">Current Rule (Uncorrelated)</span>
                    <pre className="bg-slate-950 p-3 rounded-lg border border-slate-800 text-[11px] font-mono text-slate-300 overflow-x-auto max-h-60">
                      <code>{data.detection.current_rule_code}</code>
                    </pre>
                  </div>

                  {/* Proposed Rule Code */}
                  <div className="space-y-1">
                    <span className="text-[10px] font-bold text-emerald-400 uppercase font-mono block">Proposed Improved Rule (Correlated)</span>
                    <pre className="bg-slate-950 p-3 rounded-lg border border-emerald-500/30 text-[11px] font-mono text-emerald-300 overflow-x-auto max-h-60">
                      <code>{data.detection.proposed_rule_code}</code>
                    </pre>
                  </div>
                </div>
              )}

              {/* What Changed Summary */}
              {data.detection.proposed_rule_changes && (
                <div className="bg-slate-950 p-3 rounded-lg border border-slate-800 space-y-1.5 text-xs">
                  <span className="text-[10px] font-bold text-slate-400 uppercase block font-mono">
                    Key Improvements & Telemetry Dependencies
                  </span>
                  <ul className="list-disc list-inside space-y-1 text-slate-300 text-[11px]">
                    {data.detection.proposed_rule_changes.map((ch, idx) => (
                      <li key={idx}>{ch}</li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Tab 4: Evidence Categorization & Gaps */}
      {activeTab === "reasoning" && (
        <div className="space-y-4 pt-1 animate-fadeIn">
          {/* 4 Categorized Buckets */}
          {data.evidenceCategorization && (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              {/* Observed */}
              <div className="bg-slate-900/60 border border-slate-800 p-3.5 rounded-xl space-y-2">
                <span className="text-[10px] font-extrabold uppercase tracking-wider text-emerald-400 flex items-center gap-1 font-mono">
                  <CheckCircle2 size={12} /> Observed (Directly Supported by Telemetry)
                </span>
                <ul className="space-y-1">
                  {data.evidenceCategorization.observed.map((item, idx) => (
                    <li key={idx} className="text-xs text-slate-300 bg-slate-950 p-2 rounded border border-slate-850 font-mono">
                      {item}
                    </li>
                  ))}
                </ul>
              </div>

              {/* Derived */}
              <div className="bg-slate-900/60 border border-slate-800 p-3.5 rounded-xl space-y-2">
                <span className="text-[10px] font-extrabold uppercase tracking-wider text-sky-400 flex items-center gap-1 font-mono">
                  <Cpu size={12} /> Derived (Logically Derived Conclusions)
                </span>
                <ul className="space-y-1">
                  {data.evidenceCategorization.derived.map((item, idx) => (
                    <li key={idx} className="text-xs text-slate-300 bg-slate-950 p-2 rounded border border-slate-850 font-mono">
                      {item}
                    </li>
                  ))}
                </ul>
              </div>

              {/* Assumed */}
              <div className="bg-slate-900/60 border border-slate-800 p-3.5 rounded-xl space-y-2">
                <span className="text-[10px] font-extrabold uppercase tracking-wider text-amber-400 flex items-center gap-1 font-mono">
                  <AlertTriangle size={12} /> Assumed (Unconfirmed Conditions)
                </span>
                <ul className="space-y-1">
                  {data.evidenceCategorization.assumed.map((item, idx) => (
                    <li key={idx} className="text-xs text-slate-300 bg-slate-950 p-2 rounded border border-slate-850 font-mono">
                      {item}
                    </li>
                  ))}
                </ul>
              </div>

              {/* Unknown */}
              <div className="bg-slate-900/60 border border-slate-800 p-3.5 rounded-xl space-y-2">
                <span className="text-[10px] font-extrabold uppercase tracking-wider text-red-400 flex items-center gap-1 font-mono">
                  <XCircle size={12} /> Unknown (Evidence Gaps)
                </span>
                <ul className="space-y-1">
                  {data.evidenceCategorization.unknown.map((item, idx) => (
                    <li key={idx} className="text-xs text-slate-300 bg-slate-950 p-2 rounded border border-slate-850 font-mono">
                      {item}
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          )}

          {/* Overall Summary & Actions */}
          <div className="bg-slate-900/80 border border-slate-800 p-4 rounded-xl space-y-3">
            <span className="text-[10px] font-extrabold uppercase tracking-wider text-slate-400 block font-mono">
              Final Threat Validation Summary & Recommended Actions
            </span>
            <p className="text-xs text-slate-200 leading-relaxed font-semibold bg-slate-950 p-3 rounded-lg border border-slate-800">
              {data.overall_assessment}
            </p>

            {data.recommended_actions && data.recommended_actions.length > 0 && (
              <div className="space-y-1.5 pt-1">
                <span className="text-[10px] font-bold uppercase text-sky-400 block font-mono">Action Directives:</span>
                <ul className="space-y-1">
                  {data.recommended_actions.map((act, i) => (
                    <li key={i} className="text-xs text-slate-300 bg-slate-950 p-2 rounded border border-slate-850 flex items-center gap-2">
                      <ChevronRight size={12} className="text-sky-400 shrink-0" />
                      <span>{act}</span>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        </div>
      )}
    </section>
  );
};
