import React from "react";
import { IncidentReport, ReliabilityRecord, GapRecord, ConflictRecord } from "../types";
import { calculateAlertPriority } from "../utils/prioritization";
import { ShieldAlert, AlertTriangle, ShieldCheck, Activity, Info, ChevronRight, Zap, Target } from "lucide-react";

interface AlertPrioritizationModuleProps {
  report: IncidentReport;
  reliability: ReliabilityRecord[];
  gaps: GapRecord[];
  conflicts: ConflictRecord[];
  globalRegenerateReport?: any;
  className?: string;
}

export default function AlertPrioritizationModule({
  report,
  reliability = [],
  gaps = [],
  conflicts = [],
  globalRegenerateReport,
  className = ""
}: AlertPrioritizationModuleProps) {
  const prioritization = calculateAlertPriority(report, reliability, gaps, conflicts);

  const priorityColorClass =
    prioritization.calculatedPriority === "Critical"
      ? "bg-red-950/40 border-red-500/40 text-red-400"
      : prioritization.calculatedPriority === "High"
      ? "bg-amber-950/40 border-amber-500/40 text-amber-400"
      : prioritization.calculatedPriority === "Medium"
      ? "bg-sky-950/40 border-sky-500/40 text-sky-400"
      : "bg-slate-900 border-slate-700 text-slate-400";

  const priorityBadgeStyle =
    prioritization.calculatedPriority === "Critical"
      ? "bg-red-500 text-slate-950 shadow-red-500/30 shadow-lg font-black"
      : prioritization.calculatedPriority === "High"
      ? "bg-amber-500 text-slate-950 font-black"
      : prioritization.calculatedPriority === "Medium"
      ? "bg-sky-500 text-slate-950 font-black"
      : "bg-slate-700 text-slate-200 font-bold";

  return (
    <div className={`bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow-sm ${className}`} id="alert-prioritization-module">
      {/* Header ribbon */}
      <div className="border-b border-slate-800 bg-slate-950 px-5 py-3.5 flex items-center justify-between flex-wrap gap-2">
        <div className="flex items-center gap-2.5">
          <div className="w-7 h-7 rounded-lg bg-amber-500/10 border border-amber-500/20 flex items-center justify-center text-amber-400">
            <Zap size={16} />
          </div>
          <div>
            <h3 className="text-xs font-bold uppercase tracking-wider text-slate-100 flex items-center gap-1.5">
              Automated Alert Prioritization Module
            </h3>
            <p className="text-[10px] text-slate-400">
              Evaluates source reliability scoring & identified context gaps to determine incident priority
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <span className="text-[10px] font-mono text-slate-400">
            Priority Index: <strong className="text-slate-100 font-extrabold">{prioritization.score} / 100</strong>
          </span>
          <span className={`px-2.5 py-1 rounded-md text-xs uppercase tracking-wider flex items-center gap-1 ${priorityBadgeStyle}`}>
            {prioritization.calculatedPriority === "Critical" && <ShieldAlert size={14} className="animate-pulse" />}
            {prioritization.calculatedPriority === "High" && <AlertTriangle size={14} />}
            {prioritization.calculatedPriority === "Medium" && <Activity size={14} />}
            {prioritization.calculatedPriority === "Low" && <ShieldCheck size={14} />}
            <span>{prioritization.calculatedPriority} Priority</span>
          </span>
        </div>
      </div>

      {/* Main Grid: Priority Summary & Scoring Parameters */}
      <div className="p-5 space-y-4">
        
        {/* Top Metric Cards */}
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          
          {/* 1. Reliability Score Card */}
          <div className="bg-slate-950 border border-slate-850 p-3.5 rounded-xl space-y-2">
            <div className="flex justify-between items-center text-[10px] text-slate-400 uppercase font-bold tracking-wider">
              <span>Source Reliability Index</span>
              <Target size={13} className="text-sky-400" />
            </div>
            <div className="flex items-baseline gap-2">
              <span className="text-xl font-extrabold text-sky-400 font-mono">
                {prioritization.reliabilityScore}%
              </span>
              <span className="text-[10px] text-slate-400">
                ({reliability.length} Telemetry Source{reliability.length !== 1 ? "s" : ""})
              </span>
            </div>
            {/* Progress Bar */}
            <div className="w-full bg-slate-900 rounded-full h-1.5 overflow-hidden">
              <div
                className="bg-sky-400 h-1.5 rounded-full transition-all duration-500"
                style={{ width: `${prioritization.reliabilityScore}%` }}
              />
            </div>
            <p className="text-[9px] text-slate-400 font-medium truncate">
              Top Tier: {reliability[0]?.source || "Standard Telemetry"} ({reliability[0]?.reliability || "High"})
            </p>
          </div>

          {/* 2. Gap Scarcity Impact Card */}
          <div className="bg-slate-950 border border-slate-850 p-3.5 rounded-xl space-y-2">
            <div className="flex justify-between items-center text-[10px] text-slate-400 uppercase font-bold tracking-wider">
              <span>Telemetry Scarcity Gaps</span>
              <AlertTriangle size={13} className="text-amber-400" />
            </div>
            <div className="flex items-baseline gap-2">
              <span className="text-xl font-extrabold text-amber-400 font-mono">
                {gaps.length} Flagged
              </span>
              <span className="text-[10px] text-slate-400">
                ({prioritization.gapImpactScore}% Severity Impact)
              </span>
            </div>
            {/* Progress Bar */}
            <div className="w-full bg-slate-900 rounded-full h-1.5 overflow-hidden">
              <div
                className="bg-amber-400 h-1.5 rounded-full transition-all duration-500"
                style={{ width: `${Math.min(100, prioritization.gapImpactScore)}%` }}
              />
            </div>
            <p className="text-[9px] text-slate-400 font-medium truncate">
              {gaps[0] ? `Critical Gap: ${gaps[0].missing}` : "No critical context gaps"}
            </p>
          </div>

          {/* 3. Priority Outcome Summary Card */}
          <div className={`border p-3.5 rounded-xl space-y-2 ${priorityColorClass}`}>
            <div className="flex justify-between items-center text-[10px] uppercase font-bold tracking-wider">
              <span>Assigned Priority Level</span>
              <Zap size={13} />
            </div>
            <div className="text-xl font-black uppercase tracking-wide">
              {prioritization.calculatedPriority}
            </div>
            <p className="text-[10px] font-medium leading-tight">
              {prioritization.explanation}
            </p>
          </div>
        </div>

        {/* Prioritization Factors Weighting Breakdown */}
        <div className="space-y-2">
          <span className="text-[10px] font-bold uppercase tracking-wider text-slate-400 block font-mono">
            Calculation Weighting Factors Breakdown:
          </span>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
            {prioritization.factors.map((factor, idx) => (
              <div
                key={idx}
                className="bg-slate-950 border border-slate-850 p-2.5 rounded-lg flex items-center justify-between text-xs"
              >
                <div className="flex items-center gap-2 min-w-0">
                  <span
                    className={`w-2 h-2 rounded-full shrink-0 ${
                      factor.type === "positive"
                        ? "bg-emerald-400"
                        : factor.type === "warning"
                        ? "bg-amber-400"
                        : factor.type === "negative"
                        ? "bg-red-400"
                        : "bg-slate-400"
                    }`}
                  />
                  <span className="text-slate-200 font-medium text-[11px] truncate">
                    {factor.label}
                  </span>
                </div>
                <span className="text-[10px] font-mono font-bold text-sky-400 bg-sky-500/10 border border-sky-500/20 px-2 py-0.5 rounded shrink-0 ml-2">
                  {factor.impact}
                </span>
              </div>
            ))}
          </div>
        </div>

        {globalRegenerateReport ? (
          <div className="bg-slate-950 border border-slate-800 p-4 rounded-xl space-y-4 animate-fadeIn">
            <div className="flex items-center justify-between border-b border-slate-850 pb-2">
              <div className="flex items-center gap-2">
                <ShieldCheck size={16} className={globalRegenerateReport.status === 'PASSED' ? 'text-emerald-400' : 'text-red-400'} />
                <span className="font-extrabold text-slate-100 uppercase text-xs tracking-wider">
                  Payload Regeneration Report
                </span>
              </div>
              <span className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase tracking-wider ${globalRegenerateReport.status === 'PASSED' ? 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/30' : 'bg-red-500/20 text-red-400 border border-red-500/30'}`}>
                {globalRegenerateReport.status}
              </span>
            </div>
            
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              <div className="bg-slate-900 border border-slate-800 p-2.5 rounded-lg space-y-1">
                <div className="text-[9px] text-slate-400 font-bold uppercase tracking-wider">Original Records</div>
                <div className="text-sm font-black text-slate-200 font-mono">1 (Protected)</div>
              </div>
              <div className="bg-slate-900 border border-slate-800 p-2.5 rounded-lg space-y-1">
                <div className="text-[9px] text-slate-400 font-bold uppercase tracking-wider">Chunks</div>
                <div className="text-sm font-black text-sky-400 font-mono">{globalRegenerateReport.chunksValidated}</div>
              </div>
              <div className="bg-slate-900 border border-slate-800 p-2.5 rounded-lg space-y-1">
                <div className="text-[9px] text-slate-400 font-bold uppercase tracking-wider">Embeddings</div>
                <div className="text-sm font-black text-violet-400 font-mono">{globalRegenerateReport.embeddingsValidated}</div>
              </div>
              <div className="bg-slate-900 border border-slate-800 p-2.5 rounded-lg space-y-1">
                <div className="text-[9px] text-slate-400 font-bold uppercase tracking-wider">RAG Docs</div>
                <div className="text-sm font-black text-amber-400 font-mono">{globalRegenerateReport.ragValidated}</div>
              </div>
            </div>

            <div className="space-y-2">
              <span className="text-[10px] font-bold uppercase tracking-wider text-slate-400 block font-mono">
                Field Sanitization Metrics:
              </span>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                <div className="bg-indigo-500/10 border border-indigo-500/20 p-2 rounded-lg flex items-center justify-between">
                  <span className="text-[9px] text-indigo-300 font-bold uppercase">Masked</span>
                  <span className="text-xs font-mono font-bold text-indigo-400">{globalRegenerateReport.maskedFields}</span>
                </div>
                <div className="bg-rose-500/10 border border-rose-500/20 p-2 rounded-lg flex items-center justify-between">
                  <span className="text-[9px] text-rose-300 font-bold uppercase">Redacted</span>
                  <span className="text-xs font-mono font-bold text-rose-400">{globalRegenerateReport.redactedFields}</span>
                </div>
                <div className="bg-slate-800/50 border border-slate-700 p-2 rounded-lg flex items-center justify-between">
                  <span className="text-[9px] text-slate-300 font-bold uppercase">Removed</span>
                  <span className="text-xs font-mono font-bold text-slate-300">{globalRegenerateReport.removedFields}</span>
                </div>
                <div className="bg-emerald-500/10 border border-emerald-500/20 p-2 rounded-lg flex items-center justify-between">
                  <span className="text-[9px] text-emerald-300 font-bold uppercase">Preserved</span>
                  <span className="text-xs font-mono font-bold text-emerald-400">{globalRegenerateReport.preservedFields}</span>
                </div>
              </div>
            </div>
            
            {globalRegenerateReport.error && (
               <div className="bg-red-500/10 border border-red-500/30 p-2.5 rounded-lg text-[11px] text-red-300 font-mono">
                 <strong>Error details:</strong> {globalRegenerateReport.error}
               </div>
            )}
          </div>
        ) : (
          <div className="bg-slate-950 border border-slate-850 p-3 rounded-lg flex items-start gap-2.5">
            <Info size={16} className="text-sky-400 shrink-0 mt-0.5" />
            <div className="space-y-0.5 text-xs">
              <span className="font-extrabold text-slate-200 uppercase text-[10px] tracking-wider block">
                Recommended SOC Prioritization Action:
              </span>
              <p className="text-slate-300 font-medium leading-relaxed">
                {prioritization.recommendedAction}
              </p>
            </div>
          </div>
        )}

      </div>
    </div>
  );
}
