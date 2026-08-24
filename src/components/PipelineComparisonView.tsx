import React, { useState } from "react";
import { PipelineAnalysisResult } from "../types";
import {
  GitCompare,
  ArrowLeftRight,
  Shield,
  CheckCircle2,
  AlertTriangle,
  AlertOctagon,
  Clock,
  User,
  Sparkles,
  Filter,
  Check,
  X,
  Layers,
  ArrowRight,
  Info,
  Server,
  FileText,
  Activity,
  HardDrive
} from "lucide-react";

interface PipelineComparisonViewProps {
  currentResult: PipelineAnalysisResult;
  preloadedCases: Record<string, PipelineAnalysisResult & { name: string; description: string }>;
  onSelectActiveCase?: (caseKey: string) => void;
  onAskCopilot?: (query: string) => void;
}

export function PipelineComparisonView({
  currentResult,
  preloadedCases,
  onSelectActiveCase,
  onAskCopilot
}: PipelineComparisonViewProps) {
  // Case selections: key can be 'current' or any key in preloadedCases
  const [caseAKey, setCaseAKey] = useState<string>("current");
  const [caseBKey, setCaseBKey] = useState<string>(() => {
    const keys = Object.keys(preloadedCases);
    return keys.length > 1 ? keys[1] : keys[0] || "current";
  });

  const [diffOnly, setDiffOnly] = useState<boolean>(false);
  const [activeSection, setActiveSection] = useState<"overview" | "entities" | "timeline" | "conflicts" | "processes">("overview");

  // Helper to resolve case data
  const getCaseData = (key: string): { name: string; result: PipelineAnalysisResult } => {
    if (key === "current") {
      return {
        name: `Current Workspace (${currentResult.report.title})`,
        result: currentResult
      };
    }
    const preloaded = preloadedCases[key];
    if (preloaded) {
      return {
        name: preloaded.name,
        result: preloaded
      };
    }
    return {
      name: "Current Workspace",
      result: currentResult
    };
  };

  const caseA = getCaseData(caseAKey);
  const caseB = getCaseData(caseBKey);

  const resA = caseA.result;
  const resB = caseB.result;

  // Swap cases handler
  const handleSwapCases = () => {
    setCaseAKey(caseBKey);
    setCaseBKey(caseAKey);
  };

  // Compute entity comparisons
  const entitiesAValues = new Set(resA.entities.map((e) => e.value.toLowerCase()));
  const entitiesBValues = new Set(resB.entities.map((e) => e.value.toLowerCase()));

  const sharedEntitiesCount = resA.entities.filter((e) => entitiesBValues.has(e.value.toLowerCase())).length;
  const uniqueACount = resA.entities.filter((e) => !entitiesBValues.has(e.value.toLowerCase())).length;
  const uniqueBCount = resB.entities.filter((e) => !entitiesAValues.has(e.value.toLowerCase())).length;

  // Ask Copilot to compare both cases
  const handleAskCopilotDiff = () => {
    if (onAskCopilot) {
      const prompt = `Please provide a detailed comparative summary between Case A ("${caseA.name}") and Case B ("${caseB.name}"). Highlight differences in severity (${resA.report.severity} vs ${resB.report.severity}), verdicts (${resA.report.verdict} vs ${resB.report.verdict}), key entities involved, and conflict resolution differences.`;
      onAskCopilot(prompt);
    }
  };

  return (
    <div className="space-y-6 animate-fadeIn">
      {/* Header & Case Selector Ribbon */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-lg space-y-4">
        <div className="flex items-center justify-between flex-wrap gap-3 border-b border-slate-800 pb-4">
          <div className="flex items-center gap-2.5">
            <div className="w-9 h-9 rounded-lg bg-sky-500/15 border border-sky-400/30 flex items-center justify-center text-sky-400">
              <GitCompare size={20} />
            </div>
            <div>
              <h2 className="text-sm font-bold text-slate-100 flex items-center gap-2 uppercase tracking-wide">
                Side-by-Side Finding Comparison View
              </h2>
              <p className="text-xs text-slate-400 font-medium">
                Compare telemetry, verdicts, extracted IOCs, and pipeline gaps across two incident cases.
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={handleAskCopilotDiff}
              className="bg-sky-500 hover:bg-sky-600 text-slate-950 font-bold text-xs px-3 py-1.5 rounded-lg flex items-center gap-1.5 shadow-sm transition-colors cursor-pointer"
            >
              <Sparkles size={13} />
              Copilot Diff Analysis
            </button>
            <button
              onClick={() => setDiffOnly(!diffOnly)}
              className={`text-xs font-semibold px-3 py-1.5 rounded-lg flex items-center gap-1.5 border transition-colors cursor-pointer ${
                diffOnly
                  ? "bg-amber-500/20 text-amber-300 border-amber-500/40 shadow-sm"
                  : "bg-slate-950 text-slate-400 border-slate-800 hover:text-slate-200"
              }`}
            >
              <Filter size={13} />
              {diffOnly ? "Showing Differences Only" : "Show All Fields"}
            </button>
          </div>
        </div>

        {/* Dual Case Selectors */}
        <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-center">
          {/* Case A Selector */}
          <div className="md:col-span-5 bg-slate-950 border border-slate-800 rounded-xl p-3 space-y-1.5">
            <div className="flex justify-between items-center text-[10px] font-bold text-slate-400 uppercase tracking-wider">
              <span className="flex items-center gap-1 text-sky-400">
                <span className="w-2 h-2 rounded-full bg-sky-400"></span> Case A (Baseline)
              </span>
              {caseAKey !== "current" && onSelectActiveCase && (
                <button
                  onClick={() => onSelectActiveCase(caseAKey)}
                  className="text-[9.5px] text-sky-400 hover:underline cursor-pointer"
                >
                  Load in Workspace
                </button>
              )}
            </div>
            <select
              value={caseAKey}
              onChange={(e) => setCaseAKey(e.target.value)}
              className="w-full bg-slate-900 border border-slate-750 text-xs font-semibold text-slate-200 rounded-lg p-2 focus:outline-hidden focus:ring-1 focus:ring-sky-500 cursor-pointer"
            >
              <option value="current">Current Active Workspace ({currentResult.report.title})</option>
              {Object.entries(preloadedCases).map(([key, c]) => (
                <option key={key} value={key}>
                  {c.name}
                </option>
              ))}
            </select>
          </div>

          {/* Swap Button */}
          <div className="md:col-span-2 flex justify-center">
            <button
              onClick={handleSwapCases}
              className="w-10 h-10 rounded-full bg-slate-800 hover:bg-slate-750 text-slate-300 border border-slate-700 flex items-center justify-center transition-all cursor-pointer shadow-sm hover:scale-105"
              title="Swap Case A and Case B"
            >
              <ArrowLeftRight size={16} />
            </button>
          </div>

          {/* Case B Selector */}
          <div className="md:col-span-5 bg-slate-950 border border-slate-800 rounded-xl p-3 space-y-1.5">
            <div className="flex justify-between items-center text-[10px] font-bold text-slate-400 uppercase tracking-wider">
              <span className="flex items-center gap-1 text-purple-400">
                <span className="w-2 h-2 rounded-full bg-purple-400"></span> Case B (Comparison)
              </span>
              {caseBKey !== "current" && onSelectActiveCase && (
                <button
                  onClick={() => onSelectActiveCase(caseBKey)}
                  className="text-[9.5px] text-purple-400 hover:underline cursor-pointer"
                >
                  Load in Workspace
                </button>
              )}
            </div>
            <select
              value={caseBKey}
              onChange={(e) => setCaseBKey(e.target.value)}
              className="w-full bg-slate-900 border border-slate-750 text-xs font-semibold text-slate-200 rounded-lg p-2 focus:outline-hidden focus:ring-1 focus:ring-purple-500 cursor-pointer"
            >
              <option value="current">Current Active Workspace ({currentResult.report.title})</option>
              {Object.entries(preloadedCases).map(([key, c]) => (
                <option key={key} value={key}>
                  {c.name}
                </option>
              ))}
            </select>
          </div>
        </div>

        {/* Comparison Section Navigation Tabs */}
        <div className="flex items-center gap-1 bg-slate-950 border border-slate-800 rounded-lg p-1 overflow-x-auto">
          <button
            onClick={() => setActiveSection("overview")}
            className={`text-xs font-semibold px-3 py-1.5 rounded-md whitespace-nowrap transition-colors cursor-pointer flex items-center gap-1.5 ${
              activeSection === "overview"
                ? "bg-slate-800 text-sky-400 shadow-sm"
                : "text-slate-400 hover:text-slate-200"
            }`}
          >
            <FileText size={13} /> Overview & Verdicts
          </button>
          <button
            onClick={() => setActiveSection("entities")}
            className={`text-xs font-semibold px-3 py-1.5 rounded-md whitespace-nowrap transition-colors cursor-pointer flex items-center gap-1.5 ${
              activeSection === "entities"
                ? "bg-slate-800 text-sky-400 shadow-sm"
                : "text-slate-400 hover:text-slate-200"
            }`}
          >
            <User size={13} /> Entities & IOCs ({resA.entities.length} vs {resB.entities.length})
          </button>
          <button
            onClick={() => setActiveSection("timeline")}
            className={`text-xs font-semibold px-3 py-1.5 rounded-md whitespace-nowrap transition-colors cursor-pointer flex items-center gap-1.5 ${
              activeSection === "timeline"
                ? "bg-slate-800 text-sky-400 shadow-sm"
                : "text-slate-400 hover:text-slate-200"
            }`}
          >
            <Clock size={13} /> Timeline Events ({resA.timeline.length} vs {resB.timeline.length})
          </button>
          <button
            onClick={() => setActiveSection("conflicts")}
            className={`text-xs font-semibold px-3 py-1.5 rounded-md whitespace-nowrap transition-colors cursor-pointer flex items-center gap-1.5 ${
              activeSection === "conflicts"
                ? "bg-slate-800 text-sky-400 shadow-sm"
                : "text-slate-400 hover:text-slate-200"
            }`}
          >
            <AlertTriangle size={13} /> Conflicts & Gaps ({resA.conflicts.length + resA.gaps.length} vs {resB.conflicts.length + resB.gaps.length})
          </button>
          <button
            onClick={() => setActiveSection("processes")}
            className={`text-xs font-semibold px-3 py-1.5 rounded-md whitespace-nowrap transition-colors cursor-pointer flex items-center gap-1.5 ${
              activeSection === "processes"
                ? "bg-slate-800 text-sky-400 shadow-sm"
                : "text-slate-400 hover:text-slate-200"
            }`}
          >
            <Activity size={13} /> Process Lineage ({resA.processTree?.length || 0} vs {resB.processTree?.length || 0})
          </button>
        </div>
      </div>

      {/* Quick Comparison Summary Metrics Cards */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        {/* Severity & Verdict Match */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5 space-y-1">
          <span className="text-[10px] font-bold text-slate-400 uppercase tracking-wider block">
            Verdict Match
          </span>
          <div className="flex items-center gap-2">
            {resA.report.verdict === resB.report.verdict ? (
              <span className="text-xs font-bold text-emerald-400 bg-emerald-500/10 border border-emerald-500/20 px-2 py-0.5 rounded flex items-center gap-1">
                <Check size={12} /> Identical ({resA.report.verdict})
              </span>
            ) : (
              <span className="text-xs font-bold text-amber-400 bg-amber-500/10 border border-amber-500/20 px-2 py-0.5 rounded flex items-center gap-1">
                <AlertTriangle size={12} /> Differs ({resA.report.verdict} vs {resB.report.verdict})
              </span>
            )}
          </div>
        </div>

        {/* Shared vs Unique IOCs */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5 space-y-1">
          <span className="text-[10px] font-bold text-slate-400 uppercase tracking-wider block">
            Entities Overlap
          </span>
          <div className="text-xs font-bold text-slate-200 flex items-center gap-1.5">
            <span className="text-emerald-400">{sharedEntitiesCount} Shared</span>
            <span className="text-slate-600">|</span>
            <span className="text-sky-400">+{uniqueACount} Case A</span>
            <span className="text-slate-600">|</span>
            <span className="text-purple-400">+{uniqueBCount} Case B</span>
          </div>
        </div>

        {/* Severity Rating */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5 space-y-1">
          <span className="text-[10px] font-bold text-slate-400 uppercase tracking-wider block">
            Threat Severity
          </span>
          <div className="text-xs font-bold flex items-center gap-2">
            <span className="text-sky-400">{resA.report.severity}</span>
            <span className="text-slate-500">vs</span>
            <span className="text-purple-400">{resB.report.severity}</span>
          </div>
        </div>

        {/* Conflict & Gap Count */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5 space-y-1">
          <span className="text-[10px] font-bold text-slate-400 uppercase tracking-wider block">
            Conflicts & Scarcity Gaps
          </span>
          <div className="text-xs font-bold text-slate-300">
            A: <span className="text-amber-400">{resA.conflicts.length} confl / {resA.gaps.length} gaps</span>
            <br />
            B: <span className="text-amber-400">{resB.conflicts.length} confl / {resB.gaps.length} gaps</span>
          </div>
        </div>
      </div>

      {/* DETAILED COMPARISON SECTIONS */}

      {/* SECTION 1: OVERVIEW & VERDICTS */}
      {activeSection === "overview" && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
          {/* Case A Panel */}
          <div className="bg-slate-900 border border-sky-500/30 rounded-xl p-5 shadow-sm space-y-4">
            <div className="flex justify-between items-start border-b border-slate-800 pb-3">
              <div>
                <span className="text-[10px] font-bold text-sky-400 uppercase tracking-wider">
                  Case A Baseline
                </span>
                <h3 className="text-sm font-bold text-slate-100 mt-0.5">{caseA.name}</h3>
              </div>
              <div className="flex items-center gap-1.5">
                <span
                  className={`text-[10px] font-bold px-2 py-0.5 rounded border uppercase ${
                    resA.report.severity === "Critical"
                      ? "bg-red-500/15 text-red-400 border-red-500/30"
                      : resA.report.severity === "High"
                      ? "bg-amber-500/15 text-amber-400 border-amber-500/30"
                      : "bg-sky-500/15 text-sky-400 border-sky-500/30"
                  }`}
                >
                  {resA.report.severity}
                </span>
                <span className="text-[10px] font-bold bg-slate-950 text-slate-200 border border-slate-800 px-2 py-0.5 rounded uppercase">
                  {resA.report.verdict}
                </span>
              </div>
            </div>

            <div className="space-y-3 text-xs">
              <div>
                <h4 className="font-bold text-slate-400 uppercase text-[10px] mb-1">Executive Summary</h4>
                <p className="text-slate-300 leading-relaxed bg-slate-950 p-3 rounded-lg border border-slate-850">
                  {resA.report.summary}
                </p>
              </div>

              <div>
                <h4 className="font-bold text-slate-400 uppercase text-[10px] mb-1">Technical Findings</h4>
                <p className="text-slate-300 leading-relaxed bg-slate-950 p-3 rounded-lg border border-slate-850">
                  {resA.report.technicalFindings}
                </p>
              </div>

              <div>
                <h4 className="font-bold text-slate-400 uppercase text-[10px] mb-1">Recommended Actions</h4>
                <ul className="space-y-1 list-disc list-inside text-slate-300 bg-slate-950 p-3 rounded-lg border border-slate-850">
                  {resA.report.recommendations.map((rec, i) => (
                    <li key={i} className="leading-normal">{rec}</li>
                  ))}
                </ul>
              </div>
            </div>
          </div>

          {/* Case B Panel */}
          <div className="bg-slate-900 border border-purple-500/30 rounded-xl p-5 shadow-sm space-y-4">
            <div className="flex justify-between items-start border-b border-slate-800 pb-3">
              <div>
                <span className="text-[10px] font-bold text-purple-400 uppercase tracking-wider">
                  Case B Comparison
                </span>
                <h3 className="text-sm font-bold text-slate-100 mt-0.5">{caseB.name}</h3>
              </div>
              <div className="flex items-center gap-1.5">
                <span
                  className={`text-[10px] font-bold px-2 py-0.5 rounded border uppercase ${
                    resB.report.severity === "Critical"
                      ? "bg-red-500/15 text-red-400 border-red-500/30"
                      : resB.report.severity === "High"
                      ? "bg-amber-500/15 text-amber-400 border-amber-500/30"
                      : "bg-sky-500/15 text-sky-400 border-sky-500/30"
                  }`}
                >
                  {resB.report.severity}
                </span>
                <span className="text-[10px] font-bold bg-slate-950 text-slate-200 border border-slate-800 px-2 py-0.5 rounded uppercase">
                  {resB.report.verdict}
                </span>
              </div>
            </div>

            <div className="space-y-3 text-xs">
              <div>
                <h4 className="font-bold text-slate-400 uppercase text-[10px] mb-1">Executive Summary</h4>
                <p className="text-slate-300 leading-relaxed bg-slate-950 p-3 rounded-lg border border-slate-850">
                  {resB.report.summary}
                </p>
              </div>

              <div>
                <h4 className="font-bold text-slate-400 uppercase text-[10px] mb-1">Technical Findings</h4>
                <p className="text-slate-300 leading-relaxed bg-slate-950 p-3 rounded-lg border border-slate-850">
                  {resB.report.technicalFindings}
                </p>
              </div>

              <div>
                <h4 className="font-bold text-slate-400 uppercase text-[10px] mb-1">Recommended Actions</h4>
                <ul className="space-y-1 list-disc list-inside text-slate-300 bg-slate-950 p-3 rounded-lg border border-slate-850">
                  {resB.report.recommendations.map((rec, i) => (
                    <li key={i} className="leading-normal">{rec}</li>
                  ))}
                </ul>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* SECTION 2: ENTITIES & IOCS */}
      {activeSection === "entities" && (
        <div className="space-y-4">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex justify-between items-center flex-wrap gap-3">
            <div className="text-xs font-semibold text-slate-300 flex items-center gap-3">
              <span className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded bg-emerald-500"></span> Shared in Both ({sharedEntitiesCount})
              </span>
              <span className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded bg-sky-500"></span> Unique to Case A ({uniqueACount})
              </span>
              <span className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded bg-purple-500"></span> Unique to Case B ({uniqueBCount})
              </span>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
            {/* Case A Entities */}
            <div className="space-y-3">
              <h3 className="text-xs font-bold text-sky-400 uppercase tracking-wider flex items-center justify-between">
                <span>Case A Entities ({resA.entities.length})</span>
                <span className="text-[10px] text-slate-500 font-normal">{caseA.name}</span>
              </h3>

              <div className="space-y-2">
                {resA.entities
                  .filter((e) => !diffOnly || !entitiesBValues.has(e.value.toLowerCase()))
                  .map((entity, idx) => {
                    const isShared = entitiesBValues.has(entity.value.toLowerCase());
                    return (
                      <div
                        key={idx}
                        className={`p-3 rounded-xl border text-xs space-y-1 transition-all ${
                          isShared
                            ? "bg-slate-900/80 border-emerald-500/30"
                            : "bg-slate-900 border-sky-500/40 shadow-sm"
                        }`}
                      >
                        <div className="flex justify-between items-center">
                          <span className="text-[9px] font-bold uppercase px-1.5 py-0.5 rounded bg-slate-950 text-slate-400 border border-slate-800">
                            {entity.type}
                          </span>
                          <span
                            className={`text-[9px] font-extrabold px-1.5 py-0.5 rounded uppercase ${
                              isShared
                                ? "bg-emerald-500/10 text-emerald-400 border border-emerald-500/20"
                                : "bg-sky-500/10 text-sky-400 border border-sky-500/20"
                            }`}
                          >
                            {isShared ? "Shared IOC" : "Case A Only"}
                          </span>
                        </div>
                        <p className="font-bold text-slate-200 break-all select-all">{entity.value}</p>
                        <p className="text-[10px] text-slate-500">{entity.mentions.length} Mention(s) in Case A</p>
                      </div>
                    );
                  })}
                {resA.entities.length === 0 && (
                  <p className="text-xs text-slate-500 italic p-4 text-center">No entities extracted for Case A</p>
                )}
              </div>
            </div>

            {/* Case B Entities */}
            <div className="space-y-3">
              <h3 className="text-xs font-bold text-purple-400 uppercase tracking-wider flex items-center justify-between">
                <span>Case B Entities ({resB.entities.length})</span>
                <span className="text-[10px] text-slate-500 font-normal">{caseB.name}</span>
              </h3>

              <div className="space-y-2">
                {resB.entities
                  .filter((e) => !diffOnly || !entitiesAValues.has(e.value.toLowerCase()))
                  .map((entity, idx) => {
                    const isShared = entitiesAValues.has(entity.value.toLowerCase());
                    return (
                      <div
                        key={idx}
                        className={`p-3 rounded-xl border text-xs space-y-1 transition-all ${
                          isShared
                            ? "bg-slate-900/80 border-emerald-500/30"
                            : "bg-slate-900 border-purple-500/40 shadow-sm"
                        }`}
                      >
                        <div className="flex justify-between items-center">
                          <span className="text-[9px] font-bold uppercase px-1.5 py-0.5 rounded bg-slate-950 text-slate-400 border border-slate-800">
                            {entity.type}
                          </span>
                          <span
                            className={`text-[9px] font-extrabold px-1.5 py-0.5 rounded uppercase ${
                              isShared
                                ? "bg-emerald-500/10 text-emerald-400 border border-emerald-500/20"
                                : "bg-purple-500/10 text-purple-400 border border-purple-500/20"
                            }`}
                          >
                            {isShared ? "Shared IOC" : "Case B Only"}
                          </span>
                        </div>
                        <p className="font-bold text-slate-200 break-all select-all">{entity.value}</p>
                        <p className="text-[10px] text-slate-500">{entity.mentions.length} Mention(s) in Case B</p>
                      </div>
                    );
                  })}
                {resB.entities.length === 0 && (
                  <p className="text-xs text-slate-500 italic p-4 text-center">No entities extracted for Case B</p>
                )}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* SECTION 3: TIMELINE COMPARISON */}
      {activeSection === "timeline" && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
          {/* Case A Timeline */}
          <div className="bg-slate-900 border border-sky-500/30 rounded-xl p-5 space-y-4">
            <h3 className="text-xs font-bold text-sky-400 uppercase tracking-wider flex items-center gap-1.5 border-b border-slate-800 pb-2">
              <Clock size={14} /> Case A Chronology Stream ({resA.timeline.length} events)
            </h3>

            <div className="relative border-l border-slate-800 ml-3 space-y-4 pl-5 text-xs">
              {resA.timeline.map((event) => (
                <div key={event.id} className="relative space-y-1">
                  <span
                    className={`absolute -left-[27px] top-1 w-3 h-3 rounded-full border-2 border-slate-900 ${
                      event.importance === "Critical"
                        ? "bg-red-500"
                        : event.importance === "High"
                        ? "bg-amber-500"
                        : "bg-sky-400"
                    }`}
                  />
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="font-bold text-[10px] text-slate-400">{event.timestamp}</span>
                    <span className="bg-slate-950 text-slate-300 border border-slate-800 px-1.5 py-0.5 rounded text-[9px] font-bold uppercase">
                      {event.source}
                    </span>
                  </div>
                  <p className="font-semibold text-slate-200 leading-normal">{event.event}</p>
                </div>
              ))}
              {resA.timeline.length === 0 && (
                <p className="text-xs text-slate-500 italic">No timeline events logged.</p>
              )}
            </div>
          </div>

          {/* Case B Timeline */}
          <div className="bg-slate-900 border border-purple-500/30 rounded-xl p-5 space-y-4">
            <h3 className="text-xs font-bold text-purple-400 uppercase tracking-wider flex items-center gap-1.5 border-b border-slate-800 pb-2">
              <Clock size={14} /> Case B Chronology Stream ({resB.timeline.length} events)
            </h3>

            <div className="relative border-l border-slate-800 ml-3 space-y-4 pl-5 text-xs">
              {resB.timeline.map((event) => (
                <div key={event.id} className="relative space-y-1">
                  <span
                    className={`absolute -left-[27px] top-1 w-3 h-3 rounded-full border-2 border-slate-900 ${
                      event.importance === "Critical"
                        ? "bg-red-500"
                        : event.importance === "High"
                        ? "bg-amber-500"
                        : "bg-purple-400"
                    }`}
                  />
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="font-bold text-[10px] text-slate-400">{event.timestamp}</span>
                    <span className="bg-slate-950 text-slate-300 border border-slate-800 px-1.5 py-0.5 rounded text-[9px] font-bold uppercase">
                      {event.source}
                    </span>
                  </div>
                  <p className="font-semibold text-slate-200 leading-normal">{event.event}</p>
                </div>
              ))}
              {resB.timeline.length === 0 && (
                <p className="text-xs text-slate-500 italic">No timeline events logged.</p>
              )}
            </div>
          </div>
        </div>
      )}

      {/* SECTION 4: CONFLICTS & GAPS */}
      {activeSection === "conflicts" && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
          {/* Case A Conflicts & Gaps */}
          <div className="space-y-4">
            <h3 className="text-xs font-bold text-sky-400 uppercase tracking-wider flex items-center gap-1.5 border-b border-slate-800 pb-2">
              <AlertTriangle size={14} /> Case A Conflicts & Data Scarcity
            </h3>

            <div className="space-y-3">
              <h4 className="text-[10px] font-bold text-slate-400 uppercase">
                Conflicts ({resA.conflicts.length})
              </h4>
              {resA.conflicts.map((c) => (
                <div key={c.id} className="bg-slate-900 border border-slate-800 p-3 rounded-xl text-xs space-y-1.5">
                  <span className="font-bold text-slate-200 block">{c.field}</span>
                  <div className="text-[11px] text-slate-400 space-y-0.5">
                    <p>
                      <strong className="text-slate-300">{c.sourceA}:</strong> {c.valueA}
                    </p>
                    <p>
                      <strong className="text-slate-300">{c.sourceB}:</strong> {c.valueB}
                    </p>
                  </div>
                  <p className="text-[11px] text-emerald-400 font-semibold bg-emerald-500/10 p-2 rounded border border-emerald-500/20">
                    Resolution: {c.resolution}
                  </p>
                </div>
              ))}
              {resA.conflicts.length === 0 && (
                <p className="text-xs text-slate-500 italic bg-slate-900 p-3 rounded-lg">No conflicts in Case A.</p>
              )}

              <h4 className="text-[10px] font-bold text-slate-400 uppercase pt-2">
                Information Gaps ({resA.gaps.length})
              </h4>
              {resA.gaps.map((g) => (
                <div key={g.id} className="bg-slate-900 border border-slate-800 p-3 rounded-xl text-xs space-y-1">
                  <span className="font-bold text-red-400 flex items-center gap-1">
                    <AlertTriangle size={12} /> {g.missing}
                  </span>
                  <p className="text-slate-300 text-[11px]">{g.impact}</p>
                </div>
              ))}
              {resA.gaps.length === 0 && (
                <p className="text-xs text-slate-500 italic bg-slate-900 p-3 rounded-lg">No gaps flagged for Case A.</p>
              )}
            </div>
          </div>

          {/* Case B Conflicts & Gaps */}
          <div className="space-y-4">
            <h3 className="text-xs font-bold text-purple-400 uppercase tracking-wider flex items-center gap-1.5 border-b border-slate-800 pb-2">
              <AlertTriangle size={14} /> Case B Conflicts & Data Scarcity
            </h3>

            <div className="space-y-3">
              <h4 className="text-[10px] font-bold text-slate-400 uppercase">
                Conflicts ({resB.conflicts.length})
              </h4>
              {resB.conflicts.map((c) => (
                <div key={c.id} className="bg-slate-900 border border-slate-800 p-3 rounded-xl text-xs space-y-1.5">
                  <span className="font-bold text-slate-200 block">{c.field}</span>
                  <div className="text-[11px] text-slate-400 space-y-0.5">
                    <p>
                      <strong className="text-slate-300">{c.sourceA}:</strong> {c.valueA}
                    </p>
                    <p>
                      <strong className="text-slate-300">{c.sourceB}:</strong> {c.valueB}
                    </p>
                  </div>
                  <p className="text-[11px] text-emerald-400 font-semibold bg-emerald-500/10 p-2 rounded border border-emerald-500/20">
                    Resolution: {c.resolution}
                  </p>
                </div>
              ))}
              {resB.conflicts.length === 0 && (
                <p className="text-xs text-slate-500 italic bg-slate-900 p-3 rounded-lg">No conflicts in Case B.</p>
              )}

              <h4 className="text-[10px] font-bold text-slate-400 uppercase pt-2">
                Information Gaps ({resB.gaps.length})
              </h4>
              {resB.gaps.map((g) => (
                <div key={g.id} className="bg-slate-900 border border-slate-800 p-3 rounded-xl text-xs space-y-1">
                  <span className="font-bold text-red-400 flex items-center gap-1">
                    <AlertTriangle size={12} /> {g.missing}
                  </span>
                  <p className="text-slate-300 text-[11px]">{g.impact}</p>
                </div>
              ))}
              {resB.gaps.length === 0 && (
                <p className="text-xs text-slate-500 italic bg-slate-900 p-3 rounded-lg">No gaps flagged for Case B.</p>
              )}
            </div>
          </div>
        </div>
      )}

      {/* SECTION 5: PROCESS TREE */}
      {activeSection === "processes" && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
          {/* Case A Process Tree */}
          <div className="bg-slate-900 border border-sky-500/30 rounded-xl p-5 space-y-3">
            <h3 className="text-xs font-bold text-sky-400 uppercase tracking-wider flex items-center gap-1.5 border-b border-slate-800 pb-2">
              <Activity size={14} /> Case A Process Lineage ({resA.processTree?.length || 0} nodes)
            </h3>

            <div className="space-y-2">
              {resA.processTree && resA.processTree.length > 0 ? (
                resA.processTree.map((p) => (
                  <div key={p.id} className="bg-slate-950 border border-slate-800 p-3 rounded-xl text-xs space-y-1">
                    <div className="flex justify-between items-center">
                      <span className="font-bold text-slate-100 flex items-center gap-1.5">
                        <span className="text-sky-400 font-mono text-[10px]">PID: {p.pid}</span>
                        {p.name}
                      </span>
                      <span
                        className={`text-[9px] font-extrabold uppercase px-1.5 py-0.5 rounded border ${
                          p.status === "malicious"
                            ? "bg-red-500/15 text-red-400 border-red-500/30"
                            : p.status === "blocked"
                            ? "bg-amber-500/15 text-amber-400 border-amber-500/30"
                            : "bg-emerald-500/15 text-emerald-400 border-emerald-500/30"
                        }`}
                      >
                        {p.status}
                      </span>
                    </div>
                    {p.commandLine && (
                      <p className="font-mono text-[10px] text-slate-400 break-all bg-slate-900 p-1.5 rounded border border-slate-850">
                        {p.commandLine}
                      </p>
                    )}
                  </div>
                ))
              ) : (
                <p className="text-xs text-slate-500 italic p-3">No process lineage tree available for Case A.</p>
              )}
            </div>
          </div>

          {/* Case B Process Tree */}
          <div className="bg-slate-900 border border-purple-500/30 rounded-xl p-5 space-y-3">
            <h3 className="text-xs font-bold text-purple-400 uppercase tracking-wider flex items-center gap-1.5 border-b border-slate-800 pb-2">
              <Activity size={14} /> Case B Process Lineage ({resB.processTree?.length || 0} nodes)
            </h3>

            <div className="space-y-2">
              {resB.processTree && resB.processTree.length > 0 ? (
                resB.processTree.map((p) => (
                  <div key={p.id} className="bg-slate-950 border border-slate-800 p-3 rounded-xl text-xs space-y-1">
                    <div className="flex justify-between items-center">
                      <span className="font-bold text-slate-100 flex items-center gap-1.5">
                        <span className="text-purple-400 font-mono text-[10px]">PID: {p.pid}</span>
                        {p.name}
                      </span>
                      <span
                        className={`text-[9px] font-extrabold uppercase px-1.5 py-0.5 rounded border ${
                          p.status === "malicious"
                            ? "bg-red-500/15 text-red-400 border-red-500/30"
                            : p.status === "blocked"
                            ? "bg-amber-500/15 text-amber-400 border-amber-500/30"
                            : "bg-emerald-500/15 text-emerald-400 border-emerald-500/30"
                        }`}
                      >
                        {p.status}
                      </span>
                    </div>
                    {p.commandLine && (
                      <p className="font-mono text-[10px] text-slate-400 break-all bg-slate-900 p-1.5 rounded border border-slate-850">
                        {p.commandLine}
                      </p>
                    )}
                  </div>
                ))
              ) : (
                <p className="text-xs text-slate-500 italic p-3">No process lineage tree available for Case B.</p>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
