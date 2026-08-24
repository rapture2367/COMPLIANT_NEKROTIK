import React, { useEffect, useRef, useState } from "react";
import ReactMarkdown from "react-markdown";
import { 
  Terminal, 
  ShieldCheck, 
  ShieldAlert, 
  Trash2, 
  Download, 
  AlertTriangle, 
  CheckCircle2, 
  Sparkles,
  Plus,
  RotateCcw,
  BookOpen,
  X,
  Layers,
  HelpCircle,
  Lock,
  Unlock
} from "lucide-react";
import { TechnicalTerm, LeakageReconciliationResult, LeakageFinding } from "../utils/leakageReconciliationEngine";

interface PipelineLog {
  timestamp: string;
  type: "info" | "success" | "warn" | "error" | "validator";
  message: string;
}

interface LeakageValidationDetails {
  rawEvidenceLength: number;
  aiPayloadLength: number;
  checkedKeysCount: number;
  detectedLeaks: string[];
  status: "PASSED" | "BLOCKED" | "NOT_RUN";
  timestamp: string;
}

interface PipelineConsoleViewProps {
  logs: PipelineLog[];
  leakageValidation: LeakageValidationDetails | null;
  reconciliationResult: LeakageReconciliationResult | null;
  onClearConsole: () => void;
  onSimulateLeak: (type: "leak" | "term" | "ambiguous") => void;
  terminologyRegistry: TechnicalTerm[];
  onAddTerminology: (term: string, category: string) => void;
  onRemoveTerminology: (term: string) => void;
  onResetTerminology: () => void;
  globalRegenerateReport?: any;
}

export const PipelineConsoleView: React.FC<PipelineConsoleViewProps> = ({
  logs,
  leakageValidation,
  reconciliationResult,
  onClearConsole,
  onSimulateLeak,
  terminologyRegistry,
  onAddTerminology,
  onRemoveTerminology,
  onResetTerminology,
  globalRegenerateReport,
}) => {
  const terminalEndRef = useRef<HTMLDivElement>(null);
  const [activeSubTab, setActiveSubTab] = useState<"terminal" | "reconciliation" | "terminology" | "boundary">("terminal");
  const [isAutoScrollLocked, setIsAutoScrollLocked] = useState(false);
  const [newTerm, setNewTerm] = useState("");
  const [newCategory, setNewCategory] = useState("Infrastructure");

  // AI Explanation Modal States
  const [selectedFindingForAI, setSelectedFindingForAI] = useState<LeakageFinding | null>(null);
  const [isGeneratingExplanation, setIsGeneratingExplanation] = useState<boolean>(false);
  const [aiExplanationText, setAiExplanationText] = useState<string | null>(null);
  const [explainError, setExplainError] = useState<string | null>(null);
  const [copiedExplanation, setCopiedExplanation] = useState<boolean>(false);
  const [showCriticalLeakToast, setShowCriticalLeakToast] = useState<boolean>(false);

  const handleExplainFinding = async (finding: LeakageFinding) => {
    setSelectedFindingForAI(finding);
    setIsGeneratingExplanation(true);
    setAiExplanationText(null);
    setExplainError(null);
    setCopiedExplanation(false);

    try {
      const res = await fetch("/api/reconciliation/explain", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          value: finding.value,
          fieldName: finding.fieldName,
          surroundingText: finding.surroundingText,
          classification: finding.classification,
          decision: finding.decision,
          reason: finding.reason
        })
      });

      if (!res.ok) {
        throw new Error(`Server returned HTTP ${res.status}`);
      }

      const data = await res.json();
      if (data.error) {
        throw new Error(data.error);
      }
      setAiExplanationText(data.explanation);
    } catch (err: any) {
      console.error("Failed to generate AI explanation:", err);
      setExplainError(err.message || "Failed to generate AI risk explanation. Please retry.");
    } finally {
      setIsGeneratingExplanation(false);
    }
  };

  // Auto-switch to boundary tab when report is generated
  useEffect(() => {
    if (globalRegenerateReport) {
      setActiveSubTab("boundary");
    }
  }, [globalRegenerateReport]);

  // Trigger critical leak toast when validation status switches to BLOCKED
  useEffect(() => {
    if (leakageValidation?.status === "BLOCKED") {
      setShowCriticalLeakToast(true);
      const timer = setTimeout(() => setShowCriticalLeakToast(false), 5000);
      return () => clearTimeout(timer);
    }
  }, [leakageValidation?.status]);

  // Auto-scroll to bottom of terminal whenever new logs arrive
  useEffect(() => {
    if (!isAutoScrollLocked && activeSubTab === "terminal" && terminalEndRef.current) {
      terminalEndRef.current.scrollIntoView({ behavior: "smooth" });
    }
  }, [logs, activeSubTab, isAutoScrollLocked]);

  const handleDownloadLogs = () => {
    const text = logs
      .map((log) => `[${log.timestamp}] [${log.type.toUpperCase()}] ${log.message}`)
      .join("\r\n");
    const blob = new Blob([text], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `pipeline_execution_logs_${Date.now()}.txt`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  const getLogColorClass = (type: PipelineLog["type"]) => {
    switch (type) {
      case "success":
        return "text-emerald-400";
      case "warn":
        return "text-amber-400 font-semibold";
      case "error":
        return "text-rose-400 font-bold animate-pulse";
      case "validator":
        return "text-fuchsia-400 font-medium";
      case "info":
      default:
        return "text-sky-300";
    }
  };

  const handleAddTermSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (newTerm.trim()) {
      onAddTerminology(newTerm.trim(), newCategory);
      setNewTerm("");
    }
  };

  return (
    <div id="pipeline-console-view" className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow-lg space-y-0">
      
      {/* Console Header */}
      <div className="bg-slate-950 px-5 py-4 border-b border-slate-800 flex items-center justify-between flex-wrap gap-4">
        <div className="flex items-center gap-2.5">
          <div className="bg-sky-500/10 p-2 rounded-lg border border-sky-500/20">
            <Terminal size={16} className="text-sky-400" />
          </div>
          <div>
            <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
              Pipeline Execution & Reconciliation Console
              <span className="bg-purple-500/15 text-purple-300 border border-purple-500/20 text-[9px] font-bold px-2 py-0.5 rounded uppercase">
                Zero-Trust Gate v2.0
              </span>
            </h3>
            <p className="text-[11px] text-slate-400 font-medium mt-0.5">
              Automated data sanitization logs with context-aware Leakage Reconciliation auditing.
            </p>
          </div>
        </div>

        {/* Console Action Bar */}
        <div className="flex items-center gap-2 flex-wrap">
          <button
            onClick={() => onSimulateLeak("ambiguous")}
            className="px-2.5 py-1.5 bg-purple-500/15 hover:bg-purple-500/25 border border-purple-500/40 hover:border-purple-500/60 text-purple-300 rounded-lg text-xs font-bold flex items-center gap-1 transition-all cursor-pointer shadow-sm"
            title="Inject 'SIEM' inside sensitive credential context 'username: SIEM' to trigger an AMBIGUOUS finding"
          >
            <Sparkles size={12} className="text-purple-400 animate-pulse" />
            <span>Simulate 'Ambiguous' Risk</span>
          </button>

          <button
            onClick={() => onSimulateLeak("term")}
            className="px-2.5 py-1.5 bg-teal-500/10 hover:bg-teal-500/20 border border-teal-500/30 hover:border-teal-500/50 text-teal-300 rounded-lg text-xs font-semibold flex items-center gap-1 transition-colors cursor-pointer"
            title="Inject 'SIEM' as a potential leak match but allow it via Contextual Reconciliation"
          >
            <CheckCircle2 size={12} className="text-teal-400" />
            <span>Simulate 'SIEM' False-Positive</span>
          </button>

          <button
            onClick={() => onSimulateLeak("leak")}
            className="px-2.5 py-1.5 bg-amber-500/10 hover:bg-amber-500/20 border border-amber-500/30 hover:border-amber-500/50 text-amber-300 rounded-lg text-xs font-semibold flex items-center gap-1 transition-colors cursor-pointer"
            title="Intentionally inject raw credentials into Custom Logs to test a hard security BLOCK"
          >
            <AlertTriangle size={12} className="text-amber-400" />
            <span>Simulate Raw Leak</span>
          </button>
          
          <button
            onClick={handleDownloadLogs}
            disabled={logs.length === 0}
            className="p-2 bg-slate-900 hover:bg-slate-850 border border-slate-800 text-slate-300 hover:text-slate-100 disabled:opacity-40 disabled:cursor-not-allowed rounded-lg text-xs font-medium flex items-center gap-1.5 transition-colors cursor-pointer"
            title="Download execution logs"
          >
            <Download size={13} />
          </button>

          <button
            onClick={onClearConsole}
            className="p-2 bg-slate-900 hover:bg-slate-850 border border-slate-800 text-slate-400 hover:text-rose-400 rounded-lg text-xs font-medium flex items-center gap-1.5 transition-colors cursor-pointer"
            title="Clear console & reconciliation status"
          >
            <Trash2 size={13} />
          </button>
        </div>
      </div>

      {/* Sub tabs bar for selecting Console Log, Reconciliation Details, or Controlled Terminology */}
      <div className="bg-slate-950/40 px-5 border-b border-slate-800 flex items-center justify-between">
        <div className="flex items-center gap-1">
          <button
            onClick={() => setActiveSubTab("terminal")}
            className={`px-4 py-2.5 text-xs font-bold border-b-2 transition-all cursor-pointer ${
              activeSubTab === "terminal" 
                ? "border-sky-500 text-sky-400 bg-sky-500/5" 
                : "border-transparent text-slate-400 hover:text-slate-200"
            }`}
          >
            Terminal Output ({logs.length})
          </button>
          <button
            onClick={() => setActiveSubTab("reconciliation")}
            className={`px-4 py-2.5 text-xs font-bold border-b-2 transition-all relative cursor-pointer ${
              activeSubTab === "reconciliation" 
                ? "border-fuchsia-500 text-fuchsia-400 bg-fuchsia-500/5" 
                : "border-transparent text-slate-400 hover:text-slate-200"
            }`}
          >
            <span>Reconciliation Audit</span>
            {reconciliationResult && (
              <span className={`ml-2 text-[10px] font-extrabold px-1.5 py-0.2 rounded-full ${
                reconciliationResult.overallDecision === "ALLOW" ? "bg-emerald-500/20 text-emerald-300" : "bg-rose-500/20 text-rose-300 animate-pulse"
              }`}>
                {reconciliationResult.findings.length}
              </span>
            )}
          </button>
          <button
            onClick={() => setActiveSubTab("terminology")}
            className={`px-4 py-2.5 text-xs font-bold border-b-2 transition-all cursor-pointer ${
              activeSubTab === "terminology" 
                ? "border-purple-500 text-purple-400 bg-purple-500/5" 
                : "border-transparent text-slate-400 hover:text-slate-200"
            }`}
          >
            Controlled Terminology ({terminologyRegistry.length})
          </button>
          {globalRegenerateReport && (
            <button
              onClick={() => setActiveSubTab("boundary")}
              className={`px-4 py-2.5 text-xs font-bold border-b-2 transition-all cursor-pointer flex items-center gap-1.5 ${
                activeSubTab === "boundary" 
                  ? "border-emerald-500 text-emerald-400 bg-emerald-500/5" 
                  : "border-transparent text-slate-400 hover:text-slate-200"
              }`}
            >
              {globalRegenerateReport.status === 'PASSED' ? <ShieldCheck size={14} className={activeSubTab === "boundary" ? "text-emerald-400" : ""} /> : <AlertTriangle size={14} className={activeSubTab === "boundary" ? "text-red-400" : ""} />}
              Privacy Boundary
            </button>
          )}
        </div>

        {reconciliationResult && (
          <div className="text-[10px] text-slate-500 font-mono hidden md:block">
            LRE Engine Status: <span className="text-slate-300 font-bold">{reconciliationResult.overallDecision}</span> ({reconciliationResult.timestamp.split("T")[1].slice(0,8)})
          </div>
        )}
      </div>

      {/* Grid Layout: Left is active subtab content (Log/Reconciliation/Terminology), Right is the Leakage Validator Audit Dashboard */}
      <div className="grid grid-cols-1 lg:grid-cols-3 divide-y lg:divide-y-0 lg:divide-x divide-slate-800 bg-slate-900">
        
        {/* Active Content Section (2/3 width on large screens) */}
        <div className="lg:col-span-2 flex flex-col h-[350px] bg-slate-950/60 overflow-hidden">
          
          {/* TERMINAL TAB */}
          {activeSubTab === "terminal" && (
            <div className="flex-1 p-5 flex flex-col h-full bg-slate-950 font-mono text-[11px] leading-relaxed overflow-hidden">
              <div className="flex-1 overflow-y-auto pr-2 space-y-1.5 scrollbar-thin scrollbar-thumb-slate-800">
                {logs.length === 0 ? (
                  <div className="text-slate-500 italic py-10 text-center">
                    * Terminal is silent. Run an analysis or telemetries to see logs *
                  </div>
                ) : (
                  logs.map((log, idx) => (
                    <div key={idx} className="flex items-start gap-2 select-text">
                      <span className="text-slate-600 select-none shrink-0 text-right w-8">
                        {(idx + 1).toString().padStart(3, "0")}
                      </span>
                      <span className="text-slate-500 select-none shrink-0">
                        [{new Date(log.timestamp).toLocaleTimeString()}]
                      </span>
                      <span className={`${getLogColorClass(log.type)} break-all`}>
                        {log.message}
                      </span>
                    </div>
                  ))
                )}
                <div ref={terminalEndRef} />
              </div>
              <div className="pt-2 border-t border-slate-900 flex items-center justify-between text-[10px] text-slate-500 font-mono">
                <div className="flex items-center gap-4">
                  <span>Terminal: TTY/1</span>
                  <button 
                    onClick={() => setIsAutoScrollLocked(!isAutoScrollLocked)}
                    className={`flex items-center gap-1.5 transition-colors cursor-pointer ${isAutoScrollLocked ? 'text-amber-400' : 'hover:text-slate-300'}`}
                    title={isAutoScrollLocked ? "Auto-scroll is locked" : "Lock auto-scroll"}
                  >
                    {isAutoScrollLocked ? <Lock size={12} /> : <Unlock size={12} />}
                    <span>{isAutoScrollLocked ? "Scroll Locked" : "Auto-scroll"}</span>
                  </button>
                </div>
                <span>Logs: {logs.length}</span>
              </div>
            </div>
          )}

          {/* RECONCILIATION DETAILS TAB */}
          {activeSubTab === "reconciliation" && (
            <div className="flex-1 p-5 flex flex-col h-full overflow-hidden bg-slate-900/40">
              <div className="flex-1 overflow-y-auto scrollbar-thin scrollbar-thumb-slate-800">
                {!reconciliationResult ? (
                  <div className="flex flex-col items-center justify-center py-16 text-center space-y-2">
                    <AlertTriangle size={24} className="text-slate-500" />
                    <p className="text-xs text-slate-400 font-semibold">No Leakage Reconciliation analysis run yet.</p>
                    <p className="text-[10px] text-slate-500 max-w-sm font-medium">
                      Inbound custom logs and ingested case telemetry must be passed through the "Ingest & Analyze" pipeline first to populate this view.
                    </p>
                  </div>
                ) : reconciliationResult.findings.length === 0 ? (
                  <div className="flex flex-col items-center justify-center py-16 text-center space-y-2">
                    <CheckCircle2 size={24} className="text-emerald-400" />
                    <p className="text-xs text-emerald-300 font-bold">Absolute Security Clear</p>
                    <p className="text-[10px] text-slate-500 max-w-sm font-medium">
                      Zero potential leak matches detected inside outbound telemetry payload. Pipeline release authorized.
                    </p>
                  </div>
                ) : (
                  <div className="space-y-4">
                    <div className="flex items-center justify-between bg-slate-950/60 p-2.5 rounded-lg border border-slate-800/85">
                      <div className="text-xs text-slate-400 font-semibold">
                        Overall Decisive Conclusion:{" "}
                        <span className={`font-bold ml-1 ${
                          reconciliationResult.overallDecision === "ALLOW" ? "text-emerald-400" : "text-rose-400"
                        }`}>
                          {reconciliationResult.overallDecision === "ALLOW" ? "✓ PIPELINE AUTHORIZED (ALLOW)" : "🛑 PIPELINE BLOCKED (BLOCK)"}
                        </span>
                      </div>
                      <div className="text-[10px] text-slate-500 font-medium">
                        Found: {reconciliationResult.findings.length} | Blockers: {reconciliationResult.confirmedLeaksCount}
                      </div>
                    </div>

                    <div className="overflow-x-auto border border-slate-800/90 rounded-lg">
                      <table className="w-full text-left text-[11px] font-sans border-collapse">
                        <thead>
                          <tr className="bg-slate-950 text-slate-400 border-b border-slate-800 uppercase text-[9px] tracking-wider">
                            <th className="py-2.5 px-3 font-bold">Detected Value</th>
                            <th className="py-2.5 px-3 font-bold">Classification</th>
                            <th className="py-2.5 px-3 font-bold">Context Field</th>
                            <th className="py-2.5 px-3 font-bold">Decision</th>
                            <th className="py-2.5 px-3 font-bold">Reason</th>
                            <th className="py-2.5 px-3 font-bold text-right">AI Risk Logic</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800/60 bg-slate-950/20">
                          {reconciliationResult.findings.map((f, idx) => {
                            // Redact/mask values for raw display to prevent exposing sensitive raw credential leaks
                            const displayVal = f.classification === "CONFIRMED_LEAK" 
                              ? `[REDACTED_LEAK_FINGERPRINT]` 
                              : f.value;

                            const isAmbiguous = f.classification === "AMBIGUOUS";

                            return (
                              <tr key={idx} className={`transition-all ${isAmbiguous ? "bg-purple-950/20 hover:bg-purple-900/30" : "hover:bg-slate-800/20"}`}>
                                <td className="py-2.5 px-3 font-mono font-bold text-slate-300">
                                  {displayVal}
                                </td>
                                <td className="py-2.5 px-3">
                                  <span className={`px-1.5 py-0.5 rounded text-[9px] font-extrabold ${
                                    f.classification === "MASKED_VALUE" ? "bg-sky-500/10 text-sky-300 border border-sky-500/15" :
                                    f.classification === "SAFE_TECHNICAL_TERM" ? "bg-teal-500/10 text-teal-300 border border-teal-500/15" :
                                    f.classification === "FALSE_POSITIVE" ? "bg-amber-500/10 text-amber-300 border border-amber-500/15" :
                                    f.classification === "CONFIRMED_LEAK" ? "bg-rose-500/10 text-rose-300 border border-rose-500/15" :
                                    f.classification === "AMBIGUOUS" ? "bg-purple-500/20 text-purple-300 border border-purple-500/30 animate-pulse font-black" :
                                    "bg-slate-800 text-slate-400"
                                  }`}>
                                    {f.classification}
                                  </span>
                                </td>
                                <td className="py-2.5 px-3 font-mono text-slate-400 text-xs">
                                  {f.fieldName}
                                </td>
                                <td className="py-2.5 px-3">
                                  <span className={`font-bold uppercase text-[10px] ${
                                    f.decision === "ALLOW" ? "text-emerald-400" : "text-rose-400"
                                  }`}>
                                    {f.decision}
                                  </span>
                                </td>
                                <td className="py-2.5 px-3 text-slate-400 font-medium leading-relaxed max-w-xs truncate" title={f.reason}>
                                  {f.reason}
                                </td>
                                <td className="py-2.5 px-3 text-right whitespace-nowrap">
                                  <button
                                    onClick={() => handleExplainFinding(f)}
                                    className={`px-2.5 py-1 rounded text-[10px] font-bold inline-flex items-center gap-1 transition-all shadow-sm cursor-pointer hover:scale-105 active:scale-95 ${
                                      isAmbiguous
                                        ? "bg-purple-500/25 hover:bg-purple-500/40 border border-purple-500/50 text-purple-200 animate-pulse"
                                        : "bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700"
                                    }`}
                                    title={isAmbiguous ? "Click for AI-generated explanation of context-aware risk logic" : "View AI Risk Logic explanation"}
                                  >
                                    <Sparkles size={11} className={isAmbiguous ? "text-purple-300" : "text-slate-400"} />
                                    <span>Why?</span>
                                  </button>
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}

          {/* CONTROLLED TERMINOLOGY REGISTRY TAB */}
          {activeSubTab === "terminology" && (
            <div className="flex-1 p-5 flex flex-col h-full overflow-hidden bg-slate-900/40">
              <div className="flex justify-between items-center mb-3">
                <span className="text-[10px] font-bold text-slate-400 uppercase tracking-widest flex items-center gap-1">
                  Controlled Terminology Registry (Versioned)
                </span>
                <button
                  onClick={onResetTerminology}
                  className="px-2 py-1 text-[10px] font-bold text-amber-400 hover:text-amber-300 border border-amber-500/20 hover:border-amber-500/40 bg-amber-500/5 rounded flex items-center gap-1 cursor-pointer"
                  title="Reset Terminology Registry to Standard Defaults"
                >
                  <RotateCcw size={11} /> Reset Defaults
                </button>
              </div>

              {/* Terminology Grid display */}
              <div className="flex-1 overflow-y-auto space-y-3.5 scrollbar-thin scrollbar-thumb-slate-800 mb-4">
                <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 gap-2">
                  {terminologyRegistry.map((term, i) => (
                    <div 
                      key={i} 
                      className="bg-slate-950/60 border border-slate-800/85 p-2 rounded-lg flex items-center justify-between group hover:border-slate-700/80 transition-all"
                    >
                      <div className="overflow-hidden">
                        <div className="text-[11px] font-mono font-bold text-slate-200 truncate" title={term.term}>
                          {term.term}
                        </div>
                        <div className="text-[9px] text-slate-500 font-semibold">{term.category}</div>
                      </div>
                      <button
                        onClick={() => onRemoveTerminology(term.term)}
                        className="text-slate-500 hover:text-rose-400 p-1 rounded hover:bg-rose-500/10 cursor-pointer"
                        title={`Remove "${term.term}" from Terminology list`}
                      >
                        <X size={11} />
                      </button>
                    </div>
                  ))}
                </div>
              </div>

              {/* Add New Word Form */}
              <form onSubmit={handleAddTermSubmit} className="bg-slate-950 p-3.5 border border-slate-800/90 rounded-lg flex flex-wrap gap-3 items-end">
                <div className="flex-1 min-w-[140px]">
                  <label className="block text-[10px] font-bold text-slate-400 mb-1">APPROVED TERM / NOUN</label>
                  <input
                    type="text"
                    required
                    value={newTerm}
                    onChange={(e) => setNewTerm(e.target.value)}
                    placeholder="e.g. SPLUNK"
                    className="w-full bg-slate-900 border border-slate-800 focus:border-purple-500 text-xs text-slate-200 rounded px-2.5 py-1.5 focus:outline-none font-mono"
                  />
                </div>
                <div className="w-[140px]">
                  <label className="block text-[10px] font-bold text-slate-400 mb-1">CATEGORY</label>
                  <select
                    value={newCategory}
                    onChange={(e) => setNewCategory(e.target.value)}
                    className="w-full bg-slate-900 border border-slate-800 focus:border-purple-500 text-xs text-slate-200 rounded px-2 py-1.5 focus:outline-none font-sans font-semibold"
                  >
                    <option value="Infrastructure">Infrastructure</option>
                    <option value="Integrations">Integrations</option>
                    <option value="Querying">Querying</option>
                    <option value="Rules">Rules</option>
                    <option value="Standards">Standards</option>
                    <option value="Cybersecurity">Cybersecurity</option>
                    <option value="Protocols">Protocols</option>
                    <option value="Data Formats">Data Formats</option>
                  </select>
                </div>
                <button
                  type="submit"
                  className="px-4 py-1.5 bg-purple-600 hover:bg-purple-500 border border-purple-500/30 text-white rounded text-xs font-bold flex items-center gap-1 transition-all shadow-md cursor-pointer"
                >
                  <Plus size={13} /> Add Approved Term
                </button>
              </form>
            </div>
          )}

          {/* PRIVACY BOUNDARY VALIDATION TAB */}
          {activeSubTab === "boundary" && globalRegenerateReport && (
            <div className="flex-1 p-6 flex flex-col h-full overflow-hidden bg-slate-900/40 font-sans">
              <div className="flex items-center gap-3 border-b border-slate-800 pb-4 mb-5">
                <div className={`p-2 rounded-lg ${globalRegenerateReport.status === 'PASSED' ? 'bg-emerald-500/20 text-emerald-400' : 'bg-rose-500/20 text-rose-400'}`}>
                  {globalRegenerateReport.status === 'PASSED' ? <ShieldCheck size={28} /> : <AlertTriangle size={28} />}
                </div>
                <div className="flex flex-col">
                  <div className="flex items-center gap-2 group relative">
                    <h3 className="font-bold text-slate-100 text-lg">Privacy Boundary Validation Summary</h3>
                    <HelpCircle size={14} className="text-slate-500 hover:text-slate-300 cursor-help transition-colors" />
                    
                    {/* Status Definitions Tooltip */}
                    <div className="absolute left-0 top-full mt-2 w-64 bg-slate-800 border border-slate-700 p-3 rounded-lg shadow-xl opacity-0 invisible group-hover:opacity-100 group-hover:visible transition-all z-10 pointer-events-none">
                      <div className="text-[10px] font-bold text-slate-400 uppercase tracking-wider mb-2 pb-1 border-b border-slate-700">Status Definitions</div>
                      <div className="space-y-2">
                        <div className="flex items-start gap-1.5">
                          <span className="text-[9px] font-bold bg-emerald-500/20 text-emerald-400 px-1 rounded border border-emerald-500/30">PASSED</span>
                          <span className="text-[10px] text-slate-300 leading-tight">Zero sensitive identifiers found. Payload is safe.</span>
                        </div>
                        <div className="flex items-start gap-1.5">
                          <span className="text-[9px] font-bold bg-rose-500/20 text-rose-400 px-1 rounded border border-rose-500/30">BLOCKED</span>
                          <span className="text-[10px] text-slate-300 leading-tight">Prohibited content detected. Ingestion halted.</span>
                        </div>
                      </div>
                    </div>
                  </div>
                  <p className="text-xs text-slate-400 font-mono mt-0.5">{globalRegenerateReport.timestamp || "Validation Result"}</p>
                </div>
              </div>
              
              <div className="flex-1 overflow-y-auto scrollbar-thin scrollbar-thumb-slate-800">
                {globalRegenerateReport.status === 'PASSED' ? (
                  <div className="space-y-6">
                    <div className="bg-emerald-500/10 border border-emerald-500/30 p-4 rounded-lg text-sm text-emerald-300 font-medium flex items-start gap-3">
                      <CheckCircle2 size={18} className="text-emerald-400 shrink-0 mt-0.5" />
                      <p>Boundary check passed. Zero raw sensitive values detected. The generated LLM payload is fully compliant and privacy-safe for processing.</p>
                    </div>
                    
                    <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
                      <div className="bg-slate-950/80 border border-slate-800 p-4 rounded-xl flex flex-col items-center text-center">
                        <div className="text-[10px] text-slate-400 font-bold uppercase tracking-wider mb-2">Chunks Validated</div>
                        <div className="text-2xl font-black text-sky-400 font-mono">{globalRegenerateReport.chunksValidated || 0}</div>
                      </div>
                      <div className="bg-slate-950/80 border border-slate-800 p-4 rounded-xl flex flex-col items-center text-center">
                        <div className="text-[10px] text-slate-400 font-bold uppercase tracking-wider mb-2">Embeddings Checked</div>
                        <div className="text-2xl font-black text-violet-400 font-mono">{globalRegenerateReport.embeddingsValidated || 0}</div>
                      </div>
                      <div className="bg-slate-950/80 border border-slate-800 p-4 rounded-xl flex flex-col items-center text-center">
                        <div className="text-[10px] text-slate-400 font-bold uppercase tracking-wider mb-2">RAG Documents</div>
                        <div className="text-2xl font-black text-amber-400 font-mono">{globalRegenerateReport.ragValidated || 0}</div>
                      </div>
                      <div className="bg-slate-950/80 border border-slate-800 p-4 rounded-xl flex flex-col items-center text-center">
                        <div className="text-[10px] text-slate-400 font-bold uppercase tracking-wider mb-2">Entities Masked</div>
                        <div className="text-2xl font-black text-emerald-400 font-mono">{globalRegenerateReport.maskedFields || 0}</div>
                      </div>
                    </div>
                  </div>
                ) : (
                  <div className="space-y-6">
                    <div className="bg-rose-500/10 border border-rose-500/30 p-4 rounded-lg flex items-start gap-3">
                      <AlertTriangle size={18} className="text-rose-400 shrink-0 mt-0.5" />
                      <div>
                        <h4 className="text-sm font-bold text-rose-400 mb-1">Ingestion Blocked: Boundary Violation</h4>
                        <p className="text-xs text-rose-300/80 leading-relaxed font-medium">Prohibited sensitive data was detected in the finalized payload. Validation has been immediately halted to prevent upstream exposure.</p>
                      </div>
                    </div>

                    <div className="bg-slate-950 border border-slate-800 p-4 rounded-xl">
                      <div className="text-[11px] font-bold text-slate-400 uppercase tracking-widest mb-3 flex items-center gap-2">
                        <X size={14} className="text-rose-400" />
                        Identified Leakage Details
                      </div>
                      <div className="font-mono text-xs text-rose-300 bg-rose-500/5 p-3 rounded border border-rose-500/10">
                        {globalRegenerateReport.error || "Unspecified prohibited leakage details."}
                      </div>
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}
        </div>

        {/* Leakage Validator Control Panel Section (1/3 width) */}
        <div className="p-5 bg-slate-900 flex flex-col justify-between space-y-4">
          <div>
            <div className="flex items-center justify-between mb-3">
              <span className="text-[10px] font-bold text-slate-400 uppercase tracking-widest flex items-center gap-1">
                Security Policy Gate
              </span>
              {reconciliationResult?.overallDecision === "ALLOW" && (
                <span className="bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 text-[9px] font-bold px-2 py-0.5 rounded-full uppercase flex items-center gap-1 shadow-sm">
                  <ShieldCheck size={11} /> Pass (Allowed)
                </span>
              )}
              {reconciliationResult?.overallDecision === "BLOCK" && (
                <span className="bg-rose-500/15 text-rose-400 border border-rose-500/30 text-[9px] font-bold px-2 py-0.5 rounded-full uppercase flex items-center gap-1 animate-pulse shadow-sm">
                  <ShieldAlert size={11} /> Blocked
                </span>
              )}
              {!reconciliationResult && leakageValidation?.status === "PASSED" && (
                <span className="bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 text-[9px] font-bold px-2 py-0.5 rounded-full uppercase flex items-center gap-1 shadow-sm">
                  <ShieldCheck size={11} /> Pass
                </span>
              )}
              {!reconciliationResult && leakageValidation?.status === "BLOCKED" && (
                <span className="bg-rose-500/15 text-rose-400 border border-rose-500/30 text-[9px] font-bold px-2 py-0.5 rounded-full uppercase flex items-center gap-1 animate-pulse shadow-sm">
                  <ShieldAlert size={11} /> Blocked
                </span>
              )}
              {!reconciliationResult && !leakageValidation && (
                <span className="bg-slate-800 text-slate-400 border border-slate-700 text-[9px] font-bold px-2 py-0.5 rounded-full uppercase">
                  Pending
                </span>
              )}
            </div>

            <h4 className="text-xs font-bold text-slate-100 flex items-center gap-1.5 mb-2">
              Mandatory Leakage Validator
            </h4>
            <p className="text-xs text-slate-400 leading-relaxed font-medium mb-4">
              Our automated zero-trust validator compares the unmasked <span className="text-slate-300 font-semibold">RawEvidence</span> against the final <span className="text-sky-300 font-semibold">AIPayload</span>. Transmissions are hard-blocked if any raw sensitive identifiers remain.
            </p>

            {/* Validation Statistics */}
            <div className="space-y-2.5">
              <div className="bg-slate-950 border border-slate-800/80 rounded-lg p-3 space-y-2">
                <div className="flex justify-between items-center text-xs">
                  <span className="text-slate-400 font-semibold">RawEvidence Size</span>
                  <span className="font-mono text-slate-200">
                    {leakageValidation ? `${leakageValidation.rawEvidenceLength} ch` : "0 ch"}
                  </span>
                </div>
                <div className="flex justify-between items-center text-xs">
                  <span className="text-slate-400 font-semibold">AIPayload Size</span>
                  <span className="font-mono text-slate-200">
                    {leakageValidation ? `${leakageValidation.aiPayloadLength} ch` : "0 ch"}
                  </span>
                </div>
                <div className="border-t border-slate-900 pt-2 flex justify-between items-center text-xs">
                  <span className="text-slate-400 font-semibold">Masking Efficiency</span>
                  <span className="font-mono text-emerald-400 font-bold">
                    {leakageValidation?.rawEvidenceLength 
                      ? `${Math.max(0, Math.round(((leakageValidation.rawEvidenceLength - leakageValidation.aiPayloadLength) / leakageValidation.rawEvidenceLength) * 100))}%`
                      : "0%"}
                  </span>
                </div>
                <div className="flex justify-between items-center text-xs">
                  <span className="text-slate-400 font-semibold">Pattern Scans Checked</span>
                  <span className="font-mono text-slate-200">
                    {leakageValidation ? leakageValidation.checkedKeysCount : 0} patterns
                  </span>
                </div>
              </div>

              {/* Status Alert Banner */}
              {reconciliationResult?.overallDecision === "BLOCK" && (
                <div className="bg-rose-500/10 border border-rose-500/25 rounded-lg p-3 space-y-1.5">
                  <div className="flex items-center gap-1.5 text-xs font-bold text-rose-400">
                    <AlertTriangle size={14} className="shrink-0" />
                    <span>AI INGESTION BLOCKED</span>
                  </div>
                  <p className="text-[10px] text-rose-300/85 leading-normal font-medium">
                    The Leakage Reconciliation Engine confirmed that {reconciliationResult.confirmedLeaksCount} raw sensitive value(s) remain in the final AI payload.
                  </p>
                  <p className="text-[10px] text-rose-400/90 leading-normal font-bold">
                    Action: Review masking configuration or terminology allowlist and regenerate the AI payload.
                  </p>
                </div>
              )}

              {reconciliationResult?.overallDecision === "ALLOW" && (
                <div className="bg-emerald-500/10 border border-emerald-500/25 rounded-lg p-3 space-y-1.5">
                  <div className="flex items-center gap-1.5 text-xs font-bold text-emerald-400">
                    <CheckCircle2 size={14} className="shrink-0" />
                    <span>AI INGESTION ALLOWED</span>
                  </div>
                  <p className="text-[10px] text-emerald-300/85 leading-normal font-medium">
                    The Leakage Validator detected {reconciliationResult.findings.length} potential matches, but reconciliation determined that {reconciliationResult.falsePositivesCount} were legitimate safe technical terms or masked values.
                  </p>
                  <p className="text-[10px] text-emerald-300 font-bold leading-normal">
                    No confirmed sensitive values remain in the AI payload. Authorized release passed.
                  </p>
                </div>
              )}

              {!reconciliationResult && leakageValidation?.status === "BLOCKED" && (
                <div className="bg-rose-500/10 border border-rose-500/25 rounded-lg p-3 space-y-1.5">
                  <div className="flex items-center gap-1.5 text-xs font-bold text-rose-400">
                    <AlertTriangle size={14} className="shrink-0" />
                    <span>Ingestion Blocked! Leak Detected</span>
                  </div>
                  <p className="text-[10px] text-rose-300/85 leading-normal font-medium">
                    Raw sensitive values leaked into payload. Telemetry processing was immediately aborted to prevent external disclosure.
                  </p>
                </div>
              )}

              {!reconciliationResult && leakageValidation?.status === "PASSED" && (
                <div className="bg-emerald-500/10 border border-emerald-500/25 rounded-lg p-3 flex items-start gap-2">
                  <CheckCircle2 size={15} className="text-emerald-400 shrink-0 mt-0.5" />
                  <div className="space-y-0.5">
                    <div className="text-xs font-bold text-emerald-400">Security Gate Cleared</div>
                    <p className="text-[10.5px] text-emerald-300/85 leading-normal font-medium">
                      Zero raw sensitive values found. Ingestion is fully authorized for safe LLM processing.
                    </p>
                  </div>
                </div>
              )}
            </div>
          </div>

          <div className="text-[10px] text-slate-500 font-semibold text-center mt-2 flex items-center justify-center gap-1 border-t border-slate-800/60 pt-3">
            <CheckCircle2 size={11} className="text-slate-400" /> Compliant with SOC Data Loss Prevention (DLP) Policies
          </div>
        </div>
      </div>

      {/* AI Risk Explanation Modal */}
      {selectedFindingForAI && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-sm animate-fadeIn">
          <div className="bg-slate-900 border border-purple-500/30 rounded-xl max-w-2xl w-full shadow-2xl overflow-hidden flex flex-col max-h-[85vh]">
            {/* Modal Header */}
            <div className="px-5 py-4 bg-slate-950/80 border-b border-slate-800 flex items-center justify-between">
              <div className="flex items-center gap-2.5">
                <div className="p-2 bg-purple-500/10 border border-purple-500/20 rounded-lg text-purple-400">
                  <Sparkles size={18} />
                </div>
                <div>
                  <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                    <span>Context-Aware Risk Logic Explanation</span>
                    <span className={`text-[10px] px-2 py-0.5 rounded font-extrabold border ${
                      selectedFindingForAI.classification === "AMBIGUOUS" 
                        ? "bg-purple-500/20 text-purple-300 border-purple-500/40" 
                        : selectedFindingForAI.classification === "CONFIRMED_LEAK"
                        ? "bg-rose-500/15 text-rose-300 border-rose-500/30"
                        : "bg-teal-500/15 text-teal-300 border-teal-500/30"
                    }`}>
                      {selectedFindingForAI.classification}
                    </span>
                  </h3>
                  <p className="text-[11px] text-slate-400 font-mono mt-0.5">
                    Indicator: <span className="text-slate-200 font-bold">"{selectedFindingForAI.value}"</span> | Field: <span className="text-sky-300 font-bold">{selectedFindingForAI.fieldName || "N/A"}</span>
                  </p>
                </div>
              </div>

              <button
                onClick={() => setSelectedFindingForAI(null)}
                className="p-1.5 text-slate-400 hover:text-slate-200 hover:bg-slate-800 rounded-lg transition-colors cursor-pointer"
              >
                <X size={16} />
              </button>
            </div>

            {/* Modal Body */}
            <div className="p-5 flex-1 overflow-y-auto space-y-4 font-sans text-xs text-slate-300 leading-relaxed scrollbar-thin scrollbar-thumb-slate-800">
              {isGeneratingExplanation ? (
                <div className="py-12 flex flex-col items-center justify-center space-y-3 text-center">
                  <Sparkles size={28} className="text-purple-400 animate-spin" />
                  <p className="text-xs font-bold text-slate-200">Generating AI Context-Aware Risk Explanation...</p>
                  <p className="text-[11px] text-slate-500 max-w-sm">
                    Analyzing semantic field context "{selectedFindingForAI.fieldName || 'N/A'}" and classification risk vectors with Gemini.
                  </p>
                </div>
              ) : explainError ? (
                <div className="p-4 bg-rose-500/10 border border-rose-500/30 rounded-lg text-rose-300 space-y-1">
                  <div className="font-bold flex items-center gap-1.5">
                    <AlertTriangle size={14} /> Failed to generate explanation
                  </div>
                  <p className="text-[11px] text-rose-300/80">{explainError}</p>
                </div>
              ) : (
                <div className="space-y-4">
                  <div className="p-3 bg-slate-950/80 border border-slate-800 rounded-lg text-[11px] space-y-1">
                    <span className="text-[10px] font-bold text-slate-500 uppercase tracking-wider block">Automated Rule Reason</span>
                    <p className="text-slate-300 font-medium italic">{selectedFindingForAI.reason}</p>
                  </div>

                  {aiExplanationText && (
                    <div className="p-4 bg-slate-950/60 border border-purple-500/20 rounded-xl space-y-2">
                      <div className="text-[10px] font-bold text-purple-400 uppercase tracking-widest flex items-center gap-1.5 mb-2 pb-2 border-b border-slate-800">
                        <Sparkles size={12} /> Gemini Contextual Risk Assessment
                      </div>
                      <div className="markdown-body font-sans text-xs text-slate-300 space-y-3 leading-relaxed">
                        <ReactMarkdown>{aiExplanationText}</ReactMarkdown>
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>

            {/* Modal Footer */}
            <div className="px-5 py-3 bg-slate-950/80 border-t border-slate-800 flex justify-between items-center">
              <div className="text-[10px] text-slate-500 font-semibold flex items-center gap-1">
                <ShieldCheck size={12} className="text-emerald-400" />
                SOC Zero-Trust AI Guidance Engine
              </div>

              <div className="flex items-center gap-2">
                {aiExplanationText && (
                  <button
                    onClick={() => {
                      navigator.clipboard.writeText(aiExplanationText);
                      setCopiedExplanation(true);
                      setTimeout(() => setCopiedExplanation(false), 2000);
                    }}
                    className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded-lg text-xs font-semibold flex items-center gap-1.5 transition-colors cursor-pointer"
                  >
                    {copiedExplanation ? <CheckCircle2 size={13} className="text-emerald-400" /> : <Download size={13} />}
                    <span>{copiedExplanation ? "Copied!" : "Copy Explanation"}</span>
                  </button>
                )}
                <button
                  onClick={() => setSelectedFindingForAI(null)}
                  className="px-4 py-1.5 bg-purple-600 hover:bg-purple-500 text-white rounded-lg text-xs font-bold transition-colors cursor-pointer shadow-sm"
                >
                  Close
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Critical Leak Detected Toast Notification */}
      {showCriticalLeakToast && (
        <div className="fixed bottom-8 right-8 z-[100] animate-fadeIn">
          <div className="bg-slate-900 border-l-4 border-rose-500 rounded-r-xl shadow-2xl p-4 w-[380px] flex items-start gap-4">
            <div className="bg-rose-500/20 p-2.5 rounded-full shrink-0">
              <ShieldAlert size={24} className="text-rose-400" />
            </div>
            <div className="flex-1 min-w-0">
              <h4 className="text-sm font-bold text-rose-400 mb-1 leading-tight">Critical Leak Detected</h4>
              <p className="text-xs text-slate-300 leading-relaxed font-medium">
                The Zero-Trust Security Gate intercepted prohibited raw sensitive data. AI ingestion has been hard-blocked.
              </p>
            </div>
            <button 
              onClick={() => setShowCriticalLeakToast(false)}
              className="text-slate-500 hover:text-slate-300 transition-colors p-1"
            >
              <X size={16} />
            </button>
          </div>
        </div>
      )}
    </div>
  );
};
