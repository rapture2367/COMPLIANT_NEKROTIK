import React, { useState, useEffect } from "react";
import { ShieldAlert, Target, AlertTriangle, Layers, ExternalLink, Plus, CheckCircle2, FileCode2, Clock, Download, FileJson, FileSpreadsheet } from "lucide-react";
import { DetectionImprovementEntry, PipelineAnalysisResult, ThreatValidationAssessment } from "../types";
import {
  getAllDetectionImprovements,
  saveDetectionImprovement,
  createAutoDetectionImprovement
} from "../utils/detectionImprovementTracker";

interface Phase9DetectionImprovementSummaryProps {
  caseId: string;
  caseTitle: string;
  analysisResult?: PipelineAnalysisResult;
  threatValidation?: ThreatValidationAssessment;
}

export function Phase9DetectionImprovementSummary({
  caseId,
  caseTitle,
  analysisResult,
  threatValidation
}: Phase9DetectionImprovementSummaryProps) {
  const [records, setRecords] = useState<DetectionImprovementEntry[]>([]);
  const [showAllCases, setShowAllCases] = useState<boolean>(false);

  // Manual Modal state
  const [isModalOpen, setIsModalOpen] = useState<boolean>(false);
  const [isExportMenuOpen, setIsExportMenuOpen] = useState<boolean>(false);
  const [gapDesc, setGapDesc] = useState<string>("");
  const [ruleNameInput, setRuleNameInput] = useState<string>("");
  const [missingTelemetryInput, setMissingTelemetryInput] = useState<string>("");
  const [priorityInput, setPriorityInput] = useState<"Low" | "Medium" | "High" | "Critical">("High");
  const [techIdInput, setTechIdInput] = useState<string>("T1059.001");
  const [techNameInput, setTechNameInput] = useState<string>("Command and Scripting Interpreter: PowerShell");
  const [techTacticInput, setTechTacticInput] = useState<string>("Execution");
  const [remediationInput, setRemediationInput] = useState<string>("");

  const handleExportJSON = () => {
    if (records.length === 0) return;
    const exportData = {
      exportMetadata: {
        system: "SOC Investigation Platform - Phase 9 Detection Improvement",
        caseId,
        caseTitle,
        exportedAt: new Date().toISOString(),
        totalRecords: records.length
      },
      records
    };
    const blob = new Blob([JSON.stringify(exportData, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `Detection_Gaps_${caseId.replace(/[^a-zA-Z0-9_-]/g, "_")}_${Date.now()}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    setIsExportMenuOpen(false);
  };

  const handleExportCSV = () => {
    if (records.length === 0) return;
    const headers = [
      "Record ID",
      "Case ID",
      "Case Title",
      "Priority",
      "Status",
      "Target Rule",
      "Missing Telemetry",
      "Detection Gap",
      "MITRE Techniques",
      "Recommended Actions",
      "Assigned Engineer",
      "Created",
      "Updated"
    ];

    const escapeCsv = (str: string) => {
      if (!str) return '""';
      return `"${str.replace(/"/g, '""')}"`;
    };

    const rows = records.map((r) => [
      escapeCsv(r.id),
      escapeCsv(r.caseId),
      escapeCsv(r.caseTitle),
      escapeCsv(r.priority || "High"),
      escapeCsv(r.status),
      escapeCsv(r.detectionRuleName || ""),
      escapeCsv((r.missingTelemetry || []).join(" ; ")),
      escapeCsv(r.detectionGap || ""),
      escapeCsv((r.mitreTechniques || []).map((t) => `${t.id} (${t.name})`).join(" ; ")),
      escapeCsv((r.recommendedRemediation || []).join(" ; ")),
      escapeCsv(r.assignedEngineer || ""),
      escapeCsv(r.createdTimestamp),
      escapeCsv(r.updatedTimestamp)
    ]);

    const csvContent = [headers.join(","), ...rows.map((row) => row.join(","))].join("\n");
    const blob = new Blob([csvContent], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `Detection_Gaps_${caseId.replace(/[^a-zA-Z0-9_-]/g, "_")}_${Date.now()}.csv`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    setIsExportMenuOpen(false);
  };

  const loadRecords = () => {
    const all = getAllDetectionImprovements();
    if (showAllCases) {
      setRecords(all);
    } else {
      const caseRecords = all.filter(
        (r) => r.caseId.toLowerCase() === caseId.toLowerCase()
      );
      setRecords(caseRecords);
    }
  };

  useEffect(() => {
    loadRecords();
  }, [caseId, showAllCases]);

  const handleStatusChange = (entry: DetectionImprovementEntry, newStatus: DetectionImprovementEntry["status"]) => {
    const updated = { ...entry, status: newStatus };
    saveDetectionImprovement(updated);
    loadRecords();
  };

  const handleGenerateFNRecord = () => {
    createAutoDetectionImprovement({
      caseId,
      caseTitle,
      analysisResult,
      threatValidation
    });
    loadRecords();
  };

  const handleOpenModal = () => {
    setGapDesc("");
    setPriorityInput((analysisResult?.report?.severity as "Low" | "Medium" | "High" | "Critical") || "High");
    setRuleNameInput(threatValidation?.detection?.rule_name ? `${threatValidation.detection.rule_name} (YARA-L)` : "YARA-L / Custom EDR Rule");
    setMissingTelemetryInput(
      analysisResult?.gaps?.map((g) => g.missing).join(", ") || "Windows Event ID 4104, Sysmon Event ID 10"
    );
    setTechIdInput("T1059.001");
    setTechNameInput("Command and Scripting Interpreter: PowerShell");
    setTechTacticInput("Execution");
    setRemediationInput("Draft and deploy updated YARA-L detection rule\nEnable ScriptBlock Logging (Event ID 4104)");
    setIsModalOpen(true);
  };

  const handleCreateCustomGap = (e: React.FormEvent) => {
    e.preventDefault();
    const idNumber = Math.floor(1000 + Math.random() * 9000);
    const now = new Date().toISOString();

    const missingArr = missingTelemetryInput
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);

    const remediationArr = remediationInput
      .split("\n")
      .map((s) => s.trim())
      .filter(Boolean);

    const newEntry: DetectionImprovementEntry = {
      id: `DET-IMP-${idNumber}`,
      caseId,
      caseTitle: caseTitle || `Case ${caseId}`,
      createdTimestamp: now,
      updatedTimestamp: now,
      verdictClassification: "False Negative",
      detectionRuleName: ruleNameInput.trim() || "YARA-L / Custom EDR Rule",
      missingTelemetry: missingArr.length > 0 ? missingArr : ["Windows Event ID 4104"],
      detectionGap: gapDesc.trim() || "Manual detection gap recorded during SOC Phase 9 review.",
      mitreTechniques: techIdInput.trim()
        ? [
            {
              id: techIdInput.trim(),
              name: techNameInput.trim() || "Uncategorized Technique",
              tactic: techTacticInput.trim() || "Execution"
            }
          ]
        : [
            {
              id: "T1059.001",
              name: "PowerShell Script Execution",
              tactic: "Execution"
            }
          ],
      recommendedRemediation: remediationArr.length > 0 ? remediationArr : ["Draft and deploy updated detection rule."],
      priority: priorityInput,
      status: "New",
      assignedEngineer: "SOC Detection Engineering"
    };

    saveDetectionImprovement(newEntry);
    setIsModalOpen(false);
    loadRecords();
  };

  const getPriorityBadge = (priority?: "Low" | "Medium" | "High" | "Critical") => {
    const prio = priority || "High";
    switch (prio) {
      case "Critical":
        return <span className="bg-red-500/20 text-red-300 border border-red-500/40 px-2.5 py-0.5 rounded text-[10px] font-black uppercase tracking-wider">Critical Prio</span>;
      case "High":
        return <span className="bg-amber-500/20 text-amber-300 border border-amber-500/40 px-2.5 py-0.5 rounded text-[10px] font-extrabold uppercase tracking-wider">High Prio</span>;
      case "Medium":
        return <span className="bg-yellow-500/15 text-yellow-300 border border-yellow-500/30 px-2.5 py-0.5 rounded text-[10px] font-bold uppercase tracking-wider">Medium Prio</span>;
      case "Low":
        return <span className="bg-blue-500/15 text-blue-300 border border-blue-500/30 px-2.5 py-0.5 rounded text-[10px] font-bold uppercase tracking-wider">Low Prio</span>;
    }
  };

  const getStatusBadge = (status: DetectionImprovementEntry["status"]) => {
    switch (status) {
      case "New":
        return <span className="bg-red-500/10 text-red-400 border border-red-500/30 px-2.5 py-0.5 rounded text-[10px] font-extrabold uppercase">New FN</span>;
      case "In Review":
        return <span className="bg-amber-500/10 text-amber-400 border border-amber-500/30 px-2.5 py-0.5 rounded text-[10px] font-extrabold uppercase">In Review</span>;
      case "Rule Drafted":
        return <span className="bg-sky-500/10 text-sky-400 border border-sky-500/30 px-2.5 py-0.5 rounded text-[10px] font-extrabold uppercase">Rule Drafted</span>;
      case "Deployed":
        return <span className="bg-purple-500/10 text-purple-400 border border-purple-500/30 px-2.5 py-0.5 rounded text-[10px] font-extrabold uppercase">Deployed</span>;
      case "Resolved":
        return <span className="bg-emerald-500/10 text-emerald-400 border border-emerald-500/30 px-2.5 py-0.5 rounded text-[10px] font-extrabold uppercase">Resolved</span>;
      default:
        return <span className="bg-slate-800 text-slate-300 border border-slate-700 px-2.5 py-0.5 rounded text-[10px] font-extrabold uppercase">{status}</span>;
    }
  };

  return (
    <div className="bg-slate-900/90 border border-red-500/30 rounded-xl p-4 shadow-lg space-y-4">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-800 pb-3">
        <div className="flex items-center gap-2.5">
          <div className="bg-red-500/20 border border-red-500/40 p-2 rounded-lg text-red-400">
            <ShieldAlert size={18} />
          </div>
          <div>
            <div className="flex items-center gap-2 flex-wrap">
              <h3 className="text-sm font-extrabold text-slate-100 tracking-wide uppercase">
                Detection Improvement Aggregator (False Negative Tracking)
              </h3>
              <span className="bg-red-500/10 text-red-400 border border-red-500/20 px-2 py-0.5 rounded-full text-[10px] font-mono font-bold">
                {records.length} {records.length === 1 ? "Record" : "Records"}
              </span>
              <span className="bg-sky-500/10 text-sky-400 border border-sky-500/20 px-2 py-0.5 rounded-full text-[10px] font-mono font-bold flex items-center gap-1">
                <CheckCircle2 size={10} /> Phase 14 Auto-Verified
              </span>
            </div>
            <p className="text-[11px] text-slate-400">
              Aggregated False Negative gap analysis, target rule remediations, and MITRE ATT&CK technique mappings.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          <button
            type="button"
            onClick={() => setShowAllCases(!showAllCases)}
            className="bg-slate-950 hover:bg-slate-800 text-slate-300 border border-slate-700 text-xs font-semibold px-2.5 py-1 rounded transition-colors"
          >
            {showAllCases ? "Show Current Case Only" : "Show All System FN Records"}
          </button>

          {/* Export Gaps Dropdown */}
          <div className="relative">
            <button
              type="button"
              disabled={records.length === 0}
              onClick={() => setIsExportMenuOpen(!isExportMenuOpen)}
              className="bg-emerald-500/20 hover:bg-emerald-500/30 text-emerald-300 disabled:opacity-40 border border-emerald-500/40 text-xs font-bold px-2.5 py-1 rounded flex items-center gap-1.5 transition-colors cursor-pointer"
            >
              <Download size={13} />
              <span>Export Gaps</span>
            </button>

            {isExportMenuOpen && records.length > 0 && (
              <div className="absolute right-0 mt-1.5 w-48 bg-slate-950 border border-slate-800 rounded-lg shadow-xl z-20 py-1 space-y-0.5 animate-in fade-in zoom-in-95 duration-100">
                <button
                  type="button"
                  onClick={handleExportJSON}
                  className="w-full text-left px-3 py-2 text-xs font-bold text-slate-200 hover:bg-slate-900 flex items-center gap-2 cursor-pointer transition-colors"
                >
                  <FileJson size={14} className="text-sky-400" />
                  <span>Export JSON (SIEM/SOAR)</span>
                </button>
                <button
                  type="button"
                  onClick={handleExportCSV}
                  className="w-full text-left px-3 py-2 text-xs font-bold text-slate-200 hover:bg-slate-900 flex items-center gap-2 cursor-pointer transition-colors"
                >
                  <FileSpreadsheet size={14} className="text-emerald-400" />
                  <span>Export CSV (Spreadsheet)</span>
                </button>
              </div>
            )}
          </div>

          <button
            type="button"
            onClick={handleOpenModal}
            className="bg-sky-500/20 hover:bg-sky-500/30 text-sky-300 border border-sky-500/40 text-xs font-bold px-2.5 py-1 rounded flex items-center gap-1 transition-colors cursor-pointer"
          >
            <Plus size={13} />
            <span>+ Add Gap</span>
          </button>

          <button
            type="button"
            onClick={handleGenerateFNRecord}
            className="bg-red-500/20 hover:bg-red-500/30 text-red-300 border border-red-500/40 text-xs font-bold px-2.5 py-1 rounded flex items-center gap-1 transition-colors cursor-pointer"
          >
            <ShieldAlert size={13} />
            <span>Auto-Generate FN Record</span>
          </button>
        </div>
      </div>

      {/* Body / List */}
      {records.length === 0 ? (
        <div className="bg-slate-950/60 border border-dashed border-slate-800 rounded-lg p-5 text-center space-y-3">
          <AlertTriangle size={24} className="text-amber-400/80 mx-auto" />
          <h4 className="text-xs font-bold text-slate-300 uppercase tracking-wider">No Detection Improvement Records Found</h4>
          <p className="text-[11px] text-slate-400 max-w-lg mx-auto">
            No active Detection Improvement records exist for <strong className="text-slate-200">{caseId}</strong>. Records are automatically created when the case verdict is set to <strong className="text-red-400">False Negative</strong> or when manually created.
          </p>
          <div className="flex items-center justify-center gap-2 pt-1">
            <button
              type="button"
              onClick={handleOpenModal}
              className="inline-flex items-center gap-1.5 bg-sky-500/20 hover:bg-sky-500/30 text-sky-300 border border-sky-500/40 text-xs font-bold px-3 py-1.5 rounded-lg transition-colors cursor-pointer"
            >
              <Plus size={14} />
              <span>+ Add Gap Record</span>
            </button>
            <button
              type="button"
              onClick={handleGenerateFNRecord}
              className="inline-flex items-center gap-1.5 bg-red-500/20 hover:bg-red-500/30 text-red-300 border border-red-500/40 text-xs font-bold px-3 py-1.5 rounded-lg transition-colors cursor-pointer"
            >
              <ShieldAlert size={14} />
              <span>Auto-Generate FN Record</span>
            </button>
          </div>
        </div>
      ) : (
        <div className="space-y-3">
          {records.map((entry) => (
            <div
              key={entry.id}
              className="bg-slate-950 border border-slate-800 rounded-lg p-3.5 space-y-3 hover:border-slate-700 transition-colors"
            >
              {/* Record Header */}
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-900 pb-2">
                <div className="flex items-center gap-2">
                  <span className="text-[10px] font-mono font-extrabold text-sky-400 bg-sky-500/10 border border-sky-500/20 px-2 py-0.5 rounded">
                    {entry.id}
                  </span>
                  <span className="text-xs font-bold text-slate-200">{entry.caseId}: {entry.caseTitle}</span>
                </div>
                <div className="flex items-center gap-2">
                  {getPriorityBadge(entry.priority)}
                  <div className="flex items-center gap-1">
                    <span className="text-[10px] text-slate-500 uppercase font-bold">Status:</span>
                    <select
                      value={entry.status}
                      onChange={(e) => handleStatusChange(entry, e.target.value as DetectionImprovementEntry["status"])}
                      className="bg-slate-900 border border-slate-700 text-[10px] font-bold text-slate-200 rounded px-1.5 py-0.5 cursor-pointer focus:outline-none focus:border-sky-500"
                    >
                      <option value="New">New</option>
                      <option value="In Review">In Review</option>
                      <option value="Rule Drafted">Rule Drafted</option>
                      <option value="Deployed">Deployed</option>
                      <option value="Resolved">Resolved</option>
                    </select>
                  </div>
                  {getStatusBadge(entry.status)}
                </div>
              </div>

              {/* Target Detection Rule & Missing Telemetry */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div className="bg-slate-900/60 p-2.5 rounded border border-slate-800 space-y-1">
                  <span className="text-[9px] font-bold text-slate-400 uppercase tracking-wider flex items-center gap-1">
                    <FileCode2 size={12} className="text-sky-400" /> Target Detection Rule
                  </span>
                  <p className="text-xs font-mono font-bold text-sky-300">
                    {entry.detectionRuleName || "YARA-L / EDR ScriptBlock Execution Rule"}
                  </p>
                </div>

                <div className="bg-slate-900/60 p-2.5 rounded border border-slate-800 space-y-1">
                  <span className="text-[9px] font-bold text-slate-400 uppercase tracking-wider flex items-center gap-1">
                    <AlertTriangle size={12} className="text-amber-400" /> Missing Telemetry
                  </span>
                  <div className="flex flex-wrap gap-1 pt-0.5">
                    {entry.missingTelemetry && entry.missingTelemetry.length > 0 ? (
                      entry.missingTelemetry.map((item, idx) => (
                        <span key={idx} className="bg-red-500/10 text-red-300 border border-red-500/20 text-[10px] font-mono px-1.5 py-0.5 rounded">
                          {item}
                        </span>
                      ))
                    ) : (
                      <span className="text-[10px] text-slate-500 italic">No specific telemetry gaps specified</span>
                    )}
                  </div>
                </div>
              </div>

              {/* Detection Gap Description */}
              <div className="bg-slate-900/40 p-2.5 rounded border border-slate-800 space-y-1">
                <span className="text-[9px] font-bold text-slate-400 uppercase tracking-wider flex items-center gap-1">
                  <Target size={12} className="text-red-400" /> Detection Gap
                </span>
                <p className="text-xs text-slate-300 leading-relaxed font-sans">
                  {entry.detectionGap}
                </p>
              </div>

              {/* MITRE ATT&CK Technique Mapping */}
              <div className="space-y-1.5">
                <span className="text-[9px] font-bold text-slate-400 uppercase tracking-wider flex items-center gap-1">
                  <Layers size={12} className="text-purple-400" /> MITRE ATT&CK Technique Mapping
                </span>
                <div className="flex flex-wrap gap-1.5">
                  {entry.mitreTechniques && entry.mitreTechniques.length > 0 ? (
                    entry.mitreTechniques.map((tech) => (
                      <a
                        key={tech.id}
                        href={`https://attack.mitre.org/techniques/${tech.id.replace(".", "/")}/`}
                        target="_blank"
                        rel="noreferrer"
                        className="bg-purple-500/10 hover:bg-purple-500/20 text-purple-300 border border-purple-500/30 text-[10px] font-mono px-2 py-0.5 rounded flex items-center gap-1 transition-colors group"
                      >
                        <span className="font-extrabold text-purple-200">{tech.id}</span>
                        <span>- {tech.name}</span>
                        <span className="text-[9px] opacity-70">({tech.tactic})</span>
                        <ExternalLink size={10} className="opacity-0 group-hover:opacity-100 transition-opacity" />
                      </a>
                    ))
                  ) : (
                    <span className="text-[10px] text-slate-500 italic">No MITRE ATT&CK techniques mapped</span>
                  )}
                </div>
              </div>

              {/* Recommended Remediation Actions */}
              {entry.recommendedRemediation && entry.recommendedRemediation.length > 0 && (
                <div className="space-y-1 pt-1 border-t border-slate-900">
                  <span className="text-[9px] font-bold text-slate-400 uppercase tracking-wider flex items-center gap-1">
                    <CheckCircle2 size={12} className="text-emerald-400" /> Recommended Detection Engineering Actions
                  </span>
                  <ul className="space-y-1 pl-1">
                    {entry.recommendedRemediation.map((rem, idx) => (
                      <li key={idx} className="text-[11px] text-slate-300 flex items-start gap-1.5">
                        <span className="text-emerald-400 font-bold">•</span>
                        <span>{rem}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              {/* Footer metadata */}
              <div className="flex items-center justify-between text-[9px] font-mono text-slate-500 pt-1 border-t border-slate-900">
                <span className="flex items-center gap-1">
                  <Clock size={10} /> Updated: {new Date(entry.updatedTimestamp).toLocaleString()}
                </span>
                <span>Assigned: {entry.assignedEngineer || "SOC Detection Team"}</span>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Modal for Manually Adding Detection Improvement / Gap Record */}
      {isModalOpen && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-sky-500/40 rounded-xl max-w-lg w-full p-5 shadow-2xl space-y-4 animate-in fade-in zoom-in-95 duration-150">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div className="flex items-center gap-2">
                <ShieldAlert className="text-sky-400" size={18} />
                <h3 className="text-sm font-extrabold text-slate-100 uppercase tracking-wide">
                  Add Detection Improvement / Gap Record
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setIsModalOpen(false)}
                className="text-slate-400 hover:text-slate-200 text-sm font-bold px-2 py-1 rounded cursor-pointer"
              >
                ✕
              </button>
            </div>

            <form onSubmit={handleCreateCustomGap} className="space-y-3">
              <div className="bg-slate-950 p-2.5 rounded border border-slate-800 text-[11px]">
                <span className="text-slate-400 font-semibold block">Case Reference:</span>
                <span className="text-slate-200 font-mono font-bold">{caseId}: {caseTitle}</span>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div className="sm:col-span-2">
                  <label className="text-[10px] font-bold text-slate-400 uppercase block mb-1">
                    Target Detection Rule Name
                  </label>
                  <input
                    type="text"
                    required
                    value={ruleNameInput}
                    onChange={(e) => setRuleNameInput(e.target.value)}
                    placeholder="e.g., YARA-L / EDR ScriptBlock Execution Rule"
                    className="w-full bg-slate-950 border border-slate-700 rounded px-3 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-sky-500 font-mono"
                  />
                </div>
                <div>
                  <label className="text-[10px] font-bold text-slate-400 uppercase block mb-1">
                    Gap Priority
                  </label>
                  <select
                    value={priorityInput}
                    onChange={(e) => setPriorityInput(e.target.value as "Low" | "Medium" | "High" | "Critical")}
                    className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-xs font-bold text-slate-200 focus:outline-none focus:border-sky-500 cursor-pointer"
                  >
                    <option value="Critical">Critical</option>
                    <option value="High">High</option>
                    <option value="Medium">Medium</option>
                    <option value="Low">Low</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="text-[10px] font-bold text-slate-400 uppercase block mb-1">
                  Missing Telemetry Sources (comma-separated)
                </label>
                <input
                  type="text"
                  value={missingTelemetryInput}
                  onChange={(e) => setMissingTelemetryInput(e.target.value)}
                  placeholder="e.g., Windows Event ID 4104, Sysmon Event ID 10, Process Command Line"
                  className="w-full bg-slate-950 border border-slate-700 rounded px-3 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-sky-500 font-mono"
                />
              </div>

              <div>
                <label className="text-[10px] font-bold text-slate-400 uppercase block mb-1">
                  Detection Gap Description
                </label>
                <textarea
                  required
                  rows={3}
                  value={gapDesc}
                  onChange={(e) => setGapDesc(e.target.value)}
                  placeholder="Describe the unmonitored execution pathway, missed behavioral signature, or telemetry gap..."
                  className="w-full bg-slate-950 border border-slate-700 rounded p-2.5 text-xs text-slate-200 focus:outline-none focus:border-sky-500 font-sans"
                />
              </div>

              <div className="grid grid-cols-3 gap-2">
                <div>
                  <label className="text-[10px] font-bold text-slate-400 uppercase block mb-1">
                    MITRE Tech ID
                  </label>
                  <input
                    type="text"
                    value={techIdInput}
                    onChange={(e) => setTechIdInput(e.target.value)}
                    placeholder="e.g. T1059.001"
                    className="w-full bg-slate-950 border border-slate-700 rounded px-2 py-1 text-xs text-slate-200 focus:outline-none focus:border-sky-500 font-mono"
                  />
                </div>
                <div>
                  <label className="text-[10px] font-bold text-slate-400 uppercase block mb-1">
                    Technique Name
                  </label>
                  <input
                    type="text"
                    value={techNameInput}
                    onChange={(e) => setTechNameInput(e.target.value)}
                    placeholder="e.g. PowerShell Execution"
                    className="w-full bg-slate-950 border border-slate-700 rounded px-2 py-1 text-xs text-slate-200 focus:outline-none focus:border-sky-500"
                  />
                </div>
                <div>
                  <label className="text-[10px] font-bold text-slate-400 uppercase block mb-1">
                    Tactic
                  </label>
                  <input
                    type="text"
                    value={techTacticInput}
                    onChange={(e) => setTechTacticInput(e.target.value)}
                    placeholder="e.g. Execution"
                    className="w-full bg-slate-950 border border-slate-700 rounded px-2 py-1 text-xs text-slate-200 focus:outline-none focus:border-sky-500"
                  />
                </div>
              </div>

              <div>
                <label className="text-[10px] font-bold text-slate-400 uppercase block mb-1">
                  Recommended Actions (one per line)
                </label>
                <textarea
                  rows={2}
                  value={remediationInput}
                  onChange={(e) => setRemediationInput(e.target.value)}
                  placeholder="e.g., Draft and deploy YARA-L rule&#10;Enable Event ID 4104 across tier 1 hosts"
                  className="w-full bg-slate-950 border border-slate-700 rounded p-2 text-xs text-slate-200 focus:outline-none focus:border-sky-500"
                />
              </div>

              <div className="flex justify-end gap-2 pt-2 border-t border-slate-800">
                <button
                  type="button"
                  onClick={() => setIsModalOpen(false)}
                  className="px-3 py-1.5 rounded text-xs text-slate-400 hover:bg-slate-800 transition-colors cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-4 py-1.5 rounded text-xs font-bold bg-sky-600 hover:bg-sky-500 text-white shadow-md transition-colors cursor-pointer"
                >
                  Create Gap Record
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
