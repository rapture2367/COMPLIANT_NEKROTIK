import React, { useState, useEffect } from "react";
import { DetectionImprovementEntry, MitreTechniqueRef, PipelineAnalysisResult, ThreatValidationAssessment } from "../types";
import {
  createAutoDetectionImprovement,
  getDetectionImprovementByCaseId,
  saveDetectionImprovement,
  deleteDetectionImprovement
} from "../utils/detectionImprovementTracker";
import {
  AlertTriangle,
  ShieldAlert,
  CheckCircle2,
  Plus,
  Trash2,
  Edit3,
  Copy,
  Check,
  Download,
  Target,
  FileCode,
  Layers,
  Sparkles,
  ArrowRight,
  User,
  Clock,
  Send
} from "lucide-react";

interface FalseNegativeTrackerCardProps {
  caseId: string;
  caseTitle: string;
  analysisResult?: PipelineAnalysisResult;
  threatValidation?: ThreatValidationAssessment;
  onEntryUpdated?: (entry: DetectionImprovementEntry) => void;
}

export function FalseNegativeTrackerCard({
  caseId,
  caseTitle,
  analysisResult,
  threatValidation,
  onEntryUpdated
}: FalseNegativeTrackerCardProps) {
  const [entry, setEntry] = useState<DetectionImprovementEntry | null>(null);
  const [isEditingGap, setIsEditingGap] = useState(false);
  const [gapText, setGapText] = useState("");
  const [isAddingTechnique, setIsAddingTechnique] = useState(false);
  const [newTechId, setNewTechId] = useState("");
  const [newTechName, setNewTechName] = useState("");
  const [newTechTactic, setNewTechTactic] = useState("");

  const [isAddingRemediation, setIsAddingRemediation] = useState(false);
  const [newRemediationText, setNewRemediationText] = useState("");

  const [copied, setCopied] = useState(false);
  const [syncToast, setSyncToast] = useState<string | null>(null);

  // Initialize or load entry on mount / caseId change
  useEffect(() => {
    if (!caseId) return;
    let existing = getDetectionImprovementByCaseId(caseId);
    if (!existing) {
      existing = createAutoDetectionImprovement({
        caseId,
        caseTitle,
        analysisResult,
        threatValidation
      });
    }
    setEntry(existing);
    setGapText(existing.detectionGap);
  }, [caseId, caseTitle, analysisResult, threatValidation]);

  if (!entry) return null;

  const handleStatusChange = (newStatus: DetectionImprovementEntry["status"]) => {
    const updated = { ...entry, status: newStatus, updatedTimestamp: new Date().toISOString() };
    saveDetectionImprovement(updated);
    setEntry(updated);
    if (onEntryUpdated) onEntryUpdated(updated);
  };

  const handleSaveGap = () => {
    const updated = { ...entry, detectionGap: gapText, updatedTimestamp: new Date().toISOString() };
    saveDetectionImprovement(updated);
    setEntry(updated);
    setIsEditingGap(false);
    if (onEntryUpdated) onEntryUpdated(updated);
  };

  const handleAddTechnique = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newTechId.trim() || !newTechName.trim()) return;
    const newTech: MitreTechniqueRef = {
      id: newTechId.trim().toUpperCase(),
      name: newTechName.trim(),
      tactic: newTechTactic.trim() || "Execution"
    };
    const updatedTechniques = [...entry.mitreTechniques, newTech];
    const updated = { ...entry, mitreTechniques: updatedTechniques, updatedTimestamp: new Date().toISOString() };
    saveDetectionImprovement(updated);
    setEntry(updated);
    setNewTechId("");
    setNewTechName("");
    setNewTechTactic("");
    setIsAddingTechnique(false);
    if (onEntryUpdated) onEntryUpdated(updated);
  };

  const handleRemoveTechnique = (techId: string) => {
    const updatedTechniques = entry.mitreTechniques.filter((t) => t.id !== techId);
    const updated = { ...entry, mitreTechniques: updatedTechniques, updatedTimestamp: new Date().toISOString() };
    saveDetectionImprovement(updated);
    setEntry(updated);
    if (onEntryUpdated) onEntryUpdated(updated);
  };

  const handleAddRemediation = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newRemediationText.trim()) return;
    const updatedRemediation = [...entry.recommendedRemediation, newRemediationText.trim()];
    const updated = { ...entry, recommendedRemediation: updatedRemediation, updatedTimestamp: new Date().toISOString() };
    saveDetectionImprovement(updated);
    setEntry(updated);
    setNewRemediationText("");
    setIsAddingRemediation(false);
    if (onEntryUpdated) onEntryUpdated(updated);
  };

  const handleRemoveRemediation = (index: number) => {
    const updatedRemediation = entry.recommendedRemediation.filter((_, i) => i !== index);
    const updated = { ...entry, recommendedRemediation: updatedRemediation, updatedTimestamp: new Date().toISOString() };
    saveDetectionImprovement(updated);
    setEntry(updated);
    if (onEntryUpdated) onEntryUpdated(updated);
  };

  const handleCopyRecord = () => {
    const recordString = JSON.stringify(entry, null, 2);
    navigator.clipboard.writeText(recordString);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const handleExportJson = () => {
    const blob = new Blob([JSON.stringify(entry, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${entry.id}_${entry.caseId}_DetectionImprovement.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleSyncToPipeline = () => {
    setSyncToast("Synced Detection Improvement record to Detection Engineering pipeline queue!");
    setTimeout(() => setSyncToast(null), 3500);
  };

  const getStatusColor = (status: DetectionImprovementEntry["status"]) => {
    switch (status) {
      case "New":
        return "bg-red-500/15 text-red-400 border-red-500/30";
      case "In Review":
        return "bg-amber-500/15 text-amber-400 border-amber-500/30";
      case "Rule Drafted":
        return "bg-sky-500/15 text-sky-400 border-sky-500/30";
      case "Deployed":
        return "bg-emerald-500/15 text-emerald-400 border-emerald-500/30";
      case "Resolved":
        return "bg-slate-800 text-slate-300 border-slate-700";
    }
  };

  return (
    <div className="bg-slate-950 border-2 border-red-500/40 rounded-xl p-4 sm:p-5 space-y-4 shadow-lg text-slate-100 relative overflow-hidden">
      {/* Top Banner Alert */}
      <div className="bg-red-500/10 border border-red-500/30 rounded-lg p-3 flex items-center justify-between flex-wrap gap-3">
        <div className="flex items-center gap-2.5">
          <div className="p-2 bg-red-500/20 text-red-400 rounded-lg shrink-0">
            <ShieldAlert size={20} />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <span className="text-xs font-black uppercase tracking-wider text-red-400">
                False Negative (FN) Tracking Record
              </span>
              <span className="text-[10px] font-mono bg-slate-900 text-slate-300 font-bold px-2 py-0.5 rounded border border-slate-800">
                {entry.id}
              </span>
            </div>
            <p className="text-[11px] text-slate-400 font-medium">
              Case classified as False Negative. Automatic Detection Improvement entry created to capture gaps & rule updates.
            </p>
          </div>
        </div>

        {/* Status Dropdown */}
        <div className="flex items-center gap-2">
          <span className="text-[10px] font-bold text-slate-400 uppercase">Status:</span>
          <select
            value={entry.status}
            onChange={(e) => handleStatusChange(e.target.value as DetectionImprovementEntry["status"])}
            className={`text-xs font-bold px-3 py-1 rounded-lg border cursor-pointer font-mono ${getStatusColor(entry.status)} bg-slate-900 focus:outline-none focus:ring-1 focus:ring-red-400`}
          >
            <option value="New">New</option>
            <option value="In Review">In Review</option>
            <option value="Rule Drafted">Rule Drafted</option>
            <option value="Deployed">Deployed</option>
            <option value="Resolved">Resolved</option>
          </select>
        </div>
      </div>

      {syncToast && (
        <div className="bg-emerald-500/20 border border-emerald-500/40 text-emerald-300 text-xs font-bold p-2.5 rounded-lg flex items-center justify-between animate-fadeIn">
          <div className="flex items-center gap-2">
            <CheckCircle2 size={15} />
            <span>{syncToast}</span>
          </div>
        </div>
      )}

      {/* Grid: Detection Gap & MITRE ATT&CK */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {/* Detection Gap & Rule Context Card */}
        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-3.5 space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-[10px] font-extrabold uppercase tracking-widest text-slate-400 flex items-center gap-1.5">
              <Target size={13} className="text-red-400" />
              <span>Detection Gap & Target Rule</span>
            </span>
            {!isEditingGap && (
              <button
                type="button"
                onClick={() => setIsEditingGap(true)}
                className="text-[10px] text-sky-400 hover:text-sky-300 font-bold flex items-center gap-1 cursor-pointer"
              >
                <Edit3 size={11} /> Edit Gap
              </button>
            )}
          </div>

          {entry.detectionRuleName && (
            <div className="bg-slate-950 p-2 rounded border border-slate-800/80 flex items-center justify-between">
              <span className="text-[10px] font-bold text-slate-400 uppercase">Detection Rule:</span>
              <span className="text-xs font-mono font-bold text-sky-300">{entry.detectionRuleName}</span>
            </div>
          )}

          {entry.missingTelemetry && entry.missingTelemetry.length > 0 && (
            <div className="space-y-1">
              <span className="text-[10px] font-bold text-slate-400 uppercase block">Missing Telemetry:</span>
              <div className="flex flex-wrap gap-1">
                {entry.missingTelemetry.map((item, idx) => (
                  <span key={idx} className="bg-red-500/10 text-red-300 border border-red-500/25 text-[10px] font-mono px-2 py-0.5 rounded">
                    {item}
                  </span>
                ))}
              </div>
            </div>
          )}

          {isEditingGap ? (
            <div className="space-y-2 pt-1">
              <textarea
                value={gapText}
                onChange={(e) => setGapText(e.target.value)}
                rows={3}
                className="w-full bg-slate-950 border border-slate-700 rounded p-2 text-xs text-slate-200 focus:outline-none focus:border-sky-500 font-mono"
              />
              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => {
                    setIsEditingGap(false);
                    setGapText(entry.detectionGap);
                  }}
                  className="px-2.5 py-1 text-[11px] font-bold text-slate-400 hover:text-slate-200"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  onClick={handleSaveGap}
                  className="px-3 py-1 bg-sky-500 hover:bg-sky-600 text-slate-950 font-extrabold rounded text-[11px] cursor-pointer"
                >
                  Save Gap
                </button>
              </div>
            </div>
          ) : (
            <p className="text-xs text-slate-300 leading-relaxed font-mono bg-slate-950 p-2.5 rounded border border-slate-850">
              {entry.detectionGap}
            </p>
          )}
        </div>

        {/* MITRE ATT&CK Techniques Card */}
        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-3.5 space-y-2">
          <div className="flex items-center justify-between">
            <span className="text-[10px] font-extrabold uppercase tracking-widest text-slate-400 flex items-center gap-1.5">
              <Layers size={13} className="text-amber-400" />
              <span>MITRE ATT&CK Techniques</span>
            </span>
            {!isAddingTechnique && (
              <button
                type="button"
                onClick={() => setIsAddingTechnique(true)}
                className="text-[10px] text-amber-400 hover:text-amber-300 font-bold flex items-center gap-1 cursor-pointer"
              >
                <Plus size={11} /> Add Technique
              </button>
            )}
          </div>

          <div className="flex flex-wrap gap-1.5 pt-1">
            {entry.mitreTechniques.map((tech) => (
              <div
                key={tech.id}
                className="bg-slate-950 border border-slate-800 hover:border-slate-700 rounded px-2.5 py-1 text-xs font-mono flex items-center gap-2 group"
              >
                <span className="font-bold text-amber-400">{tech.id}</span>
                <span className="text-slate-300 text-[11px] truncate max-w-[160px]">{tech.name}</span>
                {tech.tactic && (
                  <span className="text-[9px] bg-slate-900 text-slate-400 px-1.5 py-0.5 rounded uppercase font-semibold">
                    {tech.tactic}
                  </span>
                )}
                <button
                  type="button"
                  onClick={() => handleRemoveTechnique(tech.id)}
                  className="text-slate-600 hover:text-red-400 transition-colors cursor-pointer ml-1"
                  title="Remove technique"
                >
                  <Trash2 size={11} />
                </button>
              </div>
            ))}
          </div>

          {isAddingTechnique && (
            <form onSubmit={handleAddTechnique} className="bg-slate-950 p-2.5 rounded border border-slate-800 space-y-2 mt-2">
              <div className="grid grid-cols-3 gap-2">
                <input
                  type="text"
                  placeholder="ID (e.g., T1059.001)"
                  value={newTechId}
                  onChange={(e) => setNewTechId(e.target.value)}
                  className="bg-slate-900 border border-slate-700 text-xs text-slate-200 p-1.5 rounded font-mono"
                  required
                />
                <input
                  type="text"
                  placeholder="Technique Name"
                  value={newTechName}
                  onChange={(e) => setNewTechName(e.target.value)}
                  className="bg-slate-900 border border-slate-700 text-xs text-slate-200 p-1.5 rounded"
                  required
                />
                <input
                  type="text"
                  placeholder="Tactic (e.g., Execution)"
                  value={newTechTactic}
                  onChange={(e) => setNewTechTactic(e.target.value)}
                  className="bg-slate-900 border border-slate-700 text-xs text-slate-200 p-1.5 rounded"
                />
              </div>
              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setIsAddingTechnique(false)}
                  className="px-2.5 py-1 text-[11px] font-bold text-slate-400 hover:text-slate-200"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-3 py-1 bg-amber-500 hover:bg-amber-600 text-slate-950 font-bold text-[11px] rounded cursor-pointer"
                >
                  Add
                </button>
              </div>
            </form>
          )}
        </div>
      </div>

      {/* Recommended Remediation Steps */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-3.5 space-y-2">
        <div className="flex items-center justify-between">
          <span className="text-[10px] font-extrabold uppercase tracking-widest text-slate-400 flex items-center gap-1.5">
            <FileCode size={13} className="text-emerald-400" />
            <span>Recommended Detection & Remediation Steps</span>
          </span>
          {!isAddingRemediation && (
            <button
              type="button"
              onClick={() => setIsAddingRemediation(true)}
              className="text-[10px] text-emerald-400 hover:text-emerald-300 font-bold flex items-center gap-1 cursor-pointer"
            >
              <Plus size={11} /> Add Step
            </button>
          )}
        </div>

        <div className="space-y-1.5">
          {entry.recommendedRemediation.map((step, idx) => (
            <div key={idx} className="bg-slate-950 border border-slate-850 p-2.5 rounded flex items-start justify-between gap-2 text-xs">
              <div className="flex items-start gap-2">
                <span className="font-mono text-[10px] font-bold text-emerald-400 bg-emerald-500/10 px-1.5 py-0.5 rounded mt-0.5 shrink-0">
                  #{idx + 1}
                </span>
                <span className="text-slate-200 font-medium leading-relaxed">{step}</span>
              </div>
              <button
                type="button"
                onClick={() => handleRemoveRemediation(idx)}
                className="text-slate-600 hover:text-red-400 transition-colors cursor-pointer shrink-0"
                title="Remove step"
              >
                <Trash2 size={12} />
              </button>
            </div>
          ))}
        </div>

        {isAddingRemediation && (
          <form onSubmit={handleAddRemediation} className="bg-slate-950 p-2.5 rounded border border-slate-800 space-y-2 mt-2">
            <input
              type="text"
              placeholder="Enter new remediation or detection rule step..."
              value={newRemediationText}
              onChange={(e) => setNewRemediationText(e.target.value)}
              className="w-full bg-slate-900 border border-slate-700 text-xs text-slate-200 p-2 rounded focus:outline-none focus:border-emerald-500"
              required
            />
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setIsAddingRemediation(false)}
                className="px-2.5 py-1 text-[11px] font-bold text-slate-400 hover:text-slate-200"
              >
                Cancel
              </button>
              <button
                type="submit"
                className="px-3 py-1 bg-emerald-500 hover:bg-emerald-600 text-slate-950 font-bold text-[11px] rounded cursor-pointer"
              >
                Add Remediation Step
              </button>
            </div>
          </form>
        )}
      </div>

      {/* Footer Action Bar */}
      <div className="flex items-center justify-between border-t border-slate-800/80 pt-3 flex-wrap gap-2 text-xs">
        <div className="flex items-center gap-3 text-[11px] text-slate-400 font-mono">
          <span className="flex items-center gap-1">
            <User size={12} /> {entry.assignedEngineer || "Unassigned"}
          </span>
          <span className="flex items-center gap-1">
            <Clock size={12} /> Updated: {new Date(entry.updatedTimestamp).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}
          </span>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={handleCopyRecord}
            className="bg-slate-900 hover:bg-slate-800 text-slate-300 border border-slate-700 text-[11px] font-bold px-2.5 py-1 rounded flex items-center gap-1.5 transition-colors cursor-pointer"
          >
            {copied ? <Check size={12} className="text-emerald-400" /> : <Copy size={12} className="text-sky-400" />}
            <span>{copied ? "Copied Record" : "Copy Record"}</span>
          </button>
          <button
            type="button"
            onClick={handleExportJson}
            className="bg-slate-900 hover:bg-slate-800 text-slate-300 border border-slate-700 text-[11px] font-bold px-2.5 py-1 rounded flex items-center gap-1.5 transition-colors cursor-pointer"
          >
            <Download size={12} className="text-amber-400" />
            <span>Export JSON</span>
          </button>
          <button
            type="button"
            onClick={handleSyncToPipeline}
            className="bg-red-500 hover:bg-red-600 text-slate-950 text-[11px] font-black px-3 py-1 rounded flex items-center gap-1.5 transition-colors cursor-pointer shadow-xs"
          >
            <Send size={12} />
            <span>Sync to Detection Queue</span>
          </button>
        </div>
      </div>
    </div>
  );
}
