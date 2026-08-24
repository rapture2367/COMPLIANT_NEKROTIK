import React, { useState, useMemo } from "react";
import { X, Lock, Code, Layout, ShieldAlert, Cpu, Fingerprint, Activity, Clock, Search, Copy, Download, Upload, Check, AlertCircle, FileJson, CheckCircle2, AlertTriangle, FileText, RefreshCw, Sliders, XCircle, Info } from "lucide-react";
import { JsonCaseContext } from "../utils/jsonIngestionEngine";
import { scanJsonForIdentifiers, ExtractedIdentifier } from "../utils/detectionIdentifierParser";
import { buildDetectionContext, reconstructYaraLRule, ReconstructionResult, DetectionContext } from "../utils/yaraLReconstructor";

interface JsonDocumentPreviewProps {
  doc: {
    id: string;
    name: string;
    type: string;
    content: string;
    jsonContext?: JsonCaseContext;
  };
  onClose: () => void;
  onSanitize: (id: string) => void;
}

export const JsonDocumentPreview: React.FC<JsonDocumentPreviewProps> = ({ doc, onClose, onSanitize }) => {
  const ctx = doc.jsonContext;
  const [activeTab, setActiveTab] = useState<"structured" | "raw" | "yara" | "identifiers" | "reconstruction">(ctx ? "structured" : "identifiers");
  const [customFileContent, setCustomFileContent] = useState<string | null>(null);
  const [customFileName, setCustomFileName] = useState<string | null>(null);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [searchTerm, setSearchTerm] = useState("");
  const [copiedText, setCopiedText] = useState<string | null>(null);

  // Reconstruction states
  const [selectedIdentifier, setSelectedIdentifier] = useState<ExtractedIdentifier | null>(null);
  const [reconstruction, setReconstruction] = useState<ReconstructionResult | null>(null);
  const [editedYaraL, setEditedYaraL] = useState<string>("");
  const [isAccepted, setIsAccepted] = useState(false);
  const [isRejected, setIsRejected] = useState(false);

  const parsedJson = useMemo(() => {
    try {
      return JSON.parse(customFileContent || doc.content);
    } catch (e) {
      return null;
    }
  }, [customFileContent, doc.content]);

  const identifiers = useMemo(() => {
    if (!parsedJson) return [];
    return scanJsonForIdentifiers(parsedJson);
  }, [parsedJson]);

  const filteredIdentifiers = useMemo(() => {
    if (!searchTerm.trim()) return identifiers;
    const lower = searchTerm.toLowerCase();
    return identifiers.filter(id => 
      id.json_path.toLowerCase().includes(lower) ||
      id.raw_value.toLowerCase().includes(lower) ||
      id.rule_name.toLowerCase().includes(lower) ||
      id.detection_type.toLowerCase().includes(lower) ||
      id.rule_id.toLowerCase().includes(lower) ||
      id.suffix.toLowerCase().includes(lower)
    );
  }, [identifiers, searchTerm]);

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    
    setUploadError(null);
    const reader = new FileReader();
    reader.onload = (event) => {
      try {
        const text = event.target?.result as string;
        JSON.parse(text); // validate JSON structure
        setCustomFileContent(text);
        setCustomFileName(file.name);
      } catch (err) {
        setUploadError("Invalid JSON file. Please ensure it is correctly formatted.");
      }
    };
    reader.onerror = () => {
      setUploadError("Error reading file.");
    };
    reader.readAsText(file);
  };

  const handleCopy = (text: string, label: string) => {
    navigator.clipboard.writeText(text);
    setCopiedText(label);
    setTimeout(() => setCopiedText(null), 1500);
  };

  const exportAsJSON = () => {
    const blob = new Blob([JSON.stringify(identifiers, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${customFileName || doc.name.replace(/\.[^/.]+$/, "")}_extracted_identifiers.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const exportAsCSV = () => {
    const headers = ["JSON Path", "Raw Value", "Rule Name", "Source", "Detection Type", "Rule ID", "Suffix"];
    const rows = identifiers.map(id => [
      id.json_path,
      id.raw_value,
      id.rule_name,
      id.source,
      id.detection_type,
      id.rule_id,
      id.suffix
    ]);
    
    const csvContent = [
      headers.join(","),
      ...rows.map(row => row.map(val => `"${String(val).replace(/"/g, '""')}"`).join(","))
    ].join("\n");

    const blob = new Blob([csvContent], { type: "text/csv" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${customFileName || doc.name.replace(/\.[^/.]+$/, "")}_extracted_identifiers.csv`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const triggerReconstruction = (id: ExtractedIdentifier) => {
    setSelectedIdentifier(id);
    const context = buildDetectionContext(parsedJson, id.raw_value, id.json_path);
    const result = reconstructYaraLRule(id, context);
    setReconstruction(result);
    setEditedYaraL(result.yara_l_rule);
    setIsAccepted(false);
    setIsRejected(false);
    setActiveTab("reconstruction");
  };

  return (
    <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-xs flex items-center justify-center p-6 z-50 animate-fadeIn">
      <div className="bg-slate-900 border border-slate-800 rounded-xl w-full max-w-4xl h-[85vh] flex flex-col shadow-2xl overflow-hidden">
        
        {/* Header */}
        <div className="border-b border-slate-800 px-5 py-3 flex justify-between items-center bg-slate-950">
          <div className="flex items-center gap-3">
            <div className="bg-sky-500/10 p-2 rounded-lg">
              <Code size={18} className="text-sky-400" />
            </div>
            <div>
              <h3 className="text-sm font-bold text-slate-200">{doc.name}</h3>
              <p className="text-[10px] text-slate-400 font-medium">
                {doc.type} {ctx && `• ${ctx.stats.record_count} records • ${ctx.stats.field_count} fields`}
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="text-slate-400 hover:text-slate-200 p-1.5 hover:bg-slate-800 rounded-lg cursor-pointer transition-colors"
          >
            <X size={16} />
          </button>
        </div>

        {/* Navigation Tabs */}
        {(ctx || doc.type?.toLowerCase() === "json" || doc.name?.endsWith(".json") || customFileName) && (
          <div className="bg-slate-900/50 border-b border-slate-800 px-5 flex gap-1 pt-2">
            {ctx && (
              <button
                onClick={() => setActiveTab("structured")}
                className={`px-4 py-2.5 text-xs font-bold rounded-t-lg transition-colors flex items-center gap-2 ${
                  activeTab === "structured" ? "bg-slate-800 text-sky-400 border-t border-x border-slate-700" : "text-slate-400 hover:text-slate-300 hover:bg-slate-800/50"
                }`}
              >
                <Layout size={14} />
                Case Context
              </button>
            )}
            {ctx && (
              <button
                onClick={() => setActiveTab("yara")}
                className={`px-4 py-2.5 text-xs font-bold rounded-t-lg transition-colors flex items-center gap-2 ${
                  activeTab === "yara" ? "bg-slate-800 text-sky-400 border-t border-x border-slate-700" : "text-slate-400 hover:text-slate-300 hover:bg-slate-800/50"
                }`}
              >
                <ShieldAlert size={14} />
                YARA-L References ({ctx.yara_l_rules.length})
              </button>
            )}
            <button
              onClick={() => setActiveTab("identifiers")}
              className={`px-4 py-2.5 text-xs font-bold rounded-t-lg transition-colors flex items-center gap-2 ${
                activeTab === "identifiers" ? "bg-slate-800 text-sky-400 border-t border-x border-slate-700" : "text-slate-400 hover:text-slate-300 hover:bg-slate-800/50"
              }`}
            >
              <Cpu size={14} />
              Chronicle Identifiers ({identifiers.length})
            </button>
            <button
              onClick={() => setActiveTab("reconstruction")}
              className={`px-4 py-2.5 text-xs font-bold rounded-t-lg transition-colors flex items-center gap-2 ${
                activeTab === "reconstruction" ? "bg-slate-800 text-sky-400 border-t border-x border-slate-700" : "text-slate-400 hover:text-slate-300 hover:bg-slate-800/50"
              }`}
            >
              <FileText size={14} className="text-amber-400" />
              Rule Reconstruction {reconstruction && "• Active"}
            </button>
            <button
              onClick={() => setActiveTab("raw")}
              className={`px-4 py-2.5 text-xs font-bold rounded-t-lg transition-colors flex items-center gap-2 ${
                activeTab === "raw" ? "bg-slate-800 text-sky-400 border-t border-x border-slate-700" : "text-slate-400 hover:text-slate-300 hover:bg-slate-800/50"
              }`}
            >
              <Code size={14} />
              Raw JSON
            </button>
          </div>
        )}

        {/* Body content */}
        <div className="flex-1 overflow-hidden flex bg-slate-950 relative">
          
          {/* Chronicle Identifiers Parser tab */}
          {activeTab === "identifiers" && (
            <div className="flex-1 p-6 flex flex-col h-full overflow-hidden">
              {/* Toolbar */}
              <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 mb-4 pb-4 border-b border-slate-800/60">
                <div className="flex items-center gap-3">
                  <div className="relative w-full md:w-80">
                    <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-500" />
                    <input
                      type="text"
                      placeholder="Search path, value, UUID..."
                      value={searchTerm}
                      onChange={(e) => setSearchTerm(e.target.value)}
                      className="w-full bg-slate-900/50 border border-slate-800 rounded-lg py-1.5 pl-9 pr-4 text-xs text-slate-300 focus:outline-none focus:border-sky-500 transition-colors"
                    />
                  </div>
                  <label className="bg-slate-900 hover:bg-slate-800 border border-slate-800 text-xs font-bold text-slate-300 py-1.5 px-3 rounded-lg cursor-pointer flex items-center gap-1.5 transition-colors">
                    <Upload size={13} />
                    Upload JSON
                    <input type="file" accept=".json" onChange={handleFileUpload} className="hidden" />
                  </label>
                </div>

                <div className="flex items-center gap-2 self-end md:self-auto">
                  <button
                    onClick={() => handleCopy(JSON.stringify(identifiers, null, 2), "all_normalized")}
                    className="bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-300 hover:text-slate-200 text-xs font-bold py-1.5 px-3 rounded-lg flex items-center gap-1.5 transition-colors cursor-pointer"
                  >
                    {copiedText === "all_normalized" ? <Check size={13} className="text-emerald-400" /> : <Copy size={13} />}
                    Copy Normalized JSON
                  </button>
                  <button
                    onClick={exportAsJSON}
                    className="bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-300 hover:text-slate-200 text-xs font-bold py-1.5 px-3 rounded-lg flex items-center gap-1.5 transition-colors cursor-pointer"
                  >
                    <Download size={13} />
                    Export JSON
                  </button>
                  <button
                    onClick={exportAsCSV}
                    className="bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-300 hover:text-slate-200 text-xs font-bold py-1.5 px-3 rounded-lg flex items-center gap-1.5 transition-colors cursor-pointer"
                  >
                    <Download size={13} />
                    Export CSV
                  </button>
                </div>
              </div>

              {uploadError && (
                <div className="mb-4 bg-rose-500/10 border border-rose-500/20 text-rose-400 text-xs py-2 px-3 rounded-lg flex items-center gap-2">
                  <AlertCircle size={14} />
                  {uploadError}
                </div>
              )}

              {customFileName && (
                <div className="mb-4 bg-sky-500/10 border border-sky-500/20 text-sky-400 text-xs py-1.5 px-3 rounded-lg flex items-center justify-between">
                  <span>Currently viewing: <strong className="font-mono text-emerald-400">{customFileName}</strong></span>
                  <button onClick={() => { setCustomFileContent(null); setCustomFileName(null); }} className="text-slate-400 hover:text-slate-200 font-bold ml-2">Reset</button>
                </div>
              )}

              {/* Table / Results */}
              <div className="flex-1 overflow-auto border border-slate-800 rounded-xl bg-slate-900/20">
                {filteredIdentifiers.length === 0 ? (
                  <div className="h-full min-h-[250px] flex flex-col items-center justify-center text-slate-500 p-8 text-center">
                    <FileJson size={40} className="mb-3 opacity-20 text-slate-400" />
                    <p className="text-xs font-medium text-slate-300">No Chronicle-style detection identifiers found.</p>
                    <p className="text-[11px] text-slate-500 mt-1 max-w-sm leading-relaxed">
                      We scan strings recursively looking for the pattern: <code className="text-rose-400 bg-rose-950/20 px-1 py-0.5 rounded font-mono text-[10px]">_&lt;RULE_NAME&gt;_GCHRONICLE_&lt;DETECTION_TYPE&gt;_&lt;RULE_ID&gt;__&lt;SUFFIX&gt;</code>
                    </p>
                  </div>
                ) : (
                  <table className="w-full text-left text-xs border-collapse">
                    <thead className="bg-slate-950 text-slate-400 sticky top-0 border-b border-slate-800 z-10">
                      <tr>
                        <th className="px-4 py-2.5 font-bold">JSON Path</th>
                        <th className="px-4 py-2.5 font-bold">Rule Name</th>
                        <th className="px-4 py-2.5 font-bold">Source</th>
                        <th className="px-4 py-2.5 font-bold">Detection Type</th>
                        <th className="px-4 py-2.5 font-bold">Rule ID</th>
                        <th className="px-4 py-2.5 font-bold">Suffix</th>
                        <th className="px-4 py-2.5 font-bold text-right">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/50 text-slate-300 font-mono">
                      {filteredIdentifiers.map((id, index) => (
                        <tr key={index} className="hover:bg-slate-800/30">
                          <td className="px-4 py-2.5 text-slate-500 text-[10px] truncate max-w-[150px]" title={id.json_path}>{id.json_path}</td>
                          <td className="px-4 py-2.5 text-rose-400 font-semibold truncate max-w-[200px]" title={id.rule_name}>{id.rule_name}</td>
                          <td className="px-4 py-2.5 text-sky-400">{id.source}</td>
                          <td className="px-4 py-2.5 text-amber-400">{id.detection_type}</td>
                          <td className="px-4 py-2.5 text-indigo-400 text-[10px] truncate max-w-[120px]" title={id.rule_id}>{id.rule_id}</td>
                          <td className="px-4 py-2.5 text-slate-400 text-[10px]">{id.suffix}</td>
                          <td className="px-4 py-2.5 text-right whitespace-nowrap">
                            <button
                              onClick={() => handleCopy(id.rule_name, `rule_${index}`)}
                              className="p-1 hover:bg-slate-800 text-slate-500 hover:text-slate-300 rounded transition-colors mr-1 inline-flex items-center gap-1 cursor-pointer"
                              title="Copy Rule Name"
                            >
                              {copiedText === `rule_${index}` ? <Check size={11} className="text-emerald-400" /> : <Copy size={11} />}
                            </button>
                            <button
                              onClick={() => handleCopy(id.rule_id, `uuid_${index}`)}
                              className="p-1 hover:bg-slate-800 text-slate-500 hover:text-slate-300 rounded transition-colors inline-flex items-center gap-1 cursor-pointer mr-2"
                              title="Copy Rule ID"
                            >
                              {copiedText === `uuid_${index}` ? <Check size={11} className="text-emerald-400" /> : <Copy size={11} />}
                            </button>
                            <button
                              onClick={() => triggerReconstruction(id)}
                              className="px-2 py-0.5 bg-amber-500/10 hover:bg-amber-500/20 text-amber-400 border border-amber-500/30 rounded text-[10px] font-bold inline-flex items-center gap-1 transition-colors cursor-pointer"
                              title="Reconstruct YARA-L Rule"
                            >
                              <RefreshCw size={10} />
                              Reconstruct
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            </div>
          )}

          {/* YARA-L Rule Reconstruction tab */}
          {activeTab === "reconstruction" && (
            <div className="flex-1 p-6 flex flex-col h-full overflow-hidden bg-slate-950">
              {!reconstruction ? (
                <div className="h-full min-h-[400px] flex flex-col items-center justify-center text-slate-500 p-8 text-center">
                  <FileText size={48} className="mb-4 opacity-20 text-slate-400" />
                  <p className="text-sm font-semibold text-slate-300">No rule is currently being reconstructed.</p>
                  <p className="text-xs text-slate-500 mt-2 max-w-md leading-relaxed">
                    Select any parsed Chronicle Identifier from the <strong className="text-sky-400 font-mono">Chronicle Identifiers</strong> tab and click "Reconstruct" to begin reconstructing its YARA-L rule code with evidence mapping.
                  </p>
                </div>
              ) : (
                <div className="flex-1 flex flex-col h-full overflow-hidden space-y-4">
                  {/* Panel Header */}
                  <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-800/60 pb-3">
                    <div>
                      <h4 className="text-sm font-bold text-slate-200 flex items-center gap-2">
                        <Sliders size={16} className="text-amber-400" />
                        Analyst Review: {reconstruction.identifier.rule_name}
                      </h4>
                      <p className="text-[10px] text-slate-400 font-mono">
                        Rule ID: {reconstruction.identifier.rule_id}
                      </p>
                    </div>

                    <div className="flex items-center gap-2 flex-wrap">
                      {/* Reconstruction Status Badge */}
                      <span className={`px-2.5 py-1 rounded-full text-[10px] font-bold border ${
                        reconstruction.status === "COMPLETE" ? "bg-emerald-500/10 text-emerald-400 border-emerald-500/30" :
                        reconstruction.status === "PARTIAL" ? "bg-amber-500/10 text-amber-400 border-amber-500/30" :
                        "bg-rose-500/10 text-rose-400 border-rose-500/30"
                      }`}>
                        STATUS: {reconstruction.status}
                      </span>

                      {/* Validation Status Badge */}
                      <span className={`px-2.5 py-1 rounded-full text-[10px] font-bold border ${
                        reconstruction.validation_status === "SEMANTIC_VALIDATED" ? "bg-emerald-500/10 text-emerald-400 border-emerald-500/30" :
                        reconstruction.validation_status === "SYNTAX_VALID" ? "bg-sky-500/10 text-sky-400 border-sky-500/30" :
                        reconstruction.validation_status === "REQUIRES_REVIEW" ? "bg-amber-500/10 text-amber-400 border-amber-500/30" :
                        "bg-rose-500/10 text-rose-400 border-rose-500/30"
                      }`}>
                        VAL: {reconstruction.validation_status}
                      </span>
                    </div>
                  </div>

                  {/* Safety Warning Banner (Rule 12 Constraint) */}
                  {reconstruction.status === "INSUFFICIENT_CONTEXT" && (
                    <div className="bg-rose-500/10 border border-rose-500/20 text-rose-400 text-xs py-3 px-4 rounded-xl flex items-start gap-3">
                      <AlertTriangle className="text-rose-400 flex-shrink-0 mt-0.5" size={16} />
                      <div>
                        <strong className="font-semibold block">RECONSTRUCTION STATUS: INSUFFICIENT_CONTEXT</strong>
                        <span className="text-[11px] leading-relaxed block mt-0.5 opacity-90">
                          The detection identifier was successfully parsed, but the uploaded JSON does not contain sufficient detection logic to reconstruct the YARA-L rule reliably. We have generated a generic template, but it requires manual entry.
                        </span>
                      </div>
                    </div>
                  )}

                  {/* Two-Column Editor and Context Workspace */}
                  <div className="flex-1 grid grid-cols-1 lg:grid-cols-12 gap-6 overflow-hidden">
                    
                    {/* Left Column: Editor */}
                    <div className="lg:col-span-7 flex flex-col h-full overflow-hidden space-y-2">
                      <div className="flex items-center justify-between">
                        <span className="text-xs font-bold text-slate-400 uppercase tracking-wider flex items-center gap-1.5">
                          <Code size={13} className="text-rose-400" />
                          Reconstructed YARA-L Editor
                        </span>
                        <span className="text-[10px] text-slate-500 font-mono">Editable Space</span>
                      </div>

                      <div className="flex-1 bg-slate-900 border border-slate-800 rounded-xl overflow-hidden flex font-mono text-xs">
                        {/* Line numbers gutter */}
                        <div className="bg-slate-950/60 text-slate-600 text-right py-3 px-3 select-none border-r border-slate-800/80 flex flex-col text-[10px] leading-relaxed">
                          {editedYaraL.split("\n").map((_, i) => (
                            <span key={i} className="h-[18px]">{i + 1}</span>
                          ))}
                        </div>

                        {/* Textarea */}
                        <textarea
                          value={editedYaraL}
                          onChange={(e) => setEditedYaraL(e.target.value)}
                          className="flex-1 bg-transparent border-none outline-none resize-none text-slate-200 py-3 px-4 font-mono text-xs leading-relaxed focus:ring-0 focus:outline-none overflow-y-auto"
                          spellCheck="false"
                        />
                      </div>
                    </div>

                    {/* Right Column: Evidence mapping and Context details */}
                    <div className="lg:col-span-5 flex flex-col h-full overflow-y-auto space-y-4 pr-1">
                      
                      {/* Identity Card */}
                      <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
                        <h5 className="text-xs font-bold text-slate-300 uppercase tracking-wider flex items-center gap-1.5 border-b border-slate-800/60 pb-2">
                          <Fingerprint size={13} className="text-emerald-400" />
                          Detection Identity
                        </h5>
                        <div className="grid grid-cols-3 gap-y-2 gap-x-1.5 text-xs">
                          <span className="text-slate-500 font-medium">Rule Name:</span>
                          <span className="col-span-2 font-semibold text-rose-400 break-all">{reconstruction.identifier.rule_name}</span>
                          
                          <span className="text-slate-500 font-medium">Source:</span>
                          <span className="col-span-2 font-mono text-sky-400">{reconstruction.identifier.source}</span>
                          
                          <span className="text-slate-500 font-medium">Type:</span>
                          <span className="col-span-2 font-mono text-amber-400">{reconstruction.identifier.detection_type}</span>

                          <span className="text-slate-500 font-medium">Rule ID:</span>
                          <span className="col-span-2 font-mono text-indigo-400 break-all">{reconstruction.identifier.rule_id}</span>

                          <span className="text-slate-500 font-medium">Suffix:</span>
                          <span className="col-span-2 font-mono text-slate-400">{reconstruction.identifier.suffix}</span>
                        </div>
                      </div>

                      {/* Evidence-to-Logic Mapping Table */}
                      <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
                        <div className="px-4 py-2.5 bg-slate-950/40 border-b border-slate-800">
                          <h5 className="text-xs font-bold text-slate-300 uppercase tracking-wider flex items-center gap-1.5">
                            <Activity size={13} className="text-sky-400" />
                            Evidence-to-Logic Mapping
                          </h5>
                        </div>
                        {reconstruction.evidence_mappings.length === 0 ? (
                          <div className="p-4 text-xs text-slate-500 italic">No exact evidence mapping identified in current context.</div>
                        ) : (
                          <div className="overflow-x-auto">
                            <table className="w-full text-left text-[11px] border-collapse font-mono">
                              <thead className="bg-slate-950 text-slate-500 border-b border-slate-800">
                                <tr>
                                  <th className="px-3 py-2 font-bold">YARA-L Component</th>
                                  <th className="px-3 py-2 font-bold">Source JSON Path</th>
                                  <th className="px-3 py-2 font-bold text-right">Confidence</th>
                                </tr>
                              </thead>
                              <tbody className="divide-y divide-slate-800/40 text-slate-300">
                                {reconstruction.evidence_mappings.map((map, index) => (
                                  <tr key={index} className="hover:bg-slate-800/20">
                                    <td className="px-3 py-2 text-rose-300 truncate max-w-[120px]" title={map.yara_l_component}>{map.yara_l_component}</td>
                                    <td className="px-3 py-2 text-slate-500 truncate max-w-[120px]" title={map.source_json_path}>{map.source_json_path}</td>
                                    <td className="px-3 py-2 text-right">
                                      <span className={`px-1.5 py-0.5 rounded text-[9px] font-bold ${
                                        map.confidence === "HIGH" ? "bg-emerald-500/10 text-emerald-400 border border-emerald-500/20" : "bg-amber-500/10 text-amber-400 border border-amber-500/20"
                                      }`}>
                                        {map.confidence}
                                      </span>
                                    </td>
                                  </tr>
                                ))}
                              </tbody>
                            </table>
                          </div>
                        )}
                      </div>

                      {/* Missing Information & Assumptions Card */}
                      <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
                        <h5 className="text-xs font-bold text-slate-300 uppercase tracking-wider flex items-center gap-1.5 border-b border-slate-800/60 pb-2">
                          <Info size={13} className="text-indigo-400" />
                          Missing Context & Assumptions
                        </h5>
                        
                        {/* Missing context */}
                        <div>
                          <span className="text-[10px] uppercase text-slate-500 font-bold block mb-1">Missing from evidence:</span>
                          {reconstruction.missing_information.length === 0 ? (
                            <span className="text-xs text-emerald-400 font-medium flex items-center gap-1">
                              <CheckCircle2 size={12} />
                              None. Full structure mapped safely.
                            </span>
                          ) : (
                            <ul className="list-disc pl-4 text-xs text-slate-400 space-y-1">
                              {reconstruction.missing_information.map((item, i) => (
                                <li key={i}>{item}</li>
                              ))}
                            </ul>
                          )}
                        </div>

                        {/* Assumptions */}
                        <div>
                          <span className="text-[10px] uppercase text-slate-500 font-bold block mb-1">Assumptions & Inferences:</span>
                          {reconstruction.assumptions.length === 0 ? (
                            <span className="text-xs text-slate-500 italic block">No assumptions made</span>
                          ) : (
                            <ul className="list-disc pl-4 text-xs text-amber-400 space-y-1 font-mono">
                              {reconstruction.assumptions.map((item, i) => (
                                <li key={i}>{item}</li>
                              ))}
                            </ul>
                          )}
                        </div>
                      </div>

                    </div>

                  </div>

                  {/* Feedback Overlay / Acceptance status banner */}
                  {(isAccepted || isRejected) && (
                    <div className={`p-3 rounded-xl border flex items-center justify-between text-xs animate-slideUp ${
                      isAccepted ? "bg-emerald-500/10 border-emerald-500/20 text-emerald-400" : "bg-rose-500/10 border-rose-500/20 text-rose-400"
                    }`}>
                      <span className="flex items-center gap-2 font-medium">
                        {isAccepted ? <CheckCircle2 size={16} /> : <XCircle size={16} />}
                        {isAccepted ? "Reconstruction rules have been accepted and finalized!" : "Reconstruction has been rejected and flagged."}
                      </span>
                      <button onClick={() => { setIsAccepted(false); setIsRejected(false); }} className="text-slate-400 hover:text-slate-200 font-bold ml-2">Dismiss</button>
                    </div>
                  )}

                  {/* Action controls footer */}
                  <div className="flex flex-wrap items-center justify-between gap-3 pt-3 border-t border-slate-800/60">
                    <div className="flex items-center gap-2">
                      <button
                        onClick={() => { setIsAccepted(true); setIsRejected(false); }}
                        className="bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-bold py-1.5 px-3 rounded-lg flex items-center gap-1.5 transition-colors cursor-pointer"
                      >
                        <CheckCircle2 size={13} />
                        Accept
                      </button>
                      <button
                        onClick={() => { setIsRejected(true); setIsAccepted(false); }}
                        className="bg-rose-600/10 hover:bg-rose-600/20 text-rose-400 border border-rose-600/30 text-xs font-bold py-1.5 px-3 rounded-lg flex items-center gap-1.5 transition-colors cursor-pointer"
                      >
                        <XCircle size={13} />
                        Reject
                      </button>
                      <button
                        onClick={() => {
                          if (selectedIdentifier) {
                            triggerReconstruction(selectedIdentifier);
                          }
                        }}
                        className="bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-300 text-xs font-bold py-1.5 px-3 rounded-lg flex items-center gap-1.5 transition-colors cursor-pointer"
                      >
                        <RefreshCw size={13} />
                        Regenerate
                      </button>
                    </div>

                    <div className="flex items-center gap-2">
                      <button
                        onClick={() => handleCopy(editedYaraL, "reconstructed_yara")}
                        className="bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-300 hover:text-slate-200 text-xs font-bold py-1.5 px-3 rounded-lg flex items-center gap-1.5 transition-colors cursor-pointer"
                      >
                        {copiedText === "reconstructed_yara" ? <Check size={13} className="text-emerald-400" /> : <Copy size={13} />}
                        Copy YARA-L
                      </button>
                      <button
                        onClick={() => {
                          const blob = new Blob([editedYaraL], { type: "text/plain" });
                          const url = URL.createObjectURL(blob);
                          const a = document.createElement("a");
                          a.href = url;
                          a.download = `${reconstruction.identifier.rule_name}.yaral`;
                          document.body.appendChild(a);
                          a.click();
                          document.body.removeChild(a);
                          URL.revokeObjectURL(url);
                        }}
                        className="bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-300 hover:text-slate-200 text-xs font-bold py-1.5 px-3 rounded-lg flex items-center gap-1.5 transition-colors cursor-pointer"
                      >
                        <Download size={13} />
                        Export YARA-L
                      </button>
                      <button
                        onClick={() => {
                          const blob = new Blob([JSON.stringify(reconstruction, null, 2)], { type: "application/json" });
                          const url = URL.createObjectURL(blob);
                          const a = document.createElement("a");
                          a.href = url;
                          a.download = `${reconstruction.identifier.rule_name}_reconstruction_metadata.json`;
                          document.body.appendChild(a);
                          a.click();
                          document.body.removeChild(a);
                          URL.revokeObjectURL(url);
                        }}
                        className="bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-300 hover:text-slate-200 text-xs font-bold py-1.5 px-3 rounded-lg flex items-center gap-1.5 transition-colors cursor-pointer"
                      >
                        <Download size={13} />
                        Export Metadata
                      </button>
                    </div>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Raw JSON fallback or active tab */}
          {(!ctx || activeTab === "raw") && (
            <div className="flex-1 p-5 overflow-y-auto text-emerald-400 font-mono text-xs leading-relaxed whitespace-pre select-text selection:bg-slate-800">
              {doc.content || "(No parsed JSON content)"}
            </div>
          )}

          {ctx && activeTab === "structured" && (
            <div className="flex-1 p-6 overflow-y-auto space-y-6">
              
              <div className="grid grid-cols-4 gap-4">
                <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
                  <div className="text-[10px] uppercase tracking-wider text-slate-500 font-bold mb-1 flex items-center gap-1.5"><Activity size={12}/> Entities</div>
                  <div className="text-2xl font-bold text-slate-200">{ctx.entities.length + ctx.mitre_attack.length + ctx.hosts.length + ctx.users.length + ctx.ips.length + ctx.domains.length + ctx.urls.length + ctx.hashes.length + ctx.processes.length + ctx.files.length}</div>
                </div>
                <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
                  <div className="text-[10px] uppercase tracking-wider text-slate-500 font-bold mb-1 flex items-center gap-1.5"><ShieldAlert size={12}/> Detections</div>
                  <div className="text-2xl font-bold text-rose-400">{ctx.detections.length || ctx.alerts.length || (Object.keys(ctx.case).length ? 1 : 0)}</div>
                </div>
                <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
                  <div className="text-[10px] uppercase tracking-wider text-slate-500 font-bold mb-1 flex items-center gap-1.5"><Clock size={12}/> Timeline</div>
                  <div className="text-2xl font-bold text-sky-400">{ctx.timeline.length}</div>
                </div>
                <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
                  <div className="text-[10px] uppercase tracking-wider text-slate-500 font-bold mb-1 flex items-center gap-1.5"><Fingerprint size={12}/> Root Type</div>
                  <div className="text-xl font-bold text-emerald-400 mt-1">{ctx.stats.root_type}</div>
                </div>
              </div>

              {ctx.stats.detected_sections.length > 0 && (
                <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
                  <h4 className="text-xs font-bold text-slate-300 uppercase tracking-wider mb-4">Detected Sections</h4>
                  <div className="flex flex-wrap gap-2">
                    {ctx.stats.detected_sections.map((sec, i) => (
                      <span key={i} className="px-3 py-1 bg-slate-950 border border-slate-800 rounded-lg text-[11px] text-slate-400 font-mono">
                        {sec}
                      </span>
                    ))}
                  </div>
                </div>
              )}

              {ctx.hosts.length > 0 || ctx.users.length > 0 || ctx.ips.length > 0 ? (
                <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
                  <div className="px-5 py-3 border-b border-slate-800 bg-slate-900/50">
                    <h4 className="text-xs font-bold text-slate-300 uppercase tracking-wider">Extracted Entities</h4>
                  </div>
                  <div className="p-0">
                    <table className="w-full text-left text-xs">
                      <thead className="bg-slate-950 text-slate-500">
                        <tr>
                          <th className="px-4 py-2 font-medium">Type</th>
                          <th className="px-4 py-2 font-medium">Value</th>
                          <th className="px-4 py-2 font-medium text-right">JSON Path</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/50 text-slate-300 font-mono">
                        {[...ctx.entities, ...ctx.mitre_attack, ...ctx.hosts, ...ctx.users, ...ctx.ips, ...ctx.domains, ...ctx.urls, ...ctx.hashes, ...ctx.processes, ...ctx.files].map((ent, i) => (
                          <tr key={i} className="hover:bg-slate-800/30">
                            <td className="px-4 py-2 text-indigo-400">{ent.classification}</td>
                            <td className="px-4 py-2 truncate max-w-[200px]" title={ent.normalized_value}>{ent.normalized_value}</td>
                            <td className="px-4 py-2 text-right text-[10px] text-slate-500">{ent.json_path}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              ) : null}

              {(ctx.playbooks.length > 0 || ctx.actions.length > 0 || ctx.comments.length > 0) && (
                <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden mt-6">
                  <div className="px-5 py-3 border-b border-slate-800 bg-slate-900/50">
                    <h4 className="text-xs font-bold text-slate-300 uppercase tracking-wider">Activities & Actions</h4>
                  </div>
                  <div className="p-0">
                    <table className="w-full text-left text-xs">
                      <thead className="bg-slate-950 text-slate-500">
                        <tr>
                          <th className="px-4 py-2 font-medium">Type</th>
                          <th className="px-4 py-2 font-medium">Value</th>
                          <th className="px-4 py-2 font-medium text-right">JSON Path</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/50 text-slate-300 font-mono">
                        {[...ctx.playbooks, ...ctx.actions, ...ctx.enrichments, ...ctx.comments, ...ctx.tags, ...ctx.sla].map((act, i) => (
                          <tr key={i} className="hover:bg-slate-800/30">
                            <td className="px-4 py-2 text-emerald-400">{act.classification}</td>
                            <td className="px-4 py-2 truncate max-w-[200px]" title={act.normalized_value}>{act.normalized_value}</td>
                            <td className="px-4 py-2 text-right text-[10px] text-slate-500">{act.json_path}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

            </div>
          )}

          {ctx && activeTab === "yara" && (
            <div className="flex-1 p-6 overflow-y-auto">
              {ctx.yara_l_rules.length === 0 ? (
                <div className="h-full flex flex-col items-center justify-center text-slate-500">
                  <ShieldAlert size={48} className="mb-4 opacity-20" />
                  <p className="text-sm font-medium">No YARA-L references identified in this JSON file.</p>
                </div>
              ) : (
                <div className="space-y-4">
                  {ctx.yara_l_rules.map((rule, i) => (
                    <div key={i} className="bg-slate-900 border border-slate-800 rounded-xl p-5">
                      <div className="flex justify-between items-start mb-3">
                        <h4 className="text-sm font-bold text-rose-400 font-mono break-all">{rule.normalized_value}</h4>
                        <div className="flex gap-2">
                          <span className={`px-2 py-1 border rounded text-[10px] font-bold tracking-wider ${
                            rule.yaraStatus === "LEARNED" ? "bg-emerald-500/10 text-emerald-400 border-emerald-500/30" :
                            rule.yaraStatus === "NOT_YET_LEARNED" ? "bg-amber-500/10 text-amber-400 border-amber-500/30" :
                            "bg-slate-500/10 text-slate-400 border-slate-500/30"
                          }`}>
                            {rule.yaraStatus || "UNKNOWN"}
                          </span>
                          <span className="px-2 py-1 bg-indigo-500/10 text-indigo-400 border border-indigo-500/30 rounded text-[10px] font-bold tracking-wider">
                            {rule.confidence} CONFIDENCE
                          </span>
                        </div>
                      </div>
                      
                      {rule.yaraStatus === "NOT_YET_LEARNED" && (
                        <div className="mb-4 text-amber-400/80 text-xs bg-amber-500/5 p-3 rounded border border-amber-500/20">
                          This YARA-L rule was identified in the supplied JSON case details but is not yet present in the organization's YARA-L Rule Repository.
                        </div>
                      )}
                      
                      <div className="text-xs text-slate-400 space-y-2 mt-4 bg-slate-950 rounded-lg p-3 border border-slate-800/50">
                        <div className="flex justify-between">
                          <span className="text-slate-500">JSON Path:</span>
                          <span className="font-mono text-slate-300">{rule.json_path}</span>
                        </div>
                        <div className="flex justify-between">
                          <span className="text-slate-500">Extraction:</span>
                          <span className="font-mono text-slate-300">YARA_L_RULE</span>
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

        </div>

        {/* Footer */}
        <div className="border-t border-slate-800 px-5 py-3 flex justify-between items-center bg-slate-900">
          <span className="text-[10px] text-slate-500 font-semibold font-mono">
            {doc.content.length.toLocaleString()} bytes
          </span>
          <div className="flex items-center gap-2">
            <button
              onClick={() => {
                onClose();
                onSanitize(doc.id);
              }}
              className="bg-sky-500/10 hover:bg-sky-500/20 text-sky-400 border border-sky-500/30 text-xs font-bold py-1.5 px-3 rounded-lg cursor-pointer transition-colors flex items-center gap-1.5"
            >
              <Lock size={12} />
              Sanitize & Mask Document
            </button>
            <button
              onClick={onClose}
              className="bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-bold py-1.5 px-3 rounded-lg cursor-pointer transition-colors"
            >
              Close Preview
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
