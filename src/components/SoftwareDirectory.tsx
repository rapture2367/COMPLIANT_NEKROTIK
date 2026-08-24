import React, { useState, useEffect } from "react";
import { SoftwareEntity, ProcessTreeNode, EntityMention } from "../types";
import { 
  Search, 
  Upload, 
  Database, 
  Plus, 
  Trash2, 
  CheckCircle2, 
  XCircle, 
  AlertTriangle, 
  Info, 
  ShieldAlert, 
  RefreshCw, 
  Sparkles,
  Layers,
  FileSpreadsheet,
  AlertOctagon
} from "lucide-react";
import SoftwareValidationBanner from "./SoftwareValidationBanner";

interface SoftwareDirectoryProps {
  processTree?: ProcessTreeNode[];
  entities?: EntityMention[];
  rawText?: string;
  onAskCopilot?: (query: string) => void;
}

export default function SoftwareDirectory({ 
  processTree = [], 
  entities = [], 
  rawText = "",
  onAskCopilot 
}: SoftwareDirectoryProps) {
  const [softwareList, setSoftwareList] = useState<SoftwareEntity[]>([]);
  const [searchQuery, setSearchQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState<string>("all");
  const [isLoading, setIsLoading] = useState(false);
  const [message, setMessage] = useState<{ text: string; type: "success" | "error" | "info" } | null>(null);

  // New manual entry form state
  const [showAddForm, setShowAddForm] = useState(false);
  const [newName, setNewName] = useState("");
  const [newPublisher, setNewPublisher] = useState("");
  const [newStatus, setNewStatus] = useState("Approved");
  const [newHash, setNewHash] = useState("");
  const [newDescription, setNewDescription] = useState("");

  // Upload state
  const [isDragging, setIsDragging] = useState(false);
  const [uploadMode, setUploadMode] = useState<"merge" | "replace">("merge");

  // Fetch software database on mount
  useEffect(() => {
    fetchDatabase();
  }, []);

  const fetchDatabase = async () => {
    setIsLoading(true);
    try {
      const res = await fetch("/api/software-database");
      if (res.ok) {
        const data = await res.json();
        setSoftwareList(data);
      } else {
        showMsg("Failed to retrieve software database.", "error");
      }
    } catch (err) {
      console.error(err);
      showMsg("Network error trying to contact the software lookup service.", "error");
    } finally {
      setIsLoading(false);
    }
  };

  const showMsg = (text: string, type: "success" | "error" | "info" = "info") => {
    setMessage({ text, type });
    setTimeout(() => setMessage(null), 6000);
  };

  // Upload CSV or XLSX file
  const handleFileUpload = async (file: File) => {
    if (!file) return;
    
    // Check extension
    const ext = file.name.split(".").pop()?.toLowerCase();
    if (ext !== "csv" && ext !== "xlsx") {
      showMsg("Unsupported file type. Please upload a .csv or .xlsx file.", "error");
      return;
    }

    setIsLoading(true);
    showMsg(`Uploading and parsing ${file.name}...`, "info");

    try {
      const buffer = await file.arrayBuffer();
      const res = await fetch(`/api/software-upload?filename=${encodeURIComponent(file.name)}&mode=${uploadMode}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/octet-stream"
        },
        body: buffer
      });

      const data = await res.json();
      if (res.ok) {
        showMsg(`Success: Imported ${data.count} software entries. Total in DB: ${data.total}`, "success");
        fetchDatabase();
      } else {
        showMsg(data.error || "Failed to parse spreadsheet.", "error");
      }
    } catch (err: any) {
      console.error(err);
      showMsg(`Upload error: ${err.message || "Failed to communicate with parsing backend"}`, "error");
    } finally {
      setIsLoading(false);
    }
  };

  // Submit manual entry
  const handleAddEntry = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newName.trim()) return;

    try {
      const res = await fetch("/api/software-entry", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: newName,
          status: newStatus,
          publisher: newPublisher,
          hash: newHash,
          description: newDescription
        })
      });

      if (res.ok) {
        showMsg(`Successfully added "${newName}" to software directory.`, "success");
        setNewName("");
        setNewPublisher("");
        setNewStatus("Approved");
        setNewHash("");
        setNewDescription("");
        setShowAddForm(false);
        fetchDatabase();
      } else {
        const data = await res.json();
        showMsg(data.error || "Failed to save entry.", "error");
      }
    } catch (err) {
      console.error(err);
      showMsg("Failed to add entry.", "error");
    }
  };

  // Delete single entry
  const handleDeleteEntry = async (id: string, name: string) => {
    if (!window.confirm(`Are you sure you want to remove "${name}" from the database?`)) return;

    try {
      const res = await fetch(`/api/software-entry/${id}`, {
        method: "DELETE"
      });
      if (res.ok) {
        showMsg(`Removed "${name}" from database.`, "success");
        fetchDatabase();
      } else {
        showMsg("Failed to delete entry.", "error");
      }
    } catch (err) {
      console.error(err);
      showMsg("Failed to delete entry.", "error");
    }
  };

  // Clear entire database
  const handleClearAll = async () => {
    if (!window.confirm("CRITICAL WARNING: This will permanently delete ALL imported software records in the database. Continue?")) return;

    try {
      const res = await fetch("/api/software-delete-all", {
        method: "POST"
      });
      if (res.ok) {
        showMsg("Cleared all records.", "success");
        setSoftwareList([]);
      } else {
        showMsg("Failed to clear database.", "error");
      }
    } catch (err) {
      console.error(err);
      showMsg("Failed to clear database.", "error");
    }
  };

  // Perform local threat matching of incident observables
  // Matches processTree items and extracted entities against our softwareList
  const matchedAnalyses = React.useMemo(() => {
    const matchedProcesses: { node: ProcessTreeNode; matchedEntity: SoftwareEntity }[] = [];
    const matchedThreatEntities: { entity: EntityMention; matchedEntity: SoftwareEntity }[] = [];

    if (softwareList.length === 0) return { matchedProcesses, matchedThreatEntities };

    // 1. Process tree names and hashes matching
    processTree.forEach(node => {
      const pName = String(node.name || "").toLowerCase().trim();
      const pPath = String(node.path || "").toLowerCase().trim();

      const matched = softwareList.find(sw => {
        const swName = sw.name.toLowerCase().trim();
        // Exact name match or filename match
        if (pName === swName || pPath.endsWith(swName) || swName.endsWith(pName)) {
          return true;
        }
        return false;
      });

      if (matched) {
        matchedProcesses.push({ node, matchedEntity: matched });
      }
    });

    // 2. Extracted entities matching by value/hash
    entities.forEach(ent => {
      const entVal = String(ent.value || "").toLowerCase().trim();
      const entType = ent.type;

      const matched = softwareList.find(sw => {
        const swName = sw.name.toLowerCase().trim();
        const swHash = sw.hash.toLowerCase().trim();

        if (entType === "File" && (entVal === swName || entVal.includes(swName))) {
          return true;
        }
        if ((entType === "SHA256" || entType === "File") && swHash && entVal === swHash) {
          return true;
        }
        return false;
      });

      if (matched) {
        matchedThreatEntities.push({ entity: ent, matchedEntity: matched });
      }
    });

    return { matchedProcesses, matchedThreatEntities };
  }, [softwareList, processTree, entities]);

  // Filters software listing
  const filteredSoftware = softwareList.filter(sw => {
    const query = searchQuery.toLowerCase();
    const nameMatch = sw.name.toLowerCase().includes(query);
    const pubMatch = sw.publisher.toLowerCase().includes(query);
    const hashMatch = sw.hash.toLowerCase().includes(query);
    const descMatch = sw.description.toLowerCase().includes(query);
    
    const matchesSearch = nameMatch || pubMatch || hashMatch || descMatch;

    if (statusFilter === "all") return matchesSearch;
    return matchesSearch && sw.status.toLowerCase() === statusFilter.toLowerCase();
  });

  return (
    <div className="space-y-6" id="software-directory-module">
      
      {/* Real-time Software Directory Validation Banner */}
      <SoftwareValidationBanner
        processTree={processTree}
        entities={entities}
        rawText={rawText}
      />

      {/* Upper Module Info Dashboard */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        
        {/* Left widget: Summary Stats */}
        <div className="bg-slate-900 border border-slate-800 p-5 rounded-xl space-y-4">
          <div className="flex items-center gap-2">
            <Database className="text-sky-400 shrink-0" size={18} />
            <h3 className="text-xs font-extrabold uppercase tracking-wider text-slate-200">
              Software Classification Database
            </h3>
          </div>
          <div className="grid grid-cols-2 gap-4">
            <div className="bg-slate-950 p-3 rounded-lg border border-slate-850">
              <span className="text-[10px] font-bold text-slate-500 uppercase">Approved Apps</span>
              <p className="text-xl font-extrabold text-emerald-400 mt-1">
                {softwareList.filter(s => s.status === "Approved").length}
              </p>
            </div>
            <div className="bg-slate-950 p-3 rounded-lg border border-slate-850">
              <span className="text-[10px] font-bold text-slate-500 uppercase">Blocklisted Binaries</span>
              <p className="text-xl font-extrabold text-red-400 mt-1">
                {softwareList.filter(s => s.status === "Blocklisted").length}
              </p>
            </div>
            <div className="bg-slate-950 p-3 rounded-lg border border-slate-850">
              <span className="text-[10px] font-bold text-slate-500 uppercase">Restricted/Suspicious</span>
              <p className="text-xl font-extrabold text-amber-500 mt-1">
                {softwareList.filter(s => s.status === "Restricted" || s.status === "Suspicious").length}
              </p>
            </div>
            <div className="bg-slate-950 p-3 rounded-lg border border-slate-850">
              <span className="text-[10px] font-bold text-slate-500 uppercase">Total Directory Records</span>
              <p className="text-xl font-extrabold text-slate-200 mt-1">
                {softwareList.length}
              </p>
            </div>
          </div>
          
          <div className="flex gap-2">
            <button
              onClick={() => setShowAddForm(!showAddForm)}
              className="flex-1 bg-slate-950 hover:bg-slate-850 border border-slate-800 px-3 py-1.5 rounded-lg text-xs font-bold text-sky-400 flex items-center justify-center gap-1.5 cursor-pointer transition-colors"
            >
              <Plus size={14} /> Add Single App
            </button>
            {softwareList.length > 0 && (
              <button
                onClick={handleClearAll}
                className="bg-red-500/10 hover:bg-red-500/20 border border-red-500/20 px-3 py-1.5 rounded-lg text-xs font-bold text-red-400 flex items-center justify-center gap-1.5 cursor-pointer transition-colors"
                title="Wipe database"
              >
                <Trash2 size={14} /> Clear DB
              </button>
            )}
          </div>
        </div>

        {/* Middle widget: Ingestion of csv/xlsx */}
        <div className="bg-slate-900 border border-slate-800 p-5 rounded-xl flex flex-col justify-between">
          <div className="space-y-1">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-extrabold uppercase tracking-wider text-slate-200 flex items-center gap-1.5">
                <FileSpreadsheet className="text-sky-400" size={16} /> Load App Registries (.csv, .xlsx)
              </h3>
              <div className="flex bg-slate-950 p-0.5 rounded border border-slate-850 text-[9px] font-bold">
                <button
                  onClick={() => setUploadMode("merge")}
                  className={`px-1.5 py-0.5 rounded transition-all ${uploadMode === "merge" ? "bg-slate-800 text-sky-400" : "text-slate-500"}`}
                  title="Upsert matching names, keep unique ones"
                >
                  Merge
                </button>
                <button
                  onClick={() => setUploadMode("replace")}
                  className={`px-1.5 py-0.5 rounded transition-all ${uploadMode === "replace" ? "bg-slate-800 text-red-400" : "text-slate-500"}`}
                  title="Overwrite completely"
                >
                  Replace
                </button>
              </div>
            </div>
            <p className="text-[10px] text-slate-400 leading-normal">
              Spreadsheets will be automatically mapped based on column headers (e.g., Executable Name, Status/Category, Publisher, Hash, Notes).
            </p>
          </div>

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
                await handleFileUpload(files[0]);
              }
            }}
            className={`border-2 border-dashed rounded-lg p-4 text-center mt-3 transition-all cursor-pointer ${
              isDragging
                ? "border-sky-400 bg-sky-500/10"
                : isLoading
                ? "border-sky-500/40 bg-slate-950 animate-pulse"
                : "border-slate-800 hover:border-slate-700 hover:bg-slate-950/60 bg-slate-950"
            }`}
          >
            <input
              type="file"
              id="sheet-upload"
              accept=".csv,.xlsx"
              className="hidden"
              onChange={async (e) => {
                const files = e.target.files;
                if (files && files.length > 0) {
                  await handleFileUpload(files[0]);
                }
              }}
            />
            <label
              htmlFor="sheet-upload"
              className="cursor-pointer flex flex-col items-center justify-center gap-1 text-slate-400 hover:text-slate-200"
            >
              <Upload size={20} className={isLoading ? "animate-spin text-sky-400" : "text-sky-500"} />
              <span className="text-xs font-bold">
                {isLoading ? "Analyzing File..." : "Choose Spreadsheet (.csv / .xlsx)"}
              </span>
              <span className="text-[9px] text-slate-500">
                Drag & drop or click to upload
              </span>
            </label>
          </div>
        </div>

        {/* Right widget: Threat Alignment Scan Results */}
        <div className="bg-slate-900 border border-slate-800 p-5 rounded-xl space-y-3 flex flex-col justify-between">
          <div className="space-y-1">
            <h3 className="text-xs font-extrabold uppercase tracking-wider text-slate-200 flex items-center gap-1.5">
              <Sparkles className="text-indigo-400 animate-pulse" size={16} /> Active Case Auto-Correlation
            </h3>
            <p className="text-[10px] text-slate-400 leading-normal">
              Automatically correlates current incident processes and files against the classification database to locate authorized or blocklisted apps.
            </p>
          </div>

          <div className="bg-slate-950 border border-slate-850 p-3 rounded-lg space-y-2 text-xs flex-1 flex flex-col justify-center">
            {matchedAnalyses.matchedProcesses.length === 0 && matchedAnalyses.matchedThreatEntities.length === 0 ? (
              <div className="text-center py-2 text-slate-500 space-y-1">
                <ShieldAlert size={16} className="mx-auto text-slate-600" />
                <p className="text-[10px] font-bold uppercase tracking-wider">No Direct Alignments Found</p>
                <p className="text-[9px]">None of the active case processes or observables exist in the software directory.</p>
              </div>
            ) : (
              <div className="space-y-1.5 overflow-y-auto max-h-[110px] pr-1">
                <span className="text-[9px] font-bold text-indigo-400 uppercase tracking-widest block mb-0.5">Discovered Alignments:</span>
                
                {/* Processes */}
                {matchedAnalyses.matchedProcesses.map(({ node, matchedEntity }, i) => (
                  <div key={`p-${i}`} className="flex justify-between items-center bg-slate-900/60 p-1.5 rounded border border-slate-850 text-[10px]">
                    <div className="truncate max-w-[140px]">
                      <span className="font-bold text-slate-200 font-mono">{node.name}</span>
                      <span className="text-[8px] text-slate-500 block">PID: {node.pid}</span>
                    </div>
                    <span className={`px-1.5 py-0.2 rounded text-[8.5px] font-extrabold uppercase ${
                      matchedEntity.status === "Approved" ? "bg-emerald-500/10 text-emerald-400 border border-emerald-500/20" :
                      matchedEntity.status === "Blocklisted" ? "bg-red-500/10 text-red-400 border border-red-500/20 animate-pulse" :
                      "bg-amber-500/10 text-amber-500 border border-amber-500/20"
                    }`}>
                      {matchedEntity.status}
                    </span>
                  </div>
                ))}

                {/* Threat Entities */}
                {matchedAnalyses.matchedThreatEntities.map(({ entity, matchedEntity }, i) => (
                  <div key={`e-${i}`} className="flex justify-between items-center bg-slate-900/60 p-1.5 rounded border border-slate-850 text-[10px]">
                    <div className="truncate max-w-[140px]">
                      <span className="font-bold text-slate-200 font-mono truncate">{entity.value}</span>
                      <span className="text-[8px] text-slate-500 block uppercase">{entity.type}</span>
                    </div>
                    <span className={`px-1.5 py-0.2 rounded text-[8.5px] font-extrabold uppercase ${
                      matchedEntity.status === "Approved" ? "bg-emerald-500/10 text-emerald-400 border border-emerald-500/20" :
                      matchedEntity.status === "Blocklisted" ? "bg-red-500/10 text-red-400 border border-red-500/20 animate-pulse" :
                      "bg-amber-500/10 text-amber-500 border border-amber-500/20"
                    }`}>
                      {matchedEntity.status}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

      </div>

      {/* Upload/Database status notification */}
      {message && (
        <div className={`p-3 rounded-lg border text-xs flex gap-2 ${
          message.type === "success" ? "bg-emerald-950/20 border-emerald-500/30 text-emerald-300" :
          message.type === "error" ? "bg-red-950/20 border-red-500/30 text-red-300" :
          "bg-slate-900 border-slate-700 text-sky-400"
        }`}>
          <Info size={14} className="shrink-0 mt-0.5" />
          <span>{message.text}</span>
        </div>
      )}

      {/* Manual Addition Form overlay */}
      {showAddForm && (
        <form onSubmit={handleAddEntry} className="bg-slate-900 border border-slate-800 p-5 rounded-xl space-y-4 animate-slideDown">
          <div className="flex justify-between items-center border-b border-slate-800 pb-2">
            <h4 className="text-xs font-extrabold uppercase tracking-wider text-sky-400">Add New Software Classification</h4>
            <button type="button" onClick={() => setShowAddForm(false)} className="text-slate-500 hover:text-slate-300 text-xs">Cancel</button>
          </div>
          
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="space-y-1">
              <label className="text-[10px] font-bold text-slate-400 uppercase">Executable/Name *</label>
              <input
                type="text"
                required
                value={newName}
                onChange={e => setNewName(e.target.value)}
                placeholder="e.g. zoom.exe"
                className="w-full bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5 text-xs text-slate-100"
              />
            </div>
            <div className="space-y-1">
              <label className="text-[10px] font-bold text-slate-400 uppercase">Publisher/Vendor</label>
              <input
                type="text"
                value={newPublisher}
                onChange={e => setNewPublisher(e.target.value)}
                placeholder="e.g. Zoom Video Communications"
                className="w-full bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5 text-xs text-slate-100"
              />
            </div>
            <div className="space-y-1">
              <label className="text-[10px] font-bold text-slate-400 uppercase">Approval Classification</label>
              <select
                value={newStatus}
                onChange={e => setNewStatus(e.target.value)}
                className="w-full bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5 text-xs text-slate-100"
              >
                <option value="Approved">Approved</option>
                <option value="Restricted">Restricted</option>
                <option value="Suspicious">Suspicious</option>
                <option value="Blocklisted">Blocklisted</option>
              </select>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="space-y-1">
              <label className="text-[10px] font-bold text-slate-400 uppercase">File Hash (SHA256, Optional)</label>
              <input
                type="text"
                value={newHash}
                onChange={e => setNewHash(e.target.value)}
                placeholder="e.g. c3ab56f..."
                className="w-full bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5 text-xs font-mono text-slate-100"
              />
            </div>
            <div className="space-y-1">
              <label className="text-[10px] font-bold text-slate-400 uppercase">Notes / Description</label>
              <input
                type="text"
                value={newDescription}
                onChange={e => setNewDescription(e.target.value)}
                placeholder="e.g. Allowed unified communication software for remote meetings."
                className="w-full bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5 text-xs text-slate-100"
              />
            </div>
          </div>

          <div className="flex justify-end pt-2">
            <button
              type="submit"
              className="bg-sky-500 hover:bg-sky-600 text-slate-950 text-xs font-bold px-4 py-2 rounded-lg cursor-pointer transition-colors"
            >
              Save Registry Record
            </button>
          </div>
        </form>
      )}

      {/* Database Search & List View */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow-md">
        
        {/* Filter Toolbar */}
        <div className="p-4 bg-slate-950 border-b border-slate-800 flex flex-col md:flex-row gap-3 items-center justify-between">
          <div className="relative w-full md:w-80">
            <span className="absolute left-3 top-2.5 text-slate-500">
              <Search size={14} />
            </span>
            <input
              type="text"
              value={searchQuery}
              onChange={e => setSearchQuery(e.target.value)}
              placeholder="Search by name, publisher, hash..."
              className="w-full bg-slate-900 border border-slate-800 rounded-lg pl-9 pr-3 py-1.5 text-xs text-slate-200 focus:outline-hidden focus:ring-1 focus:ring-sky-500 font-medium"
            />
          </div>

          <div className="flex items-center gap-1.5 text-xs w-full md:w-auto overflow-x-auto select-none">
            <span className="text-slate-500 font-bold uppercase tracking-wider text-[10px] shrink-0">Filter Status:</span>
            {["all", "Approved", "Restricted", "Suspicious", "Blocklisted"].map((status) => (
              <button
                key={status}
                onClick={() => setStatusFilter(status)}
                className={`px-2.5 py-1 rounded-md font-bold cursor-pointer transition-colors text-[11px] ${
                  statusFilter === status
                    ? "bg-slate-800 text-sky-400 border border-slate-700"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                {status}
              </button>
            ))}
          </div>
        </div>

        {/* Database Table view */}
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs divide-y divide-slate-800">
            <thead className="bg-slate-950 font-bold text-slate-400 uppercase text-[10px]">
              <tr>
                <th className="px-5 py-3">Software Entity</th>
                <th className="px-5 py-3">Vendor / Publisher</th>
                <th className="px-5 py-3">Classification</th>
                <th className="px-5 py-3">SHA255 Identifier Hash</th>
                <th className="px-5 py-3">Registry Description</th>
                <th className="px-5 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/50">
              {isLoading && softwareList.length === 0 ? (
                <tr>
                  <td colSpan={6} className="text-center py-10">
                    <RefreshCw className="animate-spin text-sky-400 mx-auto mb-2" size={24} />
                    <span className="text-slate-400 font-medium">Loading software database...</span>
                  </td>
                </tr>
              ) : filteredSoftware.length === 0 ? (
                <tr>
                  <td colSpan={6} className="text-center py-10 text-slate-500">
                    <AlertOctagon className="mx-auto mb-1 text-slate-600" size={20} />
                    <span className="font-bold uppercase tracking-wider block text-[10px]">No Matching Records</span>
                    <span>No software entries match the active search or filters.</span>
                  </td>
                </tr>
              ) : (
                filteredSoftware.map((sw) => {
                  return (
                    <tr key={sw.id} className="hover:bg-slate-850 transition-colors">
                      <td className="px-5 py-3.5">
                        <div className="font-bold text-slate-200 font-mono text-[13px]">
                          {sw.name}
                        </div>
                        <span className="text-[9px] text-slate-500">Added: {new Date(sw.uploadedAt).toLocaleDateString()}</span>
                      </td>
                      <td className="px-5 py-3.5 text-slate-300 font-semibold">
                        {sw.publisher || <span className="text-slate-500 italic">Unknown</span>}
                      </td>
                      <td className="px-5 py-3.5">
                        <span className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[10px] font-bold uppercase tracking-wider border ${
                          sw.status === "Approved" ? "bg-emerald-500/10 text-emerald-400 border-emerald-500/20" :
                          sw.status === "Blocklisted" ? "bg-red-500/10 text-red-400 border-red-500/20 animate-pulse" :
                          sw.status === "Suspicious" ? "bg-red-400/10 text-red-300 border-red-400/20" :
                          "bg-amber-500/10 text-amber-500 border border-amber-500/20"
                        }`}>
                          {sw.status === "Approved" ? <CheckCircle2 size={10} /> :
                           sw.status === "Blocklisted" ? <XCircle size={10} /> :
                           <AlertTriangle size={10} />}
                          {sw.status}
                        </span>
                      </td>
                      <td className="px-5 py-3.5 font-mono text-[10px] text-slate-450">
                        {sw.hash ? (
                          <span className="select-all block truncate max-w-[120px]" title={sw.hash}>
                            {sw.hash}
                          </span>
                        ) : (
                          <span className="text-slate-600 italic">N/A</span>
                        )}
                      </td>
                      <td className="px-5 py-3.5 text-slate-400 leading-normal max-w-xs font-semibold">
                        {sw.description || <span className="text-slate-600 italic">No notes provided</span>}
                      </td>
                      <td className="px-5 py-3.5 text-right space-x-1.5 shrink-0">
                        {onAskCopilot && (
                          <button
                            onClick={() => onAskCopilot(`Investigate software entity ${sw.name} (Classification: ${sw.status}, Publisher: ${sw.publisher}) in relation to the active logs.`)}
                            className="text-slate-400 hover:text-indigo-400 p-1 rounded hover:bg-slate-800 cursor-pointer transition-all"
                            title="Ask SOC Copilot about this software"
                          >
                            <Sparkles size={13} />
                          </button>
                        )}
                        <button
                          onClick={() => handleDeleteEntry(sw.id, sw.name)}
                          className="text-slate-400 hover:text-red-400 p-1 rounded hover:bg-slate-800 cursor-pointer transition-all"
                          title="Delete entry"
                        >
                          <Trash2 size={13} />
                        </button>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        {/* Table Footer / Counter */}
        <div className="p-3 bg-slate-950 border-t border-slate-800 text-[10px] text-slate-500 text-right font-semibold">
          Showing {filteredSoftware.length} of {softwareList.length} software entries
        </div>
      </div>

    </div>
  );
}
