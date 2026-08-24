import React, { useState, useEffect, useMemo } from "react";
import { ProcessTreeNode, EntityMention, SoftwareEntity } from "../types";
import { 
  Database, 
  ShieldCheck, 
  ShieldAlert, 
  AlertTriangle, 
  HelpCircle, 
  Plus, 
  ExternalLink, 
  Check, 
  RefreshCw,
  Search,
  Filter,
  CheckCircle2,
  XCircle,
  ShieldX
} from "lucide-react";

interface SoftwareValidationBannerProps {
  processTree?: ProcessTreeNode[];
  entities?: EntityMention[];
  rawText?: string;
  onNavigateToSoftwareDirectory?: () => void;
  className?: string;
}

export interface DetectedSoftwareItem {
  id: string;
  name: string;
  source: string; // e.g. "Process Tree (PID: 1042)", "Extracted Entity (File)", "Log Stream"
  path?: string;
  hash?: string;
  matchedSoftware?: SoftwareEntity;
  validationStatus: "Approved" | "Blocklisted" | "Restricted" | "Unregistered";
}

export default function SoftwareValidationBanner({
  processTree = [],
  entities = [],
  rawText = "",
  onNavigateToSoftwareDirectory,
  className = ""
}: SoftwareValidationBannerProps) {
  const [softwareList, setSoftwareList] = useState<SoftwareEntity[]>([]);
  const [isLoadingDB, setIsLoadingDB] = useState(false);
  const [registeringItem, setRegisteringItem] = useState<DetectedSoftwareItem | null>(null);
  const [regStatus, setRegStatus] = useState<string>("Approved");
  const [regPublisher, setRegPublisher] = useState<string>("");
  const [regDesc, setRegDesc] = useState<string>("");
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [statusFilter, setStatusFilter] = useState<string>("all");
  const [searchTerm, setSearchTerm] = useState<string>("");
  const [showAll, setShowAll] = useState(false);

  // Fetch software directory database from API
  const fetchDatabase = async () => {
    setIsLoadingDB(true);
    try {
      const res = await fetch("/api/software-database");
      if (res.ok) {
        const data = await res.json();
        setSoftwareList(data);
      }
    } catch (err) {
      console.error("Failed to load software database:", err);
    } finally {
      setIsLoadingDB(false);
    }
  };

  useEffect(() => {
    fetchDatabase();
  }, []);

  // Consolidate and extract all detected software/executables from incident artifacts
  const detectedItems = useMemo(() => {
    const itemsMap = new Map<string, DetectedSoftwareItem>();

    // 1. Extract from processTree
    processTree.forEach((node) => {
      const rawName = (node.name || "").trim();
      if (!rawName) return;

      const lowerName = rawName.toLowerCase();
      const existing = itemsMap.get(lowerName);

      if (!existing) {
        itemsMap.set(lowerName, {
          id: `proc_${node.id || Math.random().toString(36).substring(2, 7)}`,
          name: rawName,
          source: `Process Tree (PID: ${node.pid || "N/A"})`,
          path: node.path || node.commandLine,
          validationStatus: "Unregistered"
        });
      }
    });

    // 2. Extract from entities (File, Process, SHA256)
    entities.forEach((ent) => {
      if (!ent.value) return;
      const val = ent.value.trim();
      const lowerVal = val.toLowerCase();

      if (ent.type === "Process" || ent.type === "File" || lowerVal.endsWith(".exe") || lowerVal.endsWith(".dll") || lowerVal.endsWith(".ps1") || lowerVal.endsWith(".sys") || lowerVal.endsWith(".bat")) {
        // Extract filename if full path
        const fileName = val.includes("\\") ? val.split("\\").pop()! : (val.includes("/") ? val.split("/").pop()! : val);
        const lowerFileName = fileName.toLowerCase();

        if (!itemsMap.has(lowerFileName) && fileName.length > 2) {
          itemsMap.set(lowerFileName, {
            id: `ent_${Math.random().toString(36).substring(2, 7)}`,
            name: fileName,
            source: `Extracted Entity (${ent.type})`,
            path: val.includes("\\") || val.includes("/") ? val : undefined,
            validationStatus: "Unregistered"
          });
        }
      }
    });

    // 3. Extract executables mentioned in raw text logs using regex if map is sparse
    if (rawText) {
      const exeRegex = /\b([a-zA-Z0-9_\-\.]+\.(?:exe|dll|ps1|bat|vbs|sys))\b/gi;
      let match;
      while ((match = exeRegex.exec(rawText)) !== null) {
        const foundExe = match[1];
        const lowerExe = foundExe.toLowerCase();
        if (!itemsMap.has(lowerExe) && foundExe.length > 3) {
          itemsMap.set(lowerExe, {
            id: `raw_${Math.random().toString(36).substring(2, 7)}`,
            name: foundExe,
            source: "Log Stream Ingestion",
            validationStatus: "Unregistered"
          });
        }
      }
    }

    // Now cross-reference every detected item against the software directory DB
    const resultList: DetectedSoftwareItem[] = [];

    itemsMap.forEach((item, lowerKey) => {
      // Find match in softwareList by name, path ending, or exact filename match
      const matched = softwareList.find((sw) => {
        const swName = sw.name.toLowerCase().trim();
        if (lowerKey === swName || lowerKey.endsWith(swName) || swName.endsWith(lowerKey)) {
          return true;
        }
        if (sw.hash && item.hash && sw.hash.toLowerCase() === item.hash.toLowerCase()) {
          return true;
        }
        return false;
      });

      let status: "Approved" | "Blocklisted" | "Restricted" | "Unregistered" = "Unregistered";

      if (matched) {
        const st = matched.status.toLowerCase();
        if (st.includes("approve") || st === "clean" || st === "allowed") {
          status = "Approved";
        } else if (st.includes("block") || st.includes("malicious") || st.includes("prohibit") || st === "banned") {
          status = "Blocklisted";
        } else if (st.includes("restrict") || st.includes("suspicious") || st.includes("warn")) {
          status = "Restricted";
        }
      }

      resultList.push({
        ...item,
        matchedSoftware: matched,
        validationStatus: status
      });
    });

    return resultList;
  }, [processTree, entities, rawText, softwareList]);

  // Statistics calculation
  const stats = useMemo(() => {
    const total = detectedItems.length;
    const approved = detectedItems.filter(i => i.validationStatus === "Approved").length;
    const blocklisted = detectedItems.filter(i => i.validationStatus === "Blocklisted").length;
    const restricted = detectedItems.filter(i => i.validationStatus === "Restricted").length;
    const unregistered = detectedItems.filter(i => i.validationStatus === "Unregistered").length;

    return { total, approved, blocklisted, restricted, unregistered };
  }, [detectedItems]);

  // Register single unregistered detected software to DB
  const handleRegisterSoftware = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!registeringItem) return;

    setIsSubmitting(true);
    try {
      const res = await fetch("/api/software-entry", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: registeringItem.name,
          status: regStatus,
          publisher: regPublisher || "User Registered Software",
          description: regDesc || `Registered from detected incident software audit (${registeringItem.source})`,
          hash: registeringItem.hash || ""
        })
      });

      if (res.ok) {
        setRegisteringItem(null);
        setRegPublisher("");
        setRegDesc("");
        await fetchDatabase();
      }
    } catch (err) {
      console.error("Failed to register software:", err);
    } finally {
      setIsSubmitting(false);
    }
  };

  // Filtered detected list
  const filteredItems = useMemo(() => {
    return detectedItems.filter((item) => {
      const matchesSearch = item.name.toLowerCase().includes(searchTerm.toLowerCase()) || 
                            item.source.toLowerCase().includes(searchTerm.toLowerCase());
      if (!matchesSearch) return false;
      if (statusFilter === "all") return true;
      return item.validationStatus.toLowerCase() === statusFilter.toLowerCase();
    });
  }, [detectedItems, searchTerm, statusFilter]);

  if (detectedItems.length === 0) {
    return (
      <div className={`bg-slate-900 border border-slate-800 rounded-xl p-4 text-xs ${className}`}>
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2 text-slate-300 font-bold">
            <Database size={16} className="text-sky-400" />
            <span>Software Directory Audit: No Detected Software Ingested Yet</span>
          </div>
          <button
            onClick={fetchDatabase}
            className="text-slate-400 hover:text-sky-400 transition-colors p-1"
            title="Refresh database"
          >
            <RefreshCw size={14} className={isLoadingDB ? "animate-spin text-sky-400" : ""} />
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className={`bg-slate-900 border border-slate-800 rounded-xl p-4 shadow-md space-y-3 ${className}`}>
      
      {/* Audit Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-slate-800 pb-3">
        <div className="flex items-center gap-2.5">
          <div className={`w-8 h-8 rounded-lg border flex items-center justify-center shrink-0 ${
            stats.blocklisted > 0
              ? "bg-red-500/10 border-red-500/30 text-red-400"
              : stats.unregistered > 0
              ? "bg-amber-500/10 border-amber-500/30 text-amber-400"
              : "bg-emerald-500/10 border-emerald-500/30 text-emerald-400"
          }`}>
            {stats.blocklisted > 0 ? (
              <ShieldX size={18} className="animate-pulse" />
            ) : stats.unregistered > 0 ? (
              <AlertTriangle size={18} />
            ) : (
              <ShieldCheck size={18} />
            )}
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h3 className="text-xs font-bold uppercase tracking-wider text-slate-100 flex items-center gap-1.5">
                Software Directory Validation Audit
              </h3>
              <span className="text-[10px] font-extrabold px-2 py-0.5 rounded-full bg-slate-950 border border-slate-800 text-sky-400">
                {stats.total} Executables Inspected
              </span>
            </div>
            <p className="text-[11px] text-slate-400 mt-0.5">
              Cross-checks all detected incident software against the enterprise software directory database.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2 self-start sm:self-auto">
          {onNavigateToSoftwareDirectory && (
            <button
              onClick={onNavigateToSoftwareDirectory}
              className="bg-slate-950 hover:bg-slate-800 text-sky-400 border border-slate-800 text-[11px] font-bold px-2.5 py-1 rounded-lg flex items-center gap-1.5 transition-colors cursor-pointer"
            >
              <Database size={12} /> Software Directory
            </button>
          )}
          <button
            onClick={fetchDatabase}
            className="bg-slate-950 hover:bg-slate-800 text-slate-300 border border-slate-800 text-[11px] font-bold p-1 rounded-lg transition-colors cursor-pointer"
            title="Re-sync with software database"
          >
            <RefreshCw size={13} className={isLoadingDB ? "animate-spin text-sky-400" : ""} />
          </button>
        </div>
      </div>

      {/* Validation Summary Stat Counters */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs">
        <div 
          onClick={() => setStatusFilter(statusFilter === "Approved" ? "all" : "Approved")}
          className={`bg-slate-950 border rounded-lg p-2.5 cursor-pointer transition-all ${
            statusFilter === "Approved" ? "border-emerald-500 ring-1 ring-emerald-500/30" : "border-slate-800 hover:border-slate-700"
          }`}
        >
          <div className="flex items-center justify-between text-slate-400 text-[10px] font-bold uppercase">
            <span>Approved in Directory</span>
            <CheckCircle2 size={12} className="text-emerald-400" />
          </div>
          <p className="text-lg font-black text-emerald-400 mt-0.5">{stats.approved}</p>
        </div>

        <div 
          onClick={() => setStatusFilter(statusFilter === "Blocklisted" ? "all" : "Blocklisted")}
          className={`bg-slate-950 border rounded-lg p-2.5 cursor-pointer transition-all ${
            statusFilter === "Blocklisted" ? "border-red-500 ring-1 ring-red-500/30" : "border-slate-800 hover:border-slate-700"
          }`}
        >
          <div className="flex items-center justify-between text-slate-400 text-[10px] font-bold uppercase">
            <span>Blocklisted / Prohibited</span>
            <XCircle size={12} className="text-red-400" />
          </div>
          <p className="text-lg font-black text-red-400 mt-0.5">{stats.blocklisted}</p>
        </div>

        <div 
          onClick={() => setStatusFilter(statusFilter === "Restricted" ? "all" : "Restricted")}
          className={`bg-slate-950 border rounded-lg p-2.5 cursor-pointer transition-all ${
            statusFilter === "Restricted" ? "border-amber-500 ring-1 ring-amber-500/30" : "border-slate-800 hover:border-slate-700"
          }`}
        >
          <div className="flex items-center justify-between text-slate-400 text-[10px] font-bold uppercase">
            <span>Restricted / Monitored</span>
            <AlertTriangle size={12} className="text-amber-400" />
          </div>
          <p className="text-lg font-black text-amber-400 mt-0.5">{stats.restricted}</p>
        </div>

        <div 
          onClick={() => setStatusFilter(statusFilter === "Unregistered" ? "all" : "Unregistered")}
          className={`bg-slate-950 border rounded-lg p-2.5 cursor-pointer transition-all ${
            statusFilter === "Unregistered" ? "border-purple-500 ring-1 ring-purple-500/30" : "border-slate-800 hover:border-slate-700"
          }`}
        >
          <div className="flex items-center justify-between text-slate-400 text-[10px] font-bold uppercase">
            <span>Unregistered Software</span>
            <HelpCircle size={12} className="text-purple-400" />
          </div>
          <p className="text-lg font-black text-purple-400 mt-0.5">{stats.unregistered}</p>
        </div>
      </div>

      {/* Detected Software Table / List */}
      <div className="bg-slate-950 border border-slate-800 rounded-lg overflow-hidden text-xs">
        <div className="px-3 py-2 bg-slate-900/80 border-b border-slate-800 flex items-center justify-between gap-2">
          <span className="font-bold text-slate-300 text-[11px]">
            Detected Software Items ({filteredItems.length})
          </span>
          <div className="flex items-center gap-2">
            <div className="relative">
              <input
                type="text"
                placeholder="Search software..."
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                className="bg-slate-950 border border-slate-800 text-slate-200 text-[10.5px] rounded px-2 py-0.5 pr-6 focus:outline-none focus:border-sky-500 w-32 sm:w-44"
              />
              <Search size={10} className="absolute right-2 top-1.5 text-slate-500" />
            </div>
            {statusFilter !== "all" && (
              <button
                onClick={() => setStatusFilter("all")}
                className="text-[10px] font-bold text-slate-400 hover:text-slate-200 underline cursor-pointer"
              >
                Clear Filter
              </button>
            )}
          </div>
        </div>

        <div className="divide-y divide-slate-850 max-h-56 overflow-y-auto">
          {filteredItems.length === 0 ? (
            <div className="p-4 text-center text-slate-500 text-[11px]">
              No software items match the selected search or status filter.
            </div>
          ) : (
            (showAll ? filteredItems : filteredItems.slice(0, 5)).map((item) => {
              const isApproved = item.validationStatus === "Approved";
              const isBlocklisted = item.validationStatus === "Blocklisted";
              const isRestricted = item.validationStatus === "Restricted";
              const isUnregistered = item.validationStatus === "Unregistered";

              return (
                <div key={item.id} className="p-2.5 flex items-center justify-between gap-3 hover:bg-slate-900/40 transition-colors">
                  <div className="flex items-center gap-2.5 truncate">
                    <span className={`w-2 h-2 rounded-full shrink-0 ${
                      isApproved ? "bg-emerald-400" :
                      isBlocklisted ? "bg-red-400 animate-ping" :
                      isRestricted ? "bg-amber-400" : "bg-purple-400"
                    }`}></span>

                    <div className="truncate">
                      <div className="flex items-center gap-2">
                        <span className="font-mono font-bold text-slate-100 text-[11.5px] truncate">{item.name}</span>
                        {item.matchedSoftware?.publisher && (
                          <span className="text-[10px] text-slate-500 truncate hidden sm:inline">
                            ({item.matchedSoftware.publisher})
                          </span>
                        )}
                      </div>
                      <p className="text-[10px] text-slate-400 truncate">
                        Source: {item.source} {item.path ? `• ${item.path}` : ""}
                      </p>
                    </div>
                  </div>

                  <div className="flex items-center gap-2 shrink-0">
                    <span className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase tracking-wider ${
                      isApproved ? "bg-emerald-500/10 text-emerald-400 border border-emerald-500/20" :
                      isBlocklisted ? "bg-red-500/10 text-red-400 border border-red-500/20" :
                      isRestricted ? "bg-amber-500/10 text-amber-400 border border-amber-500/20" :
                      "bg-purple-500/10 text-purple-400 border border-purple-500/20"
                    }`}>
                      {isUnregistered ? "Unregistered" : item.validationStatus}
                    </span>

                    {isUnregistered && (
                      <button
                        onClick={() => {
                          setRegisteringItem(item);
                          setRegStatus("Approved");
                          setRegPublisher("Enterprise App");
                          setRegDesc(`Authorized software detected in incident audit (${item.source})`);
                        }}
                        className="bg-emerald-500 hover:bg-emerald-600 text-slate-950 text-[10.5px] font-extrabold px-2 py-0.5 rounded flex items-center gap-1 cursor-pointer transition-colors"
                        title="Add software to software directory database"
                      >
                        <Plus size={11} /> Register
                      </button>
                    )}
                  </div>
                </div>
              );
            })
          )}
        </div>

        {filteredItems.length > 5 && (
          <div className="p-2 bg-slate-900/60 text-center border-t border-slate-850">
            <button
              onClick={() => setShowAll(!showAll)}
              className="text-[10.5px] font-bold text-sky-400 hover:text-sky-300 transition-colors cursor-pointer"
            >
              {showAll ? "Show Fewer Items" : `View All ${filteredItems.length} Software Items`}
            </button>
          </div>
        )}
      </div>

      {/* Quick Software Registration Modal */}
      {registeringItem && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-xs flex items-center justify-center p-4 z-50">
          <div className="bg-slate-900 border border-slate-800 rounded-xl w-full max-w-md p-5 space-y-4 shadow-2xl animate-fadeIn">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div className="flex items-center gap-2 text-slate-100 font-bold text-sm">
                <Database className="text-emerald-400" size={18} />
                <span>Register to Software Directory</span>
              </div>
              <button
                onClick={() => setRegisteringItem(null)}
                className="text-slate-400 hover:text-slate-200 text-xs font-bold"
              >
                ✕
              </button>
            </div>

            <form onSubmit={handleRegisterSoftware} className="space-y-3 text-xs">
              <div>
                <label className="block text-[10px] font-bold text-slate-400 uppercase mb-1">Detected Software Name</label>
                <input
                  type="text"
                  value={registeringItem.name}
                  disabled
                  className="w-full bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5 text-slate-300 font-mono font-bold"
                />
              </div>

              <div>
                <label className="block text-[10px] font-bold text-slate-400 uppercase mb-1">Authorization Status</label>
                <select
                  value={regStatus}
                  onChange={(e) => setRegStatus(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5 text-slate-100 font-bold focus:border-sky-500"
                >
                  <option value="Approved">Approved (Authorized Enterprise App)</option>
                  <option value="Restricted">Restricted (Monitored / Controlled Tool)</option>
                  <option value="Blocklisted">Blocklisted (Prohibited / Malicious Binary)</option>
                  <option value="Suspicious">Suspicious (Under Investigation)</option>
                </select>
              </div>

              <div>
                <label className="block text-[10px] font-bold text-slate-400 uppercase mb-1">Publisher / Vendor</label>
                <input
                  type="text"
                  value={regPublisher}
                  onChange={(e) => setRegPublisher(e.target.value)}
                  placeholder="e.g., Microsoft, Google, Internal IT"
                  className="w-full bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5 text-slate-200 focus:border-sky-500"
                />
              </div>

              <div>
                <label className="block text-[10px] font-bold text-slate-400 uppercase mb-1">Description / Security Notes</label>
                <textarea
                  value={regDesc}
                  onChange={(e) => setRegDesc(e.target.value)}
                  rows={2}
                  className="w-full bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5 text-slate-200 focus:border-sky-500 resize-none"
                />
              </div>

              <div className="flex justify-end gap-2 pt-2 border-t border-slate-800">
                <button
                  type="button"
                  onClick={() => setRegisteringItem(null)}
                  className="bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-bold py-1.5 px-3 rounded cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={isSubmitting}
                  className="bg-emerald-500 hover:bg-emerald-600 text-slate-950 text-xs font-bold py-1.5 px-3 rounded cursor-pointer flex items-center gap-1.5"
                >
                  <Check size={14} /> {isSubmitting ? "Saving..." : "Save to Software Directory"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
