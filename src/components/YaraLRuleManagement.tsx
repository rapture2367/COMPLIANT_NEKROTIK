import React, { useState, useEffect } from "react";
import { 
  getAllRules, 
  YaraLRuleRecord, 
  deleteRule, 
  toggleRuleStatus, 
  addRule, 
  updateRule, 
  getAuditLogs, 
  YaraLAuditLog 
} from "../utils/yaraRepository";
import { 
  ShieldAlert, BookOpen, Plus, Search, Filter, Settings, 
  CheckCircle2, XCircle, AlertTriangle, Edit, Trash2, 
  Copy, History, Check, X, FileCode2, Save, Download, Upload 
} from "lucide-react";

export const YaraLRuleManagement: React.FC = () => {
  const [rules, setRules] = useState<YaraLRuleRecord[]>([]);
  const [auditLogs, setAuditLogs] = useState<YaraLAuditLog[]>([]);
  
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState("ALL"); // ALL, ENABLED, DISABLED, DELETED
  
  const [view, setView] = useState<"LIST" | "ADD" | "EDIT" | "DETAILS">("LIST");
  const [selectedRule, setSelectedRule] = useState<YaraLRuleRecord | null>(null);
  const [activeTab, setActiveTab] = useState<"OVERVIEW" | "CONTENT" | "VERSIONS" | "AUDIT">("OVERVIEW");

  // Form State
  const [formRuleId, setFormRuleId] = useState("");
  const [formRuleName, setFormRuleName] = useState("");
  const [formRuleVersion, setFormRuleVersion] = useState("1.0");
  const [formRuleContent, setFormRuleContent] = useState("");
  const [formDesc, setFormDesc] = useState("");
  const [formPurpose, setFormPurpose] = useState("");

  const loadData = () => {
    setRules(getAllRules());
    setAuditLogs(getAuditLogs());
  };

  useEffect(() => {
    loadData();
  }, [view]);

  const filteredRules = rules.filter(r => {
    if (filter === "ENABLED" && r.status !== "ENABLED") return false;
    if (filter === "DISABLED" && r.status !== "DISABLED") return false;
    if (filter === "DELETED" && r.status !== "DELETED") return false;
    if (filter !== "DELETED" && r.status === "DELETED") return false; // Hide deleted by default unless filtering
    
    if (search) {
      const s = search.toLowerCase();
      if (!r.rule_id.toLowerCase().includes(s) && 
          !r.rule_name.toLowerCase().includes(s) && 
          !(r.description || "").toLowerCase().includes(s)) {
        return false;
      }
    }
    return true;
  });

  const handleAddSubmit = () => {
    // Validate
    if (!formRuleId || !formRuleName || !formRuleContent) {
      alert("Rule ID, Name, and Content are required.");
      return;
    }
    
    // Duplicate check
    if (view === "ADD" && rules.some(r => r.rule_id === formRuleId && r.status !== "DELETED")) {
      alert(`A YARA-L rule with ID ${formRuleId} already exists.`);
      return;
    }

    const newRule: YaraLRuleRecord = {
      rule_id: formRuleId,
      rule_name: formRuleName,
      rule_version: formRuleVersion,
      rule_content: formRuleContent,
      description: formDesc,
      detection_purpose: formPurpose,
      severity: "MEDIUM",
      confidence: "MEDIUM",
      mitre_attack: [],
      tags: [],
      log_source: "Unknown",
      data_type: "Unknown",
      source: "Manual",
      author: "SOC Analyst",
      status: "ENABLED",
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
      repository_record_id: `REC-${Math.floor(Math.random()*1000000)}`,
      custom_identification_fields: { id: formRuleId, name: formRuleName },
      history: []
    };

    if (view === "EDIT" && selectedRule) {
      // Create history entry
      const updatedRule = { ...selectedRule };
      if (!updatedRule.history) updatedRule.history = [];
      updatedRule.history.push({
        version: selectedRule.rule_version,
        rule_content: selectedRule.rule_content,
        modified_by: "SOC Analyst",
        modified_at: new Date().toISOString(),
        change_description: "Previous version before update"
      });
      
      updatedRule.rule_name = formRuleName;
      updatedRule.rule_version = formRuleVersion;
      updatedRule.rule_content = formRuleContent;
      updatedRule.description = formDesc;
      updatedRule.detection_purpose = formPurpose;
      updatedRule.updated_at = new Date().toISOString();
      
      updateRule(updatedRule, "SOC Analyst", `Updated rule ${formRuleId}`);
    } else {
      addRule(newRule, "SOC Analyst");
    }
    
    setView("LIST");
  };

  const openEdit = (r: YaraLRuleRecord) => {
    setSelectedRule(r);
    setFormRuleId(r.rule_id);
    setFormRuleName(r.rule_name);
    setFormRuleVersion((parseFloat(r.rule_version) + 0.1).toFixed(1));
    setFormRuleContent(r.rule_content);
    setFormDesc(r.description || "");
    setFormPurpose(r.detection_purpose || "");
    setView("EDIT");
  };

  const openAdd = () => {
    setFormRuleId("");
    setFormRuleName("");
    setFormRuleVersion("1.0");
    setFormRuleContent(`rule SUSPICIOUS_ACTIVITY {\n  meta:\n    author = "SOC"\n    description = ""\n  events:\n    $e.metadata.event_type = "PROCESS_LAUNCH"\n  condition:\n    $e\n}`);
    setFormDesc("");
    setFormPurpose("");
    setView("ADD");
  };

  const handleDelete = (r: YaraLRuleRecord) => {
    if (confirm(`Delete YARA-L Rule?\n\nRule: ${r.rule_id}\nName: ${r.rule_name}\n\nThis rule may be referenced by previous investigations. Soft deleting will prevent future rule resolution, but historical investigation references will be preserved.`)) {
      deleteRule(r.rule_id, "SOC Analyst");
      loadData();
    }
  };

  const handleToggleStatus = (r: YaraLRuleRecord) => {
    const newStatus = r.status === "ENABLED" ? "DISABLED" : "ENABLED";
    toggleRuleStatus(r.rule_id, "SOC Analyst", newStatus);
    loadData();
  };

  if (view === "ADD" || view === "EDIT") {
    return (
      <div className="h-full flex flex-col bg-slate-900 text-slate-300 overflow-hidden">
        <div className="p-5 border-b border-slate-800 bg-slate-900/50 flex items-center justify-between">
          <h2 className="text-xl font-bold text-white flex items-center gap-2">
            {view === "ADD" ? <Plus size={20} className="text-indigo-400" /> : <Edit size={20} className="text-indigo-400" />}
            {view === "ADD" ? "Add YARA-L Rule" : `Edit Rule: ${selectedRule?.rule_id}`}
          </h2>
          <div className="flex gap-3">
            <button onClick={() => setView("LIST")} className="px-4 py-2 rounded-lg text-sm font-medium text-slate-400 hover:text-white border border-slate-700 bg-slate-800 transition-colors">
              Cancel
            </button>
            <button onClick={handleAddSubmit} className="px-4 py-2 rounded-lg text-sm font-medium bg-indigo-600 hover:bg-indigo-500 text-white flex items-center gap-2 transition-colors">
              <Save size={16} /> Save Rule
            </button>
          </div>
        </div>
        <div className="flex-1 overflow-y-auto p-6 flex gap-6">
          <div className="w-1/3 space-y-4">
            <div>
              <label className="block text-xs font-bold text-slate-500 uppercase tracking-wider mb-2">Rule ID *</label>
              <input type="text" value={formRuleId} onChange={e => setFormRuleId(e.target.value)} disabled={view === "EDIT"} className="w-full bg-slate-950 border border-slate-700 rounded-lg px-4 py-2.5 text-white font-mono text-sm focus:outline-none focus:border-indigo-500 disabled:opacity-50" />
            </div>
            <div>
              <label className="block text-xs font-bold text-slate-500 uppercase tracking-wider mb-2">Rule Name *</label>
              <input type="text" value={formRuleName} onChange={e => setFormRuleName(e.target.value)} className="w-full bg-slate-950 border border-slate-700 rounded-lg px-4 py-2.5 text-white font-mono text-sm focus:outline-none focus:border-indigo-500" />
            </div>
            <div>
              <label className="block text-xs font-bold text-slate-500 uppercase tracking-wider mb-2">Version</label>
              <input type="text" value={formRuleVersion} onChange={e => setFormRuleVersion(e.target.value)} className="w-full bg-slate-950 border border-slate-700 rounded-lg px-4 py-2.5 text-white font-mono text-sm focus:outline-none focus:border-indigo-500" />
            </div>
            <div>
              <label className="block text-xs font-bold text-slate-500 uppercase tracking-wider mb-2">Description</label>
              <textarea value={formDesc} onChange={e => setFormDesc(e.target.value)} rows={3} className="w-full bg-slate-950 border border-slate-700 rounded-lg px-4 py-2.5 text-white text-sm focus:outline-none focus:border-indigo-500" />
            </div>
            <div>
              <label className="block text-xs font-bold text-slate-500 uppercase tracking-wider mb-2">Detection Purpose</label>
              <textarea value={formPurpose} onChange={e => setFormPurpose(e.target.value)} rows={2} className="w-full bg-slate-950 border border-slate-700 rounded-lg px-4 py-2.5 text-white text-sm focus:outline-none focus:border-indigo-500" />
            </div>
          </div>
          <div className="w-2/3 flex flex-col">
            <label className="block text-xs font-bold text-slate-500 uppercase tracking-wider mb-2 flex justify-between">
              <span>YARA-L Rule Content *</span>
              <span className="text-indigo-400">Google SecOps YARA-L</span>
            </label>
            <textarea 
              value={formRuleContent} 
              onChange={e => setFormRuleContent(e.target.value)} 
              className="flex-1 w-full bg-[#0d1117] border border-slate-700 rounded-lg p-4 text-slate-300 font-mono text-[13px] leading-relaxed focus:outline-none focus:border-indigo-500" 
              spellCheck="false"
            />
          </div>
        </div>
      </div>
    );
  }

  if (view === "DETAILS" && selectedRule) {
    return (
      <div className="h-full flex flex-col bg-slate-900 text-slate-300 overflow-hidden">
        <div className="p-5 border-b border-slate-800 bg-slate-900/50 flex flex-col gap-4">
          <div className="flex items-center justify-between">
            <div>
              <div className="flex items-center gap-3 mb-1">
                <h2 className="text-2xl font-black text-white">{selectedRule.rule_id}</h2>
                <span className={`px-2 py-1 rounded text-[10px] font-bold uppercase ${selectedRule.status === 'ENABLED' ? 'bg-emerald-500/20 text-emerald-400' : selectedRule.status === 'DELETED' ? 'bg-rose-500/20 text-rose-400' : 'bg-slate-700 text-slate-400'}`}>
                  {selectedRule.status}
                </span>
                <span className="px-2 py-1 bg-slate-800 border border-slate-700 rounded text-xs font-mono text-slate-300">
                  Ver {selectedRule.rule_version}
                </span>
              </div>
              <p className="text-indigo-300 font-mono text-sm">{selectedRule.rule_name}</p>
            </div>
            <div className="flex gap-2">
              <button onClick={() => setView("LIST")} className="px-3 py-1.5 rounded-lg text-xs font-medium text-slate-400 hover:text-white border border-slate-700 bg-slate-800">Back</button>
              <button onClick={() => openEdit(selectedRule)} className="px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-white border border-slate-700 flex items-center gap-1.5"><Edit size={14}/> Edit</button>
            </div>
          </div>
          
          <div className="flex gap-1 border-b border-slate-800">
            {["OVERVIEW", "CONTENT", "VERSIONS", "AUDIT"].map(tab => (
              <button 
                key={tab} 
                onClick={() => setActiveTab(tab as any)}
                className={`px-4 py-2 text-sm font-medium border-b-2 transition-colors ${activeTab === tab ? "border-indigo-500 text-indigo-400" : "border-transparent text-slate-400 hover:text-slate-200"}`}
              >
                {tab}
              </button>
            ))}
          </div>
        </div>

        <div className="flex-1 overflow-y-auto p-6 bg-slate-950">
          {activeTab === "OVERVIEW" && (
            <div className="max-w-4xl space-y-6">
              <section className="bg-slate-900 border border-slate-800 rounded-xl p-5">
                <h3 className="text-xs font-bold text-slate-500 uppercase tracking-wider mb-4">Metadata</h3>
                <div className="grid grid-cols-2 gap-4 text-sm">
                  <div><span className="text-slate-500 block text-xs">Description</span> <span className="text-slate-200">{selectedRule.description || "N/A"}</span></div>
                  <div><span className="text-slate-500 block text-xs">Detection Purpose</span> <span className="text-slate-200">{selectedRule.detection_purpose || "N/A"}</span></div>
                  <div><span className="text-slate-500 block text-xs">Author</span> <span className="text-slate-200">{selectedRule.author}</span></div>
                  <div><span className="text-slate-500 block text-xs">Created At</span> <span className="text-slate-200">{new Date(selectedRule.created_at).toLocaleString()}</span></div>
                  <div><span className="text-slate-500 block text-xs">Updated At</span> <span className="text-slate-200">{new Date(selectedRule.updated_at).toLocaleString()}</span></div>
                </div>
              </section>
            </div>
          )}
          {activeTab === "CONTENT" && (
            <div className="max-w-5xl h-full flex flex-col">
              <div className="flex items-center justify-between mb-2">
                <h3 className="text-xs font-bold text-slate-500 uppercase tracking-wider">Authoritative YARA-L Rule</h3>
                <button className="text-xs text-slate-400 hover:text-white flex items-center gap-1"><Copy size={12}/> Copy</button>
              </div>
              <pre className="flex-1 bg-[#0d1117] p-5 rounded-xl border border-slate-800 text-slate-300 font-mono text-[13px] leading-relaxed overflow-auto">
                <code>{selectedRule.rule_content}</code>
              </pre>
            </div>
          )}
          {activeTab === "VERSIONS" && (
            <div className="max-w-4xl space-y-4">
              <h3 className="text-xs font-bold text-slate-500 uppercase tracking-wider">Version History</h3>
              <div className="space-y-3">
                <div className="bg-indigo-900/20 border border-indigo-500/30 rounded-lg p-4">
                  <div className="flex justify-between items-center mb-2">
                    <span className="font-bold text-indigo-400 text-sm">v{selectedRule.rule_version} (Current)</span>
                    <span className="text-xs text-slate-400">{new Date(selectedRule.updated_at).toLocaleString()}</span>
                  </div>
                  <p className="text-sm text-slate-300">Active version</p>
                </div>
                {(selectedRule.history || []).slice().reverse().map((h, i) => (
                  <div key={i} className="bg-slate-900 border border-slate-800 rounded-lg p-4">
                    <div className="flex justify-between items-center mb-2">
                      <span className="font-bold text-slate-300 text-sm">v{h.version}</span>
                      <span className="text-xs text-slate-500">{new Date(h.modified_at).toLocaleString()} by {h.modified_by}</span>
                    </div>
                    <p className="text-sm text-slate-400">{h.change_description}</p>
                    <button className="mt-3 text-xs text-indigo-400 hover:text-indigo-300">View Content</button>
                  </div>
                ))}
                {!(selectedRule.history?.length) && <p className="text-slate-500 text-sm">No historical versions available.</p>}
              </div>
            </div>
          )}
          {activeTab === "AUDIT" && (
            <div className="max-w-4xl space-y-4">
              <h3 className="text-xs font-bold text-slate-500 uppercase tracking-wider">Audit Log for {selectedRule.rule_id}</h3>
              <div className="space-y-2">
                {auditLogs.filter(l => l.rule_id === selectedRule.rule_id).map(log => (
                  <div key={log.id} className="flex gap-4 p-3 bg-slate-900 border border-slate-800 rounded-lg text-sm">
                    <div className="w-24 text-slate-500 text-xs font-mono">{new Date(log.timestamp).toLocaleDateString()}</div>
                    <div className="w-20 font-bold text-slate-400">{log.action}</div>
                    <div className="flex-1 text-slate-300">{log.change_description}</div>
                    <div className="w-32 text-right text-slate-500 text-xs">{log.user}</div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    );
  }

  return (
    <div className="h-full flex flex-col bg-slate-900 text-slate-300 overflow-hidden">
      <div className="p-5 border-b border-slate-800 bg-slate-900/50 flex flex-col gap-4">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-xl font-bold text-white flex items-center gap-2">
              <FileCode2 className="text-indigo-400" />
              YARA-L Rule Repository
            </h2>
            <p className="text-sm text-slate-400 mt-1">Manage authoritative Google SecOps YARA-L detection rules</p>
          </div>
          <div className="flex gap-2">
            <button className="px-3 py-2 rounded-lg text-sm font-medium text-slate-300 bg-slate-800 border border-slate-700 hover:bg-slate-700 transition-colors flex items-center gap-2">
              <Upload size={16} /> Import
            </button>
            <button onClick={openAdd} className="px-3 py-2 rounded-lg text-sm font-medium bg-indigo-600 hover:bg-indigo-500 text-white transition-colors flex items-center gap-2">
              <Plus size={16} /> Add Rule
            </button>
          </div>
        </div>

        <div className="flex items-center gap-4">
          <div className="relative flex-1 max-w-md">
            <Search size={16} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-500" />
            <input 
              type="text" 
              placeholder="Search rule ID, name, description..." 
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="w-full bg-slate-950 border border-slate-700 rounded-lg pl-9 pr-4 py-2 text-sm text-white focus:outline-none focus:border-indigo-500"
            />
          </div>
          <div className="flex gap-1 bg-slate-950 p-1 rounded-lg border border-slate-800">
            {["ALL", "ENABLED", "DISABLED", "DELETED"].map(f => (
              <button
                key={f}
                onClick={() => setFilter(f)}
                className={`px-3 py-1.5 text-xs font-bold rounded-md transition-colors ${filter === f ? "bg-slate-800 text-white" : "text-slate-500 hover:text-slate-300"}`}
              >
                {f}
              </button>
            ))}
          </div>
        </div>
      </div>

      <div className="flex-1 overflow-auto p-5 bg-slate-950">
        <div className="border border-slate-800 rounded-xl overflow-hidden bg-slate-900">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-slate-950/50 text-xs font-bold text-slate-500 uppercase tracking-wider border-b border-slate-800">
                <th className="p-4">Rule ID</th>
                <th className="p-4">Rule Name</th>
                <th className="p-4">Version</th>
                <th className="p-4">Status</th>
                <th className="p-4">Updated</th>
                <th className="p-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody>
              {filteredRules.map(r => (
                <tr key={r.rule_id} className="border-b border-slate-800/50 hover:bg-slate-800/30 transition-colors">
                  <td className="p-4 font-mono text-sm text-indigo-300 font-bold">{r.rule_id}</td>
                  <td className="p-4 text-sm text-slate-200">{r.rule_name}</td>
                  <td className="p-4 text-sm text-slate-400 font-mono">v{r.rule_version}</td>
                  <td className="p-4">
                    <span className={`px-2 py-1 rounded text-[10px] font-bold uppercase ${r.status === 'ENABLED' ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20' : r.status === 'DELETED' ? 'bg-rose-500/10 text-rose-400 border border-rose-500/20' : 'bg-slate-800 text-slate-400 border border-slate-700'}`}>
                      {r.status}
                    </span>
                  </td>
                  <td className="p-4 text-xs text-slate-500">{new Date(r.updated_at).toLocaleDateString()}</td>
                  <td className="p-4 text-right flex items-center justify-end gap-2">
                    <button onClick={() => { setSelectedRule(r); setView("DETAILS"); setActiveTab("OVERVIEW"); }} className="p-1.5 text-slate-400 hover:text-indigo-400 bg-slate-950 rounded border border-slate-800 hover:border-indigo-500/50" title="View Details"><BookOpen size={14}/></button>
                    <button onClick={() => openEdit(r)} className="p-1.5 text-slate-400 hover:text-sky-400 bg-slate-950 rounded border border-slate-800 hover:border-sky-500/50" title="Edit"><Edit size={14}/></button>
                    <button onClick={() => handleToggleStatus(r)} className="p-1.5 text-slate-400 hover:text-amber-400 bg-slate-950 rounded border border-slate-800 hover:border-amber-500/50" title={r.status === 'ENABLED' ? "Disable" : "Enable"}>{r.status === 'ENABLED' ? <XCircle size={14}/> : <CheckCircle2 size={14}/>}</button>
                    <button onClick={() => handleDelete(r)} className="p-1.5 text-slate-400 hover:text-rose-400 bg-slate-950 rounded border border-slate-800 hover:border-rose-500/50" title="Delete"><Trash2 size={14}/></button>
                  </td>
                </tr>
              ))}
              {filteredRules.length === 0 && (
                <tr>
                  <td colSpan={6} className="p-8 text-center text-slate-500 text-sm">
                    No YARA-L rules found matching current filters.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
