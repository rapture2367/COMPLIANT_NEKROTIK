import React, { useState, useEffect } from "react";
import { X, Plus, Trash2, Edit2, Play, AlertTriangle, Shield, Check, Crosshair } from "lucide-react";
import { CustomCorrelationRule, RuleMatchResult, evaluateCustomCorrelationRules } from "../utils/customCorrelationEngine";
import { GraphNode, GraphLink } from "../types";

interface CustomCorrelationRulesModalProps {
  isOpen: boolean;
  onClose: () => void;
  nodes: GraphNode[];
  links: GraphLink[];
  onRuleMatch: (matches: RuleMatchResult[]) => void;
}

const DEFAULT_RULES: CustomCorrelationRule[] = [
  {
    id: "r1",
    name: "Malicious File to External IP",
    description: "Detects a suspected file establishing connection with an IP address",
    enabled: true,
    severity: "Critical",
    ruleLogic: "Connection",
    sourceType: "File",
    targetType: "IP"
  },
  {
    id: "r2",
    name: "User Multiple Host Authentications",
    description: "Detects a single user authenticating to 3 or more hosts (potential lateral movement)",
    enabled: true,
    severity: "High",
    ruleLogic: "MultiConnection",
    sourceType: "User",
    targetType: "Hostname",
    minConnections: 3
  },
  {
    id: "r3",
    name: "Suspicious Sequence (Alert -> File -> IP)",
    description: "Detects when an alert is linked to a file that communicates with an IP",
    enabled: true,
    severity: "Critical",
    ruleLogic: "Sequence",
    sequenceTypes: ["Alert", "File", "IP"]
  },
  {
    id: "r4",
    name: "Conflicting Verdicts",
    description: "Detects when a single file has multiple conflicting verdicts associated with it.",
    enabled: true,
    severity: "High",
    ruleLogic: "Conflict",
    sourceType: "File",
    conflictType: "Verdict"
  }
];

export function CustomCorrelationRulesModal({ isOpen, onClose, nodes, links, onRuleMatch }: CustomCorrelationRulesModalProps) {
  const [rules, setRules] = useState<CustomCorrelationRule[]>(() => {
    const saved = localStorage.getItem("soc_custom_correlation_rules");
    if (saved) return JSON.parse(saved);
    return DEFAULT_RULES;
  });

  const [editingRule, setEditingRule] = useState<CustomCorrelationRule | null>(null);
  const [activeMatches, setActiveMatches] = useState<RuleMatchResult[]>([]);

  useEffect(() => {
    localStorage.setItem("soc_custom_correlation_rules", JSON.stringify(rules));
  }, [rules]);

  if (!isOpen) return null;

  const handleSaveRule = () => {
    if (editingRule) {
      if (editingRule.id === "new") {
        setRules([...rules, { ...editingRule, id: Date.now().toString() }]);
      } else {
        setRules(rules.map(r => r.id === editingRule.id ? editingRule : r));
      }
      setEditingRule(null);
    }
  };

  const handleRunRules = () => {
    const matches = evaluateCustomCorrelationRules(rules, nodes, links);
    setActiveMatches(matches);
    onRuleMatch(matches);
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 backdrop-blur-sm p-4">
      <div className="bg-slate-900 border border-slate-800 rounded-xl shadow-2xl w-full max-w-4xl max-h-[90vh] flex flex-col">
        {/* Header */}
        <div className="flex items-center justify-between p-4 border-b border-slate-800">
          <div className="flex items-center gap-2">
            <Crosshair className="text-sky-400" size={20} />
            <h2 className="text-lg font-bold text-slate-100">Advanced Correlation Rules</h2>
          </div>
          <button onClick={onClose} className="text-slate-400 hover:text-slate-200">
            <X size={20} />
          </button>
        </div>

        <div className="flex-1 overflow-hidden flex divide-x divide-slate-800">
          {/* Rules List Column */}
          <div className="w-1/2 p-4 overflow-y-auto space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider">Active Rules</h3>
              <button 
                onClick={() => setEditingRule({
                  id: "new",
                  name: "New Rule",
                  description: "",
                  enabled: true,
                  severity: "Medium",
                  ruleLogic: "Connection",
                  sourceType: "File",
                  targetType: "IP"
                })}
                className="text-xs flex items-center gap-1 bg-sky-500/10 text-sky-400 px-2 py-1 rounded border border-sky-500/20 hover:bg-sky-500/20"
              >
                <Plus size={12} /> Add Rule
              </button>
            </div>

            <div className="space-y-2">
              {rules.map(rule => (
                <div key={rule.id} className="bg-slate-950 border border-slate-800 p-3 rounded-lg flex items-start justify-between">
                  <div>
                    <div className="flex items-center gap-2">
                      <input 
                        type="checkbox" 
                        checked={rule.enabled} 
                        onChange={() => {
                          setRules(rules.map(r => r.id === rule.id ? { ...r, enabled: !r.enabled } : r));
                        }}
                        className="rounded border-slate-700 bg-slate-800 text-sky-500"
                      />
                      <span className="font-bold text-sm text-slate-200">{rule.name}</span>
                      <span className={`text-[9px] uppercase px-1.5 py-0.5 rounded border font-bold ${
                        rule.severity === "Critical" ? "bg-red-500/10 text-red-400 border-red-500/20" :
                        rule.severity === "High" ? "bg-orange-500/10 text-orange-400 border-orange-500/20" :
                        "bg-amber-500/10 text-amber-400 border-amber-500/20"
                      }`}>
                        {rule.severity}
                      </span>
                    </div>
                    <p className="text-xs text-slate-500 mt-1 ml-5">{rule.description}</p>
                    <div className="mt-2 ml-5 flex gap-1">
                      <span className="text-[10px] bg-slate-800 text-slate-400 px-1.5 py-0.5 rounded">{rule.ruleLogic}</span>
                      {rule.ruleLogic === "Connection" && (
                        <span className="text-[10px] bg-slate-800 text-slate-400 px-1.5 py-0.5 rounded">{rule.sourceType} ↔ {rule.targetType}</span>
                      )}
                      {rule.ruleLogic === "Sequence" && rule.sequenceTypes && (
                        <span className="text-[10px] bg-slate-800 text-slate-400 px-1.5 py-0.5 rounded">{rule.sequenceTypes.join(" → ")}</span>
                      )}
                      {rule.ruleLogic === "Conflict" && (
                        <span className="text-[10px] bg-slate-800 text-slate-400 px-1.5 py-0.5 rounded">{rule.sourceType} connects to 2+ {rule.conflictType}</span>
                      )}
                    </div>
                  </div>
                  <div className="flex gap-2">
                    <button onClick={() => setEditingRule(rule)} className="text-slate-500 hover:text-sky-400"><Edit2 size={14} /></button>
                    <button onClick={() => setRules(rules.filter(r => r.id !== rule.id))} className="text-slate-500 hover:text-red-400"><Trash2 size={14} /></button>
                  </div>
                </div>
              ))}
            </div>
            
            <button 
              onClick={handleRunRules}
              className="w-full flex items-center justify-center gap-2 bg-emerald-600 hover:bg-emerald-500 text-white p-2 rounded-lg font-bold transition-colors"
            >
              <Play size={16} /> Evaluate Rules on Graph
            </button>
          </div>

          {/* Right Column: Edit Rule or Results */}
          <div className="w-1/2 p-4 overflow-y-auto bg-slate-950/50">
            {editingRule ? (
              <div className="space-y-4">
                <h3 className="text-sm font-bold text-slate-200 border-b border-slate-800 pb-2">
                  {editingRule.id === "new" ? "Create Custom Rule" : "Edit Rule"}
                </h3>
                
                <div className="space-y-3">
                  <div>
                    <label className="block text-xs font-bold text-slate-400 mb-1">Rule Name</label>
                    <input 
                      type="text"
                      value={editingRule.name}
                      onChange={(e) => setEditingRule({...editingRule, name: e.target.value})}
                      className="w-full bg-slate-900 border border-slate-700 rounded-lg p-2 text-sm text-slate-200"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-bold text-slate-400 mb-1">Description</label>
                    <textarea 
                      value={editingRule.description}
                      onChange={(e) => setEditingRule({...editingRule, description: e.target.value})}
                      className="w-full bg-slate-900 border border-slate-700 rounded-lg p-2 text-sm text-slate-200 h-20"
                    />
                  </div>
                  <div className="grid grid-cols-2 gap-4">
                    <div>
                      <label className="block text-xs font-bold text-slate-400 mb-1">Severity</label>
                      <select 
                        value={editingRule.severity}
                        onChange={(e) => setEditingRule({...editingRule, severity: e.target.value as any})}
                        className="w-full bg-slate-900 border border-slate-700 rounded-lg p-2 text-sm text-slate-200"
                      >
                        <option value="Critical">Critical</option>
                        <option value="High">High</option>
                        <option value="Medium">Medium</option>
                        <option value="Low">Low</option>
                      </select>
                    </div>
                    <div>
                      <label className="block text-xs font-bold text-slate-400 mb-1">Logic Type</label>
                      <select 
                        value={editingRule.ruleLogic}
                        onChange={(e) => setEditingRule({...editingRule, ruleLogic: e.target.value as any})}
                        className="w-full bg-slate-900 border border-slate-700 rounded-lg p-2 text-sm text-slate-200"
                      >
                        <option value="Connection">Direct Connection</option>
                        <option value="MultiConnection">Multiple Connections</option>
                        <option value="Sequence">Event Sequence (A→B→C)</option>
                        <option value="Conflict">Data Conflict</option>
                      </select>
                    </div>
                  </div>

                  {editingRule.ruleLogic === "Connection" && (
                    <div className="grid grid-cols-2 gap-4 p-3 bg-slate-900 border border-slate-800 rounded-lg">
                      <div>
                        <label className="block text-xs font-bold text-slate-400 mb-1">Source Node Type</label>
                        <select 
                          value={editingRule.sourceType}
                          onChange={(e) => setEditingRule({...editingRule, sourceType: e.target.value})}
                          className="w-full bg-slate-950 border border-slate-700 rounded p-1.5 text-xs text-slate-200"
                        >
                          {["File", "SHA256", "Hostname", "IP", "User", "Alert", "Playbook", "Verdict"].map(t => <option key={t} value={t}>{t}</option>)}
                        </select>
                      </div>
                      <div>
                        <label className="block text-xs font-bold text-slate-400 mb-1">Target Node Type</label>
                        <select 
                          value={editingRule.targetType}
                          onChange={(e) => setEditingRule({...editingRule, targetType: e.target.value})}
                          className="w-full bg-slate-950 border border-slate-700 rounded p-1.5 text-xs text-slate-200"
                        >
                          {["File", "SHA256", "Hostname", "IP", "User", "Alert", "Playbook", "Verdict"].map(t => <option key={t} value={t}>{t}</option>)}
                        </select>
                      </div>
                    </div>
                  )}

                  {editingRule.ruleLogic === "MultiConnection" && (
                    <div className="grid grid-cols-3 gap-4 p-3 bg-slate-900 border border-slate-800 rounded-lg">
                      <div>
                        <label className="block text-xs font-bold text-slate-400 mb-1">Source Type</label>
                        <select 
                          value={editingRule.sourceType}
                          onChange={(e) => setEditingRule({...editingRule, sourceType: e.target.value})}
                          className="w-full bg-slate-950 border border-slate-700 rounded p-1.5 text-xs text-slate-200"
                        >
                          {["File", "SHA256", "Hostname", "IP", "User", "Alert"].map(t => <option key={t} value={t}>{t}</option>)}
                        </select>
                      </div>
                      <div>
                        <label className="block text-xs font-bold text-slate-400 mb-1">Target Type</label>
                        <select 
                          value={editingRule.targetType}
                          onChange={(e) => setEditingRule({...editingRule, targetType: e.target.value})}
                          className="w-full bg-slate-950 border border-slate-700 rounded p-1.5 text-xs text-slate-200"
                        >
                          {["File", "SHA256", "Hostname", "IP", "User", "Alert"].map(t => <option key={t} value={t}>{t}</option>)}
                        </select>
                      </div>
                      <div>
                        <label className="block text-xs font-bold text-slate-400 mb-1">Min. Count</label>
                        <input 
                          type="number"
                          value={editingRule.minConnections || 3}
                          onChange={(e) => setEditingRule({...editingRule, minConnections: parseInt(e.target.value)})}
                          className="w-full bg-slate-950 border border-slate-700 rounded p-1.5 text-xs text-slate-200"
                        />
                      </div>
                    </div>
                  )}

                  {editingRule.ruleLogic === "Sequence" && (
                    <div className="p-3 bg-slate-900 border border-slate-800 rounded-lg space-y-2">
                      <label className="block text-xs font-bold text-slate-400 mb-1">Define Sequence (3 Types)</label>
                      <div className="flex items-center gap-2">
                        {[0, 1, 2].map(idx => (
                          <React.Fragment key={idx}>
                            <select 
                              value={editingRule.sequenceTypes?.[idx] || ["Alert", "File", "IP"][idx]}
                              onChange={(e) => {
                                const newSeq = [...(editingRule.sequenceTypes || ["Alert", "File", "IP"])];
                                newSeq[idx] = e.target.value;
                                setEditingRule({...editingRule, sequenceTypes: newSeq});
                              }}
                              className="w-full bg-slate-950 border border-slate-700 rounded p-1.5 text-xs text-slate-200"
                            >
                              {["File", "SHA256", "Hostname", "IP", "User", "Alert", "Process"].map(t => <option key={t} value={t}>{t}</option>)}
                            </select>
                            {idx < 2 && <span className="text-slate-500">→</span>}
                          </React.Fragment>
                        ))}
                      </div>
                    </div>
                  )}

                  {editingRule.ruleLogic === "Conflict" && (
                    <div className="grid grid-cols-2 gap-4 p-3 bg-slate-900 border border-slate-800 rounded-lg">
                      <div>
                        <label className="block text-xs font-bold text-slate-400 mb-1">Source Node Type</label>
                        <select 
                          value={editingRule.sourceType || "File"}
                          onChange={(e) => setEditingRule({...editingRule, sourceType: e.target.value})}
                          className="w-full bg-slate-950 border border-slate-700 rounded p-1.5 text-xs text-slate-200"
                        >
                          {["File", "SHA256", "Hostname", "IP", "User", "Alert", "Verdict"].map(t => <option key={t} value={t}>{t}</option>)}
                        </select>
                      </div>
                      <div>
                        <label className="block text-xs font-bold text-slate-400 mb-1">Conflicting Type</label>
                        <select 
                          value={editingRule.conflictType || "Verdict"}
                          onChange={(e) => setEditingRule({...editingRule, conflictType: e.target.value})}
                          className="w-full bg-slate-950 border border-slate-700 rounded p-1.5 text-xs text-slate-200"
                        >
                          {["File", "SHA256", "Hostname", "IP", "User", "Alert", "Verdict"].map(t => <option key={t} value={t}>{t}</option>)}
                        </select>
                        <p className="text-[10px] text-slate-500 mt-1">
                          Triggers if source node connects to 2+ different nodes of this type.
                        </p>
                      </div>
                    </div>
                  )}
                  
                  <div className="flex justify-end gap-2 pt-4">
                    <button onClick={() => setEditingRule(null)} className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-lg text-sm font-bold">Cancel</button>
                    <button onClick={handleSaveRule} className="px-4 py-2 bg-sky-600 hover:bg-sky-500 text-white rounded-lg text-sm font-bold">Save Rule</button>
                  </div>
                </div>
              </div>
            ) : (
              <div className="space-y-4">
                <h3 className="text-sm font-bold text-slate-200 border-b border-slate-800 pb-2">
                  Evaluation Results
                </h3>
                {activeMatches.length === 0 ? (
                  <div className="text-center text-slate-500 py-10 text-sm">
                    No matches found or rules haven't been run yet.<br/>
                    Click "Evaluate Rules on Graph" to scan for threats.
                  </div>
                ) : (
                  <div className="space-y-3">
                    {activeMatches.map((match, i) => (
                      <div key={i} className="bg-slate-900 border border-red-500/20 p-3 rounded-lg flex items-start gap-3">
                        <AlertTriangle className={match.severity === "Critical" ? "text-red-500" : "text-orange-500"} size={20} />
                        <div>
                          <h4 className="text-sm font-bold text-slate-200">{match.ruleName}</h4>
                          <p className="text-xs text-slate-400 mt-1">{match.description}</p>
                          <div className="mt-2 text-[10px] text-slate-500 font-mono">
                            Nodes involved: {match.matchedNodes.length}
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
