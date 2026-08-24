import React, { useState, useEffect } from "react";
import { EntityMention } from "../types";
import { computeYaraLCorrelation, YaraLSummary, YaraLCorrelationResult } from "../utils/yaraCorrelationEngine";
import { getYaraLConfig, saveYaraLConfig, YaraLConfig, YaraLRuleRecord, learnNewRule } from "../utils/yaraRepository";
import { ShieldAlert, BookOpen, Fingerprint, Activity, Code, Cpu, Target, CheckCircle2, XCircle, AlertTriangle, Settings, Save, X, PlusCircle, Search } from "lucide-react";

interface YaraCorrelationModuleProps {
  caseId: string;
  rawText: string;
  entities: EntityMention[];
}

export const YaraCorrelationModule: React.FC<YaraCorrelationModuleProps> = ({ caseId, rawText, entities }) => {
  const [summary, setSummary] = useState<YaraLSummary | null>(null);
  const [isProcessing, setIsProcessing] = useState(false);
  const [selectedResult, setSelectedResult] = useState<YaraLCorrelationResult | null>(null);

  // Admin Config State
  const [showConfig, setShowConfig] = useState(false);
  const [configValue, setConfigValue] = useState("");
  const [triggerRecompute, setTriggerRecompute] = useState(0);

  // Learn Rule Modal State
  const [showLearnModal, setShowLearnModal] = useState(false);
  const [ruleToLearn, setRuleToLearn] = useState("");
  const [ruleName, setRuleName] = useState("");

  useEffect(() => {
    setIsProcessing(true);
    const timer = setTimeout(() => {
      const res = computeYaraLCorrelation(rawText, entities);
      setSummary(res);
      if (res.correlations.length > 0) {
        setSelectedResult(res.correlations[0]);
      } else {
        setSelectedResult(null);
      }
      setIsProcessing(false);
    }, 1200);
    return () => clearTimeout(timer);
  }, [caseId, rawText, entities, triggerRecompute]);

  const openConfig = () => {
    const cfg = getYaraLConfig();
    setConfigValue(cfg.authoritativeFields.join(", "));
    setShowConfig(true);
  };

  const saveConfig = () => {
    const authoritativeFields = configValue.split(",").map(s => s.trim()).filter(Boolean);
    saveYaraLConfig({ authoritativeFields });
    setShowConfig(false);
    setTriggerRecompute(prev => prev + 1);
  };

  const handleLearnRule = () => {
    if (!selectedResult) return;
    const newRule: YaraLRuleRecord = {
      rule_id: selectedResult.ruleId,
      rule_name: ruleName || selectedResult.ruleId.replace("-", "_"),
      rule_version: "1.0",
      rule_content: ruleToLearn || `rule ${ruleName || selectedResult.ruleId.replace("-", "_")} {\n  meta:\n    description = "Learned rule"\n  events:\n    $e.metadata.event_type = "PROCESS_LAUNCH"\n  condition:\n    $e\n}`,
      description: "User learned rule from investigation workflow.",
      detection_purpose: "Custom purpose",
      severity: "MEDIUM",
      confidence: "MEDIUM",
      mitre_attack: [],
      tags: [],
      log_source: "Unknown",
      data_type: "Unknown",
      source: "Manual Ingestion",
      author: "SOC Analyst",
      status: "ENABLED",
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
      repository_record_id: `REC-${Math.floor(Math.random()*1000000)}`,
      custom_identification_fields: {
        id: selectedResult.ruleId,
        name: ruleName || selectedResult.ruleId.replace("-", "_")
      }
    };
    learnNewRule(newRule);
    setShowLearnModal(false);
    setRuleToLearn("");
    setRuleName("");
    setTriggerRecompute(prev => prev + 1);
  };

  if (isProcessing || !summary) {
    return (
      <div className="flex flex-col items-center justify-center py-20 space-y-4">
        <div className="w-10 h-10 border-4 border-indigo-500/30 border-t-indigo-500 rounded-full animate-spin" />
        <p className="text-slate-400 font-medium animate-pulse">Resolving YARA-L Repository References...</p>
      </div>
    );
  }

  const renderStatusBadge = (status: string) => {
    switch (status) {
      case "LEARNED":
        return <span className="px-2 py-0.5 text-[10px] font-bold uppercase rounded bg-emerald-500/20 text-emerald-400 flex items-center gap-1"><CheckCircle2 size={12}/> Learned</span>;
      case "NOT_YET_LEARNED":
        return <span className="px-2 py-0.5 text-[10px] font-bold uppercase rounded bg-rose-500/20 text-rose-400 flex items-center gap-1"><XCircle size={12}/> Not Yet Learned</span>;
      case "AMBIGUOUS_RULE_REFERENCE":
        return <span className="px-2 py-0.5 text-[10px] font-bold uppercase rounded bg-amber-500/20 text-amber-400 flex items-center gap-1"><AlertTriangle size={12}/> Ambiguous</span>;
      default:
        return <span className="px-2 py-0.5 text-[10px] font-bold uppercase rounded bg-slate-500/20 text-slate-400">{status}</span>;
    }
  };

  return (
    <div className="flex flex-col h-full bg-slate-900 text-slate-300">
      {/* Header */}
      <div className="p-5 border-b border-slate-800 bg-slate-900/50 flex items-center justify-between">
        <div>
          <h2 className="text-xl font-bold text-white flex items-center gap-2">
            <BookOpen className="text-indigo-400" />
            YARA-L Rule Repository & Case Correlation
          </h2>
          <p className="text-sm text-slate-400 mt-1">
            Google SecOps authoritative knowledge matching and UDM evidence correlation
          </p>
        </div>
        <div className="flex gap-3 items-center">
          <button 
            onClick={openConfig}
            className="p-2 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded-lg border border-slate-700 transition-colors mr-2"
            title="Repository Configuration"
          >
            <Settings size={20} />
          </button>
          <div className="bg-slate-800 border border-slate-700 rounded-lg p-3 text-center min-w-[100px]">
            <div className="text-2xl font-bold text-white">{summary.totalReferences}</div>
            <div className="text-[10px] uppercase text-slate-400 tracking-wider font-semibold">Total Refs</div>
          </div>
          <div className="bg-slate-800 border border-slate-700 rounded-lg p-3 text-center min-w-[100px]">
            <div className="text-2xl font-bold text-emerald-400">{summary.learnedMatches}</div>
            <div className="text-[10px] uppercase text-slate-400 tracking-wider font-semibold">Learned</div>
          </div>
          <div className="bg-slate-800 border border-slate-700 rounded-lg p-3 text-center min-w-[100px]">
            <div className="text-2xl font-bold text-rose-400">{summary.rulesNotYetLearned}</div>
            <div className="text-[10px] uppercase text-slate-400 tracking-wider font-semibold">Not Learned</div>
          </div>
          <div className="bg-slate-800 border border-slate-700 rounded-lg p-3 text-center min-w-[100px]">
            <div className="text-2xl font-bold text-amber-400">{summary.unconfirmedReferences || 0}</div>
            <div className="text-[10px] uppercase text-slate-400 tracking-wider font-semibold">Unconfirmed</div>
          </div>
        </div>
      </div>

      {showConfig && (
        <div className="absolute inset-0 z-50 bg-slate-950/80 flex items-center justify-center backdrop-blur-sm">
          <div className="bg-slate-900 border border-slate-700 rounded-xl shadow-2xl w-[500px] overflow-hidden">
            <div className="p-4 border-b border-slate-700 bg-slate-800 flex justify-between items-center">
              <h3 className="text-white font-bold flex items-center gap-2">
                <Settings size={18} className="text-indigo-400" />
                YARA-L Repository Configuration
              </h3>
              <button onClick={() => setShowConfig(false)} className="text-slate-400 hover:text-white transition-colors">
                <X size={20} />
              </button>
            </div>
            <div className="p-6 space-y-4">
              <div>
                <label className="block text-sm font-medium text-slate-300 mb-2">Authoritative Identification Fields</label>
                <p className="text-xs text-slate-500 mb-3 leading-relaxed">
                  Define which fields should be used to resolve YARA-L rules from the repository. Enter field names separated by commas (e.g., rule_id, rule_name, id, version, custom_rule_identifier). The agent will use these configured fields rather than assuming standard field names.
                </p>
                <input
                  type="text"
                  value={configValue}
                  onChange={(e) => setConfigValue(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-700 rounded-lg px-4 py-2.5 text-white font-mono text-sm focus:outline-none focus:border-indigo-500 focus:ring-1 focus:ring-indigo-500"
                  placeholder="rule_id, rule_name, id, name"
                />
              </div>
            </div>
            <div className="p-4 border-t border-slate-700 bg-slate-800 flex justify-end gap-3">
              <button onClick={() => setShowConfig(false)} className="px-4 py-2 rounded text-sm font-medium text-slate-300 hover:text-white transition-colors">
                Cancel
              </button>
              <button onClick={saveConfig} className="px-4 py-2 rounded text-sm font-medium bg-indigo-500 hover:bg-indigo-400 text-white flex items-center gap-2 transition-colors">
                <Save size={16} /> Save & Recompute
              </button>
            </div>
          </div>
        </div>
      )}

      {showLearnModal && selectedResult && (
        <div className="absolute inset-0 z-50 bg-slate-950/80 flex items-center justify-center backdrop-blur-sm">
          <div className="bg-slate-900 border border-slate-700 rounded-xl shadow-2xl w-[600px] overflow-hidden">
            <div className="p-4 border-b border-slate-700 bg-slate-800 flex justify-between items-center">
              <h3 className="text-white font-bold flex items-center gap-2">
                <PlusCircle size={18} className="text-indigo-400" />
                Learn YARA-L Rule
              </h3>
              <button onClick={() => setShowLearnModal(false)} className="text-slate-400 hover:text-white transition-colors">
                <X size={20} />
              </button>
            </div>
            <div className="p-6 space-y-4">
              <div>
                <label className="block text-sm font-medium text-slate-300 mb-2">Rule ID</label>
                <input type="text" disabled value={selectedResult.ruleId} className="w-full bg-slate-950 border border-slate-700 rounded-lg px-4 py-2.5 text-slate-500 font-mono text-sm cursor-not-allowed" />
              </div>
              <div>
                <label className="block text-sm font-medium text-slate-300 mb-2">Rule Name</label>
                <input type="text" value={ruleName} onChange={e => setRuleName(e.target.value)} placeholder="SUSPICIOUS_ACTIVITY_RULE" className="w-full bg-slate-950 border border-slate-700 rounded-lg px-4 py-2.5 text-white font-mono text-sm focus:outline-none focus:border-indigo-500" />
              </div>
              <div>
                <label className="block text-sm font-medium text-slate-300 mb-2">Authoritative YARA-L Rule Definition</label>
                <textarea
                  rows={8}
                  value={ruleToLearn}
                  onChange={(e) => setRuleToLearn(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-700 rounded-lg px-4 py-2.5 text-white font-mono text-sm focus:outline-none focus:border-indigo-500 focus:ring-1 focus:ring-indigo-500"
                  placeholder="rule SUSPICIOUS_ACTIVITY {\n  meta:\n  ...\n}"
                />
              </div>
            </div>
            <div className="p-4 border-t border-slate-700 bg-slate-800 flex justify-end gap-3">
              <button onClick={() => setShowLearnModal(false)} className="px-4 py-2 rounded text-sm font-medium text-slate-300 hover:text-white transition-colors">
                Cancel
              </button>
              <button onClick={handleLearnRule} className="px-4 py-2 rounded text-sm font-medium bg-emerald-600 hover:bg-emerald-500 text-white flex items-center gap-2 transition-colors">
                <Save size={16} /> Learn Rule
              </button>
            </div>
          </div>
        </div>
      )}

      {summary.totalReferences === 0 && summary.unconfirmedReferences === 0 ? (
        <div className="flex-1 flex flex-col items-center justify-center p-12 text-center bg-slate-900/50">
          <div className="bg-slate-800 p-6 rounded-full mb-6 border border-slate-700 shadow-xl">
            <Search size={48} className="text-slate-500" />
          </div>
          <h2 className="text-2xl font-bold text-white mb-3">NO YARA-L REFERENCES DETECTED</h2>
          <p className="text-slate-400 max-w-lg mb-8 leading-relaxed">
            The ingested document does not contain a sufficiently supported reference to a Google SecOps YARA-L rule. This is a valid state and must not be treated as an error.
          </p>
        </div>
      ) : (
      <div className="flex-1 flex overflow-hidden relative">
        {/* Left Sidebar: Correlations List */}
        <div className="w-1/3 border-r border-slate-800 bg-slate-900/30 overflow-y-auto">
          <div className="p-3 text-xs font-bold text-slate-500 uppercase tracking-wider sticky top-0 bg-slate-900">
            DETECTED YARA-L REFERENCES
          </div>
          <div className="p-2 space-y-2">
            {summary.correlations.map((corr, idx) => (
              <button
                key={idx}
                onClick={() => setSelectedResult(corr)}
                className={`w-full text-left p-3 rounded-xl border transition-all ${
                  selectedResult === corr 
                    ? "bg-indigo-500/10 border-indigo-500/50 shadow-inner" 
                    : "bg-slate-800/40 border-slate-700/50 hover:bg-slate-800"
                }`}
              >
                <div className="flex justify-between items-start mb-2">
                  <span className="font-mono text-sm text-indigo-300 font-bold">{corr.ruleId}</span>
                  {renderStatusBadge(corr.resolutionStatus)}
                </div>
                <div className="text-sm text-white font-medium truncate mb-1">{corr.ruleName}</div>
                <div className="flex items-center gap-4 mt-3">
                  <div className="flex items-center gap-1.5 text-xs text-slate-400 font-mono">
                    <Target size={12} className="text-slate-500"/>
                    Conf: <span className={
                      corr.confidence === "HIGH" ? "text-emerald-400" :
                      corr.confidence === "MEDIUM" ? "text-amber-400" : "text-rose-400"
                    }>{corr.confidence}</span>
                  </div>
                  <div className="flex items-center gap-1.5 text-xs text-slate-400 font-mono">
                    <Fingerprint size={12} className="text-slate-500"/>
                    Ver: {corr.ruleVersion}
                  </div>
                </div>
              </button>
            ))}
            {summary.correlations.length === 0 && (
              <div className="p-5 text-center text-slate-500 text-sm">
                No YARA-L references found in case evidence.
              </div>
            )}
          </div>

          {/* Overall Summary block at bottom of list */}
          <div className="p-4 mt-4 border-t border-slate-800">
            <h3 className="text-xs font-bold text-slate-500 uppercase tracking-wider mb-3">Overall Assessment</h3>
            <p className="text-sm text-slate-300 mb-3 leading-relaxed">{summary.overallAssessment}</p>
            <div className="bg-amber-500/10 border border-amber-500/20 rounded-lg p-3 text-xs text-amber-200">
              <strong className="text-amber-400 block mb-1">Evidence Limitations:</strong>
              {summary.evidenceLimitations}
            </div>
          </div>
        </div>

        {/* Right Content: Selected Correlation Detail */}
        <div className="w-2/3 overflow-y-auto bg-slate-950 p-6">
          {selectedResult ? (
            <div className="max-w-4xl mx-auto space-y-6">
              
              {/* Header section */}
              <div className="flex items-start justify-between pb-4 border-b border-slate-800">
                <div>
                  <div className="flex items-center gap-3 mb-2">
                    <h1 className="text-2xl font-black text-white">{selectedResult.ruleId}</h1>
                    <span className="px-2 py-1 bg-slate-800 border border-slate-700 rounded text-xs font-mono text-slate-300">
                      Ver {selectedResult.ruleVersion}
                    </span>
                    <span className="px-2 py-1 bg-slate-800 border border-slate-700 rounded text-xs font-mono text-slate-300">
                      Rec {selectedResult.repositoryRecord}
                    </span>
                  </div>
                  <h2 className="text-lg text-indigo-300 font-mono">{selectedResult.ruleName}</h2>
                </div>
                <div className="flex flex-col items-end gap-2">
                  {renderStatusBadge(selectedResult.resolutionStatus)}
                  <span className={`px-2 py-1 rounded text-xs font-bold uppercase ${selectedResult.ruleStatus === "ACTIVE" ? "bg-emerald-500/20 text-emerald-400" : "bg-slate-700 text-slate-400"}`}>
                    Repository Status: {selectedResult.ruleStatus}
                  </span>
                </div>
              </div>

              {/* YARA-L RULE IDENTIFICATION */}
              <div className="bg-slate-900 border border-slate-800 rounded-lg p-5">
                <h3 className="text-xs font-bold text-slate-500 uppercase tracking-wider mb-4 border-b border-slate-800 pb-2">YARA-L Rule Identification</h3>
                <div className="grid grid-cols-2 gap-y-4 gap-x-6 text-sm">
                  <div>
                    <span className="font-bold text-slate-500 block mb-1">Source:</span>
                    <span className="text-slate-300">Ingested Investigation Document</span>
                  </div>
                  <div>
                    <span className="font-bold text-slate-500 block mb-1">Extracted Rule Name:</span>
                    <span className="text-indigo-300 font-mono bg-indigo-500/10 px-2 py-0.5 rounded">{selectedResult.extractedRuleName || selectedResult.ruleId}</span>
                  </div>
                  <div>
                    <span className="font-bold text-slate-500 block mb-1">Extraction Confidence:</span>
                    <span className={`font-bold ${selectedResult.extractionConfidence === "HIGH" ? "text-emerald-400" : selectedResult.extractionConfidence === "MEDIUM" ? "text-amber-400" : "text-rose-400"}`}>{selectedResult.extractionConfidence || "N/A"}</span>
                  </div>
                  <div>
                    <span className="font-bold text-slate-500 block mb-1">Repository Match:</span>
                    <span className={`font-bold ${selectedResult.resolutionStatus === "LEARNED" ? "text-emerald-400" : "text-rose-400"}`}>{selectedResult.resolutionStatus === "LEARNED" ? "FOUND" : "NOT FOUND"}</span>
                  </div>
                  {selectedResult.resolutionStatus === "LEARNED" && (
                    <>
                      <div>
                        <span className="font-bold text-slate-500 block mb-1">Repository Rule Name:</span>
                        <span className="text-emerald-300 font-mono bg-emerald-500/10 px-2 py-0.5 rounded">{selectedResult.ruleName}</span>
                      </div>
                      <div>
                        <span className="font-bold text-slate-500 block mb-1">Match Method:</span>
                        <span className="text-slate-300 font-mono text-xs">{selectedResult.matchMethod || "N/A"}</span>
                      </div>
                    </>
                  )}
                </div>
              </div>

              {selectedResult.resolutionStatus === "LEARNED" ? (
                <>
                  <div className="grid grid-cols-2 gap-6">
                    <div className="space-y-4">
                      <section>
                        <h3 className="text-xs font-bold text-slate-500 uppercase tracking-wider mb-2 flex items-center gap-2"><ShieldAlert size={14}/> Detection Purpose</h3>
                        <p className="text-sm text-slate-300 bg-slate-900 p-3 rounded-lg border border-slate-800 leading-relaxed">
                          {selectedResult.detectionPurpose}
                        </p>
                      </section>
                      <section>
                        <h3 className="text-xs font-bold text-slate-500 uppercase tracking-wider mb-2 flex items-center gap-2"><Activity size={14}/> Detection Status</h3>
                        <p className="text-sm text-slate-300 bg-slate-900 p-3 rounded-lg border border-slate-800 leading-relaxed">
                          {selectedResult.detectionStatus}
                        </p>
                      </section>
                      <section>
                        <h3 className="text-xs font-bold text-slate-500 uppercase tracking-wider mb-2 flex items-center gap-2"><Target size={14}/> Why The YARA-L Rule Triggered</h3>
                        <p className="text-sm text-slate-300 bg-slate-900 p-3 rounded-lg border border-slate-800 leading-relaxed">
                          {selectedResult.whyRuleTriggered}
                        </p>
                      </section>
                      <section>
                        <h3 className="text-xs font-bold text-slate-500 uppercase tracking-wider mb-2 flex items-center gap-2"><BookOpen size={14}/> Case Relevance</h3>
                        <p className="text-sm text-slate-300 bg-slate-900 p-3 rounded-lg border border-slate-800 leading-relaxed">
                          {selectedResult.caseRelevance}
                        </p>
                      </section>
                    </div>

                    <div className="space-y-4">
                      <section>
                        <h3 className="text-xs font-bold text-slate-500 uppercase tracking-wider mb-2 flex items-center gap-2"><Cpu size={14}/> UDM Correlation Mapping</h3>
                        <div className="bg-slate-900 rounded-lg border border-slate-800 overflow-hidden text-sm">
                            <div className="p-3 border-b border-slate-800 text-slate-300">
                                <span className="font-bold text-slate-500 block mb-1">Relevant UDM Events:</span>
                                {selectedResult.relevantUDMEvents}
                            </div>
                            <div className="p-3 border-b border-slate-800 text-slate-300">
                                <span className="font-bold text-slate-500 block mb-1">Relevant Entities:</span>
                                {selectedResult.relevantEntities}
                            </div>
                            <div className="p-3 border-b border-slate-800 text-slate-300 bg-emerald-950/20">
                                <span className="font-bold text-emerald-500 block mb-1">Satisfied Conditions:</span>
                                {selectedResult.satisfiedConditions}
                            </div>
                            <div className="p-3 text-slate-300 bg-amber-950/20">
                                <span className="font-bold text-amber-500 block mb-1">Evidence Limitations:</span>
                                {selectedResult.evidenceLimitations}
                            </div>
                        </div>
                      </section>
                      
                      <section>
                        <h3 className="text-xs font-bold text-slate-500 uppercase tracking-wider mb-2">Investigation Impact</h3>
                        <div className={`p-3 rounded-lg border text-sm font-bold uppercase flex items-center justify-center ${
                          selectedResult.investigationImpact === "SUPPORTS_CASE_HYPOTHESIS" ? "bg-emerald-500/20 text-emerald-400 border-emerald-500/30" : 
                          selectedResult.investigationImpact === "CONTRADICTS_CASE_HYPOTHESIS" ? "bg-rose-500/20 text-rose-400 border-rose-500/30" :
                          "bg-amber-500/20 text-amber-400 border-amber-500/30"
                        }`}>
                          {selectedResult.investigationImpact.replace(/_/g, ' ')}
                        </div>
                      </section>
                    </div>
                  </div>

                  <section className="mt-6">
                    <h3 className="text-xs font-bold text-slate-500 uppercase tracking-wider mb-2 flex items-center gap-2"><Code size={14}/> YARA-L Logic (Authoritative Repository Version)</h3>
                    <pre className="text-[11px] font-mono text-slate-300 bg-[#0d1117] p-4 rounded-xl border border-slate-800 overflow-x-auto">
                      <code>{selectedResult.yaraLLogic}</code>
                    </pre>
                  </section>
                </>
              ) : (
                <div className="flex flex-col py-10 space-y-6">
                  <div className={`border p-6 rounded-xl flex items-start gap-4 ${selectedResult.resolutionStatus === 'AMBIGUOUS_RULE_REFERENCE' ? 'bg-amber-950/20 border-amber-900/50' : 'bg-rose-950/20 border-rose-900/50'}`}>
                    {selectedResult.resolutionStatus === 'AMBIGUOUS_RULE_REFERENCE' ? (
                      <AlertTriangle size={28} className="text-amber-500 shrink-0 mt-1" />
                    ) : (
                      <XCircle size={28} className="text-rose-500 shrink-0 mt-1" />
                    )}
                    <div>
                      <h3 className={`text-lg font-bold mb-2 ${selectedResult.resolutionStatus === 'AMBIGUOUS_RULE_REFERENCE' ? 'text-amber-400' : 'text-rose-400'}`}>
                        {selectedResult.resolutionStatus === 'AMBIGUOUS_RULE_REFERENCE' && selectedResult.extractionConfidence === 'LOW' 
                          ? "Ambiguous YARA-L Extraction" 
                          : "This YARA-L rule is not yet learned by the SOC Analysis Agent."}
                      </h3>
                      <p className={`text-sm mb-4 leading-relaxed ${selectedResult.resolutionStatus === 'AMBIGUOUS_RULE_REFERENCE' ? 'text-amber-200/80' : 'text-rose-200/80'}`}>
                        {selectedResult.resolutionStatus === 'AMBIGUOUS_RULE_REFERENCE' && selectedResult.extractionConfidence === 'LOW'
                          ? "Extraction confidence is LOW. The SOC Analysis Agent will not automatically resolve the rule without additional contextual confirmation."
                          : "The rule name is retained as a case reference. No assumptions about the rule's detection logic will be made."}
                      </p>
                      
                      <div className="space-y-4 text-sm text-slate-300">
                        <div>
                          <strong className="text-slate-100 block mb-1">Analysis Limitation:</strong>
                          {selectedResult.evidenceLimitations}
                        </div>
                        <div>
                          <strong className="text-slate-100 block mb-1">YARA-L Assessment:</strong>
                          {selectedResult.caseRelevance}
                        </div>
                        {selectedResult.resolutionStatus !== 'AMBIGUOUS_RULE_REFERENCE' && (
                          <div className="bg-slate-900 p-4 rounded border border-slate-700">
                            <strong className="text-indigo-400 block mb-2">Recommended Action:</strong>
                            <p className="mb-4 text-slate-300">Add the authoritative YARA-L rule to the YARA-L Rule Repository through the approved rule-learning workflow.</p>
                            <button 
                              onClick={() => setShowLearnModal(true)}
                              className="bg-indigo-600 hover:bg-indigo-500 text-white px-4 py-2 rounded-lg font-medium transition-colors flex items-center gap-2"
                            >
                              <PlusCircle size={16} />
                              Learn YARA-L Rule
                            </button>
                          </div>
                        )}
                      </div>
                    </div>
                  </div>
                </div>
              )}
            </div>
          ) : (
            <div className="flex items-center justify-center h-full text-slate-500 text-sm">
              Select a YARA-L reference to view correlation details.
            </div>
          )}
        </div>
      </div>
      )}
    </div>
  );
};
