import React, { useState, useEffect, useMemo } from "react";
import { ProcessTreeNode } from "../types";
import { 
  Terminal, 
  Cpu, 
  User, 
  Clock, 
  Search, 
  Sparkles, 
  Play, 
  Pause, 
  RotateCcw, 
  Copy, 
  Check, 
  ShieldAlert, 
  ShieldX, 
  ShieldCheck, 
  Shield, 
  Info, 
  Code, 
  Download, 
  FileCode, 
  ListCollapse, 
  ExternalLink 
} from "lucide-react";
import { toPng } from "html-to-image";
import SoftwareValidationBanner from "./SoftwareValidationBanner";

interface ProcessTreeLineageProps {
  processTree?: ProcessTreeNode[];
  onAskCopilot?: (query: string) => void;
  hostname?: string;
  entities?: any[];
  normalized?: any[];
  rawText?: string;
  onNavigateToSoftwareDirectory?: () => void;
}

export default function ProcessTreeLineage({ 
  processTree = [], 
  onAskCopilot, 
  hostname = "ENDPOINT",
  entities = [],
  normalized = [],
  rawText = "",
  onNavigateToSoftwareDirectory
}: ProcessTreeLineageProps) {
  // Safe-fallback: Synthesize a default process tree if none is present (e.g., custom raw log parsing fail-safes)
  const activeTree = useMemo(() => {
    if (processTree && processTree.length > 0) return processTree;
    
    // Default fallback synthesis matching generic incident patterns
    return [
      {
        id: "f1",
        name: "system.exe",
        pid: "4",
        ppid: "0",
        commandLine: "C:\\Windows\\System32\\system.exe",
        user: "SYSTEM",
        timestamp: "2026-08-05 12:00:00",
        status: "clean" as const,
        path: "C:\\Windows\\System32\\system.exe"
      },
      {
        id: "f2",
        name: "smss.exe",
        pid: "380",
        ppid: "4",
        commandLine: "C:\\Windows\\System32\\smss.exe",
        user: "SYSTEM",
        timestamp: "2026-08-05 12:00:02",
        status: "clean" as const,
        path: "C:\\Windows\\System32\\smss.exe"
      },
      {
        id: "f3",
        name: "wininit.exe",
        pid: "512",
        ppid: "380",
        commandLine: "C:\\Windows\\System32\\wininit.exe",
        user: "SYSTEM",
        timestamp: "2026-08-05 12:00:10",
        status: "clean" as const,
        path: "C:\\Windows\\System32\\wininit.exe"
      },
      {
        id: "f4",
        name: "services.exe",
        pid: "608",
        ppid: "512",
        commandLine: "C:\\Windows\\System32\\services.exe",
        user: "SYSTEM",
        timestamp: "2026-08-05 12:00:12",
        status: "clean" as const,
        path: "C:\\Windows\\System32\\services.exe"
      },
      {
        id: "f5",
        name: "svchost.exe",
        pid: "840",
        ppid: "608",
        commandLine: "svchost.exe -k netsvcs -p",
        user: "SYSTEM",
        timestamp: "2026-08-05 12:00:15",
        status: "running" as const,
        path: "C:\\Windows\\System32\\svchost.exe"
      }
    ];
  }, [processTree]);

  // Compute direct linkages between process tree nodes and ingested Threat Intel/Normalized results
  const correlationData = useMemo(() => {
    const data: Record<string, { matchedEntities: any[]; matchedNormalized: any[] }> = {};
    
    activeTree.forEach(node => {
      const matchedEntities: any[] = [];
      const matchedNormalized: any[] = [];

      const name = String(node.name || "").toLowerCase().trim();
      const cmd = String(node.commandLine || "").toLowerCase().trim();
      const path = String(node.path || "").toLowerCase().trim();
      const user = String(node.user || "").toLowerCase().trim();

      // 1. Scan Threat Intel entity mentions (values like file hashes, names, processes, usernames)
      if (entities && entities.length > 0) {
        entities.forEach(ent => {
          const val = String(ent.value || "").toLowerCase().trim();
          if (!val || val.length < 3) return; // avoid matching very short general fragments

          const entType = ent.type;

          let isMatch = false;
          if (entType === "User" && user === val) {
            isMatch = true;
          } else if (entType === "File" && (name === val || name.includes(val) || val.includes(name))) {
            isMatch = true;
          } else if (entType === "Process" && (name === val || cmd.includes(val))) {
            isMatch = true;
          } else if (cmd.includes(val) || path.includes(val)) {
            isMatch = true;
          }

          if (isMatch) {
            if (!matchedEntities.some(e => e.value === ent.value && e.type === ent.type)) {
              matchedEntities.push(ent);
            }
          }
        });
      }

      // 2. Scan parsed Normalized Pipeline results
      if (normalized && normalized.length > 0) {
        normalized.forEach(norm => {
          const orig = String(norm.original || "").toLowerCase().trim();
          const normVal = String(norm.normalized || "").toLowerCase().trim();

          const checkMatch = (val: string) => {
            if (!val || val.length < 3) return false;
            // Ignore generic status descriptors so they don't produce false positive highlights
            if (["yes", "no", "true", "false", "system", "admin", "running", "unknown", "success", "failed"].includes(val)) return false;
            return (
              name === val ||
              name.includes(val) ||
              user === val ||
              cmd.includes(val)
            );
          };

          if (checkMatch(orig) || checkMatch(normVal)) {
            if (!matchedNormalized.some(n => n.field === norm.field && n.normalized === norm.normalized)) {
              matchedNormalized.push(norm);
            }
          }
        });
      }

      data[node.pid] = { matchedEntities, matchedNormalized };
    });

    return data;
  }, [activeTree, entities, normalized]);

  // UI Interactive States
  const [selectedNode, setSelectedNode] = useState<ProcessTreeNode | null>(null);
  const [searchQuery, setSearchQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState<string>("all");
  const [collapsedNodes, setCollapsedNodes] = useState<Record<string, boolean>>({});
  
  // Rule Generation Tabs
  const [ruleTab, setRuleTab] = useState<"yara" | "sigma">("yara");
  const [copiedRule, setCopiedRule] = useState(false);
  const [copiedCmd, setCopiedCmd] = useState(false);

  // Playback Simulation State
  const [playbackActive, setPlaybackActive] = useState(false);
  const [playbackIndex, setPlaybackIndex] = useState<number>(-1);
  const [playbackLogs, setPlaybackLogs] = useState<string[]>([]);

  // Automatically select the first suspicious or malicious process on mount/load
  useEffect(() => {
    if (activeTree.length > 0) {
      const urgentNode = activeTree.find(p => p.status === "malicious" || p.status === "blocked" || p.status === "suspicious") || activeTree[0];
      setSelectedNode(urgentNode);
    }
    // Reset playback
    setPlaybackActive(false);
    setPlaybackIndex(-1);
    setPlaybackLogs([]);
  }, [activeTree]);

  // Playback Simulation Interval
  useEffect(() => {
    let timer: NodeJS.Timeout;
    if (playbackActive) {
      if (playbackIndex < activeTree.length - 1) {
        timer = setTimeout(() => {
          const nextIdx = playbackIndex + 1;
          const nextNode = activeTree[nextIdx];
          setPlaybackIndex(nextIdx);
          
          let logStatus = "[INFO]";
          if (nextNode.status === "malicious" || nextNode.status === "blocked") logStatus = "[CRITICAL ALERT]";
          else if (nextNode.status === "suspicious") logStatus = "[WARNING]";

          const newLog = `${nextNode.timestamp || "N/A"} ${logStatus} Process Spawned: ${nextNode.name} (PID: ${nextNode.pid}, PPID: ${nextNode.ppid}) by User: ${nextNode.user || "N/A"}`;
          setPlaybackLogs(prev => [...prev, newLog]);
          setSelectedNode(nextNode);
        }, 1500);
      } else {
        setPlaybackActive(false);
        setPlaybackLogs(prev => [...prev, "Simulation finished. Lineage tracing complete."]);
      }
    }
    return () => clearTimeout(timer);
  }, [playbackActive, playbackIndex, activeTree]);

  const handleStartPlayback = () => {
    setPlaybackLogs(["Initializing real-time trace simulator...", `Target host: ${hostname}`]);
    setPlaybackIndex(-1);
    setPlaybackActive(true);
  };

  const handleResetPlayback = () => {
    setPlaybackActive(false);
    setPlaybackIndex(-1);
    setPlaybackLogs([]);
    if (activeTree.length > 0) setSelectedNode(activeTree[0]);
  };

  // Build tree structure
  const buildHierarchicalTree = (nodes: ProcessTreeNode[]) => {
    const nodeMap: Record<string, ProcessTreeNode & { children: any[] }> = {};
    const rootNodes: any[] = [];

    // Initialize map
    nodes.forEach(n => {
      nodeMap[n.pid] = { ...n, children: [] };
    });

    // Link parents & children
    nodes.forEach(n => {
      const mappedNode = nodeMap[n.pid];
      const parent = nodeMap[n.ppid];
      if (parent && n.pid !== n.ppid) {
        parent.children.push(mappedNode);
      } else {
        rootNodes.push(mappedNode);
      }
    });

    return rootNodes;
  };

  const treeHierarchy = useMemo(() => buildHierarchicalTree(activeTree), [activeTree]);

  // Toggle Collapse Node
  const toggleCollapse = (nodeId: string, e: React.MouseEvent) => {
    e.stopPropagation();
    setCollapsedNodes(prev => ({
      ...prev,
      [nodeId]: !prev[nodeId]
    }));
  };

  // Filtering Logic
  const matchesSearch = (node: ProcessTreeNode) => {
    if (!searchQuery) return true;
    const lowerQuery = searchQuery.toLowerCase();
    return (
      node.name.toLowerCase().includes(lowerQuery) ||
      node.pid.includes(lowerQuery) ||
      (node.commandLine && node.commandLine.toLowerCase().includes(lowerQuery)) ||
      (node.user && node.user.toLowerCase().includes(lowerQuery))
    );
  };

  const matchesFilter = (node: ProcessTreeNode) => {
    if (statusFilter === "all") return true;
    if (statusFilter === "correlated") {
      const corr = correlationData[node.pid];
      return !!corr && (corr.matchedEntities.length > 0 || corr.matchedNormalized.length > 0);
    }
    return node.status === statusFilter;
  };

  // YARA Rule Generator
  const generatedYaraRule = useMemo(() => {
    if (!selectedNode) return "";
    const cleanName = selectedNode.name.replace(/[^a-zA-Z0-9]/g, "_");
    const safePath = selectedNode.path ? selectedNode.path.replace(/\\/g, "\\\\") : `.*\\\\${selectedNode.name}`;
    return `rule Detect_${cleanName}_Incident_Activity {
    meta:
        description = "Detects execution lineage matching process ${selectedNode.name}"
        author = "DocIntel PRO - Automated Pipeline"
        date = "2026-08-05"
        compromise_level = "${selectedNode.status === "malicious" || selectedNode.status === "blocked" ? "Critical" : "Suspicious"}"
        target_pid = "${selectedNode.pid}"
        target_ppid = "${selectedNode.ppid}"

    strings:
        $process_name = "${selectedNode.name}" nocase
        $cmd_arg = "${selectedNode.commandLine ? selectedNode.commandLine.slice(0, 40).replace(/"/g, '\\"') : ""}" nocase
        $filepath = "${safePath}" nocase

    condition:
        $process_name and ($cmd_arg or $filepath)
}`;
  }, [selectedNode]);

  // Sigma Rule Generator
  const generatedSigmaRule = useMemo(() => {
    if (!selectedNode) return "";
    return `title: Suspicious Process Launch - ${selectedNode.name}
id: ${Math.random().toString(36).substring(2, 10)}-${Date.now().toString(36)}
status: experimental
description: Detects unusual command line arguments matching process ${selectedNode.name}
author: DocIntel PRO - Sigma Generator
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\\${selectedNode.name}'
        CommandLine|contains: '${selectedNode.commandLine ? selectedNode.commandLine.slice(0, 35) : ""}'
        User: '${selectedNode.user || "SYSTEM"}'
    condition: selection
fields:
    - ComputerName
    - User
    - Image
    - CommandLine
    - ParentImage
falsepositives:
    - Administrative scripts
level: ${selectedNode.status === "malicious" || selectedNode.status === "blocked" ? "critical" : "high"}`;
  }, [selectedNode]);

  const handleCopyRule = () => {
    const textToCopy = ruleTab === "yara" ? generatedYaraRule : generatedSigmaRule;
    navigator.clipboard.writeText(textToCopy);
    setCopiedRule(true);
    setTimeout(() => setCopiedRule(false), 2000);
  };

  const handleCopyCmd = () => {
    if (selectedNode?.commandLine) {
      navigator.clipboard.writeText(selectedNode.commandLine);
      setCopiedCmd(true);
      setTimeout(() => setCopiedCmd(false), 2000);
    }
  };

  const handleAskAIAboutProcess = () => {
    if (!selectedNode || !onAskCopilot) return;
    const prompt = `I am investigating process '${selectedNode.name}' with PID ${selectedNode.pid} and PPID ${selectedNode.ppid}. 
Command Line: \`${selectedNode.commandLine || "N/A"}\`. 
User: '${selectedNode.user || "N/A"}'. 
Status is marked as '${selectedNode.status}'. 
Explain the potential security risks and recommended containment checks for this process in this incident context.`;
    onAskCopilot(prompt);
  };

  // Colors based on Status
  const getStatusColor = (status: string) => {
    switch (status) {
      case "malicious": return "bg-red-500/10 text-red-400 border-red-500/20 hover:border-red-500/40";
      case "blocked": return "bg-rose-500/10 text-rose-400 border-rose-500/20 hover:border-rose-500/40";
      case "suspicious": return "bg-amber-500/10 text-amber-400 border-amber-500/20 hover:border-amber-500/40";
      case "clean": return "bg-emerald-500/10 text-emerald-400 border-emerald-500/20 hover:border-emerald-500/40";
      case "terminated": return "bg-slate-800/40 text-slate-400 border-slate-800 hover:border-slate-700";
      default: return "bg-sky-500/5 text-sky-400 border-sky-500/10 hover:border-sky-500/20";
    }
  };

  const getStatusBadge = (status: string) => {
    switch (status) {
      case "malicious": return <span className="bg-red-500/20 text-red-400 text-[9px] font-extrabold uppercase px-1.5 py-0.5 rounded border border-red-500/30 flex items-center gap-1"><ShieldAlert size={10} /> Malicious</span>;
      case "blocked": return <span className="bg-rose-500/20 text-rose-400 text-[9px] font-extrabold uppercase px-1.5 py-0.5 rounded border border-rose-500/30 flex items-center gap-1"><ShieldX size={10} /> Prevented</span>;
      case "suspicious": return <span className="bg-amber-500/20 text-amber-400 text-[9px] font-extrabold uppercase px-1.5 py-0.5 rounded border border-amber-500/30 flex items-center gap-1"><ShieldAlert size={10} /> Suspicious</span>;
      case "clean": return <span className="bg-emerald-500/20 text-emerald-400 text-[9px] font-extrabold uppercase px-1.5 py-0.5 rounded border border-emerald-500/30 flex items-center gap-1"><ShieldCheck size={10} /> Cleared</span>;
      case "terminated": return <span className="bg-slate-800/40 text-slate-400 text-[9px] font-extrabold uppercase px-1.5 py-0.5 rounded border border-slate-700 flex items-center gap-1">Terminated</span>;
      default: return <span className="bg-sky-500/10 text-sky-400 text-[9px] font-extrabold uppercase px-1.5 py-0.5 rounded border border-sky-500/20">Running</span>;
    }
  };

  // Export visual panel as image
  const [isExporting, setIsExporting] = useState(false);
  const handleExportTreePNG = async () => {
    const el = document.getElementById("process-tree-card-wrapper");
    if (!el || isExporting) return;
    setIsExporting(true);
    try {
      const dataUrl = await toPng(el, {
        backgroundColor: "#020617",
        style: { transform: "scale(1)" },
        cacheBust: true,
      });
      const link = document.createElement("a");
      link.download = `process-tree-lineage-${hostname}-${Date.now()}.png`;
      link.href = dataUrl;
      link.click();
    } catch (e) {
      console.error(e);
    } finally {
      setIsExporting(false);
    }
  };

  // Recursive Tree Renderer Function
  const renderTreeNode = (node: any, depth: number = 0) => {
    const hasChildren = node.children && node.children.length > 0;
    const isCollapsed = !!collapsedNodes[node.id];
    const isSelected = selectedNode?.pid === node.pid;
    const matchesSearchFilter = matchesSearch(node);
    const matchesStatusFilter = matchesFilter(node);
    
    // Check correlations for this node
    const nodeCorrelations = correlationData[node.pid] || { matchedEntities: [], matchedNormalized: [] };
    const hasCorrelations = nodeCorrelations.matchedEntities.length > 0 || nodeCorrelations.matchedNormalized.length > 0;

    // Check if playback has run past this node yet
    const isPlaybackInactive = playbackIndex !== -1 && activeTree.findIndex(p => p.pid === node.pid) > playbackIndex;

    const statusStyle = getStatusColor(node.status);

    return (
      <div 
        key={node.pid} 
        className={`relative flex flex-col pl-6 transition-all ${
          isPlaybackInactive ? "opacity-35 grayscale" : "opacity-100"
        } ${!matchesSearchFilter || !matchesStatusFilter ? "hidden" : ""}`}
      >
        {/* Connector line back to parent */}
        {depth > 0 && (
          <div className="absolute left-0 top-6 w-6 h-px border-b border-slate-850"></div>
        )}
        
        {/* Vertical nesting line for children */}
        {hasChildren && !isCollapsed && (
          <div className="absolute left-6 top-12 bottom-0 w-px border-l border-slate-850"></div>
        )}

        {/* Process Box Card */}
        <div 
          onClick={() => setSelectedNode(node)}
          className={`flex items-center gap-3 p-3 my-1.5 rounded-xl border transition-all cursor-pointer select-none max-w-xl group ${
            isSelected 
              ? "bg-slate-900 border-sky-400 shadow-md shadow-sky-500/5 ring-1 ring-sky-500/20" 
              : hasCorrelations
                ? "bg-slate-950/80 border-indigo-500/60 shadow-[0_0_12px_rgba(99,102,241,0.1)] ring-1 ring-indigo-500/30"
                : `bg-slate-950/60 ${statusStyle}`
          }`}
        >
          {/* Expand / Collapse Icon */}
          {hasChildren && (
            <button 
              onClick={(e) => toggleCollapse(node.id, e)}
              className="p-1 hover:bg-slate-800 rounded text-slate-500 hover:text-slate-200 transition-colors cursor-pointer"
            >
              <ListCollapse size={13} className={`transform transition-transform ${isCollapsed ? "-rotate-90" : ""}`} />
            </button>
          )}

          {/* Process Mini-logo / Identifier */}
          <div className={`w-8 h-8 rounded-lg flex items-center justify-center shrink-0 border ${
            node.status === "malicious" || node.status === "blocked" ? "bg-red-500/10 border-red-500/30 text-red-400 animate-pulse" :
            node.status === "suspicious" ? "bg-amber-500/10 border-amber-500/30 text-amber-400" :
            hasCorrelations ? "bg-indigo-500/10 border-indigo-500/30 text-indigo-400 animate-pulse" :
            "bg-slate-900 border-slate-800 text-slate-400"
          }`}>
            <Cpu size={14} />
          </div>

          {/* Text Summary Info */}
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2">
              <span className="font-bold text-xs text-slate-200 truncate group-hover:text-white transition-colors">
                {node.name}
              </span>
              {hasCorrelations && (
                <span className="inline-flex items-center gap-0.5 text-[8px] font-extrabold text-indigo-400 bg-indigo-500/20 px-1 py-0.2 rounded border border-indigo-500/30 select-none uppercase tracking-wider shrink-0" title="Correlated with Pipeline intelligence & threat indicators">
                  <Sparkles size={8} /> Correlated
                </span>
              )}
              <span className="text-[9px] font-mono text-slate-500 bg-slate-900 px-1 py-0.2 rounded border border-slate-850">
                PID: {node.pid}
              </span>
            </div>
            {node.commandLine && (
              <p className="text-[10px] text-slate-400 font-mono mt-0.5 truncate max-w-sm">
                {node.commandLine}
              </p>
            )}
          </div>

          {/* Right badge block */}
          <div className="flex flex-col items-end gap-1 shrink-0 pl-2">
            {getStatusBadge(node.status)}
            <span className="text-[8px] font-medium text-slate-500 flex items-center gap-0.5">
              <User size={9} /> {node.user || "N/A"}
            </span>
          </div>
        </div>

        {/* Children Rendered Recursively */}
        {hasChildren && !isCollapsed && (
          <div className="flex flex-col">
            {node.children.map((child: any) => renderTreeNode(child, depth + 1))}
          </div>
        )}
      </div>
    );
  };

  return (
    <div className="space-y-4">
      {/* Real-time Software Validation Audit Banner */}
      <SoftwareValidationBanner
        processTree={processTree}
        entities={entities}
        rawText={rawText}
        onNavigateToSoftwareDirectory={onNavigateToSoftwareDirectory}
      />

      <div id="process-tree-card-wrapper" className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow-lg flex flex-col h-[550px]">
      
      {/* Header bar controls */}
      <div className="border-b border-slate-800 bg-slate-950 px-4 py-3 flex items-center justify-between flex-wrap gap-3">
        <div className="flex items-center gap-2">
          <div className="w-6 h-6 rounded-md bg-sky-500/10 border border-sky-400/20 flex items-center justify-center text-sky-400 font-bold">
            <Cpu size={13} />
          </div>
          <div>
            <h3 className="text-xs font-bold uppercase text-slate-100 flex items-center gap-1.5">
              Process Tree Lineage
              <span className="text-[9px] font-medium text-slate-400 lowercase italic">({activeTree.length} total processes mapped)</span>
            </h3>
            <p className="text-[10px] text-slate-400 font-medium">Correlated executable ancestry & process parent-child execution loops</p>
          </div>
        </div>

        {/* Search and Playback Panel */}
        <div className="flex items-center gap-2">
          {/* Simulation Tools */}
          <div className="flex items-center gap-1 bg-slate-900 border border-slate-800 rounded-lg p-1">
            {playbackActive ? (
              <button 
                onClick={() => setPlaybackActive(false)}
                className="text-[10px] font-bold px-2 py-1 text-amber-400 hover:bg-slate-800 rounded flex items-center gap-1 cursor-pointer"
              >
                <Pause size={10} /> Pause Trace
              </button>
            ) : (
              <button 
                onClick={handleStartPlayback}
                className="text-[10px] font-bold px-2 py-1 text-emerald-400 hover:bg-slate-800 rounded flex items-center gap-1 cursor-pointer"
              >
                <Play size={10} /> {playbackIndex === -1 ? "Run Trace" : "Resume Trace"}
              </button>
            )}
            
            {playbackIndex !== -1 && (
              <button 
                onClick={handleResetPlayback}
                className="text-slate-400 p-1 hover:bg-slate-800 rounded cursor-pointer"
                title="Reset simulation"
              >
                <RotateCcw size={11} />
              </button>
            )}
          </div>

          <button 
            onClick={handleExportTreePNG}
            disabled={isExporting}
            className="text-[10px] bg-slate-900 hover:bg-slate-850 border border-slate-800 text-slate-300 font-bold px-2.5 py-1.5 rounded-lg flex items-center gap-1 cursor-pointer transition-colors"
          >
            <Download size={11} /> Export PNG
          </button>
        </div>
      </div>

      {/* Filter and Search Bar Ribbon */}
      <div className="bg-slate-900/60 border-b border-slate-800/60 px-4 py-2 flex items-center gap-4 flex-wrap justify-between">
        
        {/* Live Search */}
        <div className="relative flex-1 max-w-xs">
          <Search size={12} className="absolute left-2.5 top-2.5 text-slate-500" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Filter process name, PID, or user..."
            className="w-full bg-slate-950 border border-slate-800/80 rounded-lg pl-8 pr-3 py-1.5 text-[11px] text-slate-200 placeholder-slate-500 focus:outline-hidden focus:ring-1 focus:ring-sky-500"
          />
        </div>

        {/* Status filters */}
        <div className="flex items-center gap-1 text-[10px]">
          <span className="text-slate-500 font-bold uppercase tracking-wider mr-1 select-none">Show:</span>
          {["all", "correlated", "malicious", "blocked", "suspicious", "clean"].map((status) => {
            const count = status === "all" 
              ? activeTree.length 
              : status === "correlated"
                ? Object.keys(correlationData).filter(pid => correlationData[pid].matchedEntities.length > 0 || correlationData[pid].matchedNormalized.length > 0).length
                : activeTree.filter(n => n.status === status).length;

            return (
              <button
                key={status}
                onClick={() => setStatusFilter(status)}
                className={`px-2 py-1 rounded-md font-semibold cursor-pointer transition-colors capitalize ${
                  statusFilter === status
                    ? "bg-slate-800 text-sky-400 border border-slate-700"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                {status} {count > 0 ? `(${count})` : ""}
              </button>
            );
          })}
        </div>
      </div>

      {/* Main Split Layout */}
      <div className="flex-1 flex min-h-0 divide-x divide-slate-800">
        
        {/* Left Side: Scrollable Interactive Tree Canvas */}
        <div className="flex-1 p-4 overflow-auto bg-slate-950/40 relative">
          
          {/* Sim Terminal Panel overlay on playback active or logged */}
          {playbackLogs.length > 0 && (
            <div className="absolute bottom-4 left-4 right-4 bg-slate-950/95 border border-slate-800 rounded-lg p-3 z-20 font-mono text-[9px] text-sky-400 h-28 overflow-y-auto space-y-1 shadow-2xl backdrop-blur-xs flex flex-col">
              <div className="flex items-center justify-between text-slate-500 border-b border-slate-900 pb-1.5 mb-1.5">
                <span className="flex items-center gap-1.5 font-bold uppercase"><Terminal size={10} /> Live Process Creation Trace logs</span>
                <button 
                  onClick={() => setPlaybackLogs([])}
                  className="hover:text-slate-300 font-extrabold px-1 cursor-pointer"
                >
                  Clear
                </button>
              </div>
              <div className="flex-1 space-y-0.5">
                {playbackLogs.map((log, i) => (
                  <div key={i} className={log.includes("[CRITICAL") ? "text-red-400" : log.includes("[WARN") ? "text-amber-400" : "text-sky-400"}>
                    {log}
                  </div>
                ))}
              </div>
            </div>
          )}

          {treeHierarchy.length > 0 ? (
            <div className="flex flex-col">
              {treeHierarchy.map((root) => renderTreeNode(root, 0))}
            </div>
          ) : (
            <div className="h-full flex items-center justify-center text-slate-500 text-xs italic">
              No matching processes found under selected filter.
            </div>
          )}
        </div>

        {/* Right Side: Selected Process Context Card & Rule Generator */}
        <div className="w-[340px] bg-slate-900 p-4 overflow-y-auto flex flex-col divide-y divide-slate-800 gap-4 shrink-0">
          
          {selectedNode ? (
            <>
              {/* Process Identity block */}
              <div className="space-y-3">
                <div className="flex justify-between items-start gap-1">
                  <h4 className="text-xs font-bold text-slate-100 flex flex-col min-w-0">
                    <span className="truncate" title={selectedNode.name}>{selectedNode.name}</span>
                    <span className="text-[10px] font-mono text-slate-400 font-semibold mt-0.5">PID: {selectedNode.pid}</span>
                  </h4>
                  {getStatusBadge(selectedNode.status)}
                </div>

                {/* Technical metadata list */}
                <div className="grid grid-cols-1 gap-2 text-[10px] bg-slate-950 border border-slate-850 p-3 rounded-lg">
                  <div className="flex justify-between border-b border-slate-900/50 pb-1.5">
                    <span className="text-slate-500 font-bold uppercase tracking-wider">Parent PID</span>
                    <span className="font-mono text-slate-300 font-semibold">{selectedNode.ppid}</span>
                  </div>
                  <div className="flex justify-between border-b border-slate-900/50 pb-1.5">
                    <span className="text-slate-500 font-bold uppercase tracking-wider">User Account</span>
                    <span className="text-slate-300 font-semibold flex items-center gap-1">
                      <User size={10} className="text-slate-500" /> {selectedNode.user || "SYSTEM"}
                    </span>
                  </div>
                  <div className="flex justify-between border-b border-slate-900/50 pb-1.5">
                    <span className="text-slate-500 font-bold uppercase tracking-wider">Spawn Time</span>
                    <span className="text-slate-300 font-semibold flex items-center gap-1">
                      <Clock size={10} className="text-slate-500" /> {selectedNode.timestamp ? selectedNode.timestamp.split(" ")[1] || selectedNode.timestamp : "N/A"}
                    </span>
                  </div>
                  <div className="flex flex-col pt-0.5">
                    <span className="text-slate-500 font-bold uppercase tracking-wider mb-1">Image Path</span>
                    <span className="text-slate-400 font-mono select-all text-[9px] break-all bg-slate-900/60 p-1.5 rounded border border-slate-900">
                      {selectedNode.path || "N/A"}
                    </span>
                  </div>
                </div>

                {/* Full Command Line Arguments Box */}
                {selectedNode.commandLine && (
                  <div className="space-y-1">
                    <div className="flex justify-between items-center text-[9px] font-bold text-slate-500 uppercase tracking-wider">
                      <span>Command Line Execution</span>
                      <button 
                        onClick={handleCopyCmd}
                        className="text-sky-400 hover:text-sky-300 flex items-center gap-1 cursor-pointer capitalize"
                      >
                        {copiedCmd ? <Check size={10} /> : <Copy size={10} />}
                        {copiedCmd ? "Copied" : "Copy"}
                      </button>
                    </div>
                    <div className="text-[10px] font-mono text-emerald-400 bg-slate-950 p-2.5 rounded-lg border border-slate-850 break-all select-all selection:bg-slate-800 font-medium">
                      {selectedNode.commandLine}
                    </div>
                  </div>
                )}

                {/* Copilot Action Button */}
                {onAskCopilot && (
                  <button
                    onClick={handleAskAIAboutProcess}
                    className="w-full bg-sky-500/10 hover:bg-sky-500/25 border border-sky-400/20 hover:border-sky-400/40 text-sky-400 font-extrabold text-[10px] uppercase py-2 rounded-lg flex items-center justify-center gap-1.5 transition-all cursor-pointer"
                  >
                    <Sparkles size={11} /> Ask SOC Copilot About Process
                  </button>
                )}

                {/* Pipeline & Threat Intel Correlation Insights */}
                {(() => {
                  const corr = correlationData[selectedNode.pid] || { matchedEntities: [], matchedNormalized: [] };
                  const hasCorr = corr.matchedEntities.length > 0 || corr.matchedNormalized.length > 0;
                  if (!hasCorr) return null;
                  return (
                    <div className="space-y-2 bg-indigo-950/20 border border-indigo-500/20 p-3 rounded-lg">
                      <h5 className="text-[10px] font-bold text-indigo-400 uppercase tracking-wider flex items-center gap-1">
                        <Sparkles size={11} /> Pipeline Correlation Insights
                      </h5>
                      
                      {corr.matchedEntities.length > 0 && (
                        <div className="space-y-1">
                          <span className="text-[9px] font-bold text-slate-400 uppercase">Matched Threat Indicators:</span>
                          <div className="space-y-1">
                            {corr.matchedEntities.map((ent, i) => (
                              <div key={i} className="bg-slate-950/80 border border-slate-850 p-1.5 rounded text-[10px]">
                                <div className="flex justify-between font-semibold text-slate-200">
                                  <span className="text-indigo-300 truncate max-w-[150px]">{ent.value}</span>
                                  <span className="text-slate-400 text-[8.5px] uppercase">{ent.type}</span>
                                </div>
                              </div>
                            ))}
                          </div>
                        </div>
                      )}

                      {corr.matchedNormalized.length > 0 && (
                        <div className="space-y-1 pt-1.5 border-t border-indigo-500/10">
                          <span className="text-[9px] font-bold text-slate-400 uppercase">Correlated Pipeline Fields:</span>
                          <div className="space-y-1.5">
                            {corr.matchedNormalized.map((norm, i) => (
                              <div key={i} className="bg-slate-950/80 border border-slate-850 p-2 rounded text-[10px] space-y-1">
                                <div className="flex justify-between font-bold text-indigo-300">
                                  <span>{norm.field}</span>
                                </div>
                                <div className="grid grid-cols-2 gap-1 text-[8.5px] text-slate-450">
                                  <div>Parsed: <span className="text-slate-300 font-mono">{norm.original}</span></div>
                                  <div>Normalized: <span className="text-emerald-400 font-mono font-bold">{norm.normalized}</span></div>
                                </div>
                                {norm.explanation && (
                                  <p className="text-[8.5px] text-slate-400 leading-tight italic">{norm.explanation}</p>
                                )}
                              </div>
                            ))}
                          </div>
                        </div>
                      )}
                    </div>
                  );
                })()}
              </div>

              {/* Threat intelligence / rule generator panel */}
              <div className="pt-4 space-y-3">
                <div className="flex justify-between items-center">
                  <span className="text-[10px] font-bold text-slate-500 uppercase tracking-wider">Rule Synthesis Hub</span>
                  <div className="flex bg-slate-950 border border-slate-850 p-0.5 rounded-md text-[9px] font-bold">
                    <button 
                      onClick={() => setRuleTab("yara")}
                      className={`px-2 py-0.5 rounded cursor-pointer ${ruleTab === "yara" ? "bg-slate-800 text-sky-400" : "text-slate-400"}`}
                    >
                      YARA
                    </button>
                    <button 
                      onClick={() => setRuleTab("sigma")}
                      className={`px-2 py-0.5 rounded cursor-pointer ${ruleTab === "sigma" ? "bg-slate-800 text-sky-400" : "text-slate-400"}`}
                    >
                      SIGMA
                    </button>
                  </div>
                </div>

                {/* Generated rule block */}
                <div className="relative">
                  <pre className="text-[8.5px] font-mono text-slate-400 bg-slate-950 p-2.5 rounded-lg border border-slate-850 max-h-40 overflow-y-auto whitespace-pre-wrap leading-tight">
                    {ruleTab === "yara" ? generatedYaraRule : generatedSigmaRule}
                  </pre>
                  <button
                    onClick={handleCopyRule}
                    className="absolute top-2 right-2 p-1.5 bg-slate-900/90 border border-slate-800 hover:border-slate-700 hover:bg-slate-850 rounded text-slate-300 hover:text-white transition-all cursor-pointer"
                    title="Copy rule to clipboard"
                  >
                    {copiedRule ? <Check size={11} className="text-emerald-400" /> : <Copy size={11} />}
                  </button>
                </div>
              </div>
            </>
          ) : (
            <div className="flex-1 flex flex-col items-center justify-center text-slate-500 text-xs italic text-center p-4">
              <Info size={18} className="mb-1.5 text-slate-600" />
              Select any process node in the lineage tree to perform deeper inspection.
            </div>
          )}

        </div>
      </div>
    </div>
    </div>
  );
}
