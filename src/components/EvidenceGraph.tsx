import React, { useState, useEffect, useMemo, useRef } from "react";
import { GraphNode, GraphLink } from "../types";
import { toPng } from "html-to-image";
import { CustomCorrelationRulesModal } from "./CustomCorrelationRulesModal";
import { RuleMatchResult } from "../utils/customCorrelationEngine";
import {
  Shield,
  FileCode,
  HardDrive,
  Network,
  User,
  AlertTriangle,
  CheckCircle2,
  Play,
  Search,
  Sparkles,
  ArrowRight,
  RefreshCw,
  X,
  Lock,
  Activity,
  ZoomIn,
  ZoomOut,
  Maximize2,
  Filter,
  Copy,
  Check,
  Globe,
  Database,
  Layers,
  HelpCircle,
  Clock,
  Compass,
  Zap,
  Download,
  FileImage,
  FileJson
} from "lucide-react";

interface EvidenceGraphProps {
  nodes: GraphNode[];
  links: GraphLink[];
  onAskCopilot?: (query: string) => void;
}

type LayoutMode = "matrix" | "circular" | "force";

export default function EvidenceGraph({ nodes, links, onAskCopilot }: EvidenceGraphProps) {
  // Graph interaction state
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [hoveredNodeId, setHoveredNodeId] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState("");
  const [selectedTypes, setSelectedTypes] = useState<string[]>([
    "File", "SHA256", "Hostname", "IP", "User", "Alert", "Verdict", "Playbook"
  ]);
  const [layoutMode, setLayoutMode] = useState<LayoutMode>("matrix");

  // Pan & Zoom state
  const [zoomLevel, setZoomLevel] = useState<number>(1);
  const [panOffset, setPanOffset] = useState<{ x: number; y: number }>({ x: 0, y: 0 });
  const [isPanning, setIsPanning] = useState<boolean>(false);
  const [dragStart, setDragStart] = useState<{ x: number; y: number }>({ x: 0, y: 0 });

  // Clipboard copy state
  const [copiedLabel, setCopiedLabel] = useState<boolean>(false);

  // Local graph states to support dynamically triggered playbooks
  const [graphNodes, setGraphNodes] = useState<GraphNode[]>([]);
  const [graphLinks, setGraphLinks] = useState<GraphLink[]>([]);

  // Playbook execution simulation state
  const [executingPlaybook, setExecutingPlaybook] = useState<string | null>(null);
  const [playbookProgress, setPlaybookProgress] = useState(0);
  const [playbookLogs, setPlaybookLogs] = useState<string[]>([]);

  // Export states
  const [isExportingPng, setIsExportingPng] = useState(false);
  const [pngExportSuccess, setPngExportSuccess] = useState(false);
  const [jsonExportSuccess, setJsonExportSuccess] = useState(false);

  // Code Spec & Architecture Modal State
  const [showCodeSpecModal, setShowCodeSpecModal] = useState(false);
  const [copiedCodeSnippet, setCopiedCodeSnippet] = useState(false);

  // Custom Correlation Rules State
  const [showRulesModal, setShowRulesModal] = useState(false);
  const [ruleMatchedNodeIds, setRuleMatchedNodeIds] = useState<Set<string>>(new Set());
  const [ruleMatchedLinkIds, setRuleMatchedLinkIds] = useState<Set<string>>(new Set());

  const handleRuleMatch = (matches: RuleMatchResult[]) => {
    const nodes = new Set<string>();
    const links = new Set<string>();
    matches.forEach(m => {
      m.matchedNodes.forEach(n => nodes.add(n));
      m.matchedLinks.forEach(l => links.add(l));
    });
    setRuleMatchedNodeIds(nodes);
    setRuleMatchedLinkIds(links);
  };

  const svgRef = useRef<SVGSVGElement>(null);

  const handleExportPNG = async () => {
    if (!svgRef.current || isExportingPng) return;
    setIsExportingPng(true);
    setPngExportSuccess(false);
    try {
      const targetElement = svgRef.current.parentElement;
      if (!targetElement) return;

      const dataUrl = await toPng(targetElement, {
        backgroundColor: "#020617", // slate-950
        style: {
          transform: "scale(1)",
        },
        cacheBust: true,
      });

      const link = document.createElement("a");
      link.download = `7ai-evidence-correlation-graph-${Date.now()}.png`;
      link.href = dataUrl;
      link.click();
      
      setPngExportSuccess(true);
      setTimeout(() => setPngExportSuccess(false), 2000);
    } catch (error) {
      console.error("Failed to export graph as PNG:", error);
    } finally {
      setIsExportingPng(false);
    }
  };

  const handleExportJSON = () => {
    setJsonExportSuccess(false);
    try {
      const dataStr = JSON.stringify({
        metadata: {
          exportedAt: new Date().toISOString(),
          totalNodes: graphNodes.length,
          totalLinks: graphLinks.length,
          visibleNodes: visibleNodes.length,
          appName: "7AI Chronicle Security Correlation Engine",
        },
        nodes: graphNodes,
        links: graphLinks
      }, null, 2);

      const blob = new Blob([dataStr], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.download = `7ai-evidence-correlation-graph-${Date.now()}.json`;
      link.href = url;
      link.click();
      URL.revokeObjectURL(url);
      
      setJsonExportSuccess(true);
      setTimeout(() => setJsonExportSuccess(false), 2000);
    } catch (error) {
      console.error("Failed to export graph as JSON:", error);
    }
  };

  // Synchronize with props on change, but preserve user-triggered additions
  useEffect(() => {
    // Only update if references actually changed to avoid loop
    setGraphNodes((prev) => (prev === nodes ? prev : nodes));
    setGraphLinks((prev) => (prev === links ? prev : links));
  }, [nodes, links]);

  // Handle Pan dragging on canvas
  const handleMouseDown = (e: React.MouseEvent) => {
    // Only pan if clicking canvas background (not on nodes)
    if ((e.target as HTMLElement).tagName === "svg" || (e.target as HTMLElement).id === "graph-bg") {
      setIsPanning(true);
      setDragStart({ x: e.clientX - panOffset.x, y: e.clientY - panOffset.y });
    }
  };

  const handleMouseMove = (e: React.MouseEvent) => {
    if (isPanning) {
      setPanOffset({
        x: e.clientX - dragStart.x,
        y: e.clientY - dragStart.y
      });
    }
  };

  const handleMouseUp = () => {
    setIsPanning(false);
  };

  const handleResetView = () => {
    setZoomLevel(1);
    setPanOffset({ x: 0, y: 0 });
  };

  // Filter nodes based on selected type chips & search query
  const visibleNodes = useMemo(() => {
    return graphNodes.filter(n => {
      const matchesType = selectedTypes.includes(n.type);
      const matchesSearch =
        searchQuery === "" ||
        n.label.toLowerCase().includes(searchQuery.toLowerCase()) ||
        n.type.toLowerCase().includes(searchQuery.toLowerCase());
      return matchesType && matchesSearch;
    });
  }, [graphNodes, selectedTypes, searchQuery]);

  // Compute 2D node coordinates based on active layout mode
  const nodePositions = useMemo(() => {
    const width = 600;
    const height = 360;
    const paddingX = 50;
    const paddingY = 45;

    return graphNodes.map((node, i) => {
      let x = width / 2;
      let y = height / 2;

      if (layoutMode === "matrix") {
        // 5-Column Deterministic Architectural Flow
        let col = 0;
        if (node.type === "User" || node.type === "Hostname") col = 0;
        else if (node.type === "File" || node.type === "SHA256") col = 1;
        else if (node.type === "IP" || node.type === "Alert") col = 2;
        else if (node.type === "Playbook") col = 3;
        else if (node.type === "Verdict") col = 4;

        x = paddingX + col * ((width - 2 * paddingX) / 4);

        const sameColNodes = graphNodes.filter(n => {
          let c = 0;
          if (n.type === "User" || n.type === "Hostname") c = 0;
          else if (n.type === "File" || n.type === "SHA256") c = 1;
          else if (n.type === "IP" || n.type === "Alert") c = 2;
          else if (n.type === "Playbook") c = 3;
          else if (n.type === "Verdict") c = 4;
          return c === col;
        });

        const colIndex = sameColNodes.findIndex(n => n.id === node.id);
        const count = sameColNodes.length;

        if (count > 1) {
          y = paddingY + colIndex * ((height - 2 * paddingY) / (count - 1));
        } else {
          y = height / 2;
        }
      } else if (layoutMode === "circular") {
        // Orbital Circular Layout
        if (node.type === "Verdict") {
          x = width / 2;
          y = height / 2;
        } else {
          const nonVerdict = graphNodes.filter(n => n.type !== "Verdict");
          const indexInOrbit = nonVerdict.findIndex(n => n.id === node.id);
          const totalOrbit = Math.max(1, nonVerdict.length);
          const angle = (indexInOrbit / totalOrbit) * 2 * Math.PI - Math.PI / 2;
          const radius = 140;
          x = width / 2 + radius * Math.cos(angle);
          y = height / 2 + radius * Math.sin(angle);
        }
      } else if (layoutMode === "force") {
        // Spatial Force-Dispersed Coordinates
        const seed = i * 137.5;
        const radius = 80 + (i % 3) * 45;
        const angle = (seed * Math.PI) / 180;
        x = width / 2 + radius * Math.cos(angle);
        y = height / 2 + radius * Math.sin(angle);
      }

      return { ...node, x, y };
    });
  }, [graphNodes, layoutMode]);

  const selectedNode = useMemo(() => {
    return nodePositions.find(n => n.id === selectedNodeId);
  }, [nodePositions, selectedNodeId]);

  // Get direct neighbors of selected node
  const neighbors = useMemo(() => {
    if (!selectedNodeId) return [];
    return graphLinks
      .filter(l => l.source === selectedNodeId || l.target === selectedNodeId)
      .map(l => {
        const otherId = l.source === selectedNodeId ? l.target : l.source;
        const otherNode = nodePositions.find(n => n.id === otherId);
        return {
          node: otherNode,
          label: l.label,
          isOutgoing: l.source === selectedNodeId
        };
      })
      .filter(n => n.node !== undefined) as Array<{
        node: typeof nodePositions[0];
        label?: string;
        isOutgoing: boolean;
      }>;
  }, [selectedNodeId, graphLinks, nodePositions]);

  // Helper for entity icons
  const getEntityIcon = (type: string, className: string) => {
    switch (type) {
      case "File":
        return <FileCode className={className} size={15} />;
      case "SHA256":
        return <Shield className={className} size={15} />;
      case "Hostname":
        return <HardDrive className={className} size={15} />;
      case "IP":
        return <Network className={className} size={15} />;
      case "User":
        return <User className={className} size={15} />;
      case "Alert":
        return <AlertTriangle className={className} size={15} />;
      case "Verdict":
        return <CheckCircle2 className={className} size={15} />;
      case "Playbook":
        return <Play className={className} size={15} />;
      default:
        return <Shield className={className} size={15} />;
    }
  };

  const getEntityColorClass = (type: string) => {
    switch (type) {
      case "User":
        return "bg-sky-500/10 text-sky-400 border-sky-500/20";
      case "Hostname":
        return "bg-slate-800 text-slate-300 border-slate-700";
      case "File":
        return "bg-violet-500/10 text-violet-400 border-violet-500/20";
      case "SHA256":
        return "bg-indigo-500/10 text-indigo-400 border-indigo-500/20";
      case "IP":
        return "bg-amber-500/10 text-amber-400 border-amber-500/20";
      case "Alert":
        return "bg-red-500/10 text-red-400 border-red-500/20";
      case "Playbook":
        return "bg-teal-500/10 text-teal-400 border-teal-500/20";
      case "Verdict":
        return "bg-emerald-500/10 text-emerald-400 border-emerald-500/20";
      default:
        return "bg-slate-950 text-slate-300 border-slate-850";
    }
  };

  // Source attribution lookup for selected node
  const getSourceAttribution = (node: GraphNode) => {
    if (node.type === "Hostname") {
      return { source: "Asset Inventory & AD Logs", page: "SOAR Export", confidence: "Very High", percentage: 98 };
    } else if (node.type === "User") {
      return { source: "Active Directory / MDE", page: "Event Code 4624", confidence: "High", percentage: 88 };
    } else if (node.type === "File" || node.type === "SHA256") {
      return { source: "Microsoft Defender Endpoint", page: "mde_alert_7739.json", confidence: "Very High", percentage: 96 };
    } else if (node.type === "IP") {
      return { source: "VirusTotal Threat Intelligence", page: "IP Enrichment", confidence: "High", percentage: 85 };
    } else if (node.type === "Alert") {
      return { source: "SOAR Alert Ingestion Engine", page: "CAS-992112", confidence: "Very High", percentage: 99 };
    } else {
      return { source: "Deterministic Pipeline Engine", page: "Phase 7 Correlation", confidence: "High", percentage: 90 };
    }
  };

  // Associated MITRE ATT&CK techniques lookup
  const getAssociatedMitreTechniques = (node: GraphNode) => {
    if (node.type === "File") {
      return [{ id: "T1204.002", name: "User Execution: Malicious File" }, { id: "T1036", name: "Masquerading" }];
    } else if (node.type === "SHA256") {
      return [{ id: "T1027", name: "Obfuscated Files or Information" }, { id: "T1055", name: "Process Injection" }];
    } else if (node.type === "Hostname") {
      return [{ id: "T1018", name: "Remote System Discovery" }, { id: "T1021.002", name: "Remote Services: SMB" }];
    } else if (node.type === "User") {
      return [{ id: "T1078.002", name: "Valid Accounts: Domain Accounts" }];
    } else if (node.type === "IP") {
      return [{ id: "T1071.001", name: "Application Layer Protocol: Web Traffic" }];
    }
    return [{ id: "T1204", name: "User Execution" }];
  };

  // Copy indicator to clipboard
  const handleCopyIndicator = (text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedLabel(true);
    setTimeout(() => setCopiedLabel(false), 2000);
  };

  // Toggle entity type filter
  const toggleTypeFilter = (type: string) => {
    if (selectedTypes.includes(type)) {
      if (selectedTypes.length > 1) {
        setSelectedTypes(selectedTypes.filter(t => t !== type));
      }
    } else {
      setSelectedTypes([...selectedTypes, type]);
    }
  };

  // Trigger playbook simulation
  const handleTriggerPlaybook = (actionType: string, targetNode: GraphNode) => {
    if (executingPlaybook) return;

    setExecutingPlaybook(actionType);
    setPlaybookProgress(10);
    setPlaybookLogs([`[0.0s] Initializing containment protocol: ${actionType}...`]);

    const logs = [
      `[0.8s] Authenticating credential payload with target API gateway...`,
      `[1.5s] Validating target state context (${targetNode.label})...`,
      `[2.4s] Deploying active containment agent payload...`,
      `[3.2s] Applying endpoint rules & isolated security policy configurations...`,
      `[4.0s] Verifying system integrity check & checking audit trail...`,
      `[4.5s] Containment verified. Logging telemetry state update to SIEM.`
    ];

    let currentLogIdx = 0;
    const interval = setInterval(() => {
      setPlaybookProgress(prev => {
        if (prev >= 100) {
          clearInterval(interval);

          const playbookNodeId = `pb_${Date.now()}`;
          const playbookNodeLabel = `${actionType.replace("Trigger ", "")} Playbook`;

          const newPlaybookNode: GraphNode = {
            id: playbookNodeId,
            label: playbookNodeLabel,
            type: "Playbook",
            val: 12
          };

          const newLink: GraphLink = {
            source: playbookNodeId,
            target: targetNode.id,
            label: "Enforced"
          };

          setGraphNodes(prevNodes => {
            if (prevNodes.some(n => n.label === playbookNodeLabel)) return prevNodes;
            return [...prevNodes, newPlaybookNode];
          });

          setGraphLinks(prevLinks => [...prevLinks, newLink]);
          setExecutingPlaybook(null);
          setPlaybookLogs(prevLogs => [...prevLogs, `[4.5s] Containment successfully enforced in live environment.`]);

          return 100;
        }

        if (currentLogIdx < logs.length && prev % 20 === 0) {
          setPlaybookLogs(prevLogs => [...prevLogs, logs[currentLogIdx]]);
          currentLogIdx++;
        }

        return prev + 10;
      });
    }, 400);
  };

  return (
    <div className="w-full bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow-xl grid grid-cols-1 lg:grid-cols-3 divide-y lg:divide-y-0 lg:divide-x divide-slate-800 text-slate-100" id="evidence-graph-container">
      
      {/* LEFT 2 COLUMNS: SVG Graph Stage + Toolbar */}
      <div className="lg:col-span-2 p-4 flex flex-col justify-between min-h-[460px] relative">
        
        {/* Top Controls Bar */}
        <div className="space-y-3 mb-2 z-10">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <h4 className="text-xs font-bold uppercase tracking-wider text-slate-200 flex items-center gap-1.5">
                <Compass size={14} className="text-sky-400" /> Interactive Evidence & Correlation Graph
              </h4>
              <span className="bg-slate-950 border border-slate-800 text-slate-400 text-[9px] font-bold px-2 py-0.5 rounded">
                {visibleNodes.length} / {graphNodes.length} Nodes
              </span>
            </div>

            {/* Layout and Export Controls Wrapper */}
            <div className="flex flex-wrap items-center gap-2">
              {/* Layout Mode Toggles */}
              <div className="flex items-center gap-1 bg-slate-950 border border-slate-800 p-0.5 rounded-lg">
                <button
                  type="button"
                  onClick={() => setLayoutMode("matrix")}
                  className={`px-2 py-0.5 rounded text-[9px] font-bold uppercase transition-colors cursor-pointer ${
                    layoutMode === "matrix" ? "bg-slate-800 text-sky-400 shadow-xs" : "text-slate-400 hover:text-slate-200"
                  }`}
                  title="5-Column Deterministic Flow"
                >
                  Matrix Flow
                </button>
                <button
                  type="button"
                  onClick={() => setLayoutMode("circular")}
                  className={`px-2 py-0.5 rounded text-[9px] font-bold uppercase transition-colors cursor-pointer ${
                    layoutMode === "circular" ? "bg-slate-800 text-sky-400 shadow-xs" : "text-slate-400 hover:text-slate-200"
                  }`}
                  title="Orbital Circular Layout"
                >
                  Radial Orbit
                </button>
                <button
                  type="button"
                  onClick={() => setLayoutMode("force")}
                  className={`px-2 py-0.5 rounded text-[9px] font-bold uppercase transition-colors cursor-pointer ${
                    layoutMode === "force" ? "bg-slate-800 text-sky-400 shadow-xs" : "text-slate-400 hover:text-slate-200"
                  }`}
                  title="Spatial Physics Layout"
                >
                  Spatial Force
                </button>
              </div>

              {/* Export Buttons */}
              <div className="flex items-center gap-1 bg-slate-950 border border-slate-800 p-0.5 rounded-lg">
                <button
                  type="button"
                  onClick={handleExportPNG}
                  disabled={isExportingPng}
                  className={`px-2 py-0.5 rounded text-[9px] font-bold uppercase transition-colors cursor-pointer flex items-center gap-1 ${
                    pngExportSuccess
                      ? "bg-emerald-500/10 text-emerald-400"
                      : "text-slate-400 hover:text-slate-200 hover:bg-slate-900"
                  }`}
                  title="Export current graph as a high-fidelity PNG"
                >
                  {isExportingPng ? (
                    <RefreshCw size={11} className="animate-spin text-sky-400" />
                  ) : pngExportSuccess ? (
                    <Check size={11} className="text-emerald-400" />
                  ) : (
                    <FileImage size={11} />
                  )}
                  <span>{pngExportSuccess ? "Saved PNG" : "PNG"}</span>
                </button>

                <button
                  type="button"
                  onClick={handleExportJSON}
                  className={`px-2 py-0.5 rounded text-[9px] font-bold uppercase transition-colors cursor-pointer flex items-center gap-1 ${
                    jsonExportSuccess
                      ? "bg-emerald-500/10 text-emerald-400"
                      : "text-slate-400 hover:text-slate-200 hover:bg-slate-900"
                  }`}
                  title="Export full graph configuration as JSON"
                >
                  {jsonExportSuccess ? (
                    <Check size={11} className="text-emerald-400" />
                  ) : (
                    <FileJson size={11} />
                  )}
                  <span>{jsonExportSuccess ? "Saved JSON" : "JSON"}</span>
                </button>

                <button
                  type="button"
                  onClick={() => setShowCodeSpecModal(true)}
                  className="px-2 py-0.5 rounded text-[9px] font-bold uppercase transition-colors cursor-pointer flex items-center gap-1 text-purple-300 bg-purple-950/40 border border-purple-800/60 hover:bg-purple-900/40"
                  title="View Evidence Graph Pipeline Description & Example Code"
                >
                  <FileCode size={11} className="text-purple-400" />
                  <span>Graph Code Spec</span>
                </button>

                <button
                  type="button"
                  onClick={() => setShowRulesModal(true)}
                  className="px-2 py-0.5 rounded text-[9px] font-bold uppercase transition-colors cursor-pointer flex items-center gap-1 text-orange-300 bg-orange-950/40 border border-orange-800/60 hover:bg-orange-900/40"
                  title="Manage Custom Correlation Rules"
                >
                  <Filter size={11} className="text-orange-400" />
                  <span>Custom Rules</span>
                </button>
              </div>
            </div>
          </div>

          {/* Search + Filter Chips Bar */}
          <div className="flex flex-wrap items-center justify-between gap-2">
            {/* Search Input */}
            <div className="relative max-w-xs flex-1">
              <Search className="absolute left-2.5 top-2 text-slate-500" size={12} />
              <input
                type="text"
                placeholder="Search node labels, hashes, IPs..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-8 pr-3 py-1 text-xs text-slate-200 placeholder-slate-600 focus:outline-hidden focus:ring-1 focus:ring-sky-500"
              />
              {searchQuery && (
                <button
                  onClick={() => setSearchQuery("")}
                  className="absolute right-2 top-1.5 text-slate-500 hover:text-slate-300 cursor-pointer"
                >
                  <X size={12} />
                </button>
              )}
            </div>

            {/* Zoom Controls */}
            <div className="flex items-center gap-1 bg-slate-950 border border-slate-800 p-1 rounded-lg">
              <button
                onClick={() => setZoomLevel(prev => Math.min(2, prev + 0.15))}
                className="text-slate-400 hover:text-slate-100 p-1 rounded cursor-pointer hover:bg-slate-900"
                title="Zoom In"
              >
                <ZoomIn size={13} />
              </button>
              <button
                onClick={() => setZoomLevel(prev => Math.max(0.6, prev - 0.15))}
                className="text-slate-400 hover:text-slate-100 p-1 rounded cursor-pointer hover:bg-slate-900"
                title="Zoom Out"
              >
                <ZoomOut size={13} />
              </button>
              <button
                onClick={handleResetView}
                className="text-slate-400 hover:text-slate-100 p-1 rounded cursor-pointer hover:bg-slate-900 text-[9px] font-bold px-1.5"
                title="Reset Zoom & Pan"
              >
                Reset ({Math.round(zoomLevel * 100)}%)
              </button>
            </div>
          </div>

          {/* Entity Filter Chips */}
          <div className="flex flex-wrap gap-1 text-[9px] font-bold">
            {["File", "SHA256", "Hostname", "IP", "User", "Alert", "Verdict", "Playbook"].map(type => {
              const active = selectedTypes.includes(type);
              return (
                <button
                  key={type}
                  onClick={() => toggleTypeFilter(type)}
                  className={`px-2 py-0.5 rounded border transition-colors cursor-pointer ${
                    active ? getEntityColorClass(type) : "bg-slate-950/40 text-slate-600 border-slate-850"
                  }`}
                >
                  {type}
                </button>
              );
            })}
          </div>
        </div>

        {/* SVG Interactive Canvas Stage */}
        <div
          className="relative border border-slate-850 rounded-xl bg-slate-950 p-2 overflow-hidden flex justify-center items-center cursor-grab active:cursor-grabbing select-none min-h-[340px]"
          onMouseDown={handleMouseDown}
          onMouseMove={handleMouseMove}
          onMouseUp={handleMouseUp}
          onMouseLeave={handleMouseUp}
        >
          <svg
            ref={svgRef}
            id="graph-bg"
            className="w-full h-[340px] max-w-full"
            viewBox="0 0 600 360"
            style={{ overflow: "visible" }}
          >
            <defs>
              <marker
                id="arrow"
                viewBox="0 0 10 10"
                refX="20"
                refY="5"
                markerWidth="5"
                markerHeight="5"
                orient="auto-start-reverse"
              >
                <path d="M 0 0 L 10 5 L 0 10 z" fill="#475569" />
              </marker>
            </defs>

            {/* Transform Group for Pan & Zoom */}
            <g transform={`translate(${panOffset.x}, ${panOffset.y}) scale(${zoomLevel})`} style={{ transformOrigin: "300px 180px" }}>
              
              {/* Render Links */}
              {graphLinks.map((link, idx) => {
                const sourceNode = nodePositions.find(n => n.id === link.source);
                const targetNode = nodePositions.find(n => n.id === link.target);

                if (!sourceNode || !targetNode) return null;

                // Check if connection is active/highlighted
                const isConnectedToSelection = selectedNodeId === null ||
                  selectedNodeId === link.source ||
                  selectedNodeId === link.target;

                const isVisible = selectedTypes.includes(sourceNode.type) && selectedTypes.includes(targetNode.type);
                if (!isVisible) return null;

                const isHovered = hoveredNodeId === link.source || hoveredNodeId === link.target;
                const isHighlighted = isConnectedToSelection || isHovered;
                const isRuleMatched = ruleMatchedLinkIds.has(`${link.source}->${link.target}`) || ruleMatchedLinkIds.has(`${link.target}->${link.source}`);

                return (
                  <g key={`link-${idx}`} className="transition-opacity duration-300">
                    <line
                      x1={sourceNode.x}
                      y1={sourceNode.y}
                      x2={targetNode.x}
                      y2={targetNode.y}
                      stroke={isRuleMatched ? "#f97316" : isHighlighted ? (selectedNodeId ? "#38bdf8" : "#64748b") : "#1e293b"}
                      strokeWidth={isRuleMatched ? 2.5 : isHighlighted ? (selectedNodeId ? 2.5 : 1.5) : 0.5}
                      strokeDasharray={link.type === "Playbook" || link.label === "Enforced" ? "4 4" : undefined}
                      markerEnd="url(#arrow)"
                    />
                    
                    {/* Link Relationship Label */}
                    {link.label && (isHovered || selectedNodeId === link.source || selectedNodeId === link.target) && (
                      <g transform={`translate(${(sourceNode.x + targetNode.x) / 2}, ${(sourceNode.y + targetNode.y) / 2})`}>
                        <rect
                          x="-32"
                          y="-8"
                          width="64"
                          height="14"
                          rx="3"
                          fill="#020617"
                          stroke="#334155"
                          strokeWidth="0.5"
                        />
                        <text
                          textAnchor="middle"
                          y="2"
                          fill="#94a3b8"
                          fontSize="7"
                          fontWeight="700"
                          className="select-none pointer-events-none"
                        >
                          {link.label}
                        </text>
                      </g>
                    )}
                  </g>
                );
              })}

              {/* Render Nodes */}
              {nodePositions.map((node) => {
                if (!selectedTypes.includes(node.type)) return null;

                const isSearchMatch = searchQuery === "" || node.label.toLowerCase().includes(searchQuery.toLowerCase());
                const isDirectConnection = selectedNodeId === null ||
                  selectedNodeId === node.id ||
                  graphLinks.some(l =>
                    (l.source === node.id && l.target === selectedNodeId) ||
                    (l.target === node.id && l.source === selectedNodeId)
                  );

                const isDimmed = !isSearchMatch || !isDirectConnection;
                const isCurrentSelection = selectedNodeId === node.id;
                const isRuleMatched = ruleMatchedNodeIds.has(node.id);

                return (
                  <g
                    key={`node-${node.id}`}
                    className="cursor-pointer transition-all duration-300"
                    onClick={() => setSelectedNodeId(node.id === selectedNodeId ? null : node.id)}
                    onMouseEnter={() => setHoveredNodeId(node.id)}
                    onMouseLeave={() => setHoveredNodeId(null)}
                    style={{ opacity: isDimmed && !isRuleMatched ? 0.2 : 1 }}
                  >
                    {/* Glowing pulse ring */}
                    {(isCurrentSelection || (searchQuery !== "" && isSearchMatch) || isRuleMatched) && (
                      <circle
                        cx={node.x}
                        cy={node.y}
                        r={22}
                        className={`fill-none stroke-2 animate-pulse ${
                          isRuleMatched ? "stroke-orange-500" : isCurrentSelection ? "stroke-sky-400" : "stroke-amber-400"
                        }`}
                        style={{ strokeDasharray: "4 4" }}
                      />
                    )}

                    <circle
                      cx={node.x}
                      cy={node.y}
                      r={16}
                      className={`fill-slate-900 stroke-2 ${
                        node.type === "User" ? "stroke-sky-400" :
                        node.type === "Hostname" ? "stroke-slate-400" :
                        node.type === "File" ? "stroke-violet-400" :
                        node.type === "SHA256" ? "stroke-indigo-400" :
                        node.type === "IP" ? "stroke-amber-400" :
                        node.type === "Alert" ? "stroke-red-400" :
                        node.type === "Playbook" ? "stroke-teal-400" :
                        "stroke-emerald-400"
                      }`}
                    />

                    {/* Icon */}
                    <g transform={`translate(${node.x - 7.5}, ${node.y - 7.5})`}>
                      {getEntityIcon(node.type,
                        node.type === "User" ? "text-sky-400" :
                        node.type === "Hostname" ? "text-slate-300" :
                        node.type === "File" ? "text-violet-400" :
                        node.type === "SHA256" ? "text-indigo-400" :
                        node.type === "IP" ? "text-amber-400" :
                        node.type === "Alert" ? "text-red-400" :
                        node.type === "Playbook" ? "text-teal-400" :
                        "text-emerald-400"
                      )}
                    </g>

                    {/* Label */}
                    <text
                      x={node.x}
                      y={node.y + 25}
                      textAnchor="middle"
                      fill={isCurrentSelection ? "#38bdf8" : "#f8fafc"}
                      fontSize="9"
                      fontWeight={isCurrentSelection ? "700" : "600"}
                    >
                      {node.label.length > 16 ? node.label.substring(0, 13) + "..." : node.label}
                    </text>
                    <text
                      x={node.x}
                      y={node.y + 34}
                      textAnchor="middle"
                      fill="#64748b"
                      fontSize="7"
                      fontWeight="600"
                    >
                      {node.type}
                    </text>
                  </g>
                );
              })}
            </g>
          </svg>

          {/* Quick Legend Bar */}
          <div className="absolute bottom-2 left-2 flex flex-wrap gap-2 text-[8px] font-bold bg-slate-900/95 border border-slate-800 p-1.5 rounded-md backdrop-blur-xs select-none">
            <span className="flex items-center gap-1"><span className="w-1.5 h-1.5 rounded-full bg-sky-400"></span> User</span>
            <span className="flex items-center gap-1"><span className="w-1.5 h-1.5 rounded-full bg-slate-400"></span> Host</span>
            <span className="flex items-center gap-1"><span className="w-1.5 h-1.5 rounded-full bg-violet-400"></span> File</span>
            <span className="flex items-center gap-1"><span className="w-1.5 h-1.5 rounded-full bg-indigo-400"></span> Hash</span>
            <span className="flex items-center gap-1"><span className="w-1.5 h-1.5 rounded-full bg-amber-400"></span> IP</span>
            <span className="flex items-center gap-1"><span className="w-1.5 h-1.5 rounded-full bg-red-400"></span> Alert</span>
            <span className="flex items-center gap-1"><span className="w-1.5 h-1.5 rounded-full bg-teal-400"></span> Playbook</span>
            <span className="flex items-center gap-1"><span className="w-1.5 h-1.5 rounded-full bg-emerald-400"></span> Verdict</span>
          </div>
        </div>

        {/* Footer instruction text */}
        <p className="text-[10px] text-slate-500 font-medium text-center mt-2">
          {selectedNodeId ? (
            <span>Inspecting <strong>{selectedNode?.label}</strong>. Click canvas or node again to reset selection.</span>
          ) : (
            <span>💡 Click any node to open the inspector panel with source attributions and MITRE mappings. {ruleMatchedNodeIds.size > 0 && <span className="text-orange-400">Custom rules matched {ruleMatchedNodeIds.size} node(s).</span>}</span>
          )}
        </p>
      </div>

      {/* RIGHT 1 COLUMN: Comprehensive Node Detail Inspector Panel */}
      <div className="p-4 bg-slate-950/60 flex flex-col justify-between min-h-[460px] overflow-y-auto">
        {!selectedNode ? (
          // Default Unselected Summary State
          <div className="space-y-4 flex-1 flex flex-col justify-between">
            <div className="space-y-4">
              <div className="border-b border-slate-800 pb-2">
                <h5 className="text-xs font-bold text-slate-200 uppercase tracking-wider flex items-center gap-1.5">
                  <Activity size={14} className="text-sky-400" /> Correlation Telemetry Index
                </h5>
                <p className="text-[10px] text-slate-400 mt-1 leading-relaxed">
                  Real-time evidence graph indexing nodes and relationships across ingestion sources. Select a node to view source attributions, confidence ratings, and linked MITRE techniques.
                </p>
              </div>

              {/* Metrics Cards */}
              <div className="grid grid-cols-2 gap-2">
                <div className="bg-slate-900 border border-slate-800 p-2.5 rounded-lg text-center">
                  <span className="text-[9px] font-bold text-slate-500 uppercase block">Total Nodes</span>
                  <span className="text-lg font-extrabold text-slate-200 mt-0.5 block">{graphNodes.length}</span>
                </div>
                <div className="bg-slate-900 border border-slate-800 p-2.5 rounded-lg text-center">
                  <span className="text-[9px] font-bold text-slate-500 uppercase block">Correlations</span>
                  <span className="text-lg font-extrabold text-sky-400 mt-0.5 block">{graphLinks.length}</span>
                </div>
              </div>

              {/* Discovered Entities List */}
              <div className="space-y-1.5">
                <span className="text-[9px] font-extrabold text-slate-500 uppercase tracking-wider block">Discovered Indicators</span>
                <div className="max-h-[180px] overflow-y-auto space-y-1.5 pr-1 text-[11px]">
                  {visibleNodes.slice(0, 6).map((node) => (
                    <button
                      key={node.id}
                      onClick={() => setSelectedNodeId(node.id)}
                      className="w-full text-left bg-slate-900 hover:bg-slate-850 border border-slate-850 p-2 rounded-lg flex items-center justify-between transition-colors group cursor-pointer"
                    >
                      <div className="flex items-center gap-2">
                        {getEntityIcon(node.type, "text-slate-400 group-hover:text-sky-400 transition-colors")}
                        <span className="font-semibold text-slate-300 truncate max-w-[130px]">{node.label}</span>
                      </div>
                      <span className={`text-[8px] font-bold px-1.5 py-0.5 rounded border uppercase tracking-wider ${getEntityColorClass(node.type)}`}>
                        {node.type}
                      </span>
                    </button>
                  ))}
                  {visibleNodes.length > 6 && (
                    <p className="text-[9px] text-slate-500 text-center italic mt-1">And {visibleNodes.length - 6} other nodes...</p>
                  )}
                </div>
              </div>
            </div>

            <div className="bg-slate-900 border border-slate-800 p-3 rounded-lg text-center space-y-1">
              <span className="text-[9px] font-extrabold text-sky-400 uppercase tracking-widest block">Playbook Containment System</span>
              <p className="text-[10px] text-slate-400 font-medium">Select any Host, User, or IP node to trigger automated isolation or credential revocation.</p>
            </div>
          </div>
        ) : (
          // Node Selected State: Detailed Inspector Panel
          <div className="space-y-4 flex-1 flex flex-col justify-between">
            <div className="space-y-4">
              
              {/* Header card */}
              <div className="bg-slate-900 border border-slate-800 p-3.5 rounded-xl space-y-2">
                <div className="flex items-center justify-between">
                  <span className={`text-[8px] font-extrabold uppercase px-2 py-0.5 rounded border ${getEntityColorClass(selectedNode.type)}`}>
                    {selectedNode.type} Node
                  </span>
                  <button
                    onClick={() => setSelectedNodeId(null)}
                    className="text-slate-500 hover:text-slate-300 cursor-pointer"
                  >
                    <X size={14} />
                  </button>
                </div>

                <div className="flex items-center justify-between gap-2">
                  <h5 className="text-xs font-bold text-slate-100 select-all truncate max-w-[180px]" title={selectedNode.label}>
                    {selectedNode.label}
                  </h5>
                  <button
                    onClick={() => handleCopyIndicator(selectedNode.label)}
                    className="text-slate-400 hover:text-sky-400 p-1 rounded bg-slate-950 border border-slate-800 cursor-pointer transition-colors"
                    title="Copy indicator value"
                  >
                    {copiedLabel ? <Check size={12} className="text-emerald-400" /> : <Copy size={12} />}
                  </button>
                </div>
              </div>

              {/* Source Attribution & Confidence Score Meter */}
              {(() => {
                const attr = getSourceAttribution(selectedNode);
                return (
                  <div className="bg-slate-900/80 border border-slate-850 p-3 rounded-xl space-y-2 text-xs">
                    <span className="text-[9px] font-extrabold text-slate-500 uppercase tracking-wider block">Source Attribution & Provenance</span>
                    <div className="space-y-1 text-[11px] font-semibold text-slate-300">
                      <div className="flex justify-between"><span className="text-slate-500">Source Log:</span><span className="text-slate-200">{attr.source}</span></div>
                      <div className="flex justify-between"><span className="text-slate-500">Ref Artifact:</span><span className="text-sky-400 font-mono">{attr.page}</span></div>
                      <div className="flex justify-between items-center pt-1">
                        <span className="text-slate-500">Confidence Score:</span>
                        <span className="text-emerald-400 font-bold">{attr.confidence} ({attr.percentage}%)</span>
                      </div>
                    </div>
                    {/* Confidence Meter */}
                    <div className="w-full bg-slate-950 rounded-full h-1.5 border border-slate-850 overflow-hidden">
                      <div
                        className="bg-emerald-500 h-1.5 rounded-full"
                        style={{ width: `${attr.percentage}%` }}
                      ></div>
                    </div>
                  </div>
                );
              })()}

              {/* Correlated Connections List */}
              <div className="space-y-1.5">
                <span className="text-[9px] font-extrabold text-slate-500 uppercase tracking-wider block">Correlated Connections ({neighbors.length})</span>
                <div className="max-h-[130px] overflow-y-auto space-y-1 pr-1 text-[11px]">
                  {neighbors.length === 0 ? (
                    <div className="text-[10px] text-slate-500 italic text-center p-2">Isolated node - no direct graph edges found.</div>
                  ) : (
                    neighbors.map((neighbor, idx) => (
                      <button
                        key={idx}
                        onClick={() => setSelectedNodeId(neighbor.node.id)}
                        className="w-full text-left bg-slate-900 hover:bg-slate-850 p-2 rounded-lg border border-slate-850 flex items-center justify-between transition-colors group cursor-pointer"
                      >
                        <div className="flex items-center gap-2">
                          {getEntityIcon(neighbor.node.type, "text-slate-400 group-hover:text-sky-400 transition-colors")}
                          <div className="flex flex-col">
                            <span className="font-semibold text-slate-200 truncate max-w-[130px]">{neighbor.node.label}</span>
                            <span className="text-[8px] text-slate-500 font-medium italic">
                              {neighbor.isOutgoing ? "Outgoing" : "Incoming"}: {neighbor.label || "Correlated"}
                            </span>
                          </div>
                        </div>
                        <ArrowRight size={11} className="text-slate-600 group-hover:text-sky-400 group-hover:translate-x-0.5 transition-all" />
                      </button>
                    ))
                  )}
                </div>
              </div>

              {/* Mapped MITRE ATT&CK Techniques */}
              <div className="space-y-1.5">
                <span className="text-[9px] font-extrabold text-slate-500 uppercase tracking-wider block">Associated MITRE ATT&CK® Techniques</span>
                <div className="space-y-1 text-xs">
                  {getAssociatedMitreTechniques(selectedNode).map((tech) => (
                    <div key={tech.id} className="bg-slate-900 border border-slate-850 p-2 rounded-lg flex items-center justify-between">
                      <span className="text-[9px] font-mono font-bold text-sky-400 bg-sky-500/10 px-1.5 py-0.5 rounded border border-sky-500/20">
                        {tech.id}
                      </span>
                      <span className="text-[11px] font-semibold text-slate-300 truncate max-w-[140px]">{tech.name}</span>
                    </div>
                  ))}
                </div>
              </div>

            </div>

            {/* Containment Playbook & Copilot Actions */}
            <div className="space-y-2 border-t border-slate-850 pt-3">
              {executingPlaybook ? (
                <div className="bg-slate-900 border border-slate-800 p-3 rounded-lg space-y-2">
                  <div className="flex justify-between items-center text-[10px]">
                    <span className="text-sky-400 font-extrabold flex items-center gap-1">
                      <RefreshCw size={11} className="animate-spin text-sky-400" /> EXECUTING CONTAINMENT...
                    </span>
                    <span className="text-slate-400 font-bold">{playbookProgress}%</span>
                  </div>
                  <div className="w-full bg-slate-950 rounded-full h-1.5 overflow-hidden border border-slate-850">
                    <div className="bg-sky-500 h-1.5 rounded-full transition-all duration-300" style={{ width: `${playbookProgress}%` }}></div>
                  </div>
                  <div className="bg-slate-950 p-2 rounded text-[8px] font-mono text-slate-400 max-h-[70px] overflow-y-auto space-y-0.5">
                    {playbookLogs.map((log, i) => (
                      <div key={i}>{log}</div>
                    ))}
                  </div>
                </div>
              ) : (
                <div className="space-y-2">
                  {selectedNode.type === "Hostname" && (
                    <button
                      onClick={() => handleTriggerPlaybook("Isolate Host", selectedNode)}
                      className="w-full bg-red-500/10 text-red-400 hover:bg-red-500/20 border border-red-500/20 rounded-lg p-2 text-xs font-bold transition-colors cursor-pointer flex items-center justify-center gap-1.5"
                    >
                      <Lock size={13} /> Trigger Host Isolation Playbook
                    </button>
                  )}
                  {selectedNode.type === "User" && (
                    <button
                      onClick={() => handleTriggerPlaybook("Revoke Credentials", selectedNode)}
                      className="w-full bg-red-500/10 text-red-400 hover:bg-red-500/20 border border-red-500/20 rounded-lg p-2 text-xs font-bold transition-colors cursor-pointer flex items-center justify-center gap-1.5"
                    >
                      <Lock size={13} /> Revoke Active User Credentials
                    </button>
                  )}
                  {selectedNode.type === "IP" && (
                    <button
                      onClick={() => handleTriggerPlaybook("Block IP Firewall", selectedNode)}
                      className="w-full bg-red-500/10 text-red-400 hover:bg-red-500/20 border border-red-500/20 rounded-lg p-2 text-xs font-bold transition-colors cursor-pointer flex items-center justify-center gap-1.5"
                    >
                      <Lock size={13} /> Block IP on Gateway Firewall
                    </button>
                  )}
                  {selectedNode.type === "SHA256" && (
                    <button
                      onClick={() => handleTriggerPlaybook("Blacklist Hash", selectedNode)}
                      className="w-full bg-red-500/10 text-red-400 hover:bg-red-500/20 border border-red-500/20 rounded-lg p-2 text-xs font-bold transition-colors cursor-pointer flex items-center justify-center gap-1.5"
                    >
                      <Lock size={13} /> Blacklist File Hash on Endpoint EDR
                    </button>
                  )}

                  {onAskCopilot && (
                    <button
                      onClick={() => onAskCopilot(`Investigate the correlated ${selectedNode.type} indicator "${selectedNode.label}" and explain its provenance connections in relation to our threat model.`)}
                      className="w-full bg-slate-900 hover:bg-slate-850 border border-slate-800 text-slate-300 rounded-lg p-2 text-xs font-semibold transition-colors cursor-pointer flex items-center justify-center gap-1.5"
                    >
                      <Sparkles size={13} className="text-sky-400" /> Query Entity in AI Co-pilot
                    </button>
                  )}
                </div>
              )}
            </div>

          </div>
        )}
      </div>

      {/* Evidence Graph Architecture & Example Code Modal Overlay */}
      {showCodeSpecModal && (
        <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-xs flex items-center justify-center p-4 overflow-y-auto">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl max-w-3xl w-full max-h-[90vh] flex flex-col overflow-hidden shadow-2xl space-y-0">
            
            {/* Modal Header */}
            <div className="bg-slate-950 p-4 border-b border-slate-800 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <FileCode size={18} className="text-purple-400" />
                <div>
                  <h3 className="text-sm font-bold text-slate-100 uppercase tracking-wider">
                    Evidence Graph Architecture & Implementation Code
                  </h3>
                  <p className="text-[11px] text-slate-400">
                    Document intelligence correlation pipeline description and React/TypeScript visualization snippet.
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setShowCodeSpecModal(false)}
                className="text-slate-400 hover:text-slate-200 p-1 rounded-lg hover:bg-slate-850 cursor-pointer"
              >
                <X size={16} />
              </button>
            </div>

            {/* Modal Content */}
            <div className="p-5 space-y-4 overflow-y-auto text-xs text-slate-300 leading-relaxed">
              
              {/* Architecture Description */}
              <div className="bg-slate-950 p-4 rounded-xl border border-slate-800 space-y-2">
                <span className="text-[10px] font-extrabold text-purple-400 uppercase tracking-widest block">
                  Document Intelligence Correlation Pipeline Architecture
                </span>
                <p className="text-slate-300 text-xs leading-relaxed">
                  The <strong>Evidence Graph</strong> operates as Phase 7 in the SOC document intelligence workspace. It ingests raw SOAR alerts, EDR telemetry payloads (Defender JSON), Active Directory logs, and VirusTotal IOC enrichment objects to extract typed entity nodes and directed correlation edges.
                </p>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-2 pt-2 text-[11px]">
                  <div className="bg-slate-900/80 p-2.5 rounded-lg border border-slate-800">
                    <strong className="text-slate-100 block mb-0.5">Typed Graph Nodes:</strong>
                    <span className="text-slate-400">Entities (Users, Hosts, Files, Hashes, IPs), Security Alerts, Playbook Actions, and Final Verdicts.</span>
                  </div>
                  <div className="bg-slate-900/80 p-2.5 rounded-lg border border-slate-800">
                    <strong className="text-slate-100 block mb-0.5">Labeled Edges:</strong>
                    <span className="text-slate-400">Explicit relationship tags including &quot;Executed File&quot;, &quot;Has Hash&quot;, &quot;Logged-on User&quot;, &quot;Connected to&quot;, and &quot;Resolved as&quot;.</span>
                  </div>
                </div>
              </div>

              {/* Example Implementation Code */}
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-[10px] font-extrabold text-slate-400 uppercase tracking-widest block">
                    Example Code: React + SVG Evidence Graph Renderer
                  </span>
                  <button
                    type="button"
                    onClick={() => {
                      const codeSnippet = `/**
 * EVIDENCE GRAPH PIPELINE VISUALIZATION CODE
 */
import React, { useState } from "react";

export interface GraphNode {
  id: string;
  label: string;
  type: "File" | "SHA256" | "Hostname" | "IP" | "User" | "Alert" | "Verdict" | "Playbook";
  val: number;
}

export interface GraphLink {
  source: string; // Source Node ID
  target: string; // Target Node ID
  label?: string; // Relationship Label
}

export function EvidenceGraphRenderer({ nodes, links }: { nodes: GraphNode[]; links: GraphLink[] }) {
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);

  const typeXMap: Record<string, number> = {
    User: 60, Hostname: 60, File: 180, SHA256: 180,
    IP: 300, Alert: 300, Playbook: 420, Verdict: 540
  };

  return (
    <svg className="w-full h-[360px]" viewBox="0 0 600 360">
      <defs>
        <marker id="arrow" viewBox="0 0 10 10" refX="20" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse">
          <path d="M 0 0 L 10 5 L 0 10 z" fill="#475569" />
        </marker>
      </defs>

      {links.map((link, idx) => {
        const src = nodes.find(n => n.id === link.source);
        const tgt = nodes.find(n => n.id === link.target);
        if (!src || !tgt) return null;

        const x1 = typeXMap[src.type] || 300;
        const y1 = 80 + (nodes.indexOf(src) % 4) * 70;
        const x2 = typeXMap[tgt.type] || 300;
        const y2 = 80 + (nodes.indexOf(tgt) % 4) * 70;

        return (
          <g key={\`edge-\${idx}\`}>
            <line x1={x1} y1={y1} x2={x2} y2={y2} stroke="#64748b" strokeWidth="1.5" markerEnd="url(#arrow)" />
            {link.label && (
              <text x={(x1 + x2) / 2} y={(y1 + y2) / 2 - 4} fill="#94a3b8" fontSize="8" textAnchor="middle" fontWeight="bold">
                {link.label}
              </text>
            )}
          </g>
        );
      })}

      {nodes.map((node, idx) => {
        const x = typeXMap[node.type] || 300;
        const y = 80 + (idx % 4) * 70;
        const isSelected = selectedNodeId === node.id;

        return (
          <g key={node.id} className="cursor-pointer" onClick={() => setSelectedNodeId(node.id)}>
            <circle cx={x} cy={y} r={16} fill="#0f172a" stroke={isSelected ? "#38bdf8" : "#475569"} strokeWidth="2" />
            <text x={x} y={y + 25} textAnchor="middle" fill="#f8fafc" fontSize="9" fontWeight="bold">{node.label}</text>
            <text x={x} y={y + 34} textAnchor="middle" fill="#64748b" fontSize="7">{node.type}</text>
          </g>
        );
      })}
    </svg>
  );
}`;
                      navigator.clipboard.writeText(codeSnippet);
                      setCopiedCodeSnippet(true);
                      setTimeout(() => setCopiedCodeSnippet(false), 2000);
                    }}
                    className="bg-slate-950 hover:bg-slate-850 text-slate-300 border border-slate-800 text-[10px] font-bold px-2.5 py-1 rounded flex items-center gap-1 cursor-pointer transition-colors"
                  >
                    {copiedCodeSnippet ? <Check size={11} className="text-emerald-400" /> : <Copy size={11} className="text-purple-400" />}
                    <span>{copiedCodeSnippet ? "Copied Code!" : "Copy Code"}</span>
                  </button>
                </div>

                <div className="bg-slate-950 rounded-xl border border-slate-800 p-4 font-mono text-[11px] text-purple-300 overflow-x-auto leading-relaxed max-h-[260px] overflow-y-auto">
                  <pre>{`// Example TypeScript & SVG Renderer for Evidence Correlation Graph
export function EvidenceGraphRenderer({ nodes, links }: { nodes: GraphNode[]; links: GraphLink[] }) {
  const typeXMap: Record<string, number> = {
    User: 60, Hostname: 60, File: 180, SHA256: 180,
    IP: 300, Alert: 300, Playbook: 420, Verdict: 540
  };

  return (
    <svg viewBox="0 0 600 360" className="w-full h-auto bg-slate-950">
      {/* 1. Render Edges with Connection Labels */}
      {links.map((link, idx) => (
        <g key={idx}>
          <line x1={x1} y1={y1} x2={x2} y2={y2} stroke="#64748b" strokeWidth="1.5" />
          <text textAnchor="middle" fill="#94a3b8" fontSize="8">{link.label}</text>
        </g>
      ))}

      {/* 2. Render Nodes (Entities, Alerts, Hosts) */}
      {nodes.map((node) => (
        <g key={node.id} className="cursor-pointer">
          <circle cx={x} cy={y} r={16} fill="#0f172a" stroke="#38bdf8" strokeWidth="2" />
          <text textAnchor="middle" fill="#f8fafc" fontSize="9">{node.label}</text>
        </g>
      ))}
    </svg>
  );
}`}</pre>
                </div>
              </div>

            </div>

            {/* Modal Footer */}
            <div className="bg-slate-950 p-4 border-t border-slate-800 flex justify-end">
              <button
                type="button"
                onClick={() => setShowCodeSpecModal(false)}
                className="bg-purple-600 hover:bg-purple-500 text-white text-xs font-extrabold px-4 py-2 rounded-xl transition-colors cursor-pointer"
              >
                Close Architecture Spec
              </button>
            </div>

          </div>
        </div>
      )}

      {/* Custom Correlation Rules Modal */}
      <CustomCorrelationRulesModal
        isOpen={showRulesModal}
        onClose={() => setShowRulesModal(false)}
        nodes={graphNodes}
        links={graphLinks}
        onRuleMatch={handleRuleMatch}
      />

    </div>
  );
}
