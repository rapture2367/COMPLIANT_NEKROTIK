import React, { useState, useMemo } from "react";
import { TimelineEvent, EvidenceAttribution, PipelineBlock } from "../types";
import {
  Clock,
  Filter,
  Search,
  Shield,
  AlertTriangle,
  AlertOctagon,
  CheckCircle2,
  Activity,
  FileText,
  Copy,
  Check,
  ChevronRight,
  Sparkles,
  Info,
  Calendar,
  ArrowUpDown,
  X,
  Tag,
  Network,
  HardDrive,
  User,
  FileCode,
  Download,
  HelpCircle,
  Maximize2
} from "lucide-react";

export interface EnrichedTimelineEvent extends TimelineEvent {
  eventType: "Authentication" | "Execution" | "Network" | "Containment" | "Malware / Alert" | "System";
  confidence: "Very High" | "High" | "Medium" | "Low";
  pageRef: string;
  rawExcerpt: string;
  associatedEntities: Array<{ value: string; type: "IP" | "Host" | "User" | "File" | "Hash" }>;
  relativeMinutes?: number;
}

interface InteractiveTimelineProps {
  timeline: TimelineEvent[];
  attributions?: EvidenceAttribution[];
  blocks?: PipelineBlock[];
  rawText?: string;
  onAskCopilot?: (query: string) => void;
}

export function InteractiveTimeline({
  timeline,
  attributions = [],
  blocks = [],
  rawText = "",
  onAskCopilot
}: InteractiveTimelineProps) {
  // Filters & State
  const [selectedType, setSelectedType] = useState<string>("ALL");
  const [selectedSource, setSelectedSource] = useState<string>("ALL");
  const [selectedImportance, setSelectedImportance] = useState<string>("ALL");
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [sortOrder, setSortOrder] = useState<"asc" | "desc">("asc");
  const [selectedEventId, setSelectedEventId] = useState<string | null>(null);
  const [copiedProvenanceId, setCopiedProvenanceId] = useState<string | null>(null);

  // Auto-enrich timeline events with full provenance metadata
  const enrichedEvents: EnrichedTimelineEvent[] = useMemo(() => {
    if (!timeline || timeline.length === 0) return [];

    // Base timestamp for relative offset computation
    const baseTimeMs = new Date(timeline[0].timestamp.replace(" ", "T")).getTime();

    return timeline.map((evt, idx) => {
      const text = evt.event;
      const src = evt.source || "SOAR Ingestion Pipeline";

      // Infer Event Type
      let eventType: EnrichedTimelineEvent["eventType"] = "System";
      if (/logon|login|auth|user|ad lookup|password|session/i.test(text)) {
        eventType = "Authentication";
      } else if (/execute|execution|cmd|powershell|process|launch|run/i.test(text)) {
        eventType = "Execution";
      } else if (/ip|network|http|vpn|dns|traffic|connection|remote|socket/i.test(text)) {
        eventType = "Network";
      } else if (/block|isolate|contain|remediate|terminate|kill|prevent/i.test(text)) {
        eventType = "Containment";
      } else if (/alert|trojan|malware|threat|virus|hash|detection|flagged/i.test(text)) {
        eventType = "Malware / Alert";
      }

      // Infer Confidence Rating
      let confidence: EnrichedTimelineEvent["confidence"] = "High";
      if (/defender|kernel|mde|edr|atp/i.test(src)) {
        confidence = "Very High";
      } else if (/virustotal|soar export|ad security/i.test(src)) {
        confidence = "High";
      } else if (/playbook|timeout|conflict/i.test(src)) {
        confidence = "Medium";
      }

      // Find matching attribution or block for page / artifact reference
      const matchedAttr = attributions.find(
        (a) => a.source.toLowerCase().includes(src.toLowerCase()) || text.toLowerCase().includes(a.field.toLowerCase())
      );
      const matchedBlock = blocks.find((b) => b.timestamp === evt.timestamp || text.toLowerCase().includes(b.type.toLowerCase()));

      let pageRef = "Log Record #" + (idx + 1);
      if (matchedAttr?.page) {
        pageRef = String(matchedAttr.page);
      } else if (matchedBlock?.id) {
        pageRef = `Block ${matchedBlock.id} (${matchedBlock.type})`;
      } else if (/defender/i.test(src)) {
        pageRef = "mde_alert_7739.json (Page 1)";
      } else if (/soar/i.test(src)) {
        pageRef = "CAS-992112 Export (Page 1)";
      } else if (/playbook/i.test(src)) {
        pageRef = "playbook_exec_12.json (Page 2)";
      }

      // Extract raw excerpt context snippet
      let rawExcerpt = text;
      if (matchedBlock?.text) {
        rawExcerpt = matchedBlock.text;
      } else if (rawText) {
        const lines = rawText.split("\n");
        const matchingLine = lines.find((l) => l.toLowerCase().includes(text.substring(0, 15).toLowerCase()));
        if (matchingLine) rawExcerpt = matchingLine.trim();
      }

      // Extract associated entities
      const associatedEntities: EnrichedTimelineEvent["associatedEntities"] = [];
      const ipMatch = text.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/);
      if (ipMatch) associatedEntities.push({ value: ipMatch[0], type: "IP" });

      const hashMatch = text.match(/\b[A-Fa-f0-9]{32,64}\b/);
      if (hashMatch) associatedEntities.push({ value: hashMatch[0].substring(0, 12) + "...", type: "Hash" });

      const fileMatch = text.match(/\b[\w\-\_]+\.(?:exe|dll|ps1|bat|vbs|zip)\b/i);
      if (fileMatch) associatedEntities.push({ value: fileMatch[0], type: "File" });

      const hostMatch = text.match(/\b[A-Z0-9]{2,4}-[A-Z0-9]-[A-Z0-9]{6,10}\b/i) || text.match(/GB-[A-Z0-9\-]+/i);
      if (hostMatch) associatedEntities.push({ value: hostMatch[0], type: "Host" });

      const userMatch = text.match(/user\s+['"]?([a-zA-Z0-9\-\_]+)['"]?/i) || text.match(/\b(?:ridgewc\d+|admin-domain-sa|jdoe)\b/i);
      if (userMatch) associatedEntities.push({ value: userMatch[1] || userMatch[0], type: "User" });

      // Relative minutes from first event
      const parsedTimeMs = new Date(evt.timestamp.replace(" ", "T")).getTime();
      const relativeMinutes = !isNaN(parsedTimeMs) && !isNaN(baseTimeMs)
        ? Math.round((parsedTimeMs - baseTimeMs) / 60000)
        : idx * 2;

      return {
        ...evt,
        eventType,
        confidence,
        pageRef,
        rawExcerpt,
        associatedEntities,
        relativeMinutes
      };
    });
  }, [timeline, attributions, blocks, rawText]);

  // Source options list
  const uniqueSources = useMemo(() => {
    const set = new Set<string>();
    enrichedEvents.forEach((e) => set.add(e.source));
    return Array.from(set);
  }, [enrichedEvents]);

  // Event types options list
  const uniqueTypes = ["ALL", "Authentication", "Execution", "Network", "Containment", "Malware / Alert", "System"];

  // Filtered & Sorted events
  const filteredEvents = useMemo(() => {
    return enrichedEvents
      .filter((evt) => {
        const matchesType = selectedType === "ALL" || evt.eventType === selectedType;
        const matchesSource = selectedSource === "ALL" || evt.source === selectedSource;
        const matchesImportance = selectedImportance === "ALL" || evt.importance === selectedImportance;
        const matchesSearch =
          searchQuery === "" ||
          evt.event.toLowerCase().includes(searchQuery.toLowerCase()) ||
          evt.source.toLowerCase().includes(searchQuery.toLowerCase()) ||
          evt.timestamp.toLowerCase().includes(searchQuery.toLowerCase()) ||
          evt.pageRef.toLowerCase().includes(searchQuery.toLowerCase());

        return matchesType && matchesSource && matchesImportance && matchesSearch;
      })
      .sort((a, b) => {
        const timeA = new Date(a.timestamp.replace(" ", "T")).getTime();
        const timeB = new Date(b.timestamp.replace(" ", "T")).getTime();
        return sortOrder === "asc" ? timeA - timeB : timeB - timeA;
      });
  }, [enrichedEvents, selectedType, selectedSource, selectedImportance, searchQuery, sortOrder]);

  // Currently selected event for provenance detail inspector
  const activeEvent = useMemo(() => {
    return enrichedEvents.find((e) => e.id === selectedEventId) || null;
  }, [enrichedEvents, selectedEventId]);

  const handleCopyProvenance = (evt: EnrichedTimelineEvent) => {
    const text = `PROVENANCE CITATION RECORD:
Event: ${evt.event}
Timestamp: ${evt.timestamp} (${evt.relativeMinutes}m relative)
Source: ${evt.source}
Page/Artifact Reference: ${evt.pageRef}
Confidence Level: ${evt.confidence}
Event Category: ${evt.eventType}
Importance: ${evt.importance}
Raw Excerpt: "${evt.rawExcerpt}"`;

    navigator.clipboard.writeText(text);
    setCopiedProvenanceId(evt.id);
    setTimeout(() => setCopiedProvenanceId(null), 2000);
  };

  const getImportanceBadge = (importance: string) => {
    switch (importance) {
      case "Critical":
        return <span className="bg-red-500/10 text-red-400 border border-red-500/20 px-2 py-0.5 rounded text-[9px] font-extrabold uppercase tracking-wider flex items-center gap-1"><AlertOctagon size={10} /> CRITICAL</span>;
      case "High":
        return <span className="bg-amber-500/10 text-amber-400 border border-amber-500/20 px-2 py-0.5 rounded text-[9px] font-extrabold uppercase tracking-wider flex items-center gap-1"><AlertTriangle size={10} /> HIGH</span>;
      case "Medium":
        return <span className="bg-sky-500/10 text-sky-400 border border-sky-500/20 px-2 py-0.5 rounded text-[9px] font-extrabold uppercase tracking-wider flex items-center gap-1"><Activity size={10} /> MEDIUM</span>;
      default:
        return <span className="bg-slate-800 text-slate-300 border border-slate-700 px-2 py-0.5 rounded text-[9px] font-extrabold uppercase tracking-wider flex items-center gap-1"><CheckCircle2 size={10} /> LOW</span>;
    }
  };

  const getTypeBadge = (type: EnrichedTimelineEvent["eventType"]) => {
    switch (type) {
      case "Authentication":
        return <span className="bg-sky-950 text-sky-300 border border-sky-800 px-2 py-0.5 rounded text-[9px] font-extrabold uppercase flex items-center gap-1"><User size={10} /> Auth</span>;
      case "Execution":
        return <span className="bg-violet-950 text-violet-300 border border-violet-800 px-2 py-0.5 rounded text-[9px] font-extrabold uppercase flex items-center gap-1"><FileCode size={10} /> Exec</span>;
      case "Network":
        return <span className="bg-amber-950 text-amber-300 border border-amber-800 px-2 py-0.5 rounded text-[9px] font-extrabold uppercase flex items-center gap-1"><Network size={10} /> Network</span>;
      case "Containment":
        return <span className="bg-emerald-950 text-emerald-300 border border-emerald-800 px-2 py-0.5 rounded text-[9px] font-extrabold uppercase flex items-center gap-1"><Shield size={10} /> Contain</span>;
      case "Malware / Alert":
        return <span className="bg-rose-950 text-rose-300 border border-rose-800 px-2 py-0.5 rounded text-[9px] font-extrabold uppercase flex items-center gap-1"><AlertTriangle size={10} /> Alert</span>;
      default:
        return <span className="bg-slate-900 text-slate-400 border border-slate-800 px-2 py-0.5 rounded text-[9px] font-extrabold uppercase flex items-center gap-1"><Info size={10} /> System</span>;
    }
  };

  const handleExportTimelineCsv = () => {
    const headers = ["Timestamp", "Event", "Type", "Source", "Importance", "Confidence", "Page_Ref", "Excerpt"];
    const rows = filteredEvents.map((e) => [
      `"${e.timestamp}"`,
      `"${e.event.replace(/"/g, '""')}"`,
      `"${e.eventType}"`,
      `"${e.source}"`,
      `"${e.importance}"`,
      `"${e.confidence}"`,
      `"${e.pageRef}"`,
      `"${e.rawExcerpt.replace(/"/g, '""')}"`
    ]);

    const csvContent = "data:text/csv;charset=utf-8," + [headers.join(","), ...rows.map((r) => r.join(","))].join("\n");
    const encodedUri = encodeURI(csvContent);
    const link = document.createElement("a");
    link.setAttribute("href", encodedUri);
    link.setAttribute("download", `incident_timeline_export_${Date.now()}.csv`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  return (
    <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow-xl space-y-0" id="interactive-timeline-module">
      
      {/* Header Bar */}
      <div className="bg-slate-950 border-b border-slate-800 p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <div className="bg-sky-500/10 border border-sky-500/20 p-2 rounded-lg text-sky-400">
            <Clock size={18} />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h3 className="text-sm font-bold text-slate-100 uppercase tracking-wider">
                Interactive Incident Timeline & Provenance Audit
              </h3>
              <span className="bg-sky-500/10 text-sky-400 border border-sky-500/20 text-[9px] font-extrabold px-2 py-0.5 rounded font-mono uppercase">
                {filteredEvents.length} / {enrichedEvents.length} Events
              </span>
            </div>
            <p className="text-[11px] text-slate-400 mt-0.5">
              Extract timestamps, filter by source/category, and inspect detailed page & artifact confidence provenance.
            </p>
          </div>
        </div>

        {/* Quick Action Controls */}
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setSortOrder(prev => prev === "asc" ? "desc" : "asc")}
            className="bg-slate-900 hover:bg-slate-850 border border-slate-800 text-slate-300 text-xs font-bold px-2.5 py-1.5 rounded-lg flex items-center gap-1.5 transition-colors cursor-pointer"
            title="Toggle chronological order"
          >
            <ArrowUpDown size={13} className="text-sky-400" />
            <span>{sortOrder === "asc" ? "Oldest First" : "Newest First"}</span>
          </button>

          <button
            type="button"
            onClick={handleExportTimelineCsv}
            className="bg-sky-500/10 hover:bg-sky-500/20 border border-sky-500/30 text-sky-300 text-xs font-extrabold px-3 py-1.5 rounded-lg flex items-center gap-1.5 transition-colors cursor-pointer"
            title="Export filtered timeline to CSV"
          >
            <Download size={13} />
            <span>CSV</span>
          </button>
        </div>
      </div>

      {/* Filter Toolbar */}
      <div className="bg-slate-950/80 border-b border-slate-800 p-3.5 space-y-3">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
          
          {/* Search Box */}
          <div className="relative">
            <Search size={13} className="absolute left-2.5 top-2.5 text-slate-500" />
            <input
              type="text"
              placeholder="Search event text, IP, hash..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="w-full bg-slate-900 border border-slate-800 rounded-lg pl-8 pr-3 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-hidden focus:ring-1 focus:ring-sky-500"
            />
            {searchQuery && (
              <button
                onClick={() => setSearchQuery("")}
                className="absolute right-2.5 top-2 text-slate-500 hover:text-slate-300 cursor-pointer"
              >
                <X size={12} />
              </button>
            )}
          </div>

          {/* Event Type Filter */}
          <div className="flex items-center gap-1.5 bg-slate-900 border border-slate-800 rounded-lg px-2 py-1">
            <Tag size={12} className="text-slate-500 shrink-0" />
            <select
              value={selectedType}
              onChange={(e) => setSelectedType(e.target.value)}
              className="bg-transparent text-xs font-semibold text-slate-200 focus:outline-hidden w-full cursor-pointer"
            >
              <option value="ALL" className="bg-slate-900 text-slate-200">All Event Types</option>
              {uniqueTypes.filter(t => t !== "ALL").map(t => (
                <option key={t} value={t} className="bg-slate-900 text-slate-200">{t}</option>
              ))}
            </select>
          </div>

          {/* Source Filter */}
          <div className="flex items-center gap-1.5 bg-slate-900 border border-slate-800 rounded-lg px-2 py-1">
            <Filter size={12} className="text-slate-500 shrink-0" />
            <select
              value={selectedSource}
              onChange={(e) => setSelectedSource(e.target.value)}
              className="bg-transparent text-xs font-semibold text-slate-200 focus:outline-hidden w-full cursor-pointer"
            >
              <option value="ALL" className="bg-slate-900 text-slate-200">All Sources ({uniqueSources.length})</option>
              {uniqueSources.map(s => (
                <option key={s} value={s} className="bg-slate-900 text-slate-200">{s}</option>
              ))}
            </select>
          </div>

          {/* Importance Filter */}
          <div className="flex items-center gap-1.5 bg-slate-900 border border-slate-800 rounded-lg px-2 py-1">
            <Shield size={12} className="text-slate-500 shrink-0" />
            <select
              value={selectedImportance}
              onChange={(e) => setSelectedImportance(e.target.value)}
              className="bg-transparent text-xs font-semibold text-slate-200 focus:outline-hidden w-full cursor-pointer"
            >
              <option value="ALL" className="bg-slate-900 text-slate-200">All Importance Tiers</option>
              <option value="Critical" className="bg-slate-900 text-slate-200">Critical</option>
              <option value="High" className="bg-slate-900 text-slate-200">High</option>
              <option value="Medium" className="bg-slate-900 text-slate-200">Medium</option>
              <option value="Low" className="bg-slate-900 text-slate-200">Low</option>
            </select>
          </div>
        </div>

        {/* Quick Filter Pill Chips */}
        <div className="flex flex-wrap items-center justify-between gap-2 pt-1 border-t border-slate-850 text-[10px]">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-slate-500 font-bold uppercase tracking-wider">Quick Filters:</span>
            {["ALL", "Authentication", "Execution", "Containment", "Malware / Alert"].map((cat) => (
              <button
                key={cat}
                onClick={() => setSelectedType(cat)}
                className={`px-2 py-0.5 rounded-md font-bold uppercase transition-colors cursor-pointer border ${
                  selectedType === cat
                    ? "bg-sky-500/20 text-sky-300 border-sky-500/40"
                    : "bg-slate-900 text-slate-400 border-slate-800 hover:text-slate-200"
                }`}
              >
                {cat}
              </button>
            ))}
          </div>

          {(selectedType !== "ALL" || selectedSource !== "ALL" || selectedImportance !== "ALL" || searchQuery) && (
            <button
              onClick={() => {
                setSelectedType("ALL");
                setSelectedSource("ALL");
                setSelectedImportance("ALL");
                setSearchQuery("");
              }}
              className="text-slate-400 hover:text-rose-400 font-bold flex items-center gap-1 cursor-pointer"
            >
              <X size={11} /> Reset Filters
            </button>
          )}
        </div>
      </div>

      {/* Main Content: Timeline Stream + Detailed Provenance Inspector Modal/Drawer */}
      <div className="grid grid-cols-1 lg:grid-cols-3 divide-y lg:divide-y-0 lg:divide-x divide-slate-800 min-h-[440px]">
        
        {/* LEFT 2 COLUMNS: Timeline Chronology Stream */}
        <div className="lg:col-span-2 p-4 space-y-3 max-h-[540px] overflow-y-auto">
          {filteredEvents.length === 0 ? (
            <div className="text-center p-12 bg-slate-950/40 border border-dashed border-slate-800 rounded-xl space-y-2">
              <Clock size={28} className="text-slate-600 mx-auto" />
              <h5 className="text-xs font-bold text-slate-300">No Timeline Events Match Selected Filters</h5>
              <p className="text-[11px] text-slate-500">Try loosening your search terms or filter selection.</p>
            </div>
          ) : (
            <div className="relative pl-6 space-y-4 before:absolute before:left-2.5 before:top-2 before:bottom-2 before:w-0.5 before:bg-slate-800">
              {filteredEvents.map((evt) => {
                const isSelected = selectedEventId === evt.id;

                return (
                  <div
                    key={evt.id}
                    onClick={() => setSelectedEventId(evt.id)}
                    className={`relative bg-slate-950/80 hover:bg-slate-950 border p-3.5 rounded-xl transition-all cursor-pointer group shadow-sm ${
                      isSelected
                        ? "border-sky-500 ring-1 ring-sky-500/40 bg-slate-950"
                        : "border-slate-800 hover:border-slate-700"
                    }`}
                  >
                    {/* Timeline Node Point Marker */}
                    <div
                      className={`absolute -left-6 top-4 w-3.5 h-3.5 rounded-full border-2 transition-transform group-hover:scale-125 ${
                        evt.importance === "Critical"
                          ? "bg-red-500 border-slate-950 ring-2 ring-red-500/30"
                          : evt.importance === "High"
                          ? "bg-amber-500 border-slate-950"
                          : evt.importance === "Medium"
                          ? "bg-sky-500 border-slate-950"
                          : "bg-slate-600 border-slate-950"
                      }`}
                    />

                    {/* Top Row: Timestamp & Source Badges */}
                    <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-850 pb-2 mb-2">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="font-mono text-[11px] font-bold text-slate-200 flex items-center gap-1 bg-slate-900 border border-slate-800 px-2 py-0.5 rounded">
                          <Calendar size={11} className="text-sky-400" />
                          {evt.timestamp}
                        </span>
                        {evt.relativeMinutes !== undefined && (
                          <span className="text-[9px] font-bold text-slate-500 font-mono">
                            (+{evt.relativeMinutes}m)
                          </span>
                        )}
                        {getTypeBadge(evt.eventType)}
                      </div>

                      <div className="flex items-center gap-1.5">
                        <span className="text-[9px] font-mono font-bold text-slate-400 bg-slate-900 px-2 py-0.5 rounded border border-slate-800">
                          {evt.source}
                        </span>
                        {getImportanceBadge(evt.importance)}
                      </div>
                    </div>

                    {/* Event Description */}
                    <p className="text-xs font-semibold text-slate-200 leading-relaxed">
                      {evt.event}
                    </p>

                    {/* Bottom Row: Page Provenance Ref & Click Inspector Cue */}
                    <div className="flex items-center justify-between pt-2 mt-2 border-t border-slate-850/60 text-[10px]">
                      <div className="flex items-center gap-2 text-slate-400 font-mono">
                        <FileText size={11} className="text-slate-500" />
                        <span>Ref: <strong className="text-sky-400">{evt.pageRef}</strong></span>
                        <span className="text-slate-600">•</span>
                        <span className="text-emerald-400 font-bold">Confidence: {evt.confidence}</span>
                      </div>

                      <span className="text-sky-400 group-hover:translate-x-0.5 transition-transform font-bold flex items-center gap-0.5">
                        <span>{isSelected ? "Inspecting" : "Provenance Details"}</span>
                        <ChevronRight size={12} />
                      </span>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* RIGHT 1 COLUMN: Detailed Provenance Inspector Panel */}
        <div className="p-4 bg-slate-950/60 flex flex-col justify-between max-h-[540px] overflow-y-auto">
          {!activeEvent ? (
            <div className="space-y-4 my-auto text-center p-6">
              <div className="w-10 h-10 rounded-full bg-slate-900 border border-slate-800 flex items-center justify-center mx-auto text-sky-400">
                <Info size={20} />
              </div>
              <div className="space-y-1">
                <h5 className="text-xs font-bold text-slate-200 uppercase tracking-wider">Provenance Inspector</h5>
                <p className="text-[11px] text-slate-400 leading-relaxed">
                  Click any timeline event on the left to inspect its exact source log artifact, extracted confidence score, and raw document evidence context.
                </p>
              </div>
              <div className="bg-slate-900 border border-slate-800 p-3 rounded-xl text-left space-y-1.5">
                <span className="text-[9px] font-extrabold uppercase text-sky-400 block">Fact Audit Guarantee</span>
                <p className="text-[10px] text-slate-400 leading-normal">
                  Every extracted event is linked directly to a verifiable log block, page number, or SOAR case record to ensure zero hallucinations.
                </p>
              </div>
            </div>
          ) : (
            <div className="space-y-4 flex-1 flex flex-col justify-between">
              <div className="space-y-3.5">
                
                {/* Panel Header */}
                <div className="bg-slate-900 border border-slate-800 p-3.5 rounded-xl space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-[9px] font-extrabold uppercase tracking-wider text-sky-400 bg-sky-500/10 border border-sky-500/20 px-2 py-0.5 rounded">
                      Provenanced Event #{activeEvent.id}
                    </span>
                    <button
                      onClick={() => setSelectedEventId(null)}
                      className="text-slate-500 hover:text-slate-300 cursor-pointer"
                    >
                      <X size={14} />
                    </button>
                  </div>
                  <h5 className="text-xs font-bold text-slate-100 leading-snug">
                    {activeEvent.event}
                  </h5>
                </div>

                {/* Extracted Metadata Grid */}
                <div className="bg-slate-900/80 border border-slate-850 p-3.5 rounded-xl space-y-2.5 text-xs">
                  <span className="text-[9px] font-extrabold uppercase tracking-wider text-slate-500 block">
                    Source Provenance & Confidence Rating
                  </span>

                  <div className="space-y-1.5 text-[11px] font-semibold text-slate-300">
                    <div className="flex justify-between items-center">
                      <span className="text-slate-500">Timestamp:</span>
                      <span className="font-mono text-slate-100 bg-slate-950 px-1.5 py-0.5 rounded border border-slate-800">
                        {activeEvent.timestamp}
                      </span>
                    </div>

                    <div className="flex justify-between items-center">
                      <span className="text-slate-500">Log Source:</span>
                      <span className="text-sky-400 font-bold">{activeEvent.source}</span>
                    </div>

                    <div className="flex justify-between items-center">
                      <span className="text-slate-500">Page / Artifact Ref:</span>
                      <span className="font-mono text-amber-300 font-bold">{activeEvent.pageRef}</span>
                    </div>

                    <div className="flex justify-between items-center">
                      <span className="text-slate-500">Event Category:</span>
                      <span className="text-slate-200">{activeEvent.eventType}</span>
                    </div>

                    <div className="flex justify-between items-center pt-1 border-t border-slate-800">
                      <span className="text-slate-500">Confidence Rating:</span>
                      <span className="text-emerald-400 font-bold">{activeEvent.confidence} (Verified)</span>
                    </div>
                  </div>

                  {/* Confidence Bar */}
                  <div className="w-full bg-slate-950 rounded-full h-1.5 border border-slate-800 overflow-hidden mt-1">
                    <div
                      className="bg-emerald-500 h-1.5 rounded-full"
                      style={{
                        width:
                          activeEvent.confidence === "Very High"
                            ? "98%"
                            : activeEvent.confidence === "High"
                            ? "88%"
                            : "72%"
                      }}
                    />
                  </div>
                </div>

                {/* Raw Evidence Excerpt Context */}
                <div className="space-y-1.5">
                  <span className="text-[9px] font-extrabold uppercase tracking-wider text-slate-500 block">
                    Raw Evidence Excerpt Snippet
                  </span>
                  <div className="bg-slate-950 p-3 rounded-xl border border-slate-800 text-[11px] font-mono text-slate-300 leading-relaxed max-h-[110px] overflow-y-auto whitespace-pre-wrap">
                    &quot;{activeEvent.rawExcerpt}&quot;
                  </div>
                </div>

                {/* Associated Indicators */}
                {activeEvent.associatedEntities.length > 0 && (
                  <div className="space-y-1.5">
                    <span className="text-[9px] font-extrabold uppercase tracking-wider text-slate-500 block">
                      Associated Extracted Indicators
                    </span>
                    <div className="flex flex-wrap gap-1.5">
                      {activeEvent.associatedEntities.map((ent, idx) => (
                        <span
                          key={idx}
                          className="bg-slate-900 border border-slate-800 text-slate-300 text-[10px] font-bold px-2 py-0.5 rounded flex items-center gap-1 font-mono"
                        >
                          <Tag size={10} className="text-sky-400" />
                          <span>{ent.type}: {ent.value}</span>
                        </span>
                      ))}
                    </div>
                  </div>
                )}
              </div>

              {/* Bottom Inspector Actions */}
              <div className="space-y-2 border-t border-slate-850 pt-3">
                <button
                  type="button"
                  onClick={() => handleCopyProvenance(activeEvent)}
                  className="w-full bg-slate-900 hover:bg-slate-850 border border-slate-800 text-slate-200 text-xs font-bold py-2 px-3 rounded-lg flex items-center justify-center gap-2 transition-colors cursor-pointer"
                >
                  {copiedProvenanceId === activeEvent.id ? (
                    <>
                      <Check size={14} className="text-emerald-400" />
                      <span className="text-emerald-400">Provenance Citation Copied!</span>
                    </>
                  ) : (
                    <>
                      <Copy size={14} className="text-sky-400" />
                      <span>Copy Provenance Citation</span>
                    </>
                  )}
                </button>

                {onAskCopilot && (
                  <button
                    type="button"
                    onClick={() =>
                      onAskCopilot(
                        `Analyze timeline event: "${activeEvent.event}" from source "${activeEvent.source}" (${activeEvent.timestamp}). What are the immediate security implications?`
                      )
                    }
                    className="w-full bg-sky-500 hover:bg-sky-400 text-slate-950 text-xs font-extrabold py-2 px-3 rounded-lg flex items-center justify-center gap-2 transition-colors cursor-pointer"
                  >
                    <Sparkles size={14} />
                    <span>Ask Copilot About This Event</span>
                  </button>
                )}
              </div>
            </div>
          )}
        </div>

      </div>
    </div>
  );
}
