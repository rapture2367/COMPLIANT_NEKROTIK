import React, { useState, useEffect, useRef } from "react";
import {
  Clock,
  RotateCcw,
  Play,
  Pause,
  ChevronLeft,
  ChevronRight,
  SkipBack,
  SkipForward,
  CheckCircle2,
  AlertCircle,
  FileText,
  Layers,
  Sparkles,
  Shield,
  Activity,
  Maximize2,
  Minimize2,
  Info,
  X,
  Zap,
  Tag
} from "lucide-react";
import { PipelineAnalysisResult } from "../types";

export interface IngestedDoc {
  id: string;
  name: string;
  size: number;
  type: string;
  content: string;
  status: "Ingesting" | "Parsed" | "Error";
  progress?: number;
  error?: string;
}

export interface StateDataSnapshot {
  ingestedDocs: IngestedDoc[];
  analysisResult: PipelineAnalysisResult;
  analystNotes: Record<string, string>;
  auditStatuses: Record<string, string>;
  selectedCaseId?: string;
  activePhaseIndex?: number;
  activeTab?: string;
}

export interface StateCheckpoint {
  id: string;
  timestamp: string; // e.g. "10:42:15 AM"
  rawTimestamp: number;
  actionLabel: string; // e.g. "Ingested Log File 'pcap.log'", "Executed Pipeline Analysis"
  phaseIndex: number;
  activeTab: string;
  dataState: StateDataSnapshot;
  changedPhases: number[]; // Array of phase indices (0-16) that changed
  changedCategories: string[]; // e.g. ["Ingested Docs", "Entities", "Timeline"]
  metricsDiff: {
    docsCount: number;
    entitiesCount: number;
    timelineCount: number;
    notesCount: number;
    auditCount: number;
    blocksCount: number;
  };
}

interface StateHistoryScrubberProps {
  checkpoints: StateCheckpoint[];
  activeCheckpointIndex: number; // Index in checkpoints array
  isScrubbing: boolean;
  onSelectCheckpoint: (index: number) => void;
  onRestoreCheckpoint: (checkpoint: StateCheckpoint) => void;
  onReturnToLive: () => void;
  isOpen: boolean;
  onClose: () => void;
}

const PIPELINE_PHASE_NAMES = [
  "Phase 0: Sanitization",
  "Phase 1: Parsing",
  "Phase 2: Segmenting",
  "Phase 3: Entities",
  "Phase 4: Normalizing",
  "Phase 5: Attribution",
  "Phase 6: Temporal",
  "Phase 7: Correlation",
  "Phase 8: Conflicts",
  "Phase 9: Gaps",
  "Phase 10: Reliability",
  "Phase 11: Reasoning",
  "Phase 12: Mappings",
  "Phase 13: KB Query",
  "Phase 14: Validation",
  "Phase 15: Threat Exec",
  "Phase 16: Persistence"
];

export const StateHistoryScrubber: React.FC<StateHistoryScrubberProps> = ({
  checkpoints,
  activeCheckpointIndex,
  isScrubbing,
  onSelectCheckpoint,
  onRestoreCheckpoint,
  onReturnToLive,
  isOpen,
  onClose
}) => {
  const [isPlaying, setIsPlaying] = useState<boolean>(false);
  const [playSpeed, setPlaySpeed] = useState<number>(1000); // ms per step
  const [hoveredIndex, setHoveredIndex] = useState<number | null>(null);
  const [isExpanded, setIsExpanded] = useState<boolean>(false);

  const timerRef = useRef<NodeJS.Timeout | null>(null);

  // Auto playback effect
  useEffect(() => {
    if (isPlaying && checkpoints.length > 0) {
      timerRef.current = setInterval(() => {
        if (activeCheckpointIndex >= checkpoints.length - 1) {
          setIsPlaying(false);
        } else {
          onSelectCheckpoint(activeCheckpointIndex + 1);
        }
      }, playSpeed);
    } else {
      if (timerRef.current) clearInterval(timerRef.current);
    }

    return () => {
      if (timerRef.current) clearInterval(timerRef.current);
    };
  }, [isPlaying, activeCheckpointIndex, checkpoints.length, playSpeed, onSelectCheckpoint]);

  if (!isOpen) return null;

  const currentCheckpoint = checkpoints[activeCheckpointIndex] || checkpoints[checkpoints.length - 1];
  const totalCheckpoints = checkpoints.length;
  const isLatest = activeCheckpointIndex === totalCheckpoints - 1;

  const prevCheckpoint = activeCheckpointIndex > 0 ? checkpoints[activeCheckpointIndex - 1] : null;

  // Calculate detailed diff relative to previous checkpoint
  const getDiffPills = (checkpoint: StateCheckpoint) => {
    if (!checkpoint) return [];
    const pills: { label: string; type: "add" | "change" | "neutral" }[] = [];

    if (checkpoint.metricsDiff) {
      const d = checkpoint.metricsDiff;
      if (prevCheckpoint && prevCheckpoint.metricsDiff) {
        const pd = prevCheckpoint.metricsDiff;
        if (d.docsCount > pd.docsCount) pills.push({ label: `+${d.docsCount - pd.docsCount} Document(s)`, type: "add" });
        if (d.entitiesCount !== pd.entitiesCount) {
          const delta = d.entitiesCount - pd.entitiesCount;
          pills.push({ label: `${delta > 0 ? "+" : ""}${delta} Entities`, type: delta > 0 ? "add" : "change" });
        }
        if (d.timelineCount !== pd.timelineCount) {
          const delta = d.timelineCount - pd.timelineCount;
          pills.push({ label: `${delta > 0 ? "+" : ""}${delta} Timeline Events`, type: delta > 0 ? "add" : "change" });
        }
        if (d.notesCount !== pd.notesCount) pills.push({ label: `Analyst Notes Updated`, type: "change" });
        if (d.auditCount !== pd.auditCount) pills.push({ label: `Audit Status Updated`, type: "change" });
      } else {
        if (d.docsCount > 0) pills.push({ label: `${d.docsCount} Document(s)`, type: "neutral" });
        if (d.entitiesCount > 0) pills.push({ label: `${d.entitiesCount} Entities`, type: "neutral" });
        if (d.timelineCount > 0) pills.push({ label: `${d.timelineCount} Timeline Events`, type: "neutral" });
      }
    }

    return pills;
  };

  const activePills = currentCheckpoint ? getDiffPills(currentCheckpoint) : [];

  return (
    <div className="fixed bottom-0 left-0 right-0 z-50 bg-slate-900/95 backdrop-blur-md border-t border-slate-700/80 shadow-2xl transition-all duration-300">
      {/* Top Banner Alert when scrubbing past state */}
      {isScrubbing && !isLatest && (
        <div className="bg-gradient-to-r from-amber-950/90 via-amber-900/80 to-amber-950/90 border-b border-amber-500/40 px-6 py-2 flex items-center justify-between text-xs text-amber-200">
          <div className="flex items-center gap-2">
            <span className="relative flex h-2 w-2">
              <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-amber-400 opacity-75"></span>
              <span className="relative inline-flex rounded-full h-2 w-2 bg-amber-500"></span>
            </span>
            <span className="font-bold uppercase tracking-wider text-amber-300">Historical Preview Mode</span>
            <span className="text-amber-200/80">— Viewing Checkpoint {activeCheckpointIndex + 1} of {totalCheckpoints}: <strong className="text-white">{currentCheckpoint?.actionLabel}</strong></span>
          </div>
          <div className="flex items-center gap-2">
            <button
              onClick={() => onRestoreCheckpoint(currentCheckpoint)}
              className="px-3 py-1 bg-amber-500 hover:bg-amber-400 text-slate-950 font-bold rounded shadow-sm flex items-center gap-1.5 transition-colors cursor-pointer text-xs"
            >
              <RotateCcw size={13} />
              Restore State to Here
            </button>
            <button
              onClick={onReturnToLive}
              className="px-3 py-1 bg-slate-800 hover:bg-slate-700 text-slate-200 font-semibold rounded border border-slate-600 transition-colors cursor-pointer text-xs"
            >
              Return to Live State
            </button>
          </div>
        </div>
      )}

      {/* Main Header Bar */}
      <div className="px-6 py-3 flex items-center justify-between border-b border-slate-800/80 bg-slate-950/40">
        <div className="flex items-center gap-3">
          <div className="w-7 h-7 rounded-lg bg-sky-500/10 border border-sky-400/30 flex items-center justify-center text-sky-400">
            <Clock size={16} />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h3 className="text-xs font-bold text-slate-100 uppercase tracking-wide">
                State History Scrubber
              </h3>
              <span className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-sky-500/20 text-sky-300 border border-sky-500/30">
                {totalCheckpoints} / 20 Saved Checkpoints
              </span>
              {isLatest && (
                <span className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-emerald-500/20 text-emerald-400 border border-emerald-500/30 flex items-center gap-1">
                  <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse"></span>
                  LIVE
                </span>
              )}
            </div>
            <p className="text-[11px] text-slate-400 flex items-center gap-2">
              <span>Selected: <strong className="text-slate-200">{currentCheckpoint?.actionLabel || "Initial State"}</strong></span>
              <span className="text-slate-600">•</span>
              <span className="text-slate-400">{currentCheckpoint?.timestamp}</span>
            </p>
          </div>
        </div>

        {/* Controls right side */}
        <div className="flex items-center gap-2">
          {/* Playback Controls */}
          <div className="flex items-center gap-1 bg-slate-950 border border-slate-800 rounded-lg p-1 text-xs">
            <button
              onClick={() => onSelectCheckpoint(0)}
              disabled={activeCheckpointIndex === 0}
              className="p-1.5 text-slate-400 hover:text-slate-100 disabled:opacity-30 disabled:hover:text-slate-400 transition-colors cursor-pointer rounded"
              title="Jump to Earliest Checkpoint"
            >
              <SkipBack size={14} />
            </button>
            <button
              onClick={() => onSelectCheckpoint(Math.max(0, activeCheckpointIndex - 1))}
              disabled={activeCheckpointIndex === 0}
              className="p-1.5 text-slate-400 hover:text-slate-100 disabled:opacity-30 disabled:hover:text-slate-400 transition-colors cursor-pointer rounded"
              title="Step Backward"
            >
              <ChevronLeft size={16} />
            </button>
            
            <button
              onClick={() => setIsPlaying(!isPlaying)}
              className={`px-2.5 py-1 rounded font-semibold flex items-center gap-1 text-xs transition-colors cursor-pointer ${
                isPlaying
                  ? "bg-amber-500 text-slate-950 font-bold"
                  : "bg-sky-500/20 text-sky-400 hover:bg-sky-500/30 border border-sky-500/30"
              }`}
            >
              {isPlaying ? <Pause size={13} /> : <Play size={13} />}
              <span>{isPlaying ? "Pause" : "Replay Time-Lapse"}</span>
            </button>

            <button
              onClick={() => onSelectCheckpoint(Math.min(totalCheckpoints - 1, activeCheckpointIndex + 1))}
              disabled={isLatest}
              className="p-1.5 text-slate-400 hover:text-slate-100 disabled:opacity-30 disabled:hover:text-slate-400 transition-colors cursor-pointer rounded"
              title="Step Forward"
            >
              <ChevronRight size={16} />
            </button>
            <button
              onClick={() => onSelectCheckpoint(totalCheckpoints - 1)}
              disabled={isLatest}
              className="p-1.5 text-slate-400 hover:text-slate-100 disabled:opacity-30 disabled:hover:text-slate-400 transition-colors cursor-pointer rounded"
              title="Jump to Latest (Live State)"
            >
              <SkipForward size={14} />
            </button>
          </div>

          {/* Speed Selector */}
          <select
            value={playSpeed}
            onChange={(e) => setPlaySpeed(Number(e.target.value))}
            className="bg-slate-950 border border-slate-800 text-slate-300 text-[11px] rounded px-2 py-1 focus:outline-none focus:border-sky-500 cursor-pointer"
          >
            <option value={1500}>0.75x Speed</option>
            <option value={1000}>1x Speed</option>
            <option value={500}>2x Speed</option>
            <option value={250}>4x Speed</option>
          </select>

          {/* Toggle Expand / Inspect Matrix */}
          <button
            onClick={() => setIsExpanded(!isExpanded)}
            className={`p-1.5 rounded-lg border transition-colors cursor-pointer ${
              isExpanded
                ? "bg-sky-500/20 text-sky-400 border-sky-500/40"
                : "bg-slate-950 text-slate-400 border-slate-800 hover:text-slate-200"
            }`}
            title={isExpanded ? "Collapse Inspection Panel" : "Expand Phase Matrix Inspection"}
          >
            {isExpanded ? <Minimize2 size={15} /> : <Maximize2 size={15} />}
          </button>

          {/* Close Panel Button */}
          <button
            onClick={onClose}
            className="p-1.5 text-slate-400 hover:text-slate-100 hover:bg-slate-800 rounded-lg transition-colors cursor-pointer"
            title="Close History Panel"
          >
            <X size={16} />
          </button>
        </div>
      </div>

      {/* Interactive Visual Slider and Checkpoint Timeline Bar */}
      <div className="px-6 py-4 bg-slate-900">
        <div className="relative mb-2">
          {/* Timeline Track Ticks */}
          <div className="flex items-center justify-between relative z-10 px-1 mb-1">
            {checkpoints.map((ckpt, idx) => {
              const isActive = idx === activeCheckpointIndex;
              const isHovered = idx === hoveredIndex;
              const hasChanges = ckpt.changedPhases && ckpt.changedPhases.length > 0;

              return (
                <div
                  key={ckpt.id || idx}
                  className="relative group flex flex-col items-center cursor-pointer"
                  onClick={() => onSelectCheckpoint(idx)}
                  onMouseEnter={() => setHoveredIndex(idx)}
                  onMouseLeave={() => setHoveredIndex(null)}
                >
                  {/* Point Marker */}
                  <div
                    className={`w-3.5 h-3.5 rounded-full border transition-all duration-200 flex items-center justify-center ${
                      isActive
                        ? "bg-sky-400 border-white ring-4 ring-sky-500/30 scale-125 z-20"
                        : idx === totalCheckpoints - 1
                        ? "bg-emerald-500 border-emerald-300 ring-2 ring-emerald-500/20"
                        : hasChanges
                        ? "bg-amber-500/80 border-amber-300 hover:bg-amber-400"
                        : "bg-slate-700 border-slate-500 hover:bg-slate-500"
                    }`}
                  >
                    {isActive && <div className="w-1.5 h-1.5 rounded-full bg-slate-950" />}
                  </div>

                  {/* Tooltip on Hover */}
                  {(isHovered || isActive) && (
                    <div className="absolute bottom-6 mb-2 left-1/2 -translate-x-1/2 z-50 w-64 p-3 bg-slate-950/95 border border-slate-700/80 rounded-xl shadow-2xl pointer-events-none text-left">
                      <div className="flex items-center justify-between text-[10px] text-slate-400 mb-1 border-b border-slate-800 pb-1">
                        <span className="font-bold text-sky-400 uppercase">Checkpoint #{idx + 1}</span>
                        <span>{ckpt.timestamp}</span>
                      </div>
                      <p className="text-xs font-bold text-slate-100 mb-1 line-clamp-2">
                        {ckpt.actionLabel}
                      </p>
                      
                      {ckpt.changedPhases && ckpt.changedPhases.length > 0 && (
                        <div className="mt-2 text-[10px]">
                          <span className="text-slate-400 block mb-1">Changed Pipeline Phases:</span>
                          <div className="flex flex-wrap gap-1">
                            {ckpt.changedPhases.slice(0, 4).map((pIdx) => (
                              <span
                                key={pIdx}
                                className="px-1.5 py-0.5 bg-amber-500/20 border border-amber-500/30 text-amber-300 rounded text-[9.5px]"
                              >
                                {PIPELINE_PHASE_NAMES[pIdx] || `Phase ${pIdx}`}
                              </span>
                            ))}
                            {ckpt.changedPhases.length > 4 && (
                              <span className="text-slate-400 text-[9px] self-center">
                                +{ckpt.changedPhases.length - 4} more
                              </span>
                            )}
                          </div>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>

          {/* Range Slider */}
          <input
            type="range"
            min={0}
            max={totalCheckpoints - 1}
            value={activeCheckpointIndex}
            onChange={(e) => onSelectCheckpoint(Number(e.target.value))}
            className="w-full h-2 bg-slate-950 rounded-lg appearance-none cursor-pointer accent-sky-400 focus:outline-none"
          />
        </div>

        {/* Diff Metric Pills & Category Highlights for current checkpoint */}
        <div className="flex items-center justify-between text-xs mt-2 pt-2 border-t border-slate-800/60">
          <div className="flex items-center gap-2 flex-wrap">
            <span className="text-slate-400 text-[11px] font-medium flex items-center gap-1">
              <Zap size={13} className="text-sky-400" />
              Checkpoint Highlights:
            </span>
            {activePills.length > 0 ? (
              activePills.map((pill, idx) => (
                <span
                  key={idx}
                  className={`px-2.5 py-0.5 rounded-full text-[11px] font-semibold border flex items-center gap-1 ${
                    pill.type === "add"
                      ? "bg-emerald-500/10 text-emerald-400 border-emerald-500/30"
                      : pill.type === "change"
                      ? "bg-amber-500/10 text-amber-300 border-amber-500/30"
                      : "bg-slate-800 text-slate-300 border-slate-700"
                  }`}
                >
                  <Tag size={10} />
                  {pill.label}
                </span>
              ))
            ) : (
              <span className="text-slate-500 italic text-[11px]">No structural diffs from baseline</span>
            )}
          </div>

          <div className="flex items-center gap-4 text-[11px] text-slate-400">
            <span>
              Docs: <strong className="text-slate-200">{currentCheckpoint?.metricsDiff?.docsCount || 0}</strong>
            </span>
            <span>
              Entities: <strong className="text-slate-200">{currentCheckpoint?.metricsDiff?.entitiesCount || 0}</strong>
            </span>
            <span>
              Timeline: <strong className="text-slate-200">{currentCheckpoint?.metricsDiff?.timelineCount || 0}</strong>
            </span>
            <span>
              Notes: <strong className="text-slate-200">{currentCheckpoint?.metricsDiff?.notesCount || 0}</strong>
            </span>
          </div>
        </div>
      </div>

      {/* Expanded Visual Phase Matrix Inspection Panel */}
      {isExpanded && (
        <div className="p-6 bg-slate-950 border-t border-slate-800/80 max-h-80 overflow-y-auto">
          <div className="flex items-center justify-between mb-4">
            <h4 className="text-xs font-bold text-slate-200 uppercase tracking-wider flex items-center gap-2">
              <Layers size={14} className="text-sky-400" />
              Pipeline Phase & Data Matrix (Changed Checkpoint Status)
            </h4>
            <span className="text-[11px] text-slate-400">
              Highlighted boxes indicate data modified in Checkpoint #{activeCheckpointIndex + 1}
            </span>
          </div>

          {/* Grid of 17 Pipeline Phases */}
          <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 lg:grid-cols-6 gap-2.5 mb-4">
            {PIPELINE_PHASE_NAMES.map((name, idx) => {
              const isChanged = currentCheckpoint?.changedPhases?.includes(idx);
              const isCurrentActivePhase = currentCheckpoint?.phaseIndex === idx;

              return (
                <div
                  key={idx}
                  className={`p-2.5 rounded-lg border text-xs transition-all ${
                    isChanged
                      ? "bg-amber-500/10 border-amber-500/40 text-amber-200 shadow-sm ring-1 ring-amber-500/20"
                      : isCurrentActivePhase
                      ? "bg-sky-500/10 border-sky-500/40 text-sky-300"
                      : "bg-slate-900/60 border-slate-800/80 text-slate-400 hover:border-slate-700"
                  }`}
                >
                  <div className="flex items-center justify-between mb-1">
                    <span className="font-bold text-[10.5px]">P{idx}</span>
                    {isChanged && (
                      <span className="px-1.5 py-0.2 bg-amber-500/20 text-amber-300 rounded text-[9px] font-bold">
                        CHANGED
                      </span>
                    )}
                  </div>
                  <div className="text-[11px] font-medium truncate">{name.replace(/^Phase \d+: /, "")}</div>
                </div>
              );
            })}
          </div>

          {/* Action Checkpoint Context Details */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-col md:flex-row items-start md:items-center justify-between gap-4 text-xs">
            <div>
              <span className="text-slate-400 text-[11px] uppercase tracking-wider font-bold block mb-1">
                Checkpoint Meta Context
              </span>
              <p className="text-slate-200 font-semibold mb-1">
                {currentCheckpoint?.actionLabel}
              </p>
              <div className="flex items-center gap-3 text-[11px] text-slate-400">
                <span>Tab: <strong className="text-slate-300 capitalize">{currentCheckpoint?.activeTab || "Pipeline"}</strong></span>
                <span>Timestamp: <strong className="text-slate-300">{currentCheckpoint?.timestamp}</strong></span>
              </div>
            </div>

            <div className="flex items-center gap-2 self-end md:self-auto">
              {!isLatest && (
                <button
                  onClick={() => onRestoreCheckpoint(currentCheckpoint)}
                  className="px-4 py-2 bg-sky-500 hover:bg-sky-400 text-slate-950 font-bold rounded-lg shadow-md flex items-center gap-1.5 transition-colors cursor-pointer text-xs"
                >
                  <RotateCcw size={14} />
                  Restore This Checkpoint
                </button>
              )}
              <button
                onClick={onReturnToLive}
                disabled={isLatest}
                className="px-4 py-2 bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-slate-200 font-semibold rounded-lg border border-slate-700 transition-colors cursor-pointer text-xs"
              >
                Jump to Live State
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
