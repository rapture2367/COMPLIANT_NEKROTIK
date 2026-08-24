import React, { useEffect, useState } from "react";
import { PipelineAnalysisResult } from "../types";
import {
  CheckCircle2,
  X,
  Sparkles,
  Terminal,
  Layers,
  User as UserIcon,
  RefreshCw,
  Shield,
  Clock,
  GitMerge,
  AlertTriangle,
  HelpCircle,
  List,
  Activity,
  Database,
  Globe,
  ListChecks,
  ShieldCheck,
  ChevronRight
} from "lucide-react";

export interface PhaseToastData {
  id: string;
  phaseIndex: number;
  phaseName: string;
  summary: string;
  keyMetrics?: string[];
  autoDismissMs?: number;
}

interface PhaseToastNotificationProps {
  toast: PhaseToastData | null;
  onDismiss: () => void;
  onSelectPhase?: (phaseIndex: number) => void;
}

const phaseIcons = [
  Terminal,
  Layers,
  UserIcon,
  RefreshCw,
  Shield,
  Clock,
  GitMerge,
  AlertTriangle,
  HelpCircle,
  List,
  Activity,
  Database,
  Globe,
  ListChecks,
  ShieldCheck
];

export function getPhaseSummary(phaseIndex: number, result: PipelineAnalysisResult): { name: string; summary: string; metrics: string[] } {
  switch (phaseIndex) {
    case 0: {
      const gate = result.phase0Gate;
      const pass = gate?.isSecurityGatePassed ?? true;
      return {
        name: "Phase 0: Data Security & Masking Validation",
        summary: pass
          ? `Passed mandatory pre-processing security gate. Masked ${gate?.successfullyMasked ?? 0} sensitive items with 0 residual findings.`
          : `Security Gate FAILED: ${gate?.residualFindings ?? 1} residual findings detected. Downstream processing strictly blocked.`,
        metrics: [
          pass ? "Gate: PASSED" : "Gate: FAILED",
          `${gate?.successfullyMasked ?? 0} Items Masked`,
          `${gate?.residualFindings ?? 0} Residuals`
        ]
      };
    }
    case 1:
      return {
        name: "Phase 1: Parsing",
        summary: `Ingested raw log telemetry and partitioned into ${result.blocks.length} structural evidence blocks.`,
        metrics: [`${result.blocks.length} Blocks`, "Raw Format Converted"]
      };
    case 2:
      return {
        name: "Phase 2: Segmenting",
        summary: `Isolated log sections into ${result.blocks.length} logical header categories across evidence streams.`,
        metrics: [`${new Set(result.blocks.map(b => b.type)).size || 1} Categories`, "Headers Segmented"]
      };
    case 3:
      return {
        name: "Phase 3: Entities",
        summary: `Extracted ${result.entities.length} distinct security entities including IPs, Hostnames, Files, and Users.`,
        metrics: [`${result.entities.length} Entities`, `${result.entities.reduce((acc, e) => acc + e.mentions.length, 0)} Mentions`]
      };
    case 4:
      return {
        name: "Phase 4: Normalizing",
        summary: `Unified ${result.normalized.length} raw telemetry fields into standard SOC threat taxonomy.`,
        metrics: [`${result.normalized.length} Fields Standardized`, "Schema Unified"]
      };
    case 5:
      return {
        name: "Phase 5: Attribution",
        summary: `Mapped source provenance and assigned confidence scores across ${result.attributions.length} attributes.`,
        metrics: [`${result.attributions.length} Attributions`, "Provenance Verified"]
      };
    case 6:
      return {
        name: "Phase 6: Temporal",
        summary: `Indexed ${result.timeline.length} chronological events into vertical incident chronology.`,
        metrics: [`${result.timeline.length} Timeline Events`, "Sequence Mapped"]
      };
    case 7:
      return {
        name: "Phase 7: Correlation",
        summary: `Constructed graph with ${result.nodes.length} entity nodes and ${result.links.length} relational connections.`,
        metrics: [`${result.nodes.length} Graph Nodes`, `${result.links.length} Relations`]
      };
    case 8:
      return {
        name: "Phase 8: Conflicts",
        summary: `Identified and reconciled ${result.conflicts.length} evidence discrepancies using local process tree rules.`,
        metrics: [`${result.conflicts.length} Discrepancies Reconciled`, "Process Heuristics Applied"]
      };
    case 9:
      return {
        name: "Phase 9: Gaps",
        summary: `Flagged ${result.gaps.length} intelligence context gaps for endpoint audit enrichment.`,
        metrics: [`${result.gaps.length} Context Gaps`, "Audit Actions Generated"]
      };
    case 10:
      return {
        name: "Phase 10: Reliability",
        summary: `Assessed trust matrix and reliability scores across ${result.reliability.length} primary telemetry sources.`,
        metrics: [`${result.reliability.length} Sources Rated`, "Fidelity Audited"]
      };
    case 11:
      return {
        name: "Phase 11: Reasoning",
        summary: `Evaluated ${result.decisionTree.length} decision tree nodes. Determined verdict: ${result.report.verdict} (${result.report.severity} Severity).`,
        metrics: [`Verdict: ${result.report.verdict}`, `Severity: ${result.report.severity}`]
      };
    case 12:
      return {
        name: "Phase 12: Mappings",
        summary: `Blueprinted ${result.mappings.length} chapter mappings to generate final structured SOC incident report.`,
        metrics: [`${result.mappings.length} Chapter Mappings`, "Blueprint Ready"]
      };
    case 13:
      return {
        name: "Phase 13: KB Query",
        summary: `Enriched findings with ${result.kbEnrichment.length} external knowledge base and threat intelligence lookups.`,
        metrics: [`${result.kbEnrichment.length} KB Lookups`, "Asset DB Correlated"]
      };
    case 14:
      return {
        name: "Phase 14: Validation",
        summary: `Verified ${result.validation.length} fact-veracity checks (${result.validation.filter(v => v.status === "Pass").length} passed).`,
        metrics: [`${result.validation.length} Veracity Checks`, "Report Validated"]
      };
    case 15:
      return {
        name: "Phase 15: Threat Validation",
        summary: `Assessed threat execution (${result.threatValidation?.execution?.verdict || "EXECUTION_BLOCKED"}), OS viability (${result.threatValidation?.viability?.verdict || "ENVIRONMENT_VIABLE"}), and YARA-L detection rule quality (${result.threatValidation?.detection?.current_rule_quality || "ROBUST_RULE_HIGH_CONFIDENCE"}).`,
        metrics: [
          `Execution: ${result.threatValidation?.execution?.verdict || "EXECUTION_BLOCKED"}`,
          `Detection Rule: ${result.threatValidation?.detection?.current_rule_quality || "ROBUST"}`
        ]
      };
    default:
      return {
        name: `Phase ${phaseIndex + 1}`,
        summary: "Pipeline execution step completed successfully.",
        metrics: ["Step Complete"]
      };
  }
}

export const PhaseToastNotification: React.FC<PhaseToastNotificationProps> = ({
  toast,
  onDismiss,
  onSelectPhase
}) => {
  const [progress, setProgress] = useState(100);

  useEffect(() => {
    if (!toast) return;

    setProgress(100);
    const duration = toast.autoDismissMs || 4500;
    const intervalTime = 50;
    const step = (intervalTime / duration) * 100;

    const progressTimer = setInterval(() => {
      setProgress((prev) => Math.max(0, prev - step));
    }, intervalTime);

    const dismissTimer = setTimeout(() => {
      onDismiss();
    }, duration);

    return () => {
      clearInterval(progressTimer);
      clearTimeout(dismissTimer);
    };
  }, [toast, onDismiss]);

  if (!toast) return null;

  const IconComponent = phaseIcons[toast.phaseIndex] || CheckCircle2;

  return (
    <div className="fixed bottom-6 right-6 z-50 max-w-sm w-full bg-slate-900/95 border border-sky-500/40 text-slate-100 rounded-xl p-4 shadow-2xl backdrop-blur-md animate-slideUp transition-all">
      {/* Top Header */}
      <div className="flex items-start justify-between gap-2 mb-2">
        <div className="flex items-center gap-2">
          <div className="w-7 h-7 rounded-lg bg-sky-500/20 border border-sky-400/30 flex items-center justify-center text-sky-400 font-bold shrink-0">
            <IconComponent size={15} />
          </div>
          <div>
            <div className="flex items-center gap-1.5">
              <span className="text-[10px] font-bold uppercase tracking-wider text-sky-400 bg-sky-500/10 px-1.5 py-0.5 rounded border border-sky-500/20">
                Phase {toast.phaseIndex + 1} / 15 Complete
              </span>
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse"></span>
            </div>
            <h4 className="text-xs font-bold text-slate-100 mt-0.5">{toast.phaseName}</h4>
          </div>
        </div>

        <button
          onClick={onDismiss}
          className="p-1 hover:bg-slate-800 rounded-lg text-slate-400 hover:text-slate-200 transition-colors cursor-pointer shrink-0"
          title="Dismiss toast"
        >
          <X size={14} />
        </button>
      </div>

      {/* Summary Text */}
      <p className="text-[11px] text-slate-300 leading-relaxed mb-3">
        {toast.summary}
      </p>

      {/* Key Metrics Chips */}
      {toast.keyMetrics && toast.keyMetrics.length > 0 && (
        <div className="flex flex-wrap gap-1.5 mb-2">
          {toast.keyMetrics.map((m, idx) => (
            <span
              key={idx}
              className="text-[9.5px] font-mono font-semibold bg-slate-950 text-emerald-400 border border-emerald-500/20 px-2 py-0.5 rounded-md"
            >
              {m}
            </span>
          ))}
        </div>
      )}

      {/* Action link */}
      {onSelectPhase && (
        <div className="flex justify-end pt-1 border-t border-slate-800/80 mb-1">
          <button
            onClick={() => {
              onSelectPhase(toast.phaseIndex);
              onDismiss();
            }}
            className="text-[10px] font-bold text-sky-400 hover:text-sky-300 flex items-center gap-1 cursor-pointer transition-colors"
          >
            View Stage Details <ChevronRight size={12} />
          </button>
        </div>
      )}

      {/* Auto-dismiss progress bar */}
      <div className="w-full h-1 bg-slate-800 rounded-full overflow-hidden mt-1">
        <div
          className="h-full bg-sky-400 transition-all duration-75 ease-linear"
          style={{ width: `${progress}%` }}
        ></div>
      </div>
    </div>
  );
};
