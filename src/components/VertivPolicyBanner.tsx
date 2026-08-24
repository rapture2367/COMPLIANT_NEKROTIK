import React from "react";
import { ShieldCheck, Lock, ExternalLink, Scale, CheckCircle2 } from "lucide-react";
import { VERTIV_POLICY_METADATA } from "../utils/vertivGenAIPolicyEngine";

interface VertivPolicyBannerProps {
  onOpenPolicyModal: () => void;
  className?: string;
  variant?: "compact" | "full" | "header-badge";
}

export const VertivPolicyBanner: React.FC<VertivPolicyBannerProps> = ({
  onOpenPolicyModal,
  className = "",
  variant = "compact"
}) => {
  if (variant === "header-badge") {
    return (
      <button
        onClick={onOpenPolicyModal}
        className={`flex items-center gap-2 bg-emerald-500/10 hover:bg-emerald-500/20 border border-emerald-500/30 hover:border-emerald-500/50 px-3 py-1 rounded-lg text-xs font-bold text-emerald-400 transition-all cursor-pointer shadow-xs ${className}`}
        title="Vertiv GenAI Policy G-LE-PL-007 (Rev.0) • IT Sponsored ARB Approved Tool • Green Shield Active"
      >
        <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse"></span>
        <ShieldCheck size={14} className="text-emerald-400" />
        <span className="hidden sm:inline">Vertiv GenAI Policy:</span>
        <span className="font-mono text-emerald-300">G-LE-PL-007</span>
      </button>
    );
  }

  if (variant === "compact") {
    return (
      <div className={`bg-gradient-to-r from-emerald-950/40 via-slate-900 to-slate-900 border border-emerald-500/30 rounded-xl p-3 flex items-center justify-between flex-wrap gap-3 ${className}`}>
        <div className="flex items-center gap-2.5">
          <div className="w-8 h-8 rounded-lg bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center text-emerald-400 shrink-0">
            <ShieldCheck size={18} />
          </div>
          <div className="space-y-0.5">
            <div className="flex items-center gap-2">
              <span className="text-[10px] font-extrabold uppercase tracking-widest bg-emerald-500/10 text-emerald-400 border border-emerald-500/25 px-1.5 py-0.2 rounded font-mono">
                {VERTIV_POLICY_METADATA.documentId} (Rev.0)
              </span>
              <span className="text-xs font-bold text-slate-100">
                Vertiv GenAI Policy Enforced
              </span>
            </div>
            <p className="text-[11px] text-slate-400 font-medium leading-tight">
              IT Sponsored Tool (ARB Approved) • Green Shield Protected • Human Verification Required
            </p>
          </div>
        </div>

        <button
          onClick={onOpenPolicyModal}
          className="text-xs font-bold text-emerald-400 hover:text-emerald-300 hover:bg-emerald-500/10 border border-emerald-500/30 px-3 py-1.5 rounded-lg flex items-center gap-1.5 transition-colors cursor-pointer"
        >
          <Scale size={13} />
          <span>Governance & Pillars</span>
        </button>
      </div>
    );
  }

  // Full Variant
  return (
    <div className={`bg-slate-950 border border-emerald-500/30 rounded-xl p-4 space-y-3 ${className}`}>
      <div className="flex items-center justify-between border-b border-slate-800 pb-2.5 flex-wrap gap-2">
        <div className="flex items-center gap-2">
          <ShieldCheck size={18} className="text-emerald-400" />
          <h4 className="text-xs font-bold text-slate-100 uppercase tracking-wider">
            Vertiv Use of GenAI Policy Compliance (Document ID: {VERTIV_POLICY_METADATA.documentId})
          </h4>
        </div>
        <button
          onClick={onOpenPolicyModal}
          className="text-[11px] font-bold text-emerald-400 hover:text-emerald-300 flex items-center gap-1 cursor-pointer"
        >
          <span>View 8 Principles</span>
          <ExternalLink size={12} />
        </button>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 text-xs">
        <div className="bg-slate-900/80 border border-slate-850 p-2.5 rounded-lg space-y-1">
          <div className="text-[10px] font-bold text-slate-400 uppercase tracking-wider">Confidentiality Gate</div>
          <div className="text-emerald-400 font-bold flex items-center gap-1">
            <Lock size={12} /> Green Shield Active
          </div>
        </div>
        <div className="bg-slate-900/80 border border-slate-850 p-2.5 rounded-lg space-y-1">
          <div className="text-[10px] font-bold text-slate-400 uppercase tracking-wider">Human Accountability</div>
          <div className="text-sky-400 font-bold flex items-center gap-1">
            <CheckCircle2 size={12} /> Analyst Signoff Gate
          </div>
        </div>
        <div className="bg-slate-900/80 border border-slate-850 p-2.5 rounded-lg space-y-1">
          <div className="text-[10px] font-bold text-slate-400 uppercase tracking-wider">IP Protection</div>
          <div className="text-purple-400 font-bold flex items-center gap-1">
            <Scale size={12} /> Employee Revisions Preserved
          </div>
        </div>
      </div>
    </div>
  );
};
