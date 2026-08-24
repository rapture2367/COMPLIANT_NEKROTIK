import React, { useState } from "react";
import {
  Lock,
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  FileCode,
  Copy,
  Check,
  RefreshCw,
  Eye,
  Sliders,
  Award,
  Terminal,
  Activity,
  ArrowRight,
  Shield,
  Info
} from "lucide-react";
import { Phase0GateResult } from "../types";
import { VertivPolicyBanner } from "./VertivPolicyBanner";
import { VertivGenAIPolicyModal } from "./VertivGenAIPolicyModal";

interface Phase0SecurityGateViewProps {
  gateResult?: Phase0GateResult;
  rawText: string;
  onReRunGate: () => void;
  onOpenSanitizerModal?: () => void;
  onProceedToPhase1?: () => void;
  caseId?: string;
}

export function Phase0SecurityGateView({
  gateResult,
  rawText,
  onReRunGate,
  onOpenSanitizerModal,
  onProceedToPhase1,
  caseId = "current_case"
}: Phase0SecurityGateViewProps) {
  const [activeTab, setActiveTab] = useState<"checklist" | "sanitized" | "consistency" | "logs">("checklist");
  const [copiedText, setCopiedText] = useState(false);
  const [showVertivPolicyModal, setShowVertivPolicyModal] = useState(false);

  const pass = gateResult?.isSecurityGatePassed ?? false;
  const status = gateResult?.status || "INITIALIZED";
  const workflowState = gateResult?.workflowState || "WORKFLOW_BLOCKED";

  const handleCopySanitized = () => {
    if (!gateResult?.sanitizedText) return;
    navigator.clipboard.writeText(gateResult.sanitizedText);
    setCopiedText(true);
    setTimeout(() => setCopiedText(false), 2000);
  };

  return (
    <div className="space-y-6 text-slate-100">
      {/* Vertiv GenAI Policy Banner (Document ID: G-LE-PL-007) */}
      <VertivPolicyBanner
        onOpenPolicyModal={() => setShowVertivPolicyModal(true)}
        variant="compact"
      />

      {/* Top Header & Trust Boundary Notice */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-2xl p-6 shadow-xl relative overflow-hidden backdrop-blur-md">
        <div className="absolute -right-12 -top-12 w-48 h-48 bg-sky-500/10 rounded-full blur-3xl pointer-events-none" />
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 relative z-10">
          <div className="flex items-start gap-4">
            <div className={`w-12 h-12 rounded-xl flex items-center justify-center shrink-0 border shadow-lg ${
              pass
                ? "bg-emerald-500/15 border-emerald-500/30 text-emerald-400 shadow-emerald-500/10"
                : "bg-rose-500/15 border-rose-500/30 text-rose-400 shadow-rose-500/10"
            }`}>
              {pass ? <ShieldCheck size={26} /> : <ShieldAlert size={26} />}
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="text-xs font-mono font-bold uppercase tracking-wider text-slate-400 bg-slate-950 px-2 py-0.5 rounded border border-slate-800">
                  Pre-Processing Trust Boundary
                </span>
                <span className={`text-xs font-bold px-2 py-0.5 rounded border ${
                  pass
                    ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-400"
                    : "bg-rose-500/10 border-rose-500/30 text-rose-400"
                }`}>
                  Gate State: {workflowState}
                </span>
              </div>
              <h2 className="text-xl font-bold text-slate-100 mt-1 flex items-center gap-2">
                Phase 0 — Security & Masking Validation Gate
              </h2>
              <p className="text-xs text-slate-400 mt-1 max-w-2xl leading-relaxed">
                Mandatory pre-processing security gate enforcing fail-closed data release authorization. Downstream pipeline phases (Phases 1-15) and external AI model transmission are strictly blocked until Phase 0 explicitly returns PASS.
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              onClick={onReRunGate}
              className="px-3.5 py-2 bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 text-xs font-semibold rounded-lg transition-colors flex items-center gap-1.5 cursor-pointer shadow-sm"
              title="Re-scan and re-evaluate Phase 0 Security Gate"
            >
              <RefreshCw size={13} className="text-sky-400" />
              <span>Re-evaluate Gate</span>
            </button>
            {onOpenSanitizerModal && (
              <button
                onClick={onOpenSanitizerModal}
                className="px-3.5 py-2 bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 text-xs font-semibold rounded-lg transition-colors flex items-center gap-1.5 cursor-pointer shadow-sm"
                title="Configure custom masking keywords & categories"
              >
                <Sliders size={13} className="text-amber-400" />
                <span>Masking Rules</span>
              </button>
            )}
          </div>
        </div>
      </div>

      {/* Main Status & Authorization Banner */}
      {pass ? (
        <div className="bg-emerald-950/40 border border-emerald-500/30 rounded-2xl p-5 shadow-lg relative overflow-hidden">
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
            <div className="flex items-start gap-3.5">
              <div className="w-9 h-9 rounded-lg bg-emerald-500/20 border border-emerald-500/40 text-emerald-400 flex items-center justify-center shrink-0 mt-0.5">
                <CheckCircle2 size={20} />
              </div>
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <h3 className="text-sm font-bold text-emerald-300 uppercase tracking-wide">
                    ✓ SECURITY GATE PASSED — DATA RELEASE AUTHORIZED
                  </h3>
                  <span className="text-[10px] font-extrabold uppercase bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 px-2 py-0.5 rounded-full">
                    PASS
                  </span>
                </div>
                <p className="text-xs text-emerald-200/90 leading-relaxed font-medium">
                  Sanitized payload verified safe with 0 residual findings and 0 partial leaks. Downstream pipeline phases (Phases 1–15) and external AI model transmission are authorized.
                </p>
                {gateResult?.authorizationCertificate && (
                  <div className="pt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] font-mono text-emerald-300/80">
                    <span>Cert ID: <strong className="text-emerald-200">{gateResult.authorizationCertificate.certId}</strong></span>
                    <span>Timestamp: {new Date(gateResult.authorizationCertificate.issuedAt).toLocaleTimeString()}</span>
                    <span>Payload Hash: <strong className="text-emerald-200">{gateResult.authorizationCertificate.sha256Hash}</strong></span>
                  </div>
                )}
              </div>
            </div>

            {onProceedToPhase1 && (
              <button
                onClick={onProceedToPhase1}
                className="px-4 py-2.5 bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold text-xs rounded-xl transition-colors shadow-lg shadow-emerald-500/20 flex items-center gap-2 cursor-pointer shrink-0"
              >
                <span>Proceed to Phase 1 (Parsing)</span>
                <ArrowRight size={14} />
              </button>
            )}
          </div>
        </div>
      ) : (
        <div className="bg-rose-950/40 border border-rose-500/40 rounded-2xl p-5 shadow-lg relative overflow-hidden">
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
            <div className="flex items-start gap-3.5">
              <div className="w-9 h-9 rounded-lg bg-rose-500/20 border border-rose-500/40 text-rose-400 flex items-center justify-center shrink-0 mt-0.5">
                <XCircle size={20} />
              </div>
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <h3 className="text-sm font-bold text-rose-300 uppercase tracking-wide">
                    ✕ SECURITY GATE FAILED — DOWNSTREAM PROCESSING BLOCKED
                  </h3>
                  <span className="text-[10px] font-extrabold uppercase bg-rose-500/20 text-rose-300 border border-rose-500/40 px-2 py-0.5 rounded-full">
                    {status}
                  </span>
                </div>
                <p className="text-xs text-rose-200/90 leading-relaxed font-medium">
                  {gateResult?.errorMessage || "Residual sensitive artifacts or partial leaks detected. Downstream pipeline processing (Phases 1–15) & AI model transmission are strictly BLOCKED."}
                </p>
                <div className="pt-1.5 text-[11px] font-semibold text-rose-300/80 flex items-center gap-1.5">
                  <Lock size={12} className="text-rose-400" />
                  <span>Fail-Closed Enforcer Active: No data released to external endpoints or processing engines.</span>
                </div>
              </div>
            </div>

            <button
              disabled
              className="px-4 py-2.5 bg-slate-800 text-slate-500 font-bold text-xs rounded-xl cursor-not-allowed flex items-center gap-2 shrink-0 border border-slate-700/60 opacity-60"
              title="Phase 1 is strictly blocked until Phase 0 Security Gate returns PASS"
            >
              <Lock size={13} />
              <span>Phase 1 Blocked</span>
            </button>
          </div>
        </div>
      )}

      {/* Security Gate Metrics Grid */}
      <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5 space-y-1">
          <div className="text-[11px] font-medium text-slate-400">Sensitive Data Detected</div>
          <div className="text-xl font-extrabold text-sky-400 font-mono">
            {gateResult?.sensitiveDataDetected ?? 0}
          </div>
          <div className="text-[10px] text-slate-500">PII, IPs, Tokens, Credentials</div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5 space-y-1">
          <div className="text-[11px] font-medium text-slate-400">Successfully Masked</div>
          <div className="text-xl font-extrabold text-emerald-400 font-mono">
            {gateResult?.successfullyMasked ?? 0}
          </div>
          <div className="text-[10px] text-slate-500">Placeholder Substitutions</div>
        </div>

        <div className={`bg-slate-900 border rounded-xl p-3.5 space-y-1 ${
          (gateResult?.residualFindings ?? 0) > 0 ? "border-rose-500/50 bg-rose-950/20" : "border-slate-800"
        }`}>
          <div className="text-[11px] font-medium text-slate-400">Residual Findings</div>
          <div className={`text-xl font-extrabold font-mono ${
            (gateResult?.residualFindings ?? 0) > 0 ? "text-rose-400" : "text-slate-300"
          }`}>
            {gateResult?.residualFindings ?? 0}
          </div>
          <div className="text-[10px] text-slate-500">Unmasked Sensitive Items</div>
        </div>

        <div className={`bg-slate-900 border rounded-xl p-3.5 space-y-1 ${
          (gateResult?.partialLeaks ?? 0) > 0 ? "border-amber-500/50 bg-amber-950/20" : "border-slate-800"
        }`}>
          <div className="text-[11px] font-medium text-slate-400">Partial Leaks</div>
          <div className={`text-xl font-extrabold font-mono ${
            (gateResult?.partialLeaks ?? 0) > 0 ? "text-amber-400" : "text-slate-300"
          }`}>
            {gateResult?.partialLeaks ?? 0}
          </div>
          <div className="text-[10px] text-slate-500">Fragmented Leaks / Tokens</div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5 space-y-1 col-span-2 md:col-span-1">
          <div className="text-[11px] font-medium text-slate-400">Validation Errors</div>
          <div className={`text-xl font-extrabold font-mono ${
            (gateResult?.validationErrors ?? 0) > 0 ? "text-rose-400" : "text-slate-300"
          }`}>
            {gateResult?.validationErrors ?? 0}
          </div>
          <div className="text-[10px] text-slate-500">Consistency & Structural Errors</div>
        </div>
      </div>

      {/* Sub-Tabs Navigation */}
      <div className="bg-slate-900 border border-slate-800 rounded-2xl overflow-hidden shadow-xl">
        <div className="flex border-b border-slate-800 bg-slate-950/60 px-4 pt-3 gap-2 overflow-x-auto">
          <button
            onClick={() => setActiveTab("checklist")}
            className={`px-3.5 py-2 text-xs font-semibold rounded-t-lg transition-colors flex items-center gap-1.5 cursor-pointer border-b-2 -mb-px ${
              activeTab === "checklist"
                ? "bg-slate-900 text-sky-400 border-sky-400"
                : "text-slate-400 hover:text-slate-200 border-transparent"
            }`}
          >
            <ShieldCheck size={13} />
            <span>10-Step Security Sequence</span>
          </button>

          <button
            onClick={() => setActiveTab("sanitized")}
            className={`px-3.5 py-2 text-xs font-semibold rounded-t-lg transition-colors flex items-center gap-1.5 cursor-pointer border-b-2 -mb-px ${
              activeTab === "sanitized"
                ? "bg-slate-900 text-sky-400 border-sky-400"
                : "text-slate-400 hover:text-slate-200 border-transparent"
            }`}
          >
            <FileCode size={13} />
            <span>Sanitized Payload</span>
          </button>

          <button
            onClick={() => setActiveTab("consistency")}
            className={`px-3.5 py-2 text-xs font-semibold rounded-t-lg transition-colors flex items-center gap-1.5 cursor-pointer border-b-2 -mb-px ${
              activeTab === "consistency"
                ? "bg-slate-900 text-sky-400 border-sky-400"
                : "text-slate-400 hover:text-slate-200 border-transparent"
            }`}
          >
            <Lock size={13} />
            <span>Consistency Map ({Object.keys(gateResult?.consistencyMap || {}).length})</span>
          </button>

          <button
            onClick={() => setActiveTab("logs")}
            className={`px-3.5 py-2 text-xs font-semibold rounded-t-lg transition-colors flex items-center gap-1.5 cursor-pointer border-b-2 -mb-px ${
              activeTab === "logs"
                ? "bg-slate-900 text-sky-400 border-sky-400"
                : "text-slate-400 hover:text-slate-200 border-transparent"
            }`}
          >
            <Terminal size={13} />
            <span>Residual Audit Logs ({gateResult?.residualScanLogs?.length || 0})</span>
          </button>
        </div>

        {/* Tab 1: 10-Step Security Sequence Checklist */}
        {activeTab === "checklist" && (
          <div className="p-5 space-y-3">
            <div className="flex items-center justify-between pb-2 border-b border-slate-800">
              <h4 className="text-xs font-bold uppercase tracking-wider text-slate-300 flex items-center gap-2">
                <Shield size={14} className="text-sky-400" />
                Mandatory 10-Step Gate Execution Checklist
              </h4>
              <span className="text-[11px] font-mono text-slate-400">
                Case ID: {caseId}
              </span>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
              {(gateResult?.validationChecklist || []).map((step) => (
                <div
                  key={step.stepNumber}
                  className={`p-3 rounded-xl border transition-all ${
                    step.passed
                      ? "bg-slate-950/80 border-slate-800 hover:border-slate-700"
                      : "bg-rose-950/20 border-rose-500/40 hover:border-rose-500/60"
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <div className={`w-5 h-5 rounded-full flex items-center justify-center shrink-0 ${
                        step.passed ? "bg-emerald-500/20 text-emerald-400" : "bg-rose-500/20 text-rose-400"
                      }`}>
                        {step.passed ? <Check size={11} /> : <XCircle size={11} />}
                      </div>
                      <span className="text-xs font-bold text-slate-200">{step.name}</span>
                    </div>
                    <span className={`text-[10px] font-bold px-1.5 py-0.5 rounded ${
                      step.passed
                        ? "bg-emerald-500/10 text-emerald-400 border border-emerald-500/20"
                        : "bg-rose-500/10 text-rose-400 border border-rose-500/20"
                    }`}>
                      {step.passed ? "PASS" : "FAIL"}
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-400 mt-1 pl-7 leading-relaxed">
                    {step.description}
                  </p>
                  <div className="text-[10px] font-mono text-slate-300 mt-1.5 pl-7 bg-slate-900/80 p-1.5 rounded border border-slate-800/80">
                    {step.details}
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Tab 2: Sanitized Payload Preview */}
        {activeTab === "sanitized" && (
          <div className="p-5 space-y-3">
            <div className="flex items-center justify-between pb-2 border-b border-slate-800">
              <div className="flex items-center gap-2">
                <FileCode size={14} className="text-sky-400" />
                <h4 className="text-xs font-bold uppercase tracking-wider text-slate-300">
                  Sanitized & Masked Output Payload
                </h4>
              </div>
              <button
                onClick={handleCopySanitized}
                className="px-2.5 py-1 bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-medium rounded transition-colors flex items-center gap-1 cursor-pointer"
              >
                {copiedText ? <Check size={12} className="text-emerald-400" /> : <Copy size={12} />}
                <span>{copiedText ? "Copied!" : "Copy Payload"}</span>
              </button>
            </div>

            <div className="bg-slate-950 rounded-xl border border-slate-800 p-4 font-mono text-xs text-slate-300 overflow-x-auto max-h-96 space-y-1">
              <pre className="whitespace-pre-wrap break-all leading-relaxed">
                {gateResult?.sanitizedText || rawText || "No content available."}
              </pre>
            </div>
          </div>
        )}

        {/* Tab 3: Consistency Map */}
        {activeTab === "consistency" && (
          <div className="p-5 space-y-3">
            <div className="flex items-center justify-between pb-2 border-b border-slate-800">
              <h4 className="text-xs font-bold uppercase tracking-wider text-slate-300 flex items-center gap-2">
                <Lock size={14} className="text-amber-400" />
                Deterministic 1:1 Masking Consistency Map
              </h4>
              <span className="text-[11px] text-slate-400 font-mono">
                {Object.keys(gateResult?.consistencyMap || {}).length} Total Mappings
              </span>
            </div>

            {Object.keys(gateResult?.consistencyMap || {}).length === 0 ? (
              <div className="text-center py-8 text-xs text-slate-400">
                No sensitive items required masking for this input payload.
              </div>
            ) : (
              <div className="border border-slate-800 rounded-xl overflow-hidden max-h-80 overflow-y-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="bg-slate-950 text-slate-400 font-semibold border-b border-slate-800">
                      <th className="p-2.5">Original Sensitive String</th>
                      <th className="p-2.5">Deterministic Placeholder</th>
                      <th className="p-2.5">Category</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800 font-mono text-[11px]">
                    {Object.entries(gateResult?.consistencyMap || {}).map(([orig, placeholder], i) => (
                      <tr key={i} className="hover:bg-slate-800/40 transition-colors">
                        <td className="p-2.5 text-rose-300/90 font-medium">{orig}</td>
                        <td className="p-2.5 text-sky-400 font-bold">{placeholder}</td>
                        <td className="p-2.5 text-slate-400">
                          {placeholder.includes("IP") ? "IP Address" :
                           placeholder.includes("USER") ? "User/Account" :
                           placeholder.includes("HOST") ? "Hostname/Domain" :
                           placeholder.includes("KEY") || placeholder.includes("SECRET") ? "Credential/Key" : "Artifact"}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}

        {/* Tab 4: Residual Scan Logs */}
        {activeTab === "logs" && (
          <div className="p-5 space-y-3">
            <div className="flex items-center justify-between pb-2 border-b border-slate-800">
              <h4 className="text-xs font-bold uppercase tracking-wider text-slate-300 flex items-center gap-2">
                <Terminal size={14} className="text-emerald-400" />
                Phase 0 Security Gate Audit Execution Logs
              </h4>
              <span className="text-[11px] font-mono text-slate-400">
                {gateResult?.residualScanLogs?.length || 0} Log Entries
              </span>
            </div>

            <div className="bg-slate-950 rounded-xl border border-slate-800 p-4 font-mono text-[11px] text-slate-300 overflow-x-auto max-h-80 space-y-1">
              {(gateResult?.residualScanLogs || []).map((log, i) => (
                <div
                  key={i}
                  className={`leading-relaxed ${
                    log.includes("CRITICAL") || log.includes("RESIDUAL") || log.includes("FAILED")
                      ? "text-rose-400 font-bold"
                      : log.includes("PASSED") || log.includes("AUTHORIZED")
                      ? "text-emerald-400 font-semibold"
                      : log.includes("PARTIAL")
                      ? "text-amber-300 font-medium"
                      : "text-slate-400"
                  }`}
                >
                  {log}
                </div>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* Vertiv GenAI Policy Governance Modal */}
      <VertivGenAIPolicyModal
        isOpen={showVertivPolicyModal}
        onClose={() => setShowVertivPolicyModal(false)}
        currentInvestigationText={rawText}
      />
    </div>
  );
}
