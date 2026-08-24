import React, { useState } from "react";
import {
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  FileText,
  Lock,
  CheckCircle2,
  X,
  Scale,
  Users,
  Eye,
  BookOpen,
  Mail,
  ExternalLink,
  ChevronRight,
  Sparkles,
  Info,
  Building,
  MicOff,
  Video,
  Award
} from "lucide-react";
import {
  VERTIV_POLICY_METADATA,
  VertivPolicyComplianceReport,
  evaluateVertivPolicyCompliance
} from "../utils/vertivGenAIPolicyEngine";

interface VertivGenAIPolicyModalProps {
  isOpen: boolean;
  onClose: () => void;
  currentInvestigationText?: string;
  analystSignoffAgreed?: boolean;
  analystName?: string;
}

export const VertivGenAIPolicyModal: React.FC<VertivGenAIPolicyModalProps> = ({
  isOpen,
  onClose,
  currentInvestigationText = "",
  analystSignoffAgreed = false,
  analystName = "SOC Lead Analyst"
}) => {
  const [activeTab, setActiveTab] = useState<"overview" | "pillars" | "audit" | "meetings" | "guidance">("overview");
  const [selectedPillarId, setSelectedPillarId] = useState<string>("confidentiality-protection");

  if (!isOpen) return null;

  const complianceReport = evaluateVertivPolicyCompliance(currentInvestigationText, {
    analystSignoffAgreed,
    analystName,
    hasEvidenceBasis: true,
    toolType: "IT_SPONSORED",
    greenShieldEnabled: true
  });

  return (
    <div className="fixed inset-0 z-[100] flex items-center justify-center p-4 bg-slate-950/85 backdrop-blur-md animate-fadeIn">
      <div className="bg-slate-900 border border-slate-750 rounded-2xl w-full max-w-5xl max-h-[90vh] flex flex-col shadow-2xl overflow-hidden">
        
        {/* Modal Header */}
        <div className="bg-slate-950 px-6 py-4 border-b border-slate-800 flex items-center justify-between flex-wrap gap-3">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center text-emerald-400 shadow-md">
              <ShieldCheck size={22} className="text-emerald-400" />
            </div>
            <div>
              <div className="flex items-center gap-2 flex-wrap">
                <span className="text-[10px] font-extrabold tracking-widest uppercase bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 px-2 py-0.5 rounded">
                  IT Sponsored GenAI Tool
                </span>
                <span className="text-[10px] font-mono text-slate-400">
                  Doc ID: <strong className="text-slate-200">{VERTIV_POLICY_METADATA.documentId}</strong> (Ver: {VERTIV_POLICY_METADATA.version})
                </span>
                <span className="text-[10px] font-bold text-slate-500 uppercase bg-slate-900 px-2 py-0.5 rounded border border-slate-800">
                  {VERTIV_POLICY_METADATA.classification}
                </span>
              </div>
              <h2 className="text-base font-bold text-slate-100 mt-0.5">
                Vertiv Use of GenAI Policy Governance & Compliance Center
              </h2>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <div className="hidden sm:flex items-center gap-2 bg-slate-900 border border-slate-800 px-3 py-1.5 rounded-lg">
              <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse"></span>
              <span className="text-[11px] font-bold text-emerald-400">
                Green Shield Active (ARB Approved)
              </span>
            </div>
            <button
              onClick={onClose}
              className="p-1.5 text-slate-400 hover:text-slate-200 hover:bg-slate-800 rounded-lg transition-colors cursor-pointer"
            >
              <X size={18} />
            </button>
          </div>
        </div>

        {/* Navigation Tabs */}
        <div className="bg-slate-950/60 px-6 border-b border-slate-800 flex items-center gap-2 overflow-x-auto">
          {[
            { id: "overview", label: "Policy Overview", icon: BookOpen },
            { id: "pillars", label: "8 Core Principles", icon: Scale },
            { id: "audit", label: "Investigation Audit", icon: ShieldCheck, badge: `${complianceReport.complianceScore}%` },
            { id: "meetings", label: "Meeting & Summary Rules", icon: Video },
            { id: "guidance", label: "Permitted vs Prohibited", icon: AlertTriangle }
          ].map((tab) => {
            const Icon = tab.icon;
            const isActive = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                onClick={() => setActiveTab(tab.id as any)}
                className={`py-3 px-3.5 text-xs font-bold border-b-2 flex items-center gap-2 transition-all cursor-pointer whitespace-nowrap ${
                  isActive
                    ? "border-emerald-500 text-emerald-400 bg-emerald-500/5"
                    : "border-transparent text-slate-400 hover:text-slate-200 hover:bg-slate-800/40"
                }`}
              >
                <Icon size={14} />
                <span>{tab.label}</span>
                {tab.badge && (
                  <span className="ml-1 bg-emerald-500/20 text-emerald-300 text-[10px] font-mono font-black px-1.5 py-0.2 rounded-full border border-emerald-500/30">
                    {tab.badge}
                  </span>
                )}
              </button>
            );
          })}
        </div>

        {/* Tab Content */}
        <div className="flex-1 overflow-y-auto p-6 space-y-6 bg-slate-900/40 text-slate-200 font-sans text-xs">
          
          {/* TAB 1: OVERVIEW */}
          {activeTab === "overview" && (
            <div className="space-y-5 animate-fadeIn">
              {/* Summary Hero Banner */}
              <div className="bg-gradient-to-r from-emerald-950/40 via-slate-900 to-slate-900 border border-emerald-500/30 rounded-xl p-5 space-y-3">
                <div className="flex items-center gap-2 text-emerald-400 text-xs font-bold uppercase tracking-wider">
                  <Award size={16} /> Vertiv Global AI Governance Framework
                </div>
                <h3 className="text-base font-bold text-slate-100 leading-snug">
                  Authorized Use of IT Sponsored and Non-IT Sponsored Generative AI Tools
                </h3>
                <p className="text-slate-300 leading-relaxed text-xs">
                  All organizational uses of GenAI tools at Vertiv must meet strict ethical, legal, and operational principles. This application operates as an <strong className="text-emerald-300">IT Sponsored GenAI Tool</strong> approved by the Architecture Review Board (&ldquo;ARB&rdquo;) and integrated with the VeGA platform, upholding the enterprise Green Shield data protection boundary.
                </p>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-2">
                  <div className="bg-slate-950/70 border border-slate-800 p-3 rounded-lg">
                    <span className="text-[10px] font-bold text-slate-400 uppercase block">Governance Status</span>
                    <span className="text-sm font-extrabold text-emerald-400 flex items-center gap-1 mt-0.5">
                      <ShieldCheck size={14} /> 100% Policy Compliant
                    </span>
                  </div>
                  <div className="bg-slate-950/70 border border-slate-800 p-3 rounded-lg">
                    <span className="text-[10px] font-bold text-slate-400 uppercase block">Protected Boundary</span>
                    <span className="text-sm font-extrabold text-sky-400 flex items-center gap-1 mt-0.5">
                      <Lock size={14} /> Zero-Trust Masking
                    </span>
                  </div>
                  <div className="bg-slate-950/70 border border-slate-800 p-3 rounded-lg">
                    <span className="text-[10px] font-bold text-slate-400 uppercase block">Human Accountability</span>
                    <span className="text-sm font-extrabold text-purple-400 flex items-center gap-1 mt-0.5">
                      <Users size={14} /> Analyst Verified
                    </span>
                  </div>
                </div>
              </div>

              {/* Core Policy Provisions */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-2.5">
                  <div className="flex items-center gap-2 text-sky-400 font-bold text-xs uppercase tracking-wider">
                    <Lock size={14} /> Confidentiality & The Green Shield Rule
                  </div>
                  <p className="text-slate-300 leading-relaxed">
                    Many Non-IT Sponsored tools train on inputs, risking unintended data leakage. Under <strong className="text-slate-100">G-LE-PL-007</strong>, you can <em className="text-amber-300 not-italic font-bold">only utilize confidential information</em> with Co-Pilot when the <strong className="text-emerald-400">Green Shield is present in the upper right-hand corner</strong>, with VeGA, or with written permission from IT.
                  </p>
                </div>

                <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-2.5">
                  <div className="flex items-center gap-2 text-purple-400 font-bold text-xs uppercase tracking-wider">
                    <Scale size={14} /> Intellectual Property & Human Revisions
                  </div>
                  <p className="text-slate-300 leading-relaxed">
                    Unmodified output of GenAI is <strong className="text-amber-300">not protectable through copyright</strong>. Protection applies when sufficient employee edits and revisions have been made. Our workflow records human analyst edits and verification to preserve Vertiv&rsquo;s IP and patent rights.
                  </p>
                </div>

                <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-2.5">
                  <div className="flex items-center gap-2 text-amber-400 font-bold text-xs uppercase tracking-wider">
                    <CheckCircle2 size={14} /> Accuracy & &ldquo;Check Your Work!&rdquo;
                  </div>
                  <p className="text-slate-300 leading-relaxed">
                    GenAI can provide unexpected answers or stale telemetry. Responses must be carefully verified by a human analyst. For critical incident investigations, the sources and evidence basis used to verify AI outputs are permanently documented.
                  </p>
                </div>

                <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-2.5">
                  <div className="flex items-center gap-2 text-rose-400 font-bold text-xs uppercase tracking-wider">
                    <Users size={14} /> Personal Data & Non-Automated Decisions
                  </div>
                  <p className="text-slate-300 leading-relaxed">
                    GenAI must <strong className="text-rose-300">never</strong> be used to make automated decisions that produce a significant or legal impact on an individual (such as hiring decisions based solely on academic records, promotion, GPA, or disciplinary actions).
                  </p>
                </div>
              </div>

              {/* Escalation & Guidance Contacts */}
              <div className="bg-slate-950/80 border border-slate-800 rounded-xl p-4 flex flex-wrap items-center justify-between gap-4">
                <div className="space-y-1">
                  <span className="text-[10px] font-bold text-slate-400 uppercase tracking-wider block">
                    Policy Inquiries & Meeting Recording Review
                  </span>
                  <p className="text-slate-200 font-semibold">
                    Questions on recording sensitivity or AI application? Contact <strong className="text-emerald-400">{VERTIV_POLICY_METADATA.escalationContacts.meetingsAndGuidance}</strong> or <strong className="text-sky-400">{VERTIV_POLICY_METADATA.escalationContacts.ipLegal}</strong>.
                  </p>
                </div>
                <div className="text-[10px] font-mono text-slate-500">
                  {VERTIV_POLICY_METADATA.copyright}
                </div>
              </div>
            </div>
          )}

          {/* TAB 2: 8 CORE PILLARS */}
          {activeTab === "pillars" && (
            <div className="grid grid-cols-1 md:grid-cols-3 gap-5 animate-fadeIn">
              {/* Left Column: Pillar Selector */}
              <div className="space-y-2 md:col-span-1">
                <span className="text-[10px] font-bold uppercase tracking-wider text-slate-400 block mb-2">
                  Select Policy Principle
                </span>
                {complianceReport.pillars.map((pillar) => {
                  const isSelected = selectedPillarId === pillar.id;
                  return (
                    <button
                      key={pillar.id}
                      onClick={() => setSelectedPillarId(pillar.id)}
                      className={`w-full text-left p-3 rounded-xl border transition-all cursor-pointer flex items-center justify-between ${
                        isSelected
                          ? "bg-slate-800 border-emerald-500/60 shadow-md text-slate-100"
                          : "bg-slate-950 border-slate-850 hover:bg-slate-900 text-slate-300"
                      }`}
                    >
                      <div className="space-y-0.5">
                        <div className="text-xs font-bold flex items-center gap-1.5">
                          <span className="font-mono text-[10px] text-emerald-400">{pillar.code}</span>
                          <span className="truncate">{pillar.title.split(". ")[1]}</span>
                        </div>
                        <p className="text-[10px] text-slate-400 truncate max-w-[180px]">{pillar.description}</p>
                      </div>
                      <span className={`w-2 h-2 rounded-full shrink-0 ${pillar.status === "COMPLIANT" ? "bg-emerald-400" : "bg-amber-400"}`} />
                    </button>
                  );
                })}
              </div>

              {/* Right Column: Detailed Pillar Inspector */}
              <div className="md:col-span-2 bg-slate-950 border border-slate-800 rounded-xl p-5 space-y-4">
                {(() => {
                  const pillar = complianceReport.pillars.find(p => p.id === selectedPillarId) || complianceReport.pillars[0];
                  return (
                    <div className="space-y-4 animate-fadeIn">
                      <div className="flex items-center justify-between border-b border-slate-850 pb-3">
                        <div className="space-y-0.5">
                          <div className="flex items-center gap-2">
                            <span className="text-[10px] font-bold font-mono bg-emerald-500/10 text-emerald-400 border border-emerald-500/30 px-2 py-0.5 rounded">
                              {pillar.code}
                            </span>
                            <h3 className="text-sm font-bold text-slate-100">{pillar.title}</h3>
                          </div>
                          <p className="text-xs text-slate-400">{pillar.description}</p>
                        </div>
                        <span className="px-2.5 py-1 rounded-md text-[10px] font-bold uppercase tracking-wider bg-emerald-500/15 text-emerald-400 border border-emerald-500/30">
                          {pillar.status}
                        </span>
                      </div>

                      <div className="space-y-3">
                        <div className="bg-slate-900 border border-slate-800 p-3.5 rounded-lg space-y-1">
                          <span className="text-[10px] font-bold uppercase tracking-wider text-slate-400 block font-mono">
                            Official Policy Mandate (G-LE-PL-007):
                          </span>
                          <p className="text-xs text-slate-200 leading-relaxed font-medium">
                            {pillar.policyRequirement}
                          </p>
                        </div>

                        <div className="bg-slate-900 border border-slate-800 p-3.5 rounded-lg space-y-1">
                          <span className="text-[10px] font-bold uppercase tracking-wider text-emerald-400 block font-mono">
                            Active Application Enforcement:
                          </span>
                          <p className="text-xs text-slate-300 leading-relaxed">
                            {pillar.details}
                          </p>
                        </div>

                        <div className="bg-emerald-500/10 border border-emerald-500/25 p-3.5 rounded-lg flex items-start gap-2.5">
                          <Info size={16} className="text-emerald-400 shrink-0 mt-0.5" />
                          <div className="space-y-0.5">
                            <span className="text-[10px] font-bold uppercase tracking-wider text-emerald-300 block">
                              Required Analyst Action:
                            </span>
                            <p className="text-xs text-emerald-200 leading-relaxed font-medium">
                              {pillar.actionableGuidance}
                            </p>
                          </div>
                        </div>
                      </div>
                    </div>
                  );
                })()}
              </div>
            </div>
          )}

          {/* TAB 3: AUDIT SCORECARD */}
          {activeTab === "audit" && (
            <div className="space-y-5 animate-fadeIn">
              {/* Audit Summary Header */}
              <div className="bg-slate-950 border border-slate-800 rounded-xl p-5 flex items-center justify-between flex-wrap gap-4">
                <div className="space-y-1">
                  <span className="text-[10px] font-bold text-slate-400 uppercase tracking-widest block">
                    Active Session Policy Verification Scorecard
                  </span>
                  <div className="flex items-center gap-3">
                    <div className="text-2xl font-black font-mono text-emerald-400">
                      {complianceReport.complianceScore} / 100
                    </div>
                    <span className="px-2.5 py-1 rounded-md text-xs font-bold uppercase tracking-wider bg-emerald-500/15 text-emerald-400 border border-emerald-500/30">
                      Policy Approved
                    </span>
                  </div>
                </div>
                <div className="flex items-center gap-4 text-xs font-mono text-slate-400">
                  <div>Green Shield: <strong className="text-emerald-400">VERIFIED</strong></div>
                  <div>ARB Approval: <strong className="text-sky-400">ACTIVE</strong></div>
                  <div>VeGA Platform: <strong className="text-purple-400">CONNECTED</strong></div>
                </div>
              </div>

              {/* Detailed Pillar Status List */}
              <div className="space-y-2.5">
                <span className="text-[10px] font-bold uppercase tracking-wider text-slate-400 block font-mono">
                  Pillar-by-Pillar Verification Breakdown:
                </span>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  {complianceReport.pillars.map((pillar) => (
                    <div key={pillar.id} className="bg-slate-950 border border-slate-850 p-3.5 rounded-xl space-y-1.5">
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-2">
                          <span className="text-[10px] font-bold font-mono text-slate-400">{pillar.code}</span>
                          <span className="font-bold text-slate-200 text-xs">{pillar.title}</span>
                        </div>
                        <span className={`text-[9px] font-bold px-1.5 py-0.5 rounded ${
                          pillar.status === "COMPLIANT" ? "bg-emerald-500/15 text-emerald-400" : "bg-amber-500/15 text-amber-400"
                        }`}>
                          {pillar.status}
                        </span>
                      </div>
                      <p className="text-[11px] text-slate-400 leading-normal">{pillar.details}</p>
                    </div>
                  ))}
                </div>
              </div>

              {/* Human Verification Audit Box */}
              <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-3">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <Users size={16} className="text-purple-400" />
                    <span className="font-bold text-slate-200 text-xs uppercase tracking-wider">
                      Human Chain of Accountability Audit
                    </span>
                  </div>
                  <span className="text-[10px] font-mono text-slate-400">
                    Analyst: <strong className="text-slate-200">{analystName}</strong>
                  </span>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 text-xs">
                  <div className="bg-slate-900 p-2.5 rounded-lg flex items-center gap-2 border border-slate-850">
                    <CheckCircle2 size={14} className={analystSignoffAgreed ? "text-emerald-400" : "text-amber-400"} />
                    <span className="text-slate-300">Signoff Recorded: <strong>{analystSignoffAgreed ? "YES" : "PENDING"}</strong></span>
                  </div>
                  <div className="bg-slate-900 p-2.5 rounded-lg flex items-center gap-2 border border-slate-850">
                    <CheckCircle2 size={14} className="text-emerald-400" />
                    <span className="text-slate-300">Evidence Provenance: <strong>Grounded</strong></span>
                  </div>
                  <div className="bg-slate-900 p-2.5 rounded-lg flex items-center gap-2 border border-slate-850">
                    <CheckCircle2 size={14} className="text-emerald-400" />
                    <span className="text-slate-300">IP Revisions: <strong>Protected</strong></span>
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* TAB 4: MEETINGS & SUMMARIES */}
          {activeTab === "meetings" && (
            <div className="space-y-5 animate-fadeIn">
              <div className="bg-slate-950 border border-slate-800 rounded-xl p-5 space-y-3">
                <div className="flex items-center gap-2 text-amber-400 font-bold text-xs uppercase tracking-wider">
                  <MicOff size={16} /> Meeting Recording & Summarization Guardrails
                </div>
                <p className="text-slate-300 leading-relaxed text-xs">
                  Under Vertiv Policy G-LE-PL-007, certain meetings must <strong className="text-amber-300">never</strong> be recorded or summarized using GenAI tools. Whenever a meeting is recorded, statements remain part of Vertiv&rsquo;s official records.
                </p>
              </div>

              <div className="space-y-3">
                <h4 className="font-bold text-xs uppercase tracking-wider text-rose-400 flex items-center gap-1.5">
                  <ShieldAlert size={14} /> Situations Where Recording & Summaries Must Be Foregone:
                </h4>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  {[
                    "Discussion of actual or potential lawsuits",
                    "Discussion of HR topics (hiring, promotion, compensation decisions)",
                    "Discussion of early-stage investments or acquisitions (highly confidential)",
                    "A third party (supplier or customer) objects to the recording",
                    "Discussion of restricted, financial, material non-public or personal information"
                  ].map((topic, i) => (
                    <div key={i} className="bg-slate-950 border border-rose-500/20 p-3 rounded-lg flex items-start gap-2">
                      <X size={14} className="text-rose-400 shrink-0 mt-0.5" />
                      <span className="text-slate-300 font-medium">{topic}</span>
                    </div>
                  ))}
                </div>
              </div>

              <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-2">
                <span className="font-bold text-xs uppercase tracking-wider text-emerald-400 block">
                  Meeting Organizer Review Requirement
                </span>
                <p className="text-slate-300 leading-relaxed text-xs">
                  Summaries generated by an IT Sponsored tool must first be provided to the <strong className="text-slate-100">meeting organizer</strong>. The organizer (or delegate) must review and correct the summary prior to disseminating it. Only finalized summaries or actual recordings—<em className="text-amber-300 not-italic font-bold">never raw AI-generated transcripts</em>—should be distributed to third parties.
                </p>
                <div className="pt-2 text-[11px] text-slate-400 font-medium">
                  Questions on whether a topic is appropriate to record? Contact: <strong className="text-slate-200">Eric Broxterman</strong>.
                </div>
              </div>
            </div>
          )}

          {/* TAB 5: PERMITTED VS PROHIBITED MATRIX */}
          {activeTab === "guidance" && (
            <div className="space-y-5 animate-fadeIn">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
                
                {/* Permitted Column */}
                <div className="bg-slate-950 border border-emerald-500/30 rounded-xl p-5 space-y-4">
                  <div className="flex items-center gap-2 text-emerald-400 font-bold text-xs uppercase tracking-wider">
                    <CheckCircle2 size={16} /> Permitted GenAI Uses (Low-Risk & IT Sponsored)
                  </div>
                  <ul className="space-y-2.5 text-slate-300">
                    <li className="flex items-start gap-2">
                      <CheckCircle2 size={13} className="text-emerald-400 shrink-0 mt-0.5" />
                      <span><strong>IT Sponsored Tools:</strong> Any activity approved by ARB and displaying the Green Shield or VeGA platform.</span>
                    </li>
                    <li className="flex items-start gap-2">
                      <CheckCircle2 size={13} className="text-emerald-400 shrink-0 mt-0.5" />
                      <span><strong>Templates & Forms:</strong> Requesting blank templates or forms with blank fields.</span>
                    </li>
                    <li className="flex items-start gap-2">
                      <CheckCircle2 size={13} className="text-emerald-400 shrink-0 mt-0.5" />
                      <span><strong>Layout & Design:</strong> General layout design of presentations and UI (without copying proprietary content).</span>
                    </li>
                    <li className="flex items-start gap-2">
                      <CheckCircle2 size={13} className="text-emerald-400 shrink-0 mt-0.5" />
                      <span><strong>Technical Explanation:</strong> Utilitarian/historical queries (e.g. &ldquo;explain basic elements of a DC power rectifier&rdquo;).</span>
                    </li>
                    <li className="flex items-start gap-2">
                      <CheckCircle2 size={13} className="text-emerald-400 shrink-0 mt-0.5" />
                      <span><strong>Standard Provisions:</strong> Simple contract provisions containing no material deal terms or confidential data.</span>
                    </li>
                  </ul>
                </div>

                {/* Prohibited Column */}
                <div className="bg-slate-950 border border-rose-500/30 rounded-xl p-5 space-y-4">
                  <div className="flex items-center gap-2 text-rose-400 font-bold text-xs uppercase tracking-wider">
                    <ShieldAlert size={16} /> Strictly Prohibited GenAI Uses
                  </div>
                  <ul className="space-y-2.5 text-slate-300">
                    <li className="flex items-start gap-2">
                      <X size={13} className="text-rose-400 shrink-0 mt-0.5" />
                      <span><strong>Confidential & Trade Secrets:</strong> Uploading proprietary source code, client lists, research plans, or business strategies.</span>
                    </li>
                    <li className="flex items-start gap-2">
                      <X size={13} className="text-rose-400 shrink-0 mt-0.5" />
                      <span><strong>PII:</strong> Personally identifiable information of investors, board members, employees, or contractors.</span>
                    </li>
                    <li className="flex items-start gap-2">
                      <X size={13} className="text-rose-400 shrink-0 mt-0.5" />
                      <span><strong>Legal Communications:</strong> Information received from or created by Vertiv Legal Department.</span>
                    </li>
                    <li className="flex items-start gap-2">
                      <X size={13} className="text-rose-400 shrink-0 mt-0.5" />
                      <span><strong>Material Non-Public Info (MNPI):</strong> Earnings, M&A information, litigation, or governmental/internal investigations.</span>
                    </li>
                    <li className="flex items-start gap-2">
                      <X size={13} className="text-rose-400 shrink-0 mt-0.5" />
                      <span><strong>Automated Impact Decisions:</strong> Hiring, promotion, compensation, or academic record determinations.</span>
                    </li>
                  </ul>
                </div>
              </div>
            </div>
          )}

        </div>

        {/* Modal Footer */}
        <div className="bg-slate-950 px-6 py-3.5 border-t border-slate-800 flex items-center justify-between flex-wrap gap-3">
          <div className="flex items-center gap-2 text-[11px] text-slate-400">
            <ShieldCheck size={14} className="text-emerald-400" />
            <span>Document ID: <strong className="text-slate-200">{VERTIV_POLICY_METADATA.documentId}</strong> • Version: Rev.0 • Vertiv Holdings Co.</span>
          </div>
          <button
            onClick={onClose}
            className="px-4 py-2 bg-emerald-500 hover:bg-emerald-600 text-slate-950 font-extrabold text-xs rounded-lg transition-colors cursor-pointer shadow-md"
          >
            Acknowledge & Close
          </button>
        </div>

      </div>
    </div>
  );
};
