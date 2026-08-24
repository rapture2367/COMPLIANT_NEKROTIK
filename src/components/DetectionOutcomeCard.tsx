import React, { useState } from "react";
import {
  ShieldAlert,
  BellOff,
  EyeOff,
  ShieldCheck,
  CheckCircle2,
  AlertTriangle,
  AlertOctagon,
  HelpCircle,
  UserCheck,
  Target,
  BookOpen,
  Info,
  Check,
  ChevronDown,
  ChevronUp,
  FileQuestion,
  Circle,
  CircleDot,
  Triangle,
  Square,
  SquareDashed,
  Diamond,
  Hexagon,
  Octagon,
  SquareSlash
} from "lucide-react";
import { IncidentReport } from "../types";

export type DetectionOutcomeType =
  | "True Positive"
  | "False Positive"
  | "False Negative"
  | "True Negative"
  | "Requires Human Review"
  | "Insufficient Evidence"
  | "Suspicious"
  | "Undetermined";

interface DetectionOutcomeCardProps {
  currentVerdict: IncidentReport["verdict"];
  onVerdictChange?: (newVerdict: IncidentReport["verdict"]) => void;
  readOnly?: boolean;
}

interface OutcomeDefinition {
  id: DetectionOutcomeType;
  shortCode: string;
  title: string;
  subtitle: string;
  mnemonicSummary: string;
  matrixFormula: string;
  icon: React.ReactNode;
  shapeName: string; // Non-color shape description (Circle, Triangle, Square, Diamond, etc.)
  shapeStyle: string; // Non-color-dependent border / container styling
  badgeBg: string;
  badgeTextColor: string;
  iconColor: string;
}

export const OUTCOME_DEFINITIONS: Record<DetectionOutcomeType, OutcomeDefinition> = {
  "True Positive": {
    id: "True Positive",
    shortCode: "TP",
    title: "True Positive",
    subtitle: "Threat Present + Alert Triggered",
    mnemonicSummary: "Confirmed Attack — System correctly identified genuine malicious activity.",
    matrixFormula: "Threat = YES | Alert = YES (System Correct)",
    shapeName: "Circle [●]",
    icon: <CircleDot size={18} strokeWidth={2.5} />,
    shapeStyle: "border-2 border-slate-600 bg-slate-900/90 shadow-md ring-1 ring-slate-700",
    badgeBg: "bg-red-500/20 border-red-500/40",
    badgeTextColor: "text-red-300",
    iconColor: "text-red-400"
  },
  "False Positive": {
    id: "False Positive",
    shortCode: "FP",
    title: "False Positive",
    subtitle: "No Threat + Alert Triggered",
    mnemonicSummary: "False Alarm — System incorrectly flagged benign or normal behavior.",
    matrixFormula: "Threat = NO | Alert = YES (System Wrong)",
    shapeName: "Triangle [▲]",
    icon: <Triangle size={18} strokeWidth={2.5} />,
    shapeStyle: "border-2 border-dashed border-slate-600 bg-slate-900/90",
    badgeBg: "bg-emerald-500/20 border-emerald-500/40",
    badgeTextColor: "text-emerald-300",
    iconColor: "text-emerald-400"
  },
  "False Negative": {
    id: "False Negative",
    shortCode: "FN",
    title: "False Negative",
    subtitle: "Threat Present + No Alert",
    mnemonicSummary: "Missed Threat / Gap — Malicious activity occurred but bypassed detection rules.",
    matrixFormula: "Threat = YES | Alert = NO (System Wrong)",
    shapeName: "Dotted Square [⬚]",
    icon: <SquareDashed size={18} strokeWidth={2.5} />,
    shapeStyle: "border-4 border-dotted border-red-500/60 bg-slate-900/95 ring-2 ring-red-500/20",
    badgeBg: "bg-red-500/30 border-red-400",
    badgeTextColor: "text-red-200 font-extrabold",
    iconColor: "text-red-400"
  },
  "True Negative": {
    id: "True Negative",
    shortCode: "TN",
    title: "True Negative",
    subtitle: "No Threat + No Alert",
    mnemonicSummary: "Normal Operation — Benign activity was correctly unflagged.",
    matrixFormula: "Threat = NO | Alert = NO (System Correct)",
    shapeName: "Diamond [◆]",
    icon: <Diamond size={18} strokeWidth={2.5} />,
    shapeStyle: "border-2 border-solid border-slate-600 bg-slate-900/90 rounded-xl",
    badgeBg: "bg-blue-500/20 border-blue-500/40",
    badgeTextColor: "text-blue-300",
    iconColor: "text-blue-400"
  },
  "Requires Human Review": {
    id: "Requires Human Review",
    shortCode: "HR",
    title: "Requires Human Review",
    subtitle: "Pending Senior Analyst Triage",
    mnemonicSummary: "Triage Pending — Ambiguous indicators requiring manual domain expert verification.",
    matrixFormula: "Threat = Unconfirmed | Escalated to Tier 2/3",
    shapeName: "Octagon [🛑]",
    icon: <Octagon size={18} strokeWidth={2.5} />,
    shapeStyle: "border-2 border-amber-500/40 bg-slate-900/90",
    badgeBg: "bg-amber-500/20 border-amber-500/40",
    badgeTextColor: "text-amber-300",
    iconColor: "text-amber-400"
  },
  "Insufficient Evidence": {
    id: "Insufficient Evidence",
    shortCode: "IE",
    title: "Insufficient Evidence",
    subtitle: "Telemetry Incomplete / Missing Context",
    mnemonicSummary: "Incomplete Audit — Essential logs or forensic artifacts are unavailable.",
    matrixFormula: "Threat = Indeterminate | Telemetry Missing",
    shapeName: "Square [■]",
    icon: <Square size={18} strokeWidth={2.5} />,
    shapeStyle: "border-2 border-slate-700 bg-slate-900/90",
    badgeBg: "bg-slate-800 border-slate-600",
    badgeTextColor: "text-slate-300",
    iconColor: "text-slate-400"
  },
  "Suspicious": {
    id: "Suspicious",
    shortCode: "SUSP",
    title: "Suspicious Activity",
    subtitle: "Anomalous Indicators Unconfirmed",
    mnemonicSummary: "High Risk Anomaly — Behavior departs from baseline but intent unconfirmed.",
    matrixFormula: "Threat = Probable | Investigation Ongoing",
    shapeName: "Hexagon [⬡]",
    icon: <Hexagon size={18} strokeWidth={2.5} />,
    shapeStyle: "border-2 border-amber-500/30 bg-slate-900/90",
    badgeBg: "bg-amber-500/15 border-amber-500/30",
    badgeTextColor: "text-amber-300",
    iconColor: "text-amber-400"
  },
  "Undetermined": {
    id: "Undetermined",
    shortCode: "UND",
    title: "Undetermined",
    subtitle: "Awaiting Initial Classification",
    mnemonicSummary: "Unclassified Case — Default state prior to analyst investigation.",
    matrixFormula: "Threat = Unknown | Awaiting Review",
    shapeName: "Slashed Square [⧄]",
    icon: <SquareSlash size={18} strokeWidth={2.5} />,
    shapeStyle: "border-2 border-slate-800 bg-slate-950",
    badgeBg: "bg-slate-800 border-slate-700",
    badgeTextColor: "text-slate-400",
    iconColor: "text-slate-500"
  }
};

export function DetectionOutcomeCard({
  currentVerdict,
  onVerdictChange,
  readOnly = false
}: DetectionOutcomeCardProps) {
  const [showMnemonicGuide, setShowMnemonicGuide] = useState<boolean>(false);
  const [isSelectorExpanded, setIsSelectorExpanded] = useState<boolean>(false);

  // Normalize input verdict string to known type
  const activeVerdictKey: DetectionOutcomeType =
    (currentVerdict as DetectionOutcomeType) in OUTCOME_DEFINITIONS
      ? (currentVerdict as DetectionOutcomeType)
      : "Undetermined";

  const currentDef = OUTCOME_DEFINITIONS[activeVerdictKey];

  const handleSelectOutcome = (outcomeId: DetectionOutcomeType) => {
    if (readOnly || !onVerdictChange) return;
    onVerdictChange(outcomeId);
    setIsSelectorExpanded(false);
  };

  return (
    <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 shadow-sm space-y-3 detection-outcome-container">
      {/* Header Bar */}
      <div className="flex items-center justify-between flex-wrap gap-2 border-b border-slate-800/80 pb-2.5">
        <div className="flex items-center gap-2">
          <Target className="text-sky-400" size={16} />
          <div>
            <h4 className="text-xs font-black uppercase tracking-wider text-slate-200 flex items-center gap-1.5">
              <span>Detection Outcome</span>
              <span className="text-[10px] text-slate-500 font-mono font-normal lowercase">(Alert Disposition)</span>
            </h4>
            <p className="text-[10px] text-slate-400">
              Classify threat reality vs detection rule execution using distinct shape-based indicators.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          {/* Mnemonic Helper Toggle */}
          <button
            type="button"
            onClick={() => setShowMnemonicGuide(!showMnemonicGuide)}
            className={`text-[10px] font-bold px-2 py-1 rounded flex items-center gap-1 transition-all cursor-pointer border ${
              showMnemonicGuide
                ? "bg-sky-500/20 text-sky-300 border-sky-500/40 shadow-xs"
                : "bg-slate-900 text-slate-400 border-slate-800 hover:text-slate-200"
            }`}
            title="Toggle SOC Detection Matrix Mnemonic Cheat Sheet Tooltip"
          >
            <BookOpen size={12} className={showMnemonicGuide ? "text-sky-400" : "text-slate-400"} />
            <span>Mnemonic Helper</span>
          </button>

          {!readOnly && (
            <button
              type="button"
              onClick={() => setIsSelectorExpanded(!isSelectorExpanded)}
              className="text-[10px] font-bold px-2 py-1 bg-slate-900 hover:bg-slate-850 text-slate-300 border border-slate-700 rounded flex items-center gap-1 transition-colors cursor-pointer"
            >
              <span>{isSelectorExpanded ? "Close Selector" : "Change Outcome"}</span>
              {isSelectorExpanded ? <ChevronUp size={12} /> : <ChevronDown size={12} />}
            </button>
          )}
        </div>
      </div>

      {/* Mnemonic Helper Tooltip / Side-Note Box */}
      {showMnemonicGuide && (
        <div className="bg-slate-900/90 border border-sky-500/30 rounded-lg p-3.5 space-y-2.5 animate-in fade-in duration-150">
          <div className="flex items-center justify-between border-b border-slate-800 pb-1.5">
            <div className="flex items-center gap-1.5">
              <Info size={14} className="text-sky-400" />
              <span className="text-xs font-extrabold text-sky-300 uppercase tracking-wider">
                Detection Matrix Mnemonic Cheat Sheet
              </span>
            </div>
            <button
              type="button"
              onClick={() => setShowMnemonicGuide(false)}
              className="text-slate-500 hover:text-slate-300 text-xs font-bold px-1"
            >
              ✕
            </button>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-[11px]">
            {/* Quick Memory Rule */}
            <div className="bg-slate-950 p-2.5 rounded border border-slate-800 space-y-1">
              <strong className="text-slate-200 font-bold block text-[10px] uppercase text-sky-400">
                1. How to Decode True vs False
              </strong>
              <p className="text-slate-300 leading-relaxed">
                • <strong className="text-emerald-400">TRUE</strong> = The detection system made the <strong>correct</strong> call.<br />
                • <strong className="text-red-400">FALSE</strong> = The detection system made an <strong>incorrect</strong> call.
              </p>
            </div>

            <div className="bg-slate-950 p-2.5 rounded border border-slate-800 space-y-1">
              <strong className="text-slate-200 font-bold block text-[10px] uppercase text-sky-400">
                2. Non-Color Icon Shape Map
              </strong>
              <p className="text-slate-300 leading-relaxed">
                • <strong>Circle (●)</strong> = True Positive (Attack)<br />
                • <strong>Triangle (▲)</strong> = False Positive (False Alarm)<br />
                • <strong>Dotted Square (⬚)</strong> = False Negative (Gap)<br />
                • <strong>Diamond (◆)</strong> = True Negative (Baseline)
              </p>
            </div>
          </div>

          {/* Matrix Grid */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-[11px] font-mono">
            <div className="bg-slate-950/80 p-2 rounded border border-red-500/20 flex items-start gap-2">
              <span className="bg-red-500/20 text-red-300 px-1.5 py-0.5 rounded text-[10px] font-bold uppercase flex items-center gap-1">
                <CircleDot size={11} /> TP
              </span>
              <div>
                <strong className="text-red-300 font-bold block">True Positive (Circle ● Attack Detected)</strong>
                <span className="text-slate-400 text-[10px]">Threat = YES | Alert = YES</span>
              </div>
            </div>

            <div className="bg-slate-950/80 p-2 rounded border border-emerald-500/20 flex items-start gap-2">
              <span className="bg-emerald-500/20 text-emerald-300 px-1.5 py-0.5 rounded text-[10px] font-bold uppercase flex items-center gap-1">
                <Triangle size={11} /> FP
              </span>
              <div>
                <strong className="text-emerald-300 font-bold block">False Positive (Triangle ▲ False Alarm)</strong>
                <span className="text-slate-400 text-[10px]">Threat = NO | Alert = YES</span>
              </div>
            </div>

            <div className="bg-slate-950/80 p-2 rounded border border-red-500/30 flex items-start gap-2">
              <span className="bg-red-500/30 text-red-200 px-1.5 py-0.5 rounded text-[10px] font-extrabold uppercase flex items-center gap-1">
                <SquareDashed size={11} /> FN
              </span>
              <div>
                <strong className="text-red-300 font-bold block">False Negative (Dotted Square ⬚ Missed Threat)</strong>
                <span className="text-slate-400 text-[10px]">Threat = YES | Alert = NO</span>
              </div>
            </div>

            <div className="bg-slate-950/80 p-2 rounded border border-blue-500/20 flex items-start gap-2">
              <span className="bg-blue-500/20 text-blue-300 px-1.5 py-0.5 rounded text-[10px] font-bold uppercase flex items-center gap-1">
                <Diamond size={11} /> TN
              </span>
              <div>
                <strong className="text-blue-300 font-bold block">True Negative (Diamond ◆ Normal Baseline)</strong>
                <span className="text-slate-400 text-[10px]">Threat = NO | Alert = NO</span>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Active Outcome Summary Banner */}
      <div className={`p-3.5 rounded-lg transition-all ${currentDef.shapeStyle}`}>
        <div className="flex items-center justify-between flex-wrap gap-2">
          <div className="flex items-center gap-2.5">
            {/* Non-color-dependent Badge with Shape Indicator and Tooltip */}
            <div
              title={`Mnemonic: ${currentDef.mnemonicSummary} [${currentDef.matrixFormula}] - Shape: ${currentDef.shapeName}`}
              className={`px-2.5 py-1 rounded border flex items-center gap-1.5 font-mono text-xs font-black uppercase tracking-wider cursor-help ${currentDef.badgeBg} ${currentDef.badgeTextColor}`}
            >
              <span className="font-extrabold font-mono text-[11px] bg-slate-950/80 px-1 py-0.2 rounded border border-slate-700/50">
                [{currentDef.shortCode}]
              </span>
              {currentDef.icon}
              <span>{currentDef.title}</span>
            </div>

            <div className="space-y-0.5">
              <span className="text-[10px] font-bold text-slate-300 uppercase tracking-wide flex items-center gap-1">
                <span>{currentDef.subtitle}</span>
                <span className="text-slate-500 font-mono text-[9px] bg-slate-950 px-1 py-0.2 rounded border border-slate-800">
                  {currentDef.shapeName}
                </span>
              </span>
              <span className="text-[11px] text-slate-400 font-mono block">
                {currentDef.matrixFormula}
              </span>
            </div>
          </div>

          {!readOnly && !isSelectorExpanded && (
            <button
              type="button"
              onClick={() => setIsSelectorExpanded(true)}
              className="text-[11px] font-bold text-sky-400 hover:text-sky-300 underline cursor-pointer"
            >
              Edit Classification
            </button>
          )}
        </div>

        <p className="text-xs text-slate-300 mt-2 pt-2 border-t border-slate-800/80 leading-relaxed font-sans">
          <strong className="text-slate-200 font-bold">Mnemonic Summary:</strong> {currentDef.mnemonicSummary}
        </p>
      </div>

      {/* Interactive Outcome Selection Grid (Expanded when editing) */}
      {isSelectorExpanded && !readOnly && (
        <div className="space-y-2 pt-2 border-t border-slate-800 animate-in fade-in duration-150">
          <div className="flex items-center justify-between">
            <span className="text-[10px] font-extrabold uppercase tracking-wider text-slate-400">
              Select Detection Outcome Classification:
            </span>
            <span className="text-[9px] text-slate-500 font-mono">
              Distinct icon shapes (Circle, Triangle, Square, Diamond) prevent color dependence
            </span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
            {(Object.keys(OUTCOME_DEFINITIONS) as DetectionOutcomeType[]).map((key) => {
              const def = OUTCOME_DEFINITIONS[key];
              const isSelected = activeVerdictKey === key;

              return (
                <button
                  type="button"
                  key={key}
                  onClick={() => handleSelectOutcome(key)}
                  title={`[${def.shortCode}] ${def.title}: ${def.mnemonicSummary} (${def.matrixFormula}) - Shape: ${def.shapeName}`}
                  className={`text-left p-3 rounded-lg transition-all cursor-pointer flex items-start gap-2.5 relative ${
                    def.shapeStyle
                  } ${
                    isSelected
                      ? "ring-2 ring-sky-400 bg-slate-900 shadow-lg"
                      : "opacity-80 hover:opacity-100 hover:bg-slate-900/80"
                  }`}
                >
                  {/* Selected check mark badge */}
                  {isSelected && (
                    <div className="absolute top-2 right-2 bg-sky-500 text-slate-950 p-0.5 rounded-full shadow">
                      <Check size={12} strokeWidth={3} />
                    </div>
                  )}

                  <div className={`p-1.5 rounded bg-slate-950 border border-slate-800 ${def.iconColor}`}>
                    {def.icon}
                  </div>

                  <div className="space-y-1 flex-1 pr-4">
                    <div className="flex items-center gap-1.5 flex-wrap">
                      <span className="font-mono text-[10px] font-black uppercase bg-slate-950 px-1 py-0.2 rounded border border-slate-800 text-slate-300">
                        [{def.shortCode}]
                      </span>
                      <strong className="text-xs font-bold text-slate-100">{def.title}</strong>
                      <span className="text-[9px] text-slate-500 font-mono bg-slate-950 px-1 rounded">
                        {def.shapeName}
                      </span>
                    </div>

                    <span className="text-[10px] font-medium text-slate-400 block leading-tight">
                      {def.subtitle}
                    </span>

                    <span className="text-[9px] font-mono text-slate-500 block">
                      {def.matrixFormula}
                    </span>
                  </div>
                </button>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}

