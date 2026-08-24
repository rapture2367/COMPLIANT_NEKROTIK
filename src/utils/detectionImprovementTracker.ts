import { DetectionImprovementEntry, MitreTechniqueRef, PipelineAnalysisResult, ThreatValidationAssessment } from "../types";

const STORAGE_KEY = "soc_investigation_detection_improvements";

/**
 * Get all Detection Improvement entries stored in localStorage.
 */
export function getAllDetectionImprovements(): DetectionImprovementEntry[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (raw) {
      return JSON.parse(raw);
    }
  } catch (err) {
    console.warn("Error reading detection improvements from localStorage:", err);
  }
  return [];
}

/**
 * Get Detection Improvement entry for a specific case ID.
 */
export function getDetectionImprovementByCaseId(caseId: string): DetectionImprovementEntry | undefined {
  const all = getAllDetectionImprovements();
  return all.find((item) => item.caseId.toLowerCase() === caseId.toLowerCase());
}

/**
 * Save or update a Detection Improvement entry.
 */
export function saveDetectionImprovement(entry: DetectionImprovementEntry): DetectionImprovementEntry {
  const all = getAllDetectionImprovements();
  const existingIdx = all.findIndex((item) => item.id === entry.id || item.caseId.toLowerCase() === entry.caseId.toLowerCase());

  const updatedEntry = {
    ...entry,
    updatedTimestamp: new Date().toISOString()
  };

  if (existingIdx >= 0) {
    all[existingIdx] = updatedEntry;
  } else {
    all.unshift(updatedEntry);
  }

  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(all));
  } catch (err) {
    console.warn("Error saving detection improvement to localStorage:", err);
  }

  return updatedEntry;
}

/**
 * Delete a Detection Improvement entry.
 */
export function deleteDetectionImprovement(id: string): void {
  const all = getAllDetectionImprovements();
  const filtered = all.filter((item) => item.id !== id);
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(filtered));
  } catch (err) {
    console.warn("Error deleting detection improvement from localStorage:", err);
  }
}

/**
 * Automatically creates a Detection Improvement entry when a case is classified as False Negative (FN).
 */
export function createAutoDetectionImprovement(params: {
  caseId: string;
  caseTitle: string;
  analysisResult?: PipelineAnalysisResult;
  threatValidation?: ThreatValidationAssessment;
  customGap?: string;
  customRuleName?: string;
  customMissingTelemetry?: string[];
  customRemediation?: string[];
  customMitre?: MitreTechniqueRef[];
  customPriority?: "Low" | "Medium" | "High" | "Critical";
}): DetectionImprovementEntry {
  const {
    caseId,
    caseTitle,
    analysisResult,
    threatValidation,
    customGap,
    customRuleName,
    customMissingTelemetry,
    customRemediation,
    customMitre,
    customPriority
  } = params;

  // Check if one already exists for this case ID
  const existing = getDetectionImprovementByCaseId(caseId);
  if (existing) {
    return existing;
  }

  // 1. Extract Detection Rule Name
  let ruleName = customRuleName || "";
  if (!ruleName && threatValidation?.detection?.rule_name) {
    ruleName = `${threatValidation.detection.rule_name} (${threatValidation.detection.rule_language || "YARA-L"})`;
  }
  if (!ruleName) {
    ruleName = "YARA-L / EDR ScriptBlock Execution Rule";
  }

  // 2. Extract Missing Telemetry
  let missingTelemetry: string[] = customMissingTelemetry || [];
  if (missingTelemetry.length === 0) {
    if (analysisResult?.gaps && analysisResult.gaps.length > 0) {
      missingTelemetry = analysisResult.gaps.map((g) => g.missing).filter(Boolean);
    }
    if (threatValidation?.viability?.missing_conditions && threatValidation.viability.missing_conditions.length > 0) {
      threatValidation.viability.missing_conditions.forEach((cond) => {
        if (!missingTelemetry.includes(cond)) missingTelemetry.push(cond);
      });
    }
    if (missingTelemetry.length === 0) {
      missingTelemetry = [
        "Windows Event ID 4104 (ScriptBlock Logging)",
        "Process Command Line Telemetry",
        "Sysmon Event ID 10 (Process Access / LSASS Memory)"
      ];
    }
  }

  // 3. Extract Detection Gap
  let gapText = customGap || "";
  if (!gapText && analysisResult?.gaps && analysisResult.gaps.length > 0) {
    gapText = analysisResult.gaps
      .slice(0, 3)
      .map((g) => `${g.missing}: ${g.impact}`)
      .join(" | ");
  }
  if (!gapText && threatValidation?.detection?.weaknesses && threatValidation.detection.weaknesses.length > 0) {
    gapText = `Rule Quality (${threatValidation.detection.current_rule_quality}): ` + threatValidation.detection.weaknesses.join("; ");
  }
  if (!gapText) {
    gapText = "Security telemetry and EDR detection rules failed to trigger an alert prior to execution. Detection gap identified during post-incident review due to missing behavioral signatures and unmonitored execution pathways.";
  }

  // 4. Extract MITRE ATT&CK Techniques
  let techniques: MitreTechniqueRef[] = customMitre || [];
  if (techniques.length === 0) {
    const textToScan = `${analysisResult?.rawText || ""} ${JSON.stringify(analysisResult?.processTree || [])} ${JSON.stringify(analysisResult?.blocks || [])} ${caseTitle}`;

    const knownTechniques: MitreTechniqueRef[] = [
      { id: "T1059.001", name: "Command and Scripting Interpreter: PowerShell", tactic: "Execution" },
      { id: "T1003.001", name: "OS Credential Dumping: LSASS Memory", tactic: "Credential Access" },
      { id: "T1053.005", name: "Scheduled Task/Job: Scheduled Task", tactic: "Persistence" },
      { id: "T1027", name: "Obfuscated Files or Information", tactic: "Defense Evasion" },
      { id: "T1055", name: "Process Injection", tactic: "Defense Evasion" },
      { id: "T1082", name: "System Information Discovery", tactic: "Discovery" },
      { id: "T1071.001", name: "Application Layer Protocol: Web Protocols", tactic: "Command and Control" },
      { id: "T1105", name: "Ingress Tool Transfer", tactic: "Command and Control" }
    ];

    knownTechniques.forEach((tech) => {
      if (textToScan.includes(tech.id) || textToScan.toLowerCase().includes(tech.name.toLowerCase().split(":")[0])) {
        if (!techniques.some((t) => t.id === tech.id)) {
          techniques.push(tech);
        }
      }
    });

    if (techniques.length === 0) {
      techniques = [
        { id: "T1059.001", name: "PowerShell Script Execution", tactic: "Execution" },
        { id: "T1003.001", name: "LSASS Memory Scraping", tactic: "Credential Access" }
      ];
    }
  }

  // 5. Extract Recommended Remediation Steps
  let remediation: string[] = customRemediation || [];
  if (remediation.length === 0 && threatValidation?.detection?.recommendations) {
    remediation = threatValidation.detection.recommendations.map((r) => `${r.recommendation} (${r.priority} Priority): ${r.reason}`);
  }
  if (remediation.length === 0 && analysisResult?.report?.recommendations && analysisResult.report.recommendations.length > 0) {
    remediation = analysisResult.report.recommendations;
  }
  if (remediation.length === 0) {
    remediation = [
      "Author and deploy enhanced YARA-L / SIGMA detection rule matching process command line parameters.",
      "Enable Microsoft Windows Event ID 4104 (ScriptBlock Logging) across all endpoint tiers.",
      "Integrate automated SOAR playbook trigger to initiate immediate host containment upon unverified memory access."
    ];
  }

  const idNumber = Math.floor(1000 + Math.random() * 9000);
  const now = new Date().toISOString();

  const newEntry: DetectionImprovementEntry = {
    id: `DET-IMP-${idNumber}`,
    caseId,
    caseTitle: caseTitle || `Case ${caseId}`,
    createdTimestamp: now,
    updatedTimestamp: now,
    verdictClassification: "False Negative",
    detectionRuleName: ruleName,
    missingTelemetry,
    detectionGap: gapText,
    mitreTechniques: techniques,
    recommendedRemediation: remediation,
    priority: customPriority || (analysisResult?.report?.severity as "Low" | "Medium" | "High" | "Critical") || "High",
    status: "New",
    assignedEngineer: "SOC Detection Engineering"
  };

  return saveDetectionImprovement(newEntry);
}
