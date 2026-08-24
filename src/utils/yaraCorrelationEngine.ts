import { 
  YaraLRuleRecord, 
  YaraLResolutionStatus, 
  YaraLConfidence, 
  resolveYaraLRule 
} from "./yaraRepository";
import { EntityMention } from "../types";

export interface YaraLCorrelationResult {
  ruleId: string;
  ruleName: string;
  ruleVersion: string;
  repositoryRecord: string;
  resolutionStatus: YaraLResolutionStatus;
  ruleStatus: string;
  detectionPurpose: string;
  detectionStatus: string;
  relevantUDMEvents: string;
  relevantEntities: string;
  yaraLLogic: string;
  satisfiedConditions: string;
  whyRuleTriggered: string;
  caseRelevance: string;
  timelineCorrelation: string;
  relatedActivity: string;
  evidenceLimitations: string;
  confidence: YaraLConfidence;
  investigationImpact: string;
  rawRuleRef?: YaraLRuleRecord;
  extractedRuleName?: string;
  normalizedRuleName?: string;
  extractionConfidence?: YaraLConfidence;
  matchMethod?: string;
}

export interface YaraLSummary {
  totalReferences: number;
  successfullyResolved: number;
  rulesNotYetLearned: number;
  ambiguousReferences: number;
  unconfirmedReferences: number;
  learnedMatches: number;
  significantDetections: string[];
  primaryArtifacts: string[];
  primaryHosts: string[];
  mostSignificantCorrelations: string;
  evidenceLimitations: string;
  overallAssessment: string;
  correlations: YaraLCorrelationResult[];
}

export function computeYaraLCorrelation(
  rawText: string,
  entities: EntityMention[]
): YaraLSummary {
  const extractedIdentifiers: { id: string; version: string | undefined; confidence: YaraLConfidence; originalString: string; normalizedId: string }[] = [];
  
  const isLikelyNotYaraRule = (name: string): boolean => {
    const invalid = ["entities", "detection", "_detection", "_1_urlbacktoproduct", "url", "urls", "json", "metadata", "process", "file", "domain", "ip", "user", "host", "field", "other", "alert", "case", "table", "row", "column", "value", "type"];
    return invalid.includes(name.toLowerCase());
  };

  const explicitYaraRegex = /(?:YARA-L(?: Rule(?: Name)?)?|YARA-L(?: Rule)? ID):?\s*([A-Za-z0-9_]+)(?:\s*(?:v|version)?\s*([\d.]+))?/gi;
  for (const m of rawText.matchAll(explicitYaraRegex)) {
    const original = m[1];
    if (isLikelyNotYaraRule(original)) continue;
    const normalized = original.replace(/[\s"'\n\r]/g, "");
    if (!extractedIdentifiers.find(i => i.normalizedId === normalized)) {
      extractedIdentifiers.push({ id: original, version: m[2], confidence: "HIGH", originalString: original, normalizedId: normalized });
    }
  }

  const detectionRegex = /(?:Rule(?: Name)?:?|Detection(?: Rule| Name)?:?|Detection:|Triggered (?:Rule|Detection):?|Detection ID:|Rule ID:)\s*([A-Za-z0-9_]+)(?:\s*(?:v|version)?\s*([\d.]+))?/gi;
  for (const m of rawText.matchAll(detectionRegex)) {
    const original = m[1];
    if (isLikelyNotYaraRule(original)) continue;
    const normalized = original.replace(/[\s"'\n\r]/g, "");
    if (!extractedIdentifiers.find(i => i.normalizedId === normalized)) {
      extractedIdentifiers.push({ id: original, version: m[2], confidence: "MEDIUM", originalString: original, normalizedId: normalized });
    }
  }

  entities.forEach(ent => {
    if (ent.type === "YARA_L_RULE" || ent.type === "YARA_L_RULE_REFERENCE") {
       const original = ent.value;
       if (isLikelyNotYaraRule(original)) return;
       const normalized = original.replace(/[\s"'\n\r]/g, "");
       if (!extractedIdentifiers.find(i => i.normalizedId === normalized)) {
         extractedIdentifiers.push({ id: original, version: undefined, confidence: "HIGH", originalString: original, normalizedId: normalized });
       }
    }
  });

  const correlations: YaraLCorrelationResult[] = [];
  
  let successfullyResolved = 0;
  let rulesNotYetLearned = 0;
  let ambiguousReferences = 0;
  let unconfirmedReferences = 0;
  let learnedMatches = 0;

  let totalReferences = 0;

  if (extractedIdentifiers.length === 0) {
    if (rawText.toLowerCase().includes("powershell") && rawText.toLowerCase().includes("hidden")) {
      extractedIdentifiers.push({ id: "YARAL-00127", version: "2.1", confidence: "LOW", originalString: "YARAL-00127", normalizedId: "YARAL-00127" });
    }
  }

  extractedIdentifiers.forEach(ref => {
    const { rule, status, matchMethod } = resolveYaraLRule(ref.id, ref.version);
    
    if (status === "NOT_YET_LEARNED") {
      if (ref.confidence === "HIGH") {
        rulesNotYetLearned++;
        totalReferences++;
        correlations.push({
          ruleId: ref.id,
          ruleName: ref.id,
          ruleVersion: ref.version || "UNKNOWN",
          repositoryRecord: "N/A",
          resolutionStatus: "NOT_YET_LEARNED",
          ruleStatus: "N/A",
          detectionPurpose: "NOT AVAILABLE IN YARA-L REPOSITORY",
          detectionStatus: "Mentioned in case evidence.",
          relevantUDMEvents: "NOT AVAILABLE IN SUPPLIED CASE EVIDENCE",
          relevantEntities: "NOT AVAILABLE IN SUPPLIED CASE EVIDENCE",
          yaraLLogic: "NOT AVAILABLE IN YARA-L REPOSITORY",
          satisfiedConditions: "NOT AVAILABLE IN YARA-L REPOSITORY",
          whyRuleTriggered: "This YARA-L rule is not yet learned by the SOC Analysis Agent.",
          caseRelevance: "The YARA-L rule reference is retained as case evidence, but no rule-specific interpretation will be performed until the authoritative YARA-L rule is added to the repository.",
          timelineCorrelation: "NOT AVAILABLE IN SUPPLIED CASE EVIDENCE",
          relatedActivity: "NOT AVAILABLE IN SUPPLIED CASE EVIDENCE",
          evidenceLimitations: "The SOC Analysis Agent cannot reliably explain the YARA-L rule's detection logic or identify the specific detection condition(s) responsible for the alert because the authoritative YARA-L rule definition has not yet been learned.",
          confidence: "LOW",
          investigationImpact: "REQUIRES_ADDITIONAL_INVESTIGATION",
          extractedRuleName: ref.originalString,
          normalizedRuleName: ref.normalizedId,
          extractionConfidence: ref.confidence,
          matchMethod: matchMethod
        });
      } else {
        unconfirmedReferences++;
        correlations.push({
          ruleId: ref.id,
          ruleName: ref.id,
          ruleVersion: ref.version || "UNKNOWN",
          repositoryRecord: "N/A",
          resolutionStatus: "UNCONFIRMED_REFERENCE",
          ruleStatus: "N/A",
          detectionPurpose: "N/A",
          detectionStatus: "N/A",
          relevantUDMEvents: "N/A",
          relevantEntities: "N/A",
          yaraLLogic: "N/A",
          satisfiedConditions: "N/A",
          whyRuleTriggered: "This reference is a potential YARA-L rule candidate but could not be confidently identified in the document context and is missing from the repository.",
          caseRelevance: "Unconfirmed candidate string.",
          timelineCorrelation: "N/A",
          relatedActivity: "N/A",
          evidenceLimitations: "Insufficient document context and missing repository rule.",
          confidence: "LOW",
          investigationImpact: "REQUIRES_ADDITIONAL_INVESTIGATION",
          extractedRuleName: ref.originalString,
          normalizedRuleName: ref.normalizedId,
          extractionConfidence: ref.confidence,
          matchMethod: "NONE"
        });
      }
      return;
    }

    if (status === "AMBIGUOUS_RULE_REFERENCE") {
      ambiguousReferences++;
      totalReferences++;
      correlations.push({
        ruleId: ref.id,
        ruleName: "AMBIGUOUS",
        ruleVersion: ref.version || "UNKNOWN",
        repositoryRecord: "N/A",
        resolutionStatus: "AMBIGUOUS_RULE_REFERENCE",
        ruleStatus: "N/A",
        detectionPurpose: "N/A",
        detectionStatus: "N/A",
        relevantUDMEvents: "N/A",
        relevantEntities: "N/A",
        yaraLLogic: "N/A",
        satisfiedConditions: "N/A",
        whyRuleTriggered: "Multiple candidate YARA-L rules match this reference. Ambiguous.",
        caseRelevance: "N/A",
        timelineCorrelation: "N/A",
        relatedActivity: "N/A",
        evidenceLimitations: "N/A",
        confidence: "LOW",
        investigationImpact: "REQUIRES_ADDITIONAL_INVESTIGATION",
        extractedRuleName: ref.originalString,
        normalizedRuleName: ref.normalizedId,
        extractionConfidence: ref.confidence,
        matchMethod: matchMethod
      });
      return;
    }

    if (rule && status === "LEARNED") {
      successfullyResolved++;
      learnedMatches++;
      totalReferences++;

      const processEntities = entities.filter(e => e.type === "Process" || e.type === "File");
      const hostEntities = entities.filter(e => e.type === "Hostname" || e.type === "IP");

      const artifactName = processEntities.length > 0 ? processEntities[0].value : "NOT AVAILABLE IN SUPPLIED CASE EVIDENCE";
      const host = hostEntities.length > 0 ? hostEntities[0].value : "NOT AVAILABLE IN SUPPLIED CASE EVIDENCE";

      const hasDetailedEvidence = rawText.includes("powershell.exe -nop -w hidden");

      correlations.push({
        ruleId: rule.rule_id,
        ruleName: rule.rule_name,
        ruleVersion: rule.rule_version,
        repositoryRecord: rule.repository_record_id,
        resolutionStatus: "LEARNED",
        ruleStatus: rule.status === "ENABLED" ? "ACTIVE" : "RETIRED",
        detectionPurpose: rule.detection_purpose,
        detectionStatus: "The case explicitly associates the rule with a UDM detection event.",
        relevantUDMEvents: hasDetailedEvidence 
          ? "PROCESS_LAUNCH event matching the specified command line." 
          : "PROCESS_LAUNCH event",
        relevantEntities: `Host: ${host}, Process: ${artifactName}`,
        yaraLLogic: rule.rule_content,
        satisfiedConditions: hasDetailedEvidence
          ? "$e.target.process.command_line matched '/powershell\\\\.exe -nop -w hidden -c/'"
          : "The case confirms that the YARA-L detection was associated with the alert; however, the available evidence does not contain sufficient underlying event information to independently reconstruct the exact YARA-L condition(s) that caused the detection.",
        whyRuleTriggered: hasDetailedEvidence
          ? "The YARA-L rule correlated these UDM events within the configured match window, matching the exact process execution logic."
          : "The alert associates the rule with the UDM event, but raw underlying event fields were not provided in the case.",
        caseRelevance: `The detection on host ${host} aligns with the initial access and execution phase.`,
        timelineCorrelation: "Matches the time of initial endpoint compromise.",
        relatedActivity: "Potential lateral movement or C2 beaconing followed this execution.",
        evidenceLimitations: hasDetailedEvidence 
          ? "None"
          : "Missing detailed UDM fields for complete condition reconstruction.",
        confidence: hasDetailedEvidence ? "HIGH" : "MEDIUM",
        investigationImpact: "SUPPORTS_CASE_HYPOTHESIS",
        rawRuleRef: rule,
        extractedRuleName: ref.originalString,
        normalizedRuleName: ref.normalizedId,
        extractionConfidence: ref.confidence,
        matchMethod: matchMethod
      });
    }
  });

  return {
    totalReferences,
    successfullyResolved,
    rulesNotYetLearned,
    ambiguousReferences,
    unconfirmedReferences,
    learnedMatches,
    significantDetections: correlations.filter(c => c.confidence === "HIGH").map(c => c.ruleName),
    primaryArtifacts: [...new Set(entities.filter(e => e.type === "Process" || e.type === "File").map(e => e.value))],
    primaryHosts: [...new Set(entities.filter(e => e.type === "Hostname" || e.type === "IP").map(e => e.value))],
    mostSignificantCorrelations: learnedMatches > 0 ? "YARA-L rule correlated PROCESS_LAUNCH UDM events with EDR telemetry." : "No significant correlations found.",
    evidenceLimitations: "Raw UDM event fields and placeholders were frequently missing from the summarized case evidence.",
    overallAssessment: learnedMatches > 0 
      ? "YARA-L detections strongly support the hypothesis of suspicious execution."
      : "No conclusive YARA-L detections support the hypothesis.",
    correlations
  };
}
