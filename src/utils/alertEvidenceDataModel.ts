import { recordActivityEvent } from "./activityTracker";

export interface RawTelemetryReference {
  rawLogId: string;
  sourceSystem: string;
  ingestionPipeline: string;
  rawPayloadSnippet: string;
  receivedTimestamp: string;
  hashOrSignature?: string;
}

export interface AlertEvidence {
  evidenceId: string;
  originalEventTimestamp: string; // ISO 8601 (Authoritative observed time)
  firstSeenTimestamp: string;
  lastSeenTimestamp: string;
  telemetrySource: string; // e.g., "Sysmon / EventID 1", "Palo Alto NGFW", "AWS CloudTrail"
  eventIdRecordId: string;
  detectionId: string;
  detectionRule: string;
  
  // Normalized Entities & Context
  hostDevice?: string;
  userAccount?: string;
  sourceIP?: string;
  destinationIP?: string;
  domain?: string;
  url?: string;
  fileHash?: string;
  process?: string;
  parentProcess?: string;
  commandLine?: string;
  
  // Raw Telemetry Link & Provenance
  originalTelemetryRef: RawTelemetryReference;
  evidenceConfidence: "HIGH" | "MEDIUM" | "LOW";
  evidenceRelevance: "CRITICAL" | "PRIMARY_SUPPORTING" | "CONTEXTUAL";
  
  // Integrity flag
  isObservedFact: true; // Strictly true. Cannot be generated solely by AI
}

export interface AlertObject {
  alertId: string;
  detectionId: string;
  ruleName: string;
  ruleVersion: string;
  severity: "INFORMATIONAL" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  confidence: "HIGH" | "MEDIUM" | "LOW";
  detectionRationale: string;
  status: "NEW" | "TRIAGED" | "CONVERTED_TO_CASE" | "SUPPRESSED" | "FALSE_POSITIVE";
  alertCreatedTimestamp: string;
  firstEvidenceTimestamp: string;
  lastEvidenceTimestamp: string;
  evidenceTimeRangeFormatted: string;
  source: string;
  associatedEntities: string[];
  evidenceIds: string[]; // References to AlertEvidence records
  linkedCaseId?: string;
}

export interface IncidentCaseComposition {
  caseId: string;
  caseTitle: string;
  caseCreationTimestamp: string;
  caseStatus: "OPEN" | "IN_PROGRESS" | "CLOSED" | "PENDING_REVIEW";
  caseSeverity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  casePriority: "P1" | "P2" | "P3" | "P4";
  
  alerts: AlertObject[];
  evidenceInventory: AlertEvidence[];
  
  // Explicit Separated Timestamps
  timestamps: {
    earliestEventTimestamp: string;
    earliestEvidenceTimestamp: string;
    alertFirstSeenTimestamp: string;
    alertLastSeenTimestamp: string;
    alertCreatedTimestamp: string;
    caseCreatedTimestamp: string;
    investigationStartedTimestamp: string;
    caseClosedTimestamp?: string;
  };

  // Enrichment Configuration Anchoring
  enrichmentAnchor: {
    referenceTimestamp: string; // Defaults strictly to earliest alert/evidence timestamp
    windowBeforeMinutes: number; // e.g. 15
    windowAfterMinutes: number;  // e.g. 60
    windowFormatted: string;
    isCaseCreationUsedAsAnchor: boolean; // MUST BE FALSE for compliant cases
  };

  mitreAttackMappings: string[];
  investigationFindings: string[];
  responseActions: string[];
  finalVerdict?: string;
}

export type AlertEvidenceValidationCode =
  | "VALID"
  | "WARNING"
  | "TIMESTAMP_MISMATCH"
  | "EVIDENCE_MISSING"
  | "PROVENANCE_MISSING"
  | "CASE_DELAY_EXCEEDED"
  | "ENRICHMENT_TIME_MISMATCH"
  | "INVALID_ALERT_STRUCTURE";

export interface AlertEvidenceValidationResult {
  validationId: string;
  timestamp: string;
  caseId: string;
  status: AlertEvidenceValidationCode;
  isCompliant: boolean;

  // Delays
  caseCreationDelayMinutes: number;
  caseCreationDelayFormatted: string;
  evidenceToCaseDelayMinutes: number;
  evidenceToCaseDelayFormatted: string;
  configuredThresholdHours: number;
  delayExceededByFormatted?: string;

  // Specific Validation Check Flags
  checks: {
    hierarchyIntegrity: boolean;
    provenancePreserved: boolean;
    timestampsSeparated: boolean;
    enrichmentAnchoredToEventTime: boolean;
    aiEvidenceInferenceViolation: boolean; // Must be false
    missingTimestampsRetained: boolean;
  };

  // Findings & Explanation
  findings: string[];
  remediationAdvice: string[];
  aiInvestigationBasisDisclaimer: string;
}

const STORAGE_KEY_PHASE18_CONFIG = "soc_alert_evidence_phase18_config";

export interface AlertEvidenceConfig {
  thresholdHours: number; // default 9
  strictEnrichmentAnchoring: boolean; // default true
  disallowAiAsEvidence: boolean; // default true
  requireProvenanceTracing: boolean; // default true
}

export const DEFAULT_PHASE18_CONFIG: AlertEvidenceConfig = {
  thresholdHours: 9,
  strictEnrichmentAnchoring: true,
  disallowAiAsEvidence: true,
  requireProvenanceTracing: true
};

export function loadPhase18Config(): AlertEvidenceConfig {
  try {
    const item = localStorage.getItem(STORAGE_KEY_PHASE18_CONFIG);
    if (item) return { ...DEFAULT_PHASE18_CONFIG, ...JSON.parse(item) };
  } catch (err) {
    console.warn("Failed to load Phase 18 config:", err);
  }
  return DEFAULT_PHASE18_CONFIG;
}

export function savePhase18Config(cfg: AlertEvidenceConfig): void {
  try {
    localStorage.setItem(STORAGE_KEY_PHASE18_CONFIG, JSON.stringify(cfg));
  } catch (err) {
    console.warn("Failed to save Phase 18 config:", err);
  }
}

export function formatDurationMinutes(mins: number): string {
  if (isNaN(mins) || mins < 0) return "N/A";
  const h = Math.floor(mins / 60);
  const m = Math.round(mins % 60);
  if (h === 0) return `${m}m`;
  if (m === 0) return `${h}h`;
  return `${h}h ${m}m`;
}

/**
 * Generates preloaded Incident Case Composition with full Alert -> Evidence hierarchy
 */
export function getCompositionForCase(caseId: string): IncidentCaseComposition {
  if (caseId === "vertivco_yomal") {
    const rawEventTime = "2026-07-30T07:08:13.000Z";
    const ev1Time = "2026-07-30T07:10:00.000Z";
    const ev2Time = "2026-07-30T07:12:30.000Z";
    const alert1Time = "2026-07-30T07:15:00.000Z";
    const caseTime = "2026-07-30T18:30:00.000Z"; // 11h 15m delay -> Exceeds 9h SLA

    const ev1: AlertEvidence = {
      evidenceId: "EVD-8812-SYS",
      originalEventTimestamp: rawEventTime,
      firstSeenTimestamp: rawEventTime,
      lastSeenTimestamp: ev1Time,
      telemetrySource: "Microsoft Defender for Endpoint / Sysmon Event ID 1",
      eventIdRecordId: "EVT-SYS-2026-90112",
      detectionId: "DET-YOMAL-01",
      detectionRule: "Win32_Trojan_Yomal_Execution_Rule_v2.1",
      hostDevice: "GB-L-2R1X9T3",
      userAccount: "VERTIV\\a_smith",
      sourceIP: "10.240.12.88",
      destinationIP: "194.9.109.20",
      domain: "c2-yomal-drop.net",
      process: "powershell.exe",
      parentProcess: "wmiprvse.exe",
      commandLine: "powershell.exe -e aQBlAHgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQ... [Yomal Stager Payload]",
      fileHash: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      originalTelemetryRef: {
        rawLogId: "RAW-MDE-992112-SYS1",
        sourceSystem: "Microsoft Defender Endpoint Agent v10.82",
        ingestionPipeline: "Vertiv Chronicle SIEM Ingestion Feed #4",
        rawPayloadSnippet: `{"UtcTime":"2026-07-30 07:08:13.000","ProcessId":"4812","Image":"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe","CommandLine":"powershell.exe -e aQBlAHgA...","User":"VERTIV\\\\a_smith"}`,
        receivedTimestamp: "2026-07-30T07:08:15.000Z",
        hashOrSignature: "SHA256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
      },
      evidenceConfidence: "HIGH",
      evidenceRelevance: "CRITICAL",
      isObservedFact: true
    };

    const ev2: AlertEvidence = {
      evidenceId: "EVD-8813-NET",
      originalEventTimestamp: ev1Time,
      firstSeenTimestamp: ev1Time,
      lastSeenTimestamp: ev2Time,
      telemetrySource: "Palo Alto Networks Cortex XDR / Traffic Log",
      eventIdRecordId: "PAN-TRF-900128",
      detectionId: "DET-YOMAL-02",
      detectionRule: "C2_Outbound_Malicious_IP_Match",
      hostDevice: "GB-L-2R1X9T3",
      userAccount: "VERTIV\\a_smith",
      sourceIP: "10.240.12.88",
      destinationIP: "194.9.109.20",
      domain: "c2-yomal-drop.net",
      url: "http://c2-yomal-drop.net/stage2/beacon.php",
      fileHash: "5f4dcc3b5aa765d61d8327deb882cf99",
      originalTelemetryRef: {
        rawLogId: "RAW-PAN-900128",
        sourceSystem: "PAN-OS Gateway 10.2",
        ingestionPipeline: "Splunk Heavy Forwarder 02",
        rawPayloadSnippet: `{"syslog_time":"2026-07-30T07:10:00Z","src_ip":"10.240.12.88","dst_ip":"194.9.109.20","dst_port":443,"bytes_sent":4096}`,
        receivedTimestamp: "2026-07-30T07:10:05.000Z"
      },
      evidenceConfidence: "HIGH",
      evidenceRelevance: "PRIMARY_SUPPORTING",
      isObservedFact: true
    };

    const alert1: AlertObject = {
      alertId: "ALT-YOMAL-7739",
      detectionId: "DET-YOMAL-01",
      ruleName: "Trojan:Win32/Yomal!rfn Execution & C2 Beacon",
      ruleVersion: "v2.1",
      severity: "CRITICAL",
      confidence: "HIGH",
      detectionRationale: "Execution of obfuscated PowerShell via WMI parent process immediately followed by encrypted outbound connection to known Yomal C2 IP 194.9.109.20.",
      status: "CONVERTED_TO_CASE",
      alertCreatedTimestamp: alert1Time,
      firstEvidenceTimestamp: rawEventTime,
      lastEvidenceTimestamp: ev2Time,
      evidenceTimeRangeFormatted: "07:08:13 – 07:12:30 UTC",
      source: "Microsoft Defender + Palo Alto XDR Correlation Engine",
      associatedEntities: ["GB-L-2R1X9T3", "VERTIV\\a_smith", "194.9.109.20"],
      evidenceIds: [ev1.evidenceId, ev2.evidenceId],
      linkedCaseId: "vertivco_yomal"
    };

    return {
      caseId: "vertivco_yomal",
      caseTitle: "Trojan:Win32/Yomal!rfn Intrusion on GB-L-2R1X9T3",
      caseCreationTimestamp: caseTime,
      caseStatus: "IN_PROGRESS",
      caseSeverity: "CRITICAL",
      casePriority: "P1",
      alerts: [alert1],
      evidenceInventory: [ev1, ev2],
      timestamps: {
        earliestEventTimestamp: rawEventTime,
        earliestEvidenceTimestamp: rawEventTime,
        alertFirstSeenTimestamp: rawEventTime,
        alertLastSeenTimestamp: ev2Time,
        alertCreatedTimestamp: alert1Time,
        caseCreatedTimestamp: caseTime,
        investigationStartedTimestamp: "2026-07-30T18:35:00.000Z"
      },
      enrichmentAnchor: {
        referenceTimestamp: rawEventTime, // Correctly anchored to 07:08:13 UTC
        windowBeforeMinutes: 15,
        windowAfterMinutes: 60,
        windowFormatted: "06:53:13 – 08:08:13 UTC (± 15m/60m around Alert Event)",
        isCaseCreationUsedAsAnchor: false
      },
      mitreAttackMappings: ["T1059.001 (PowerShell)", "T1047 (WMI)", "T1071.001 (Web Protocols C2)"],
      investigationFindings: [
        "PowerShell executed obfuscated script via WMI invocation at 07:08:13 UTC.",
        "Outbound C2 connection established to 194.9.109.20 at 07:10:00 UTC.",
        "Case creation in SOAR occurred at 18:30:00 UTC (11h 21m delay)."
      ],
      responseActions: [
        "Isolate host GB-L-2R1X9T3 from network via EDR Egress rule.",
        "Block IP 194.9.109.20 at Palo Alto Edge Firewall."
      ]
    };
  }

  if (caseId === "fin7_intrusion") {
    const rawEventTime = "2026-07-31T20:00:00.000Z";
    const alert1Time = "2026-07-31T20:15:00.000Z";
    const caseTime = "2026-08-01T22:15:00.000Z"; // 26h delay

    const ev1: AlertEvidence = {
      evidenceId: "EVD-FIN7-MEM",
      originalEventTimestamp: rawEventTime,
      firstSeenTimestamp: rawEventTime,
      lastSeenTimestamp: "2026-07-31T20:05:00.000Z",
      telemetrySource: "CrowdStrike Falcon / EDR Memory Sensor",
      eventIdRecordId: "CS-MEM-2026-88012",
      detectionId: "DET-FIN7-INJ",
      detectionRule: "FIN7_Memory_Shellcode_Injection_Pattern",
      hostDevice: "FINANCE-SRV-01",
      userAccount: "CORP\\svc_sql",
      process: "sqlservr.exe",
      commandLine: "C:\\Program Files\\Microsoft SQL Server\\sqlservr.exe",
      fileHash: "8743b52063cd84097a65d1633f5c74f5",
      originalTelemetryRef: {
        rawLogId: "RAW-CS-FIN7-88012",
        sourceSystem: "CrowdStrike Falcon Sensor v6.42",
        ingestionPipeline: "SIEM EDR Stream 1",
        rawPayloadSnippet: `{"event_simpleName":"ProcessInjected","ProcessId":1104,"TargetProcessId":1104,"InjectingProcess":"powershell.exe"}`,
        receivedTimestamp: "2026-07-31T20:00:05.000Z"
      },
      evidenceConfidence: "HIGH",
      evidenceRelevance: "CRITICAL",
      isObservedFact: true
    };

    const alert1: AlertObject = {
      alertId: "ALT-FIN7-9041",
      detectionId: "DET-FIN7-INJ",
      ruleName: "FIN7 Shellcode Injection into SQL Server Process",
      ruleVersion: "v1.4",
      severity: "CRITICAL",
      confidence: "HIGH",
      detectionRationale: "Reflective DLL injection detected in sqlservr.exe matching FIN7 weaponized loader signature.",
      status: "CONVERTED_TO_CASE",
      alertCreatedTimestamp: alert1Time,
      firstEvidenceTimestamp: rawEventTime,
      lastEvidenceTimestamp: "2026-07-31T20:05:00.000Z",
      evidenceTimeRangeFormatted: "20:00:00 – 20:05:00 UTC",
      source: "CrowdStrike Falcon EDR Sensor",
      associatedEntities: ["FINANCE-SRV-01", "CORP\\svc_sql"],
      evidenceIds: [ev1.evidenceId],
      linkedCaseId: "fin7_intrusion"
    };

    return {
      caseId: "fin7_intrusion",
      caseTitle: "FIN7 Memory Stager Injection on FINANCE-SRV-01",
      caseCreationTimestamp: caseTime,
      caseStatus: "OPEN",
      caseSeverity: "CRITICAL",
      casePriority: "P1",
      alerts: [alert1],
      evidenceInventory: [ev1],
      timestamps: {
        earliestEventTimestamp: rawEventTime,
        earliestEvidenceTimestamp: rawEventTime,
        alertFirstSeenTimestamp: rawEventTime,
        alertLastSeenTimestamp: "2026-07-31T20:05:00.000Z",
        alertCreatedTimestamp: alert1Time,
        caseCreatedTimestamp: caseTime,
        investigationStartedTimestamp: "2026-08-01T22:30:00.000Z"
      },
      enrichmentAnchor: {
        referenceTimestamp: rawEventTime,
        windowBeforeMinutes: 15,
        windowAfterMinutes: 60,
        windowFormatted: "19:45 – 21:00 UTC (July 31) (± 15m/60m around Event)",
        isCaseCreationUsedAsAnchor: false
      },
      mitreAttackMappings: ["T1055 (Process Injection)", "T1059.001 (PowerShell)"],
      investigationFindings: [
        "Memory injection into sqlservr.exe detected at 20:00:00 UTC on July 31.",
        "Case creation was delayed until August 1 at 22:15:00 UTC (26h 15m SLA breach)."
      ],
      responseActions: [
        "Kill process sqlservr.exe PID 1104.",
        "Force account password reset for CORP\\svc_sql."
      ]
    };
  }

  // Generic case fallback
  const now = new Date();
  const rawEventTime = new Date(now.getTime() - 10 * 3600 * 1000).toISOString();
  const alertTime = new Date(now.getTime() - 9.8 * 3600 * 1000).toISOString();
  const caseTime = now.toISOString();

  const ev1: AlertEvidence = {
    evidenceId: `EVD-GEN-${caseId.toUpperCase()}`,
    originalEventTimestamp: rawEventTime,
    firstSeenTimestamp: rawEventTime,
    lastSeenTimestamp: alertTime,
    telemetrySource: "SOC Telemetry Pipeline / Generic Ingestion Engine",
    eventIdRecordId: "EVT-GEN-1002",
    detectionId: `DET-GEN-${caseId.toUpperCase()}`,
    detectionRule: "Generic_Security_Anomaly_Rule",
    hostDevice: "WORKSTATION-01",
    userAccount: "USER\\analyst",
    originalTelemetryRef: {
      rawLogId: "RAW-GEN-01",
      sourceSystem: "Generic Ingestion Feed",
      ingestionPipeline: "Pipeline Ingress",
      rawPayloadSnippet: `{"timestamp":"${rawEventTime}","event":"Security Anomaly"}`,
      receivedTimestamp: rawEventTime
    },
    evidenceConfidence: "MEDIUM",
    evidenceRelevance: "PRIMARY_SUPPORTING",
    isObservedFact: true
  };

  const alert1: AlertObject = {
    alertId: `ALT-GEN-${caseId.toUpperCase()}`,
    detectionId: `DET-GEN-${caseId.toUpperCase()}`,
    ruleName: "Generic Security Anomaly Alert",
    ruleVersion: "v1.0",
    severity: "HIGH",
    confidence: "MEDIUM",
    detectionRationale: "Observed anomalous telemetry stream requiring analyst triage.",
    status: "CONVERTED_TO_CASE",
    alertCreatedTimestamp: alertTime,
    firstEvidenceTimestamp: rawEventTime,
    lastEvidenceTimestamp: alertTime,
    evidenceTimeRangeFormatted: "10h ago",
    source: "SOC Pipeline Correlation Engine",
    associatedEntities: ["WORKSTATION-01", "USER\\analyst"],
    evidenceIds: [ev1.evidenceId],
    linkedCaseId: caseId
  };

  return {
    caseId,
    caseTitle: `SOC Investigation Case: ${caseId}`,
    caseCreationTimestamp: caseTime,
    caseStatus: "OPEN",
    caseSeverity: "HIGH",
    casePriority: "P2",
    alerts: [alert1],
    evidenceInventory: [ev1],
    timestamps: {
      earliestEventTimestamp: rawEventTime,
      earliestEvidenceTimestamp: rawEventTime,
      alertFirstSeenTimestamp: rawEventTime,
      alertLastSeenTimestamp: alertTime,
      alertCreatedTimestamp: alertTime,
      caseCreatedTimestamp: caseTime,
      investigationStartedTimestamp: new Date(now.getTime() + 5 * 60000).toISOString()
    },
    enrichmentAnchor: {
      referenceTimestamp: rawEventTime,
      windowBeforeMinutes: 15,
      windowAfterMinutes: 60,
      windowFormatted: "Anchored to Original Telemetry Timestamp",
      isCaseCreationUsedAsAnchor: false
    },
    mitreAttackMappings: ["T1001 (Data Obfuscation)"],
    investigationFindings: ["Generic anomaly alert ingested and converted into case container."],
    responseActions: ["Perform standard SOC incident triage playbook."]
  };
}

/**
 * Validates the Alert -> Evidence -> Incident/Case Composition & Data Integrity
 */
export function validateAlertEvidenceComposition(
  composition: IncidentCaseComposition,
  customConfig?: AlertEvidenceConfig
): AlertEvidenceValidationResult {
  const config = customConfig || loadPhase18Config();
  const findings: string[] = [];
  const remediationAdvice: string[] = [];

  const caseCreationMs = new Date(composition.caseCreationTimestamp).getTime();
  const earliestEvidenceMs = new Date(composition.timestamps.earliestEvidenceTimestamp).getTime();
  const alertFirstSeenMs = new Date(composition.timestamps.alertFirstSeenTimestamp).getTime();

  // Delays
  const caseCreationDelayMins = Math.round((caseCreationMs - alertFirstSeenMs) / 60000);
  const evidenceToCaseDelayMins = Math.round((caseCreationMs - earliestEvidenceMs) / 60000);

  const thresholdMins = config.thresholdHours * 60;
  const isDelayExceeded = caseCreationDelayMins > thresholdMins || evidenceToCaseDelayMins > thresholdMins;

  // Individual Check Flags
  let hierarchyIntegrity = true;
  let provenancePreserved = true;
  let timestampsSeparated = true;
  let enrichmentAnchoredToEventTime = !composition.enrichmentAnchor.isCaseCreationUsedAsAnchor;
  let aiEvidenceInferenceViolation = false;
  let missingTimestampsRetained = true;

  // Check 1: Hierarchy Integrity
  if (!composition.alerts || composition.alerts.length === 0) {
    hierarchyIntegrity = false;
    findings.push("INVALID_ALERT_STRUCTURE: Case contains no linked Alert Objects.");
  }

  if (!composition.evidenceInventory || composition.evidenceInventory.length === 0) {
    hierarchyIntegrity = false;
    findings.push("EVIDENCE_MISSING: Case contains no linked Alert Evidence records.");
  }

  // Check 2: Evidence Provenance
  for (const ev of composition.evidenceInventory || []) {
    if (!ev.originalTelemetryRef || !ev.originalTelemetryRef.rawPayloadSnippet) {
      provenancePreserved = false;
      findings.push(`PROVENANCE_MISSING: Evidence record ${ev.evidenceId} lacks raw telemetry reference or payload snippet.`);
    }
    // Verify rule 1: Evidence must never be created solely from AI conclusion
    if (ev.isObservedFact !== true) {
      aiEvidenceInferenceViolation = true;
      findings.push(`AI_EVIDENCE_INFERENCE_VIOLATION: Evidence record ${ev.evidenceId} was generated from AI inference rather than raw observed telemetry.`);
    }
  }

  // Check 3: Timestamp Separation
  if (
    composition.caseCreationTimestamp === composition.timestamps.earliestEventTimestamp ||
    composition.caseCreationTimestamp === composition.timestamps.alertCreatedTimestamp
  ) {
    timestampsSeparated = false;
    findings.push("TIMESTAMP_MISMATCH: System substituted Case Created Time for Event or Alert Timestamp.");
  }

  // Check 4: Inverted Timestamp Integrity
  if (caseCreationMs < earliestEvidenceMs) {
    findings.push("TIMESTAMP_MISMATCH: Case Creation Timestamp precedes Earliest Evidence Timestamp (Inverted Clock Skew).");
  }

  // Check 5: Delay Exceeded
  if (isDelayExceeded) {
    const exceededMins = caseCreationDelayMins - thresholdMins;
    findings.push(
      `CASE_DELAY_EXCEEDED: Case creation was delayed by ${formatDurationMinutes(caseCreationDelayMins)} after first Alert Evidence (Exceeded threshold of ${config.thresholdHours}h by ${formatDurationMinutes(exceededMins)}).`
    );
    remediationAdvice.push(
      `Confirm that host/network enrichment queries use the Alert Evidence time window (${composition.enrichmentAnchor.windowFormatted}) rather than the Case Creation Timestamp (${composition.caseCreationTimestamp}).`
    );
  }

  // Check 6: Enrichment Time Anchoring
  if (!enrichmentAnchoredToEventTime) {
    findings.push("ENRICHMENT_TIME_MISMATCH: Enrichment was erroneously configured to anchor to Case Creation Time rather than Alert Evidence Window.");
    remediationAdvice.push("Re-anchor SIEM, EDR, and Threat Intel lookup tools to the earliest Alert Evidence timestamp.");
  }

  // Determine Overall Status Code
  let status: AlertEvidenceValidationCode = "VALID";
  let isCompliant = true;

  if (aiEvidenceInferenceViolation || !provenancePreserved) {
    status = "PROVENANCE_MISSING";
    isCompliant = false;
  } else if (!hierarchyIntegrity) {
    status = "INVALID_ALERT_STRUCTURE";
    isCompliant = false;
  } else if (!timestampsSeparated) {
    status = "TIMESTAMP_MISMATCH";
    isCompliant = false;
  } else if (!enrichmentAnchoredToEventTime) {
    status = "ENRICHMENT_TIME_MISMATCH";
    isCompliant = false;
  } else if (isDelayExceeded) {
    status = "CASE_DELAY_EXCEEDED";
    isCompliant = false; // Warning state
  }

  if (findings.length === 0) {
    findings.push("VALID — Alert-Evidence-Incident hierarchy, timestamp separation, and provenance verified.");
    remediationAdvice.push("No corrective action required. Data model integrity fully compliant.");
  }

  // AI Investigation Disclaimer text
  const aiInvestigationBasisDisclaimer = `AI Investigation Anchor: Analysis anchored strictly to Alert Evidence time range (${composition.timestamps.earliestEventTimestamp} – ${composition.timestamps.alertLastSeenTimestamp}). Case creation timestamp (${composition.caseCreationTimestamp}) was NOT used as primary event reference. Observed raw telemetry facts are separated from AI analytical inferences.`;

  // Log activity
  try {
    recordActivityEvent({
      eventType: "investigation_updated",
      source: "SYSTEM",
      entityType: "Investigation",
      entityId: composition.caseId,
      entityName: `Phase 18 Alert-Evidence Validation (${status})`,
      metadata: {
        status,
        caseCreationDelayFormatted: formatDurationMinutes(caseCreationDelayMins),
        evidenceCount: composition.evidenceInventory.length,
        alertCount: composition.alerts.length
      }
    });
  } catch (e) {}

  return {
    validationId: `val_p18_${Date.now()}`,
    timestamp: new Date().toISOString(),
    caseId: composition.caseId,
    status,
    isCompliant,
    caseCreationDelayMinutes: caseCreationDelayMins,
    caseCreationDelayFormatted: formatDurationMinutes(caseCreationDelayMins),
    evidenceToCaseDelayMinutes: evidenceToCaseDelayMins,
    evidenceToCaseDelayFormatted: formatDurationMinutes(evidenceToCaseDelayMins),
    configuredThresholdHours: config.thresholdHours,
    delayExceededByFormatted: isDelayExceeded ? formatDurationMinutes(caseCreationDelayMins - thresholdMins) : undefined,
    checks: {
      hierarchyIntegrity,
      provenancePreserved,
      timestampsSeparated,
      enrichmentAnchoredToEventTime,
      aiEvidenceInferenceViolation,
      missingTimestampsRetained
    },
    findings,
    remediationAdvice,
    aiInvestigationBasisDisclaimer
  };
}
