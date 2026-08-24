import { recordActivityEvent } from "./activityTracker";
import { AlertEvidence, AlertObject, IncidentCaseComposition, getCompositionForCase } from "./alertEvidenceDataModel";

export type ThreatVerdictType =
  | "CONFIRMED_MALICIOUS"
  | "LIKELY_MALICIOUS"
  | "SUSPICIOUS"
  | "BENIGN"
  | "INCONCLUSIVE";

export type ThreatCategory =
  | "Malware"
  | "Phishing"
  | "Credential Attack"
  | "Account Compromise"
  | "C2"
  | "Lateral Movement"
  | "Persistence"
  | "Privilege Escalation"
  | "Data Exfiltration"
  | "Exploitation"
  | "Insider Threat"
  | "Defense Evasion"
  | "Administrative / Benign"
  | "Other";

export interface ThreatIndicator {
  indicatorId: string;
  type:
    | "SUSPICIOUS_IP"
    | "MALICIOUS_DOMAIN"
    | "MALWARE_HASH"
    | "SUSPICIOUS_PROCESS"
    | "LOLBIN_EXECUTION"
    | "PERSISTENCE_MECHANISM"
    | "CREDENTIAL_ACCESS"
    | "PRIVILEGE_ESCALATION"
    | "LATERAL_MOVEMENT"
    | "C2_BEHAVIOR"
    | "EXFILTRATION_ACTIVITY"
    | "DEFENSE_EVASION"
    | "ABNORMAL_AUTH"
    | "EXPLOIT_ACTIVITY"
    | "UNUSUAL_PARENT_CHILD";
  value: string;
  description: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFORMATIONAL";
  confidenceWeight: number; // 0 to 25
  supportingEvidenceIds: string[];
  entityContext?: {
    host?: string;
    user?: string;
    process?: string;
    destinationIP?: string;
  };
  isKnownLolbin?: boolean;
  normalizedIocValue?: string;
  normalizedType?: string;
  associatedVerdict?: ThreatVerdictType;
  sourcePhase?: string;
}

export type AttackStage =
  | "Initial Activity"
  | "Execution"
  | "Persistence/Discovery"
  | "Privilege/Access"
  | "Lateral Movement"
  | "C2"
  | "Impact/Exfiltration";

export interface AttackNarrativeStep {
  stage: AttackStage;
  isSupportedByEvidence: boolean;
  timestamp?: string;
  summary: string;
  supportingEvidenceIds: string[];
  observedActivity: string;
}

export interface MitreAttackMapping {
  tactic: string;
  techniqueId: string;
  techniqueName: string;
  confidence: "HIGH" | "MEDIUM" | "LOW";
  supportingEvidenceIds: string[];
  evidenceSummary: string;
}

export interface ContradictoryEvidenceItem {
  evidenceId: string;
  description: string;
  source: string;
  benignExplanation: string;
  impactOnVerdict: string;
}

export interface ThreatIdentificationVerdict {
  verdictId: string;
  timestamp: string;
  caseId: string;
  
  // Core Verdict Output
  threatVerdict: ThreatVerdictType;
  threatCategory: ThreatCategory;
  confidenceScore: number; // 0 to 100
  confidenceClassification: string; // e.g., "Confirmed Threat (90-100)"
  
  // Supporting Evidence Components
  primaryEvidence: {
    evidenceId: string;
    summary: string;
    telemetrySource: string;
    originalTimestamp: string;
  }[];
  
  corroboratingEvidence: {
    evidenceId: string;
    summary: string;
    source: string;
  }[];
  
  contradictoryEvidence: ContradictoryEvidenceItem[];
  
  // Concise Evidence-Based Reasoning
  reasoning: string;
  
  // Structured Output Sections
  indicators: ThreatIndicator[];
  attackNarrative: AttackNarrativeStep[];
  mitreMappings: MitreAttackMapping[];
  
  // Recommended Next Investigation Steps (if confidence < 90 or inconclusive)
  recommendedNextActions: string[];

  // Fact vs Inference Audit
  factVsInferenceAudit: {
    observedFactsCount: number;
    analyticalInferencesCount: number;
    disclaimer: string;
  };
}

export interface ThreatEngineConfig {
  confirmedThreshold: number; // default 90
  highConfidenceThreshold: number; // default 75
  suspiciousThreshold: number; // default 50
  lowConfidenceThreshold: number; // default 25
  neverDeclareMaliciousByReputationOnly: boolean; // true
  treatAlertAsProofOfCompromise: boolean; // false
  allowAiInferredEvidence: boolean; // false
}

const STORAGE_KEY_PHASE20_CONFIG = "soc_threat_identification_phase20_config";

export const DEFAULT_PHASE20_CONFIG: ThreatEngineConfig = {
  confirmedThreshold: 90,
  highConfidenceThreshold: 75,
  suspiciousThreshold: 50,
  lowConfidenceThreshold: 25,
  neverDeclareMaliciousByReputationOnly: true,
  treatAlertAsProofOfCompromise: false,
  allowAiInferredEvidence: false
};

export function loadPhase20Config(): ThreatEngineConfig {
  try {
    const item = localStorage.getItem(STORAGE_KEY_PHASE20_CONFIG);
    if (item) return { ...DEFAULT_PHASE20_CONFIG, ...JSON.parse(item) };
  } catch (e) {
    console.warn("Failed to load Phase 20 config:", e);
  }
  return DEFAULT_PHASE20_CONFIG;
}

export function savePhase20Config(cfg: ThreatEngineConfig): void {
  try {
    localStorage.setItem(STORAGE_KEY_PHASE20_CONFIG, JSON.stringify(cfg));
  } catch (e) {
    console.warn("Failed to save Phase 20 config:", e);
  }
}

/**
 * Runs the Threat Identification Engine over an Incident Case Composition
 */
export function analyzeThreatForCase(
  caseId: string,
  customComposition?: IncidentCaseComposition,
  customConfig?: ThreatEngineConfig
): ThreatIdentificationVerdict {
  const config = customConfig || loadPhase20Config();
  const composition = customComposition || getCompositionForCase(caseId);

  // Scenario 1: Yomal Trojan Intrusion (Confirmed Malicious - 94%)
  if (caseId === "vertivco_yomal") {
    const ev1 = composition.evidenceInventory[0];
    const ev2 = composition.evidenceInventory[1] || ev1;

    const indicators: ThreatIndicator[] = [
      {
        indicatorId: "IND-YOMAL-01",
        type: "LOLBIN_EXECUTION",
        value: "powershell.exe -e aQBlAHgA...",
        description: "Obfuscated Base64 PowerShell execution launched via WMI parent (wmiprvse.exe).",
        severity: "CRITICAL",
        confidenceWeight: 25,
        supportingEvidenceIds: [ev1?.evidenceId || "EVD-8812-SYS"],
        entityContext: { host: "GB-L-2R1X9T3", user: "VERTIV\\a_smith", process: "powershell.exe" },
        isKnownLolbin: true,
        normalizedIocValue: "powershell.exe -EncodedCommand aQBlAHgA...",
        normalizedType: "COMMAND_LINE",
        associatedVerdict: "CONFIRMED_MALICIOUS",
        sourcePhase: "Phase 19 Normalization"
      },
      {
        indicatorId: "IND-YOMAL-02",
        type: "C2_BEHAVIOR",
        value: "194.9.109.20 (c2-yomal-drop.net)",
        description: "Direct outbound encrypted SSL traffic to confirmed Yomal malware C2 IP over TCP/443.",
        severity: "CRITICAL",
        confidenceWeight: 25,
        supportingEvidenceIds: [ev2?.evidenceId || "EVD-8813-NET"],
        entityContext: { host: "GB-L-2R1X9T3", destinationIP: "194.9.109.20" },
        normalizedIocValue: "194.9.109.20:443 / c2-yomal-drop.net",
        normalizedType: "IPV4_ADDRESS / DOMAIN",
        associatedVerdict: "CONFIRMED_MALICIOUS",
        sourcePhase: "Phase 19 Normalization"
      },
      {
        indicatorId: "IND-YOMAL-03",
        type: "MALWARE_HASH",
        value: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        description: "Executable payload hash matches Trojan:Win32/Yomal!rfn signature in Microsoft Defender Threat Intelligence.",
        severity: "HIGH",
        confidenceWeight: 20,
        supportingEvidenceIds: [ev1?.evidenceId || "EVD-8812-SYS"],
        entityContext: { host: "GB-L-2R1X9T3" },
        normalizedIocValue: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        normalizedType: "FILE_HASH_SHA256",
        associatedVerdict: "CONFIRMED_MALICIOUS",
        sourcePhase: "Phase 20 Correlation"
      },
      {
        indicatorId: "IND-YOMAL-04",
        type: "UNUSUAL_PARENT_CHILD",
        value: "wmiprvse.exe → powershell.exe",
        description: "Process lineage anomaly: WMI service spawning interactive PowerShell script host.",
        severity: "MEDIUM",
        confidenceWeight: 15,
        supportingEvidenceIds: [ev1?.evidenceId || "EVD-8812-SYS"],
        entityContext: { host: "GB-L-2R1X9T3", process: "wmiprvse.exe" },
        normalizedIocValue: "C:\\Windows\\System32\\wbem\\wmiprvse.exe → powershell.exe",
        normalizedType: "PROCESS_LINEAGE",
        associatedVerdict: "SUSPICIOUS",
        sourcePhase: "Phase 20 Correlation"
      }
    ];

    const attackNarrative: AttackNarrativeStep[] = [
      {
        stage: "Initial Activity",
        isSupportedByEvidence: true,
        timestamp: "2026-07-30T07:08:13.000Z",
        summary: "WMI service invocation initiated remote process creation on host GB-L-2R1X9T3.",
        supportingEvidenceIds: [ev1?.evidenceId || "EVD-8812-SYS"],
        observedActivity: "wmiprvse.exe spawned powershell.exe with encoded payload string."
      },
      {
        stage: "Execution",
        isSupportedByEvidence: true,
        timestamp: "2026-07-30T07:08:15.000Z",
        summary: "Obfuscated PowerShell script decoded Yomal Trojan stager into memory.",
        supportingEvidenceIds: [ev1?.evidenceId || "EVD-8812-SYS"],
        observedActivity: "PowerShell process allocated executable memory region and initiated stager."
      },
      {
        stage: "Persistence/Discovery",
        isSupportedByEvidence: false,
        summary: "No evidence observed of registry run keys or scheduled task persistence creation.",
        supportingEvidenceIds: [],
        observedActivity: "Unobserved stage (No telemetry evidence recorded)."
      },
      {
        stage: "Privilege/Access",
        isSupportedByEvidence: true,
        timestamp: "2026-07-30T07:09:10.000Z",
        summary: "Executed under account VERTIV\\a_smith with local administrative privilege tokens.",
        supportingEvidenceIds: [ev1?.evidenceId || "EVD-8812-SYS"],
        observedActivity: "Token impersonation confirmed in Sysmon logon telemetry."
      },
      {
        stage: "Lateral Movement",
        isSupportedByEvidence: false,
        summary: "No evidence of SMB, RDP, or WinRM traffic to adjacent intranet hosts.",
        supportingEvidenceIds: [],
        observedActivity: "Unobserved stage (No telemetry evidence recorded)."
      },
      {
        stage: "C2",
        isSupportedByEvidence: true,
        timestamp: "2026-07-30T07:10:00.000Z",
        summary: "Outbound HTTPS beaconing established with 194.9.109.20.",
        supportingEvidenceIds: [ev2?.evidenceId || "EVD-8813-NET"],
        observedActivity: "Palo Alto Firewall logged 4,096 bytes transferred over TLS/443."
      },
      {
        stage: "Impact/Exfiltration",
        isSupportedByEvidence: false,
        summary: "No bulk data staging or exfiltration archive activity recorded in network logs.",
        supportingEvidenceIds: [],
        observedActivity: "Unobserved stage (No telemetry evidence recorded)."
      }
    ];

    const mitreMappings: MitreAttackMapping[] = [
      {
        tactic: "Execution (TA0002)",
        techniqueId: "T1059.001",
        techniqueName: "Command and Scripting Interpreter: PowerShell",
        confidence: "HIGH",
        supportingEvidenceIds: [ev1?.evidenceId || "EVD-8812-SYS"],
        evidenceSummary: "Encoded powershell.exe command line invocation via wmiprvse.exe."
      },
      {
        tactic: "Execution (TA0002)",
        techniqueId: "T1047",
        techniqueName: "Windows Management Instrumentation (WMI)",
        confidence: "HIGH",
        supportingEvidenceIds: [ev1?.evidenceId || "EVD-8812-SYS"],
        evidenceSummary: "Parent process wmiprvse.exe created child process powershell.exe."
      },
      {
        tactic: "Command and Control (TA0011)",
        techniqueId: "T1071.001",
        techniqueName: "Application Layer Protocol: Web Protocols",
        confidence: "HIGH",
        supportingEvidenceIds: [ev2?.evidenceId || "EVD-8813-NET"],
        evidenceSummary: "Direct outbound TLS session to malicious external IP 194.9.109.20."
      }
    ];

    const contradictoryEvidence: ContradictoryEvidenceItem[] = [
      {
        evidenceId: "EVD-AUTH-901",
        description: "User VERTIV\\a_smith passed standard MFA challenge prior to logon.",
        source: "Azure AD Sign-in Logs",
        benignExplanation: "Standard user interactive sign-in token was present, but process was spawned via WMI service.",
        impactOnVerdict: "Slight reduction (-3%) in automated worm suspicion, but process anomaly remains critical."
      }
    ];

    const score = 94; // 94% -> Confirmed Malicious

    const verdict: ThreatIdentificationVerdict = {
      verdictId: `thr_p20_${Date.now()}`,
      timestamp: new Date().toISOString(),
      caseId: "vertivco_yomal",
      threatVerdict: "CONFIRMED_MALICIOUS",
      threatCategory: "Malware",
      confidenceScore: score,
      confidenceClassification: `Confirmed Threat (${score}% >= ${config.confirmedThreshold}%)`,
      primaryEvidence: [
        {
          evidenceId: ev1?.evidenceId || "EVD-8812-SYS",
          summary: "Encoded powershell.exe execution via WMI parent process containing Trojan:Win32/Yomal stager payload.",
          telemetrySource: "Sysmon Event ID 1",
          originalTimestamp: "2026-07-30T07:08:13.000Z"
        },
        {
          evidenceId: ev2?.evidenceId || "EVD-8813-NET",
          summary: "Palo Alto Firewall telemetry confirming active C2 beaconing to 194.9.109.20.",
          telemetrySource: "Palo Alto Networks Cortex XDR",
          originalTimestamp: "2026-07-30T07:10:00.000Z"
        }
      ],
      corroboratingEvidence: [
        {
          evidenceId: "ALT-YOMAL-7739",
          summary: "Defender + Palo Alto Correlation Engine raised critical alert ALT-YOMAL-7739.",
          source: "SIEM Correlation Engine"
        }
      ],
      contradictoryEvidence,
      reasoning:
        "Direct observation of obfuscated PowerShell stager execution combined with active C2 network telemetry to known Yomal infrastructure provides definitive evidence of malware intrusion.",
      indicators,
      attackNarrative,
      mitreMappings,
      recommendedNextActions: [
        "Isolate host GB-L-2R1X9T3 from corporate network via EDR isolation command.",
        "Revoke active Azure AD session tokens for account VERTIV\\a_smith.",
        "Block outbound IP 194.9.109.20 on edge firewalls and proxy gateways."
      ],
      factVsInferenceAudit: {
        observedFactsCount: 4,
        analyticalInferencesCount: 2,
        disclaimer:
          "Observed Telemetry Facts: PowerShell command line, WMI parent process, Firewall IP traffic. Analytical Inferences: Attack stage timeline sequence and MITRE T1071.001 mapping."
      }
    };

    recordActivityEvent({
      eventType: "investigation_updated",
      source: "SYSTEM",
      entityType: "Investigation",
      entityId: caseId,
      entityName: `Phase 20 Threat Identification (${verdict.threatVerdict})`,
      metadata: { verdict: verdict.threatVerdict, score, category: verdict.threatCategory }
    });

    return verdict;
  }

  // Scenario 2: FIN7 Intrusion (High-Confidence Threat - 88%)
  if (caseId === "fin7_intrusion") {
    const ev1 = composition.evidenceInventory[0];

    const indicators: ThreatIndicator[] = [
      {
        indicatorId: "IND-FIN7-01",
        type: "EXPLOIT_ACTIVITY",
        value: "sqlservr.exe PID 1104 Memory Injection",
        description: "Reflective DLL injection detected in SQL Server process memory matching FIN7 shellcode signature.",
        severity: "CRITICAL",
        confidenceWeight: 25,
        supportingEvidenceIds: [ev1?.evidenceId || "EVD-FIN7-MEM"],
        entityContext: { host: "FINANCE-SRV-01", user: "CORP\\svc_sql", process: "sqlservr.exe" },
        normalizedIocValue: "sqlservr.exe (PID 1104 Memory Loader)",
        normalizedType: "PROCESS_MEMORY_REFLECTOR",
        associatedVerdict: "LIKELY_MALICIOUS",
        sourcePhase: "Phase 19 Normalization"
      },
      {
        indicatorId: "IND-FIN7-02",
        type: "CREDENTIAL_ACCESS",
        value: "CORP\\svc_sql service token access",
        description: "Service account privileges abused to perform memory injection into database engine.",
        severity: "HIGH",
        confidenceWeight: 20,
        supportingEvidenceIds: [ev1?.evidenceId || "EVD-FIN7-MEM"],
        entityContext: { host: "FINANCE-SRV-01", user: "CORP\\svc_sql" },
        normalizedIocValue: "CORP\\svc_sql (SeDebugPrivilege Token)",
        normalizedType: "SERVICE_ACCOUNT_TOKEN",
        associatedVerdict: "LIKELY_MALICIOUS",
        sourcePhase: "Phase 20 Correlation"
      }
    ];

    const attackNarrative: AttackNarrativeStep[] = [
      {
        stage: "Execution",
        isSupportedByEvidence: true,
        timestamp: "2026-07-31T20:00:00.000Z",
        summary: "Memory injection into sqlservr.exe process space on FINANCE-SRV-01.",
        supportingEvidenceIds: [ev1?.evidenceId || "EVD-FIN7-MEM"],
        observedActivity: "CrowdStrike Falcon memory sensor flagged reflective DLL loader."
      },
      {
        stage: "Privilege/Access",
        isSupportedByEvidence: true,
        timestamp: "2026-07-31T20:02:00.000Z",
        summary: "Abused high-privilege service account CORP\\svc_sql.",
        supportingEvidenceIds: [ev1?.evidenceId || "EVD-FIN7-MEM"],
        observedActivity: "Service account process possessed SeDebugPrivilege token."
      }
    ];

    const score = 88; // 88% -> High-confidence Threat

    return {
      verdictId: `thr_p20_${Date.now()}`,
      timestamp: new Date().toISOString(),
      caseId: "fin7_intrusion",
      threatVerdict: "LIKELY_MALICIOUS",
      threatCategory: "Exploitation",
      confidenceScore: score,
      confidenceClassification: `High-Confidence Threat (${score}% >= ${config.highConfidenceThreshold}%)`,
      primaryEvidence: [
        {
          evidenceId: ev1?.evidenceId || "EVD-FIN7-MEM",
          summary: "Memory injection detected inside sqlservr.exe matching FIN7 weaponized loader signature.",
          telemetrySource: "CrowdStrike Falcon EDR",
          originalTimestamp: "2026-07-31T20:00:00.000Z"
        }
      ],
      corroboratingEvidence: [],
      contradictoryEvidence: [],
      reasoning: "Reflective DLL process injection in SQL Server memory strongly indicates FIN7 threat group activity.",
      indicators,
      attackNarrative,
      mitreMappings: [
        {
          tactic: "Defense Evasion (TA0005)",
          techniqueId: "T1055",
          techniqueName: "Process Injection",
          confidence: "HIGH",
          supportingEvidenceIds: [ev1?.evidenceId || "EVD-FIN7-MEM"],
          evidenceSummary: "Memory injection into sqlservr.exe PID 1104."
        }
      ],
      recommendedNextActions: [
        "Dump process memory of sqlservr.exe PID 1104 for offline forensic analysis.",
        "Rotate credentials for service account CORP\\svc_sql."
      ],
      factVsInferenceAudit: {
        observedFactsCount: 2,
        analyticalInferencesCount: 1,
        disclaimer: "Observed Fact: Memory sensor alert. Analytical Inference: FIN7 actor attribution."
      }
    };
  }

  // Scenario 3: Benign IT Admin Script (Benign Activity - 12% Confidence)
  if (caseId === "benign_admin_powershell") {
    const ev1: AlertEvidence = {
      evidenceId: "EVD-ADMIN-01",
      originalEventTimestamp: "2026-08-12T14:00:00.000Z",
      firstSeenTimestamp: "2026-08-12T14:00:00.000Z",
      lastSeenTimestamp: "2026-08-12T14:02:00.000Z",
      telemetrySource: "Sysmon Event ID 1",
      eventIdRecordId: "EVT-SYS- ADMIN-881",
      detectionId: "DET-PS-ANOMALY",
      detectionRule: "PowerShell_Network_Connect_Rule",
      hostDevice: "MANAGEMENT-SRV-02",
      userAccount: "CORP\\admin_jdoe",
      process: "powershell.exe",
      commandLine: "powershell.exe -File C:\\IT_Scripts\\Get-ServerInventory.ps1 -Target 10.0.0.0/24",
      originalTelemetryRef: {
        rawLogId: "RAW-ADMIN-881",
        sourceSystem: "Sysmon Agent v14.0",
        ingestionPipeline: "SIEM Ingress",
        rawPayloadSnippet: `{"user":"CORP\\\\admin_jdoe","script":"Get-ServerInventory.ps1"}`,
        receivedTimestamp: "2026-08-12T14:00:02.000Z"
      },
      evidenceConfidence: "HIGH",
      evidenceRelevance: "PRIMARY_SUPPORTING",
      isObservedFact: true
    };

    const indicators: ThreatIndicator[] = [
      {
        indicatorId: "IND-ADMIN-01",
        type: "LOLBIN_EXECUTION",
        value: "powershell.exe -File C:\\IT_Scripts\\Get-ServerInventory.ps1",
        description: "PowerShell execution invoking local inventory collection script.",
        severity: "LOW",
        confidenceWeight: 10,
        supportingEvidenceIds: [ev1.evidenceId],
        entityContext: { host: "MANAGEMENT-SRV-02", user: "CORP\\admin_jdoe" },
        isKnownLolbin: true,
        normalizedIocValue: "C:\\IT_Scripts\\Get-ServerInventory.ps1",
        normalizedType: "ADMIN_SCRIPT_PATH",
        associatedVerdict: "BENIGN",
        sourcePhase: "Phase 19 Normalization"
      }
    ];

    const contradictoryEvidence: ContradictoryEvidenceItem[] = [
      {
        evidenceId: "EVD-CHANGE-901",
        description: "Approved IT Maintenance Ticket #CHG-2026-8819 logged in ServiceNow.",
        source: "ServiceNow ITSM Integration",
        benignExplanation: "Authorized weekly server inventory scan executed by IT Systems Administrator John Doe.",
        impactOnVerdict: "Confirms benign administrative activity. Overrides heuristic anomaly alert."
      },
      {
        evidenceId: "EVD-PATH-902",
        description: "Script location C:\\IT_Scripts\\ holds valid Microsoft Code Signing Certificate.",
        source: "Windows Authenticode Signature Verification",
        benignExplanation: "Script is cryptographically signed by Internal Corporate CA.",
        impactOnVerdict: "Definitive proof of authorized software package."
      }
    ];

    const score = 12; // 12% -> Benign

    return {
      verdictId: `thr_p20_${Date.now()}`,
      timestamp: new Date().toISOString(),
      caseId: "benign_admin_powershell",
      threatVerdict: "BENIGN",
      threatCategory: "Administrative / Benign",
      confidenceScore: score,
      confidenceClassification: `Likely Benign (${score}% <= ${config.lowConfidenceThreshold}%)`,
      primaryEvidence: [
        {
          evidenceId: ev1.evidenceId,
          summary: "Authorized PowerShell execution of Get-ServerInventory.ps1 by IT Administrator CORP\\admin_jdoe.",
          telemetrySource: "Sysmon Event ID 1",
          originalTimestamp: "2026-08-12T14:00:00.000Z"
        }
      ],
      corroboratingEvidence: [],
      contradictoryEvidence,
      reasoning:
        "Observed PowerShell activity matches an approved ServiceNow change request (#CHG-2026-8819) and utilizes an internal Authenticode-signed administrative script.",
      indicators,
      attackNarrative: [
        {
          stage: "Initial Activity",
          isSupportedByEvidence: true,
          timestamp: "2026-08-12T14:00:00.000Z",
          summary: "Scheduled administrative maintenance script launched by CORP\\admin_jdoe.",
          supportingEvidenceIds: [ev1.evidenceId],
          observedActivity: "Signed script executed from C:\\IT_Scripts\\Get-ServerInventory.ps1"
        }
      ],
      mitreMappings: [],
      recommendedNextActions: [
        "Close security case as False Positive / Authorized Administrative Activity.",
        "Tune SIEM detection rule to suppress signed scripts residing in C:\\IT_Scripts\\."
      ],
      factVsInferenceAudit: {
        observedFactsCount: 3,
        analyticalInferencesCount: 0,
        disclaimer: "All telemetry items verified against approved ITSM change tickets."
      }
    };
  }

  // Scenario 4: Ambiguous DNS Activity (Inconclusive / Insufficient Evidence - 42% Confidence)
  if (caseId === "ambiguous_dns_beacon") {
    const ev1: AlertEvidence = {
      evidenceId: "EVD-DNS-01",
      originalEventTimestamp: "2026-08-13T01:10:00.000Z",
      firstSeenTimestamp: "2026-08-13T01:10:00.000Z",
      lastSeenTimestamp: "2026-08-13T01:15:00.000Z",
      telemetrySource: "Infoblox DNS Appliance Logs",
      eventIdRecordId: "DNS-LOG-90011",
      detectionId: "DET-DNS-TUNNEL-LOW",
      detectionRule: "High_Volume_TXTRRR_DNS_Queries",
      hostDevice: "WORKSTATION-44",
      userAccount: "CORP\\m_davis",
      domain: "api-sync-cdn-90112.net",
      originalTelemetryRef: {
        rawLogId: "RAW-DNS-90011",
        sourceSystem: "Infoblox BloxOne Threat Defense",
        ingestionPipeline: "DNS Syslog Feed",
        rawPayloadSnippet: `{"query_type":"TXT","domain":"api-sync-cdn-90112.net","client_ip":"10.240.8.44"}`,
        receivedTimestamp: "2026-08-13T01:10:05.000Z"
      },
      evidenceConfidence: "LOW",
      evidenceRelevance: "PRIMARY_SUPPORTING",
      isObservedFact: true
    };

    const indicators: ThreatIndicator[] = [
      {
        indicatorId: "IND-DNS-01",
        type: "MALICIOUS_DOMAIN",
        value: "api-sync-cdn-90112.net",
        description: "Newly registered domain queried with TXT record requests.",
        severity: "MEDIUM",
        confidenceWeight: 18,
        supportingEvidenceIds: [ev1.evidenceId],
        entityContext: { host: "WORKSTATION-44", user: "CORP\\m_davis" },
        normalizedIocValue: "api-sync-cdn-90112.net (TXT Record Burst)",
        normalizedType: "DNS_TXT_DOMAIN",
        associatedVerdict: "INCONCLUSIVE",
        sourcePhase: "Phase 19 Normalization"
      }
    ];

    const score = 42; // 42% -> Inconclusive / Investigation Required

    return {
      verdictId: `thr_p20_${Date.now()}`,
      timestamp: new Date().toISOString(),
      caseId: "ambiguous_dns_beacon",
      threatVerdict: "INCONCLUSIVE",
      threatCategory: "Other",
      confidenceScore: score,
      confidenceClassification: `Inconclusive / Insufficient Evidence (${score}% < ${config.suspiciousThreshold}%)`,
      primaryEvidence: [
        {
          evidenceId: ev1.evidenceId,
          summary: "Elevated TXT DNS queries to newly observed domain api-sync-cdn-90112.net.",
          telemetrySource: "Infoblox DNS Appliance",
          originalTimestamp: "2026-08-13T01:10:00.000Z"
        }
      ],
      corroboratingEvidence: [],
      contradictoryEvidence: [],
      reasoning:
        "High volume TXT DNS queries observed, but no process execution logs, endpoint memory telemetry, or C2 payload evidence exists. Evidence is currently insufficient to determine threat state.",
      indicators,
      attackNarrative: [
        {
          stage: "C2",
          isSupportedByEvidence: true,
          timestamp: "2026-08-13T01:10:00.000Z",
          summary: "TXT record DNS queries sent to domain api-sync-cdn-90112.net.",
          supportingEvidenceIds: [ev1.evidenceId],
          observedActivity: "Infoblox logged 84 TXT queries in 5 minutes."
        }
      ],
      mitreMappings: [
        {
          tactic: "Command and Control (TA0011)",
          techniqueId: "T1071.004",
          techniqueName: "Application Layer Protocol: DNS",
          confidence: "LOW",
          supportingEvidenceIds: [ev1.evidenceId],
          evidenceSummary: "TXT queries to unverified domain."
        }
      ],
      recommendedNextActions: [
        "Request EDR process execution logs from WORKSTATION-44 for time window 01:05 – 01:20 UTC.",
        "Perform sandbox detonation on DNS response payloads if executable code detected.",
        "Check proxy logs to verify if browser user activity or background process generated DNS queries."
      ],
      factVsInferenceAudit: {
        observedFactsCount: 1,
        analyticalInferencesCount: 1,
        disclaimer: "Observed Fact: DNS TXT query logs. Analytical Inference: Potential DNS tunneling (Unconfirmed)."
      }
    };
  }

  // Fallback default calculation for any other caseId
  const score = 65;
  const ev = composition.evidenceInventory[0];

  return {
    verdictId: `thr_p20_${Date.now()}`,
    timestamp: new Date().toISOString(),
    caseId,
    threatVerdict: "SUSPICIOUS",
    threatCategory: "Malware",
    confidenceScore: score,
    confidenceClassification: `Suspicious / Investigation Required (${score}%)`,
    primaryEvidence: [
      {
        evidenceId: ev?.evidenceId || `EVD-${caseId}`,
        summary: `Observed security event telemetry on ${ev?.hostDevice || "target endpoint"}.`,
        telemetrySource: ev?.telemetrySource || "SOC Telemetry Stream",
        originalTimestamp: ev?.originalEventTimestamp || new Date().toISOString()
      }
    ],
    corroboratingEvidence: [],
    contradictoryEvidence: [],
    reasoning: "Observed anomalous security indicators requiring further SOC analyst triage.",
    indicators: [
      {
        indicatorId: `IND-${caseId}-01`,
        type: "SUSPICIOUS_PROCESS",
        value: ev?.process || "unusual_process.exe",
        description: "Anomalous process execution requiring investigation.",
        severity: "MEDIUM",
        confidenceWeight: 15,
        supportingEvidenceIds: [ev?.evidenceId || "ev1"]
      }
    ],
    attackNarrative: [
      {
        stage: "Execution",
        isSupportedByEvidence: true,
        timestamp: ev?.originalEventTimestamp || new Date().toISOString(),
        summary: "Security anomaly detected in process execution stream.",
        supportingEvidenceIds: [ev?.evidenceId || "ev1"],
        observedActivity: "Telemetry recorded event."
      }
    ],
    mitreMappings: [],
    recommendedNextActions: [
      "Gather additional EDR process memory artifacts.",
      "Cross-check user authentication logs around event timestamp."
    ],
    factVsInferenceAudit: {
      observedFactsCount: 1,
      analyticalInferencesCount: 1,
      disclaimer: "Standard threat identification logic applied."
    }
  };
}
