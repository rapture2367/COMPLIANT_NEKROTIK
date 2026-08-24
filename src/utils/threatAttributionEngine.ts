import { recordActivityEvent } from "./activityTracker";

// ==========================================
// 1. ADMIRALTY EVIDENCE SCORING TYPES
// ==========================================

export type AdmiraltyReliability = "A" | "B" | "C" | "D" | "E" | "F";
export type AdmiraltyCredibility = "1" | "2" | "3" | "4" | "5" | "6";

export interface AdmiraltyScore {
  reliability: AdmiraltyReliability;
  credibility: AdmiraltyCredibility;
  composite: string; // e.g. "A2", "D4"
  reliabilityLabel: string;
  credibilityLabel: string;
}

export const RELIABILITY_DEFINITIONS: Record<AdmiraltyReliability, { label: string; description: string; baseScore: number }> = {
  A: { label: "Completely reliable", description: "Tested and verified source; no doubt of authenticity, trustworthiness, or competency.", baseScore: 100 },
  B: { label: "Usually reliable", description: "Source of known integrity; past reporting has mostly proved accurate.", baseScore: 80 },
  C: { label: "Fairly reliable", description: "Source has some past reporting accuracy, but has occasionally provided flawed data.", baseScore: 60 },
  D: { label: "Not usually reliable", description: "Source has demonstrated frequent inaccuracy or unverified third-party relay.", baseScore: 40 },
  E: { label: "Unreliable", description: "Source has an established history of false reporting or deception.", baseScore: 20 },
  F: { label: "Reliability cannot be judged", description: "New or unvetted source; insufficient history to evaluate.", baseScore: 35 }
};

export const CREDIBILITY_DEFINITIONS: Record<AdmiraltyCredibility, { label: string; description: string; baseScore: number }> = {
  "1": { label: "Confirmed by other sources", description: "Corroborated by multiple independent and verified intelligence sources.", baseScore: 100 },
  "2": { label: "Probably true", description: "Consistent with past reporting and logically sound, but lacks multiple independent corroborations.", baseScore: 80 },
  "3": { label: "Possibly true", description: "Reasonable hypothesis; some supporting signals, but missing conclusive verification.", baseScore: 60 },
  "4": { label: "Doubtful", description: "Contradicted by established telemetry or implausible under prevailing threat models.", baseScore: 40 },
  "5": { label: "Improbable", description: "Contradicts verifiable facts and physics; highly likely to be deceptive or false flag.", baseScore: 20 },
  "6": { label: "Truth cannot be judged", description: "Novel claim with zero cross-verifiable data points.", baseScore: 35 }
};

// ==========================================
// 2. DIAMOND MODEL NODES & 3D ATTRIBUTION MODEL
// ==========================================

export type DiamondNode = "Adversary" | "Capability" | "Infrastructure" | "Victim";

export type AttributionRelevance = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "NEGLIGIBLE";
export type CrossCampaignPersistence = "DURABLE" | "MODERATE" | "TRANSIENT" | "ISOLATED";
export type EvidenceProvenance = "OBSERVED" | "INFERRED" | "CORRELATED" | "HYPOTHESIZED" | "ATTRIBUTED" | "CONFIRMED";

export interface AttributionEvidenceItem {
  id: string;
  title: string;
  source: string;
  sourceType: "EDR/MDE" | "SIEM" | "SOAR" | "VirusTotal" | "Sandboxing" | "ThreatIntel" | "DNS/WHOIS" | "Analyst";
  timestamp: string;
  diamondNode: DiamondNode;
  rawArtifact: string;
  admiralty: AdmiraltyScore;
  relevance: AttributionRelevance;
  persistence: CrossCampaignPersistence;
  uniqueness: "UNIQUE_ACTOR_SPECIFIC" | "RARE_SIGNATURE" | "SHARED_COMMODITY" | "GENERIC_EPHEMERAL";
  independence: {
    isIndependent: boolean;
    lineageChain: string[];
    originalSource: string;
    circularReferenceRisk: boolean;
  };
  provenance: EvidenceProvenance;
  firstObserved: string;
  lastObserved: string;
  campaignCount: number;
  isUniqueArtifact: boolean;
  supportingRelationships: string[];
  contradictingRelationships: string[];
  weightScore: number; // calculated 0 to 100
  contributionDelta: number; // +X or -X towards leading candidate
  analystNotes?: string;
  isOverridden?: boolean;
}

// Configurable Organizational Baselines
export interface EvidenceBaselineConfig {
  evidenceType: string;
  diamondNode: DiamondNode;
  defaultReliability: AdmiraltyReliability;
  defaultCredibility: AdmiraltyCredibility;
  defaultRelevance: AttributionRelevance;
  defaultPersistence: CrossCampaignPersistence;
  justification: string;
}

export const DEFAULT_EVIDENCE_BASELINES: EvidenceBaselineConfig[] = [
  {
    evidenceType: "IPv4 / IPv6 Address",
    diamondNode: "Infrastructure",
    defaultReliability: "D",
    defaultCredibility: "4",
    defaultRelevance: "LOW",
    defaultPersistence: "TRANSIENT",
    justification: "Frequently reused, dynamically assigned, rented VPS, Tor exit nodes, or ephemeral bulletproof hosting."
  },
  {
    evidenceType: "Custom Malware Loader / Compiler Artifact",
    diamondNode: "Capability",
    defaultReliability: "A",
    defaultCredibility: "2",
    defaultRelevance: "CRITICAL",
    defaultPersistence: "DURABLE",
    justification: "Requires significant development investment, bespoke encryption routines, and proprietary builder signatures."
  },
  {
    evidenceType: "Adversary Persona / Forum Handle",
    diamondNode: "Adversary",
    defaultReliability: "B",
    defaultCredibility: "2",
    defaultRelevance: "HIGH",
    defaultPersistence: "MODERATE",
    justification: "Potentially persistent across operations but vulnerable to resale, takeover, or intentional false-flag mimicry."
  },
  {
    evidenceType: "Sector / Strategic Target Victimology",
    diamondNode: "Victim",
    defaultReliability: "B",
    defaultCredibility: "2",
    defaultRelevance: "HIGH",
    defaultPersistence: "DURABLE",
    justification: "Indicates strategic motive, geopolitical mandate, or financial targeting doctrine; highly correlated across campaigns."
  },
  {
    evidenceType: "Commodity PowerShell / LOLBin Script",
    diamondNode: "Capability",
    defaultReliability: "B",
    defaultCredibility: "4",
    defaultRelevance: "LOW",
    defaultPersistence: "TRANSIENT",
    justification: "Widely shared scripts (Invoke-Mimikatz, certutil downloads) used identically across dozens of unrelated threat actors."
  },
  {
    evidenceType: "TLS / X.509 Certificate Subject & Serial",
    diamondNode: "Infrastructure",
    defaultReliability: "A",
    defaultCredibility: "2",
    defaultRelevance: "HIGH",
    defaultPersistence: "MODERATE",
    justification: "Custom self-signed or stolen code-signing certificates frequently pinpoint specific operator infrastructure setups."
  }
];

// ==========================================
// 3. RELATIONSHIP GRAPH
// ==========================================

export type GraphNodeType =
  | "Actor"
  | "Campaign"
  | "Incident"
  | "Alert"
  | "IOC"
  | "Domain"
  | "IP"
  | "Hash"
  | "Malware"
  | "Tool"
  | "TTP"
  | "Victim"
  | "Sector"
  | "Infrastructure"
  | "Certificate"
  | "Account"
  | "User"
  | "Device";

export type GraphEdgeType =
  | "USED"
  | "TARGETED"
  | "CONNECTED_TO"
  | "RESOLVED_TO"
  | "HOSTED_ON"
  | "OBSERVED_WITH"
  | "ASSOCIATED_WITH"
  | "REUSED"
  | "EXECUTED"
  | "DELIVERED"
  | "COMMUNICATED_WITH"
  | "SHARED"
  | "CORRELATED_WITH";

export interface AttributionGraphNode {
  id: string;
  label: string;
  type: GraphNodeType;
  diamondNode?: DiamondNode;
  confidence: number; // 0 to 100
  details?: string;
  isLeadingCandidate?: boolean;
}

export interface AttributionGraphEdge {
  id: string;
  source: string;
  target: string;
  type: GraphEdgeType;
  confidence: number; // 0 to 100
  evidenceSource: string;
  timestamp: string;
  firstObserved: string;
  lastObserved: string;
  analyticalBasis: string;
  isSupporting: boolean;
  isContradictory?: boolean;
}

// ==========================================
// 4. ACTIVITY CLUSTER & ATTRIBUTION LIFECYCLE
// ==========================================

export type AttributionLifecycleStatus =
  | "UNDETERMINED"
  | "ACTIVITY_CLUSTER"
  | "CANDIDATE_ATTRIBUTION"
  | "PROBABLE_ATTRIBUTION"
  | "HIGH_CONFIDENCE_ATTRIBUTION"
  | "ANALYST_CONFIRMED";

export interface ActivityCluster {
  clusterId: string; // e.g. "CL-2026-00127"
  status: "UNATTRIBUTED" | "PROVISIONAL" | "ASSOCIATED" | "MERGED" | "PROMOTED";
  firstSeen: string;
  lastSeen: string;
  confidence: number; // 0 to 100
  clusterReason: string;
  clusterSignals: {
    infrastructure: string[];
    malware: string[];
    tooling: string[];
    ttpSequence: string[];
    victimology: string[];
    operationalTiming: string;
    configurationReuse: string[];
  };
  relatedIncidentIds: string[];
  associatedCandidateActors: Array<{
    actorId: string;
    actorName: string;
    probability: number;
    basis: string;
  }>;
}

// ==========================================
// 5. ANALYSIS OF COMPETING HYPOTHESES (ACH)
// ==========================================

export interface HypothesisEvaluation {
  hypothesisId: string;
  title: string;
  description: string;
  type: "ACTOR_A" | "ACTOR_B" | "COMMODITY_TOOLING" | "SHARED_INFRASTRUCTURE" | "FALSE_FLAG" | "UNDETERMINED";
  supportingEvidenceIds: string[];
  contradictingEvidenceIds: string[];
  neutralEvidenceIds: string[];
  missingEvidenceNotes: string[];
  calculatedScore: number; // 0 to 100
  disconfirmingStrength: number; // higher = more heavily contradicted
  isLeading: boolean;
  rationale: string;
}

// ==========================================
// 6. BIAS & INDEPENDENCE AUDIT
// ==========================================

export interface BiasAuditItem {
  id: string;
  name: string;
  description: string;
  status: "PASS" | "WARNING" | "FAIL";
  impactPenalty: number; // negative percentage impact on confidence
  finding: string;
  recommendation: string;
}

export interface BiasAuditReport {
  timestamp: string;
  overallStatus: "PASS" | "WARNING_PENALTY_APPLIED" | "CRITICAL_BIAS_DETECTED";
  totalPenaltyApplied: number;
  checks: BiasAuditItem[];
}

// ==========================================
// 7. CANDIDATE ACTOR COMPARISON & KNOWLEDGE BASE
// ==========================================

export interface CandidateActorScorecard {
  actorId: string;
  actorName: string;
  aliases: string[];
  originOrMotivation: string;
  adversaryStrength: "Strong" | "Medium" | "Weak" | "None";
  capabilityStrength: "Strong" | "Medium" | "Weak" | "None";
  infrastructureStrength: "Strong" | "Medium" | "Weak" | "None";
  victimologyStrength: "Strong" | "Medium" | "Weak" | "None";
  temporalPersistence: "Strong" | "Medium" | "Weak" | "None";
  corroboration: "Strong" | "Medium" | "Weak" | "None";
  contradictions: "High" | "Medium" | "Low" | "None";
  overallConfidence: number; // 0 to 100
  keyDifferentiator: string;
}

export interface KnownActorProfile {
  id: string;
  name: string;
  aliases: string[];
  motivation: string;
  countryOrRegion?: string;
  knownCampaigns: string[];
  knownMalware: string[];
  knownTools: string[];
  knownInfrastructurePatterns: string[];
  knownVictimSectors: string[];
  knownTTPs: string[];
  confidenceBaseline: number;
  lastUpdated: string;
}

export interface ExternalAttributionClaim {
  claimId: string;
  vendor: string;
  claimedActor: string;
  sourceReliability: AdmiraltyScore;
  hasIndependentConfirmation: boolean;
  evidenceProvided: string;
  socAssessment: "Supported" | "Partially Supported" | "Unsupported" | "Unverified";
  analystCommentary: string;
}

// ==========================================
// 8. EXPLAINABLE CONFIDENCE & WATERFALL
// ==========================================

export interface ConfidenceDriver {
  id: string;
  label: string;
  delta: number; // e.g. +18, -11
  type: "POSITIVE" | "NEGATIVE";
  diamondNode: DiamondNode;
  evidenceIdRef?: string;
  description: string;
}

export interface ConfidenceMilestone {
  stage: string;
  timestamp: string;
  confidence: number;
  trigger: string;
}

export interface NextBestEvidenceRecommendation {
  id: string;
  rank: number;
  action: string;
  targetTelemetry: string;
  expectedConfidenceImpact: "HIGH" | "MEDIUM" | "LOW";
  expectedOutcome: string;
  rationale: string;
}

// ==========================================
// 9. COMPLETE THREAT ATTRIBUTION ASSESSMENT MODEL
// ==========================================

export interface AnalystAttributionOverride {
  overrideTimestamp: string;
  analystName: string;
  previousVerdict: AttributionLifecycleStatus;
  newVerdict: AttributionLifecycleStatus;
  previousCandidate?: string;
  newCandidate?: string;
  justification: string;
  referencedEvidenceIds: string[];
}

export interface ThreatAttributionAssessment {
  investigationId: string;
  clusterId: string; // e.g. "CL-2026-00127"
  lifecycleStatus: AttributionLifecycleStatus;
  overallConfidence: number; // 0 to 100
  evaluatedTimestamp: string;
  
  // Executive Conclusion
  executiveAssessment: string;
  attributionVerdictLabel: string;
  
  // Leading and alternative actors
  leadingCandidateActor?: string;
  candidateActors: CandidateActorScorecard[];
  
  // Diamond Model Coverage
  diamondCoverage: {
    adversaryScore: number; // 0 to 100
    capabilityScore: number;
    infrastructureScore: number;
    victimScore: number;
    overallCoveragePct: number;
  };
  
  // Evidence Items
  evidenceItems: AttributionEvidenceItem[];
  evidenceStrengthScore: number;
  corroborationScore: number;
  alternativeConflictScore: number;
  
  // Graph & Clustering
  graphNodes: AttributionGraphNode[];
  graphEdges: AttributionGraphEdge[];
  activityCluster: ActivityCluster;
  
  // ACH & Bias
  competingHypotheses: HypothesisEvaluation[];
  biasReport: BiasAuditReport;
  
  // Confidence Waterfall & Lineage
  confidenceDrivers: ConfidenceDriver[];
  confidenceHistory: ConfidenceMilestone[];
  
  // Recommendations & External Intel
  nextBestEvidence: NextBestEvidenceRecommendation[];
  externalClaims: ExternalAttributionClaim[];
  
  // Analyst Overrides
  analystOverride?: AnalystAttributionOverride;
  isAnalystConfirmed: boolean;
  auditTrail: Array<{
    timestamp: string;
    action: string;
    author: string;
    details: string;
  }>;
}

// ==========================================
// 10. KNOWN ACTORS KNOWLEDGE BASE REGISTRY
// ==========================================

export const KNOWN_ACTORS_KB: KnownActorProfile[] = [
  {
    id: "actor_gamaredon",
    name: "Aqua Blizzard (Gamaredon Group)",
    aliases: ["Gamaredon", "Primitive Bear", "ACTINIUM", "Armageddon", "Shuckworm"],
    motivation: "State-Sponsored Espionage & Geopolitical Intelligence",
    countryOrRegion: "Eastern Europe",
    knownCampaigns: ["Operation Armageddon", "Targeted Government Spearphishing", "Sector Critical Infrastructure Surveillance"],
    knownMalware: ["Pterodo", "UltraVNC Backdoor", "Custom SFX Downloader", "Yomal Downloader Variant"],
    knownTools: ["PowerShell scripts", "WMI persistence scripts", "VBS Droppers", "certutil.exe payload retriever"],
    knownInfrastructurePatterns: ["Fast-flux dynamic DNS", "No-IP domains", "Host-Services Europe VPS", "Dynamic /24 subnets"],
    knownVictimSectors: ["Defense", "Government Agencies", "Critical Infrastructure", "Energy", "Telecommunications"],
    knownTTPs: ["T1566.001 (Spearphishing Attachment)", "T1059.001 (PowerShell)", "T1053.005 (Scheduled Task)", "T1105 (Ingress Tool Transfer)"],
    confidenceBaseline: 85,
    lastUpdated: "2026-07-28"
  },
  {
    id: "actor_lazarus",
    name: "Labyrinth Chollima (Lazarus Group)",
    aliases: ["Lazarus Group", "HIDDEN COBRA", "Guardians of Peace", "APT38", "BlueNoroff"],
    motivation: "Financial Theft & Strategic Intelligence Espionage",
    countryOrRegion: "East Asia",
    knownCampaigns: ["Operation Troy", "WannaCrypt Outbreak", "Cryptocurrency Exchange Infiltration"],
    knownMalware: ["WannaCrypt / WannaCry", "Brambul", "Manuscrypt", "FASTCash", "Dtrack"],
    knownTools: ["EternalBlue exploit (MS17-010)", "DoublePulsar backdoor", "Custom wiper modules"],
    knownInfrastructurePatterns: ["Compromised academic servers", "Hardcoded killswitch domains", "Custom TLS C2"],
    knownVictimSectors: ["Financial Services", "Cryptocurrency", "Healthcare", "Aerospace", "Manufacturing"],
    knownTTPs: ["T1210 (Exploitation of Remote Services)", "T1486 (Data Encrypted for Impact)", "T1570 (Lateral Tool Transfer)"],
    confidenceBaseline: 90,
    lastUpdated: "2026-08-02"
  },
  {
    id: "actor_volt_typhoon",
    name: "Volt Typhoon (Bronze Silhouette)",
    aliases: ["Volt Typhoon", "Vanguard Panda", "Voltzite", "Insidious Taurus"],
    motivation: "Pre-positioning & Sabotage on Critical Infrastructure",
    countryOrRegion: "East Asia",
    knownCampaigns: ["US Critical Infrastructure Living-off-the-Land Infiltration", "SOHO Router Proxy Swarm"],
    knownMalware: ["KV-Botnet", "Custom web shells", "Minimal bespoke payloads"],
    knownTools: ["wmic.exe", "ntdsutil.exe", "netsh portproxy", "PowerShell", "7-Zip CLI"],
    knownInfrastructurePatterns: ["Compromised SOHO routers (Cisco, Fortinet, Netgear)", "Proxy mesh"],
    knownVictimSectors: ["Energy Utilities", "Water & Waste", "Communications", "Transportation Ports"],
    knownTTPs: ["T1078 (Valid Accounts)", "T1047 (WMI)", "T1003.003 (NTDS.dit extraction)", "T1090.002 (External Proxy)"],
    confidenceBaseline: 88,
    lastUpdated: "2026-08-10"
  },
  {
    id: "actor_fin7",
    name: "Sangria Tempest (FIN7 / Carbanak)",
    aliases: ["FIN7", "Carbanak Group", "Gold Niagara", "ELBRUS"],
    motivation: "Organized Cybercrime & High-Value Extortion",
    countryOrRegion: "Eastern Europe",
    knownCampaigns: ["Point-of-Sale Infiltration", "LNK Delivery Malspam", "Bespoke Ransomware Deployment"],
    knownMalware: ["Carbanak", "GRIFFON", "Lizar", "DICELODER", "BlackCat / ALPHV affiliation"],
    knownTools: ["SQL injection scanners", "PowerTrash loader", "Cobalt Strike beacons"],
    knownInfrastructurePatterns: ["Bulletproof bullet hosts in offshore jurisdictions", "Cloudfront CDN reverse proxies"],
    knownVictimSectors: ["Retail", "Hospitality", "Restaurant Chains", "Financial Services"],
    knownTTPs: ["T1204.002 (Malicious File)", "T1055 (Process Injection)", "T1021.002 (SMB/Windows Admin Shares)"],
    confidenceBaseline: 82,
    lastUpdated: "2026-07-20"
  }
];

// ==========================================
// 11. DETERMINISTIC ATTRIBUTION COMPUTATION ENGINE
// ==========================================

export function computeThreatAttribution(
  caseId: string,
  rawText: string,
  entities: Array<{ value: string; type: string }>,
  normalized: Array<{ field: string; original: string; normalized: string }>,
  existingOverrides?: AnalystAttributionOverride
): ThreatAttributionAssessment {
  const isYomal = caseId.includes("yomal") || rawText.toLowerCase().includes("yomal") || rawText.toLowerCase().includes("vertiv");
  const isLateral = caseId.includes("lateral") || rawText.toLowerCase().includes("lateral") || rawText.toLowerCase().includes("admin");
  const isRansomware = caseId.includes("ransomware") || rawText.toLowerCase().includes("wannacry") || rawText.toLowerCase().includes("crypt");

  // Base Cluster ID
  const clusterId = isYomal 
    ? "CL-2026-00127" 
    : isLateral 
    ? "CL-2026-00384" 
    : isRansomware 
    ? "CL-2026-00512" 
    : `CL-2026-${Math.floor(10000 + Math.random() * 90000)}`;

  // Generate Evidence Items based on case context
  let evidenceItems: AttributionEvidenceItem[] = [];
  let candidateActors: CandidateActorScorecard[] = [];
  let leadingCandidate = "Undetermined";
  let baseLifecycle: AttributionLifecycleStatus = "ACTIVITY_CLUSTER";
  let confidenceHistory: ConfidenceMilestone[] = [];
  let confidenceDrivers: ConfidenceDriver[] = [];
  let competingHypotheses: HypothesisEvaluation[] = [];
  let biasChecks: BiasAuditItem[] = [];
  let nextBestEvidence: NextBestEvidenceRecommendation[] = [];
  let externalClaims: ExternalAttributionClaim[] = [];
  let activityClusterSignals: ActivityCluster["clusterSignals"];
  let executiveSummary = "";
  let verdictLabel = "";

  if (isYomal) {
    leadingCandidate = "Aqua Blizzard (Gamaredon Group)";
    baseLifecycle = "PROBABLE_ATTRIBUTION";
    verdictLabel = "PROBABLE ATTRIBUTION — ACTIVITY CLUSTER CL-2026-00127 (AQUA BLIZZARD CORRELATED)";
    executiveSummary = "Strong behavioral and capability correlation linking custom Yomal loader payload and Host-Services Europe infrastructure to Activity Cluster CL-2026-00127. While external intelligence claims state-sponsored attribution, the SOC maintains a PROBABLE status (67% confidence) due to shared VPS infrastructure and commodity PowerShell delivery components.";

    evidenceItems = [
      {
        id: "ev_attr_01",
        title: "Custom Yomal PE Loader with bespoke XOR decryption stub",
        source: "Defender XDR & Sandboxing",
        sourceType: "EDR/MDE",
        timestamp: "2026-07-30T07:10:15Z",
        diamondNode: "Capability",
        rawArtifact: "SHA256: 668A00529A5C034509FEA4418641121177668811ACDEBC99FEA00194910920AA",
        admiralty: { reliability: "A", credibility: "2", composite: "A2", reliabilityLabel: "Completely reliable", credibilityLabel: "Probably true" },
        relevance: "CRITICAL",
        persistence: "DURABLE",
        uniqueness: "UNIQUE_ACTOR_SPECIFIC",
        independence: { isIndependent: true, lineageChain: ["Host EDR Telemetry", "Reverse Engineering Sandbox"], originalSource: "Endpoint Sensor", circularReferenceRisk: false },
        provenance: "OBSERVED",
        firstObserved: "2026-06-12",
        lastObserved: "2026-07-30",
        campaignCount: 3,
        isUniqueArtifact: true,
        supportingRelationships: ["Aqua Blizzard known Yomal malware toolkit", "Reused payload staging logic"],
        contradictingRelationships: [],
        weightScore: 92,
        contributionDelta: 18,
        analystNotes: "Matches builder signature observed in prior critical infrastructure reconnaissance campaign."
      },
      {
        id: "ev_attr_02",
        title: "C2 Stage-2 Retrieval IP (Host-Services Europe VPS)",
        source: "Network Telemetry / Firewall",
        sourceType: "SIEM",
        timestamp: "2026-07-30T07:10:18Z",
        diamondNode: "Infrastructure",
        rawArtifact: "IP: 194.9.109.20 (ASN 49870)",
        admiralty: { reliability: "B", credibility: "2", composite: "B2", reliabilityLabel: "Usually reliable", credibilityLabel: "Probably true" },
        relevance: "MEDIUM",
        persistence: "MODERATE",
        uniqueness: "SHARED_COMMODITY",
        independence: { isIndependent: true, lineageChain: ["Border Firewall Log", "NetFlow Sensor"], originalSource: "Border Gateway", circularReferenceRisk: false },
        provenance: "OBSERVED",
        firstObserved: "2026-07-28",
        lastObserved: "2026-07-30",
        campaignCount: 2,
        isUniqueArtifact: false,
        supportingRelationships: ["Associated with hash 668A0052 in 2 past incidents"],
        contradictingRelationships: ["Shared hosting provider used by multiple cybercrime operators"],
        weightScore: 68,
        contributionDelta: -11,
        analystNotes: "Rented VPS provider creates potential overlap with commodity crimeware operations."
      },
      {
        id: "ev_attr_03",
        title: "Targeted Engineering & Critical Power Manufacturer Victimology",
        source: "SOAR Case Metadata & Asset Register",
        sourceType: "SOAR",
        timestamp: "2026-07-30T07:08:13Z",
        diamondNode: "Victim",
        rawArtifact: "Target: VertivCo Industrial Power Management / Asset: GB-L-2R1X9T3",
        admiralty: { reliability: "A", credibility: "1", composite: "A1", reliabilityLabel: "Completely reliable", credibilityLabel: "Confirmed by other sources" },
        relevance: "HIGH",
        persistence: "DURABLE",
        uniqueness: "RARE_SIGNATURE",
        independence: { isIndependent: true, lineageChain: ["Enterprise Active Directory", "Asset CMDB"], originalSource: "Corporate Directory", circularReferenceRisk: false },
        provenance: "OBSERVED",
        firstObserved: "2026-07-30",
        lastObserved: "2026-07-30",
        campaignCount: 1,
        isUniqueArtifact: true,
        supportingRelationships: ["Aligns with Aqua Blizzard strategic targeting of supply-chain power systems"],
        contradictingRelationships: [],
        weightScore: 84,
        contributionDelta: 10,
        analystNotes: "Victim sector alignment strongly supports targeted espionage rather than untargeted malspam."
      },
      {
        id: "ev_attr_04",
        title: "Commodity PowerShell Ingress & Scheduled Task Persistence",
        source: "Windows Event Logs (Security 4688)",
        sourceType: "EDR/MDE",
        timestamp: "2026-07-30T07:13:05Z",
        diamondNode: "Capability",
        rawArtifact: "T1059.001 (PowerShell.exe -ExecutionPolicy Bypass -WindowStyle Hidden)",
        admiralty: { reliability: "A", credibility: "3", composite: "A3", reliabilityLabel: "Completely reliable", credibilityLabel: "Possibly true" },
        relevance: "LOW",
        persistence: "TRANSIENT",
        uniqueness: "SHARED_COMMODITY",
        independence: { isIndependent: true, lineageChain: ["MDE Process Creation Log"], originalSource: "Endpoint Kernel", circularReferenceRisk: false },
        provenance: "OBSERVED",
        firstObserved: "2026-07-30",
        lastObserved: "2026-07-30",
        campaignCount: 1,
        isUniqueArtifact: false,
        supportingRelationships: ["Used in Yomal execution chain"],
        contradictingRelationships: ["Standard LOLBin commands indistinguishable from general cybercrime"],
        weightScore: 45,
        contributionDelta: -6,
        analystNotes: "Non-unique execution commands reduce high-confidence actor specificity."
      },
      {
        id: "ev_attr_05",
        title: "Historical Campaign Correlation (Incident CAS-88192)",
        source: "Historical SOC Cases Database",
        sourceType: "ThreatIntel",
        timestamp: "2026-06-14T11:22:00Z",
        diamondNode: "Adversary",
        rawArtifact: "Case CAS-88192: Yomal variant with identical XOR 0x7A key",
        admiralty: { reliability: "B", credibility: "2", composite: "B2", reliabilityLabel: "Usually reliable", credibilityLabel: "Probably true" },
        relevance: "HIGH",
        persistence: "DURABLE",
        uniqueness: "UNIQUE_ACTOR_SPECIFIC",
        independence: { isIndependent: true, lineageChain: ["SOC Historical Records"], originalSource: "Prior Internal Case", circularReferenceRisk: false },
        provenance: "CORRELATED",
        firstObserved: "2026-06-14",
        lastObserved: "2026-07-30",
        campaignCount: 2,
        isUniqueArtifact: true,
        supportingRelationships: ["Matches identical internal cluster CL-2026-00127"],
        contradictingRelationships: [],
        weightScore: 88,
        contributionDelta: 12,
        analystNotes: "Direct cryptographic artifact reuse confirms persistent actor campaign."
      }
    ];

    candidateActors = [
      {
        actorId: "actor_gamaredon",
        actorName: "Aqua Blizzard (Gamaredon Group)",
        aliases: ["Gamaredon", "Primitive Bear", "ACTINIUM"],
        originOrMotivation: "State-Sponsored Espionage",
        adversaryStrength: "Medium",
        capabilityStrength: "Strong",
        infrastructureStrength: "Medium",
        victimologyStrength: "Strong",
        temporalPersistence: "Strong",
        corroboration: "Strong",
        contradictions: "Medium",
        overallConfidence: 67,
        keyDifferentiator: "Bespoke Yomal XOR decryption stub and critical power manufacturing targeting profile."
      },
      {
        actorId: "actor_fin7",
        actorName: "Sangria Tempest (FIN7 Affiliate)",
        aliases: ["FIN7", "Carbanak", "ELBRUS"],
        originOrMotivation: "Financial Extortion / Access Brokerage",
        adversaryStrength: "Weak",
        capabilityStrength: "Medium",
        infrastructureStrength: "Strong",
        victimologyStrength: "Weak",
        temporalPersistence: "Medium",
        corroboration: "Medium",
        contradictions: "High",
        overallConfidence: 21,
        keyDifferentiator: "Utilizes similar European VPS hosting, but lacks financial PoS target artifacts."
      },
      {
        actorId: "actor_unknown",
        actorName: "Unattributed Activity Cluster (CL-2026-00127)",
        aliases: ["Emerging Custom Loader Cluster"],
        originOrMotivation: "Undetermined Operator",
        adversaryStrength: "None",
        capabilityStrength: "Strong",
        infrastructureStrength: "Medium",
        victimologyStrength: "Medium",
        temporalPersistence: "None",
        corroboration: "None",
        contradictions: "Low",
        overallConfidence: 12,
        keyDifferentiator: "Conservative baseline cluster assuming novel or copycat actor."
      }
    ];

    confidenceDrivers = [
      { id: "cd_01", label: "Custom Yomal PE XOR Decryption Stub Reuse", delta: 18, type: "POSITIVE", diamondNode: "Capability", evidenceIdRef: "ev_attr_01", description: "Cryptographic pattern identical to known cluster campaign builder." },
      { id: "cd_02", label: "Historical Incident Cryptographic Overlap", delta: 12, type: "POSITIVE", diamondNode: "Adversary", evidenceIdRef: "ev_attr_05", description: "Direct linkage to confirmed internal incident CAS-88192." },
      { id: "cd_03", label: "Industrial Sector Victimology Alignment", delta: 10, type: "POSITIVE", diamondNode: "Victim", evidenceIdRef: "ev_attr_03", description: "Targeting pattern mirrors geopolitical infrastructure surveillance mandates." },
      { id: "cd_04", label: "Shared VPS Infrastructure (Host-Services Europe)", delta: -11, type: "NEGATIVE", diamondNode: "Infrastructure", evidenceIdRef: "ev_attr_02", description: "Public VPS provider frequently rented by non-aligned cybercrime groups." },
      { id: "cd_05", label: "Commodity PowerShell LOLBin Delivery Commands", delta: -6, type: "NEGATIVE", diamondNode: "Capability", evidenceIdRef: "ev_attr_04", description: "Execution commands lack unique author attribution markers." },
      { id: "cd_06", label: "Alternative Hypotheses Challenge (ACH H3/H4)", delta: -4, type: "NEGATIVE", diamondNode: "Adversary", description: "Access broker resale hypothesis remains viable." }
    ];

    confidenceHistory = [
      { stage: "Initial Ingestion", timestamp: "07:10:15Z", confidence: 24, trigger: "Initial alert ingestion & entity normalization" },
      { stage: "After Infrastructure Correlation", timestamp: "07:12:00Z", confidence: 39, trigger: "IP 194.9.109.20 mapped to ASN 49870" },
      { stage: "After Malware Static Analysis", timestamp: "07:15:30Z", confidence: 58, trigger: "Yomal custom loader XOR stub matched" },
      { stage: "After Victimology & Historical Match", timestamp: "07:18:00Z", confidence: 75, trigger: "Cross-case correlation with CAS-88192" },
      { stage: "After ACH Challenge & Bias Audit", timestamp: "07:20:00Z", confidence: 67, trigger: "Penalty applied for shared VPS & commodity LOLBin usage" }
    ];

    competingHypotheses = [
      {
        hypothesisId: "H1",
        title: "Activity belongs to Aqua Blizzard (Gamaredon Group)",
        description: "Targeted reconnaissance campaign using bespoke Yomal loader against industrial manufacturer.",
        type: "ACTOR_A",
        supportingEvidenceIds: ["ev_attr_01", "ev_attr_03", "ev_attr_05"],
        contradictingEvidenceIds: ["ev_attr_02", "ev_attr_04"],
        neutralEvidenceIds: [],
        missingEvidenceNotes: ["Direct DNS passive registration records linking domain to known actor registrar account."],
        calculatedScore: 67,
        disconfirmingStrength: 28,
        isLeading: true,
        rationale: "Strongest combined coverage across Capability, Victimology, and historical campaign reuse."
      },
      {
        hypothesisId: "H2",
        title: "Activity belongs to Sangria Tempest (FIN7 Affiliate)",
        description: "Financial access broker opportunistically dropping payloads via shared bulletproof VPS.",
        type: "ACTOR_B",
        supportingEvidenceIds: ["ev_attr_02"],
        contradictingEvidenceIds: ["ev_attr_01", "ev_attr_03"],
        neutralEvidenceIds: ["ev_attr_04"],
        missingEvidenceNotes: ["Financial exfiltration tools or ransomware deployment commands."],
        calculatedScore: 21,
        disconfirmingStrength: 65,
        isLeading: false,
        rationale: "Contradicted by custom Yomal codebase and absence of cardholder data targeting."
      },
      {
        hypothesisId: "H3",
        title: "Commodity tooling used by unrelated copycat actor",
        description: "Leaked builder used by secondary actor without state-sponsored coordination.",
        type: "COMMODITY_TOOLING",
        supportingEvidenceIds: ["ev_attr_04"],
        contradictingEvidenceIds: ["ev_attr_01", "ev_attr_05"],
        neutralEvidenceIds: ["ev_attr_02", "ev_attr_03"],
        missingEvidenceNotes: ["Public leak or dark-web forum sale records for Yomal source code."],
        calculatedScore: 12,
        disconfirmingStrength: 72,
        isLeading: false,
        rationale: "Unlikely given private XOR key match with closed internal incident CAS-88192."
      },
      {
        hypothesisId: "H4",
        title: "Infrastructure was compromised / reused by third party",
        description: "VPS IP 194.9.109.20 co-hosted multiple unrelated campaigns sequentially.",
        type: "SHARED_INFRASTRUCTURE",
        supportingEvidenceIds: ["ev_attr_02"],
        contradictingEvidenceIds: [],
        neutralEvidenceIds: ["ev_attr_01", "ev_attr_03"],
        missingEvidenceNotes: ["Passive DNS timeline showing host reassignment dates."],
        calculatedScore: 18,
        disconfirmingStrength: 40,
        isLeading: false,
        rationale: "Explains infrastructure overlap without disproving malware developer identity."
      }
    ];

    biasChecks = [
      { id: "b_01", name: "Confirmation Bias Assessment", description: "Evaluates whether disconfirming evidence was actively factored into verdict calculation.", status: "PASS", impactPenalty: 0, finding: "Disconfirming shared VPS and commodity LOLBins explicitly reduced confidence from 75% to 67%.", recommendation: "Maintain active ACH monitoring." },
      { id: "b_02", name: "IOC Overweighting Check", description: "Ensures IP/domain reputation is not treated as definitive actor attribution.", status: "WARNING", impactPenalty: -5, finding: "IP 194.9.109.20 initially over-weighted before ASN multi-tenant verification.", recommendation: "Anchor score to custom loader capability rather than IP reputation." },
      { id: "b_03", name: "Vendor Label Bias Check", description: "Verifies external intelligence vendor naming was not blindly accepted as ground truth.", status: "PASS", impactPenalty: 0, finding: "Third-party vendor claim treated as external hypothesis awaiting local validation.", recommendation: "Corroborate external telemetry with internal sandbox output." },
      { id: "b_04", name: "Circular Intelligence & Independence Check", description: "Verifies whether multiple vendor reports derive from the same single telemetry source.", status: "PASS", impactPenalty: 0, finding: "All 5 evidence items verified as internally generated SOC telemetry.", recommendation: "None required." },
      { id: "b_05", name: "Premature Closure Check", description: "Prevents immediate actor declaration when activity cluster stage is analytically appropriate.", status: "PASS", impactPenalty: 0, finding: "System correctly classified as Probable Attribution within Cluster CL-2026-00127 instead of Analyst Confirmed.", recommendation: "Require explicit human sign-off before case closure." }
    ];

    nextBestEvidence = [
      { id: "nbe_01", rank: 1, action: "Search historical passive DNS for 194.9.109.20", targetTelemetry: "Passive DNS Database", expectedConfidenceImpact: "HIGH", expectedOutcome: "Determine if C2 domain registrations overlap with known Aqua Blizzard WHOIS personas (+8% or -12%).", rationale: "Validates infrastructure uniqueness beyond shared VPS subnet." },
      { id: "nbe_02", rank: 2, action: "Extract encrypted configuration block from memory dump", targetTelemetry: "Endpoint Process Memory", expectedConfidenceImpact: "HIGH", expectedOutcome: "Recover hardcoded secondary fallback C2 addresses to confirm campaign infrastructure graph.", rationale: "Bypasses IP-level spoofing or proxy hops." },
      { id: "nbe_03", rank: 3, action: "Audit Active Directory for user ridgewc091211 lateral movement", targetTelemetry: "Domain Controller Security Logs", expectedConfidenceImpact: "MEDIUM", expectedOutcome: "Rule out secondary persistence mechanisms prior to host containment.", rationale: "Verifies attack stage progression." }
    ];

    externalClaims = [
      {
        claimId: "claim_01",
        vendor: "ThreatSec Global Intelligence",
        claimedActor: "Aqua Blizzard (Gamaredon)",
        sourceReliability: { reliability: "B", credibility: "2", composite: "B2", reliabilityLabel: "Usually reliable", credibilityLabel: "Probably true" },
        hasIndependentConfirmation: false,
        evidenceProvided: "Observed SHA256 668A0052 in European telemetry with Yomal tag.",
        socAssessment: "Partially Supported",
        analystCommentary: "Matches our static analysis; however, vendor claims actor confirmation based solely on IP geolocation, which we classify as inconclusive."
      }
    ];

    activityClusterSignals = {
      infrastructure: ["194.9.109.20 (Host-Services Europe)", "Port 443 HTTPS C2 staging"],
      malware: ["Yomal Downloader PE32", "XOR 0x7A Decryption Routine"],
      tooling: ["PowerShell -ExecutionPolicy Bypass", "Certutil URI download"],
      ttpSequence: ["Spearphishing Attachment (T1566.001)", "User Execution (T1204.002)", "Scheduled Task (T1053.005)"],
      victimology: ["Critical Power Systems Manufacturer (VertivCo)", "Engineering Workstation"],
      operationalTiming: "Consistent with UTC+3 working hours (07:00 - 16:00 UTC)",
      configurationReuse: ["Hardcoded C2 User-Agent string 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120'"]
    };

  } else if (isLateral) {
    leadingCandidate = "Volt Typhoon (Bronze Silhouette)";
    baseLifecycle = "CANDIDATE_ATTRIBUTION";
    verdictLabel = "CANDIDATE ATTRIBUTION — ACTIVITY CLUSTER CL-2026-00384 (VOLT TYPHOON BEHAVIORAL PROFILE)";
    executiveSummary = "Strong Living-off-the-Land (LotL) credential extraction and lateral traversal behaviors observed across domain controllers. While techniques match Volt Typhoon tradecraft, attribution remains at CANDIDATE level (52% confidence) due to absence of proprietary tooling.";

    evidenceItems = [
      {
        id: "ev_attr_lat_01",
        title: "NTDS.dit volume shadow copy extraction via ntdsutil.exe",
        source: "Domain Controller Event 4688",
        sourceType: "EDR/MDE",
        timestamp: "2026-07-29T14:22:10Z",
        diamondNode: "Capability",
        rawArtifact: "ntdsutil \"ac i ntds\" \"ifm\" \"create full C:\\Windows\\Temp\\dump\" q q",
        admiralty: { reliability: "A", credibility: "1", composite: "A1", reliabilityLabel: "Completely reliable", credibilityLabel: "Confirmed by other sources" },
        relevance: "HIGH",
        persistence: "DURABLE",
        uniqueness: "RARE_SIGNATURE",
        independence: { isIndependent: true, lineageChain: ["AD Security Log"], originalSource: "DC-PROD-01", circularReferenceRisk: false },
        provenance: "OBSERVED",
        firstObserved: "2026-07-29",
        lastObserved: "2026-07-29",
        campaignCount: 1,
        isUniqueArtifact: false,
        supportingRelationships: ["Matches Volt Typhoon credential access playbook"],
        contradictingRelationships: ["Standard red-team and ransomware pre-cursor technique"],
        weightScore: 86,
        contributionDelta: 14,
        analystNotes: "Bypasses standard LSASS injection detections by leveraging native Windows utility."
      },
      {
        id: "ev_attr_lat_02",
        title: "Proxy relay through compromised SOHO Cisco router",
        source: "Network Flow Records",
        sourceType: "SIEM",
        timestamp: "2026-07-29T14:20:00Z",
        diamondNode: "Infrastructure",
        rawArtifact: "IP: 73.18.99.124 (Residential SOHO IP / KV-Botnet node)",
        admiralty: { reliability: "B", credibility: "2", composite: "B2", reliabilityLabel: "Usually reliable", credibilityLabel: "Probably true" },
        relevance: "HIGH",
        persistence: "MODERATE",
        uniqueness: "RARE_SIGNATURE",
        independence: { isIndependent: true, lineageChain: ["Border Firewall Log"], originalSource: "Edge Router", circularReferenceRisk: false },
        provenance: "CORRELATED",
        firstObserved: "2026-07-29",
        lastObserved: "2026-07-29",
        campaignCount: 1,
        isUniqueArtifact: true,
        supportingRelationships: ["Known Volt Typhoon proxy swarm topology"],
        contradictingRelationships: ["SOHO proxies frequently reused across multiple threat actors"],
        weightScore: 78,
        contributionDelta: 11,
        analystNotes: "Relay node matches known botnet proxy footprint."
      }
    ];

    candidateActors = [
      {
        actorId: "actor_volt_typhoon",
        actorName: "Volt Typhoon (Bronze Silhouette)",
        aliases: ["Volt Typhoon", "Vanguard Panda", "Voltzite"],
        originOrMotivation: "Pre-positioning on Critical Infrastructure",
        adversaryStrength: "Medium",
        capabilityStrength: "Medium",
        infrastructureStrength: "Strong",
        victimologyStrength: "Medium",
        temporalPersistence: "Medium",
        corroboration: "Medium",
        contradictions: "Low",
        overallConfidence: 52,
        keyDifferentiator: "Living-off-the-land commands and residential SOHO router proxy egress."
      },
      {
        actorId: "actor_unknown",
        actorName: "Unattributed LotL Cluster (CL-2026-00384)",
        aliases: ["Domestic LotL Intruder"],
        originOrMotivation: "Undetermined",
        adversaryStrength: "None",
        capabilityStrength: "Medium",
        infrastructureStrength: "Medium",
        victimologyStrength: "Weak",
        temporalPersistence: "None",
        corroboration: "None",
        contradictions: "None",
        overallConfidence: 48,
        keyDifferentiator: "Default cluster acknowledging widespread LOLBin adoption across commercial ransomware operators."
      }
    ];

    confidenceDrivers = [
      { id: "cd_lat_01", label: "NTDSUtil IFM Extraction Syntax Pattern", delta: 14, type: "POSITIVE", diamondNode: "Capability", description: "Command syntax matches known Volt Typhoon script automation." },
      { id: "cd_lat_02", label: "SOHO Router Proxy Swarm Correlation", delta: 11, type: "POSITIVE", diamondNode: "Infrastructure", description: "Origin IP associated with residential proxy mesh." },
      { id: "cd_lat_03", label: "Pure LOLBin Usage (Zero Custom Malware)", delta: -15, type: "NEGATIVE", diamondNode: "Capability", description: "Absence of proprietary payload prevents definitive actor identification." },
      { id: "cd_lat_04", label: "Alternative Hypothesis (Red Team / Ransomware Pre-cursor)", delta: -8, type: "NEGATIVE", diamondNode: "Adversary", description: "Techniques widely copied by general extortion actors." }
    ];

    confidenceHistory = [
      { stage: "Initial Ingestion", timestamp: "14:20:00Z", confidence: 20, trigger: "Alert on abnormal domain admin logon" },
      { stage: "After NTDSUtil Detection", timestamp: "14:25:00Z", confidence: 45, trigger: "Living-off-the-land credential access observed" },
      { stage: "After SOHO Proxy Mapping", timestamp: "14:30:00Z", confidence: 60, trigger: "C2 relay mapped to SOHO router mesh" },
      { stage: "After Bias Audit & ACH", timestamp: "14:35:00Z", confidence: 52, trigger: "Penalty applied for generic LOLBin attribution limits" }
    ];

    competingHypotheses = [
      {
        hypothesisId: "H1",
        title: "Volt Typhoon Pre-positioning Activity",
        description: "Targeted infiltration aimed at establishing long-term persistent administrative access without malware.",
        type: "ACTOR_A",
        supportingEvidenceIds: ["ev_attr_lat_01", "ev_attr_lat_02"],
        contradictingEvidenceIds: [],
        neutralEvidenceIds: [],
        missingEvidenceNotes: ["Long-term persistence mechanisms (e.g. valid account credential rotation)."],
        calculatedScore: 52,
        disconfirmingStrength: 35,
        isLeading: true,
        rationale: "Matches LotL behavioral tradecraft; however, confidence is capped at Candidate level."
      },
      {
        hypothesisId: "H2",
        title: "Commodity Ransomware Pre-Attack Reconnaissance",
        description: "Access broker extracting domain credentials for resale on dark-web marketplaces.",
        type: "COMMODITY_TOOLING",
        supportingEvidenceIds: ["ev_attr_lat_01"],
        contradictingEvidenceIds: [],
        neutralEvidenceIds: ["ev_attr_lat_02"],
        missingEvidenceNotes: ["Exfiltration or staging of large volume file archives."],
        calculatedScore: 36,
        disconfirmingStrength: 45,
        isLeading: false,
        rationale: "NTDS extraction is heavily utilized across LockBit, BlackCat, and Akira operations."
      }
    ];

    biasChecks = [
      { id: "b_lat_01", name: "Technique Over-weighting Bias", description: "Checks if MITRE T1003.003 (NTDS extraction) was assumed unique to state-sponsored actors.", status: "WARNING", impactPenalty: -8, finding: "LOLBin techniques are shared across >40 known cybercrime syndicates.", recommendation: "Do not promote past Candidate Attribution without unique C2 or tooling." },
      { id: "b_lat_02", name: "Confirmation Bias", description: "Verifies competing commercial red-team explanations were evaluated.", status: "PASS", impactPenalty: 0, finding: "Red-team authorization checked against internal change requests.", recommendation: "Continue authorization validation." }
    ];

    nextBestEvidence = [
      { id: "nbe_lat_01", rank: 1, action: "Inspect netsh portproxy and WMI event subscriptions", targetTelemetry: "Host Registry & WMI Repository", expectedConfidenceImpact: "HIGH", expectedOutcome: "Uncover persistent LotL backdoors or lateral traversal tunnels.", rationale: "Identifies whether actor intended long-term dormant dwell time." }
    ];

    externalClaims = [];

    activityClusterSignals = {
      infrastructure: ["73.18.99.124 (Residential SOHO Router Mesh)"],
      malware: ["None (100% Living-off-the-Land)"],
      tooling: ["ntdsutil.exe", "wmic.exe", "net.exe", "PowerShell"],
      ttpSequence: ["Valid Accounts (T1078)", "OS Credential Dumping: NTDS (T1003.003)", "WMI (T1047)"],
      victimology: ["Core Enterprise Active Directory Infrastructure"],
      operationalTiming: "UTC-5 Business Hours",
      configurationReuse: ["Standard IFM temp directory paths"]
    };

  } else if (isRansomware) {
    leadingCandidate = "Labyrinth Chollima (Lazarus Group)";
    baseLifecycle = "PROBABLE_ATTRIBUTION";
    verdictLabel = "PROBABLE ATTRIBUTION — ACTIVITY CLUSTER CL-2026-00512 (LAZARUS / WANNACRY WORM)";
    executiveSummary = "Direct cryptographic and binary lineage matching WannaCrypt / WannaCry ransomware family utilizing EternalBlue SMB exploit and hardcoded killswitch domain. Attribution assessed at PROBABLE level (78% confidence) correlating with Lazarus historical campaign repository.";

    evidenceItems = [
      {
        id: "ev_attr_ran_01",
        title: "WannaCrypt Encryptor Core Binary with Hardcoded Killswitch Domain",
        source: "Endpoint Forensic Triage",
        sourceType: "EDR/MDE",
        timestamp: "2026-08-01T09:12:00Z",
        diamondNode: "Capability",
        rawArtifact: "SHA256: 24d004a104d4d54034dbc29c2f40f722f42356c559f93b12cee98158dbf90e16",
        admiralty: { reliability: "A", credibility: "1", composite: "A1", reliabilityLabel: "Completely reliable", credibilityLabel: "Confirmed by other sources" },
        relevance: "CRITICAL",
        persistence: "DURABLE",
        uniqueness: "UNIQUE_ACTOR_SPECIFIC",
        independence: { isIndependent: true, lineageChain: ["Endpoint Sensor Sandbox"], originalSource: "Finance Workstation", circularReferenceRisk: false },
        provenance: "OBSERVED",
        firstObserved: "2026-08-01",
        lastObserved: "2026-08-01",
        campaignCount: 12,
        isUniqueArtifact: true,
        supportingRelationships: ["Exact hash family lineage linking to Lazarus WannaCry worm codebase"],
        contradictingRelationships: [],
        weightScore: 98,
        contributionDelta: 24,
        analystNotes: "Unmistakable binary structure and proprietary encryption loop."
      },
      {
        id: "ev_attr_ran_02",
        title: "EternalBlue (MS17-010) Lateral SMB Exploitation",
        source: "Network IDS / Suricata",
        sourceType: "SIEM",
        timestamp: "2026-08-01T09:14:22Z",
        diamondNode: "Capability",
        rawArtifact: "SMBv1 Tree Connect exploit payload on port 445",
        admiralty: { reliability: "A", credibility: "1", composite: "A1", reliabilityLabel: "Completely reliable", credibilityLabel: "Confirmed by other sources" },
        relevance: "HIGH",
        persistence: "DURABLE",
        uniqueness: "RARE_SIGNATURE",
        independence: { isIndependent: true, lineageChain: ["Network IDS Capture"], originalSource: "Core Switch Span", circularReferenceRisk: false },
        provenance: "OBSERVED",
        firstObserved: "2026-08-01",
        lastObserved: "2026-08-01",
        campaignCount: 5,
        isUniqueArtifact: false,
        supportingRelationships: ["Primary lateral spread mechanism for WannaCrypt"],
        contradictingRelationships: ["Exploit publicly leaked by Shadow Brokers in 2017"],
        weightScore: 82,
        contributionDelta: 10,
        analystNotes: "Publicly available exploit module, but integrated into standalone worm binary."
      }
    ];

    candidateActors = [
      {
        actorId: "actor_lazarus",
        actorName: "Labyrinth Chollima (Lazarus Group)",
        aliases: ["Lazarus Group", "HIDDEN COBRA", "APT38"],
        originOrMotivation: "State-Sponsored Extortion & Disruption",
        adversaryStrength: "Strong",
        capabilityStrength: "Strong",
        infrastructureStrength: "Medium",
        victimologyStrength: "Medium",
        temporalPersistence: "Strong",
        corroboration: "Strong",
        contradictions: "Low",
        overallConfidence: 78,
        keyDifferentiator: "Bespoke WannaCrypt encryption module and hardcoded killswitch routine."
      },
      {
        actorId: "actor_unknown",
        actorName: "Unattributed Ransomware Cluster (CL-2026-00512)",
        aliases: ["Legacy Worm Re-execution"],
        originOrMotivation: "Undetermined Copycat",
        adversaryStrength: "None",
        capabilityStrength: "Strong",
        infrastructureStrength: "Weak",
        victimologyStrength: "Weak",
        temporalPersistence: "None",
        corroboration: "None",
        contradictions: "Low",
        overallConfidence: 22,
        keyDifferentiator: "Possibility of uncoordinated automated worm self-propagation without active C2 operators."
      }
    ];

    confidenceDrivers = [
      { id: "cd_ran_01", label: "WannaCrypt Core Encryption Loop Match", delta: 24, type: "POSITIVE", diamondNode: "Capability", description: "Bespoke binary signature unique to Lazarus development repository." },
      { id: "cd_ran_02", label: "Historical Campaign Repository Linkage", delta: 14, type: "POSITIVE", diamondNode: "Adversary", description: "Global campaign correlation across >10 previous industry reports." },
      { id: "cd_ran_03", label: "Public MS17-010 Exploit Reuse", delta: -6, type: "NEGATIVE", diamondNode: "Capability", description: "EternalBlue module was publicly disclosed by Shadow Brokers." },
      { id: "cd_ran_04", label: "Lack of Active Human C2 Interaction", delta: -4, type: "NEGATIVE", diamondNode: "Infrastructure", description: "Self-propagating worm execution without operator keyboard activity." }
    ];

    confidenceHistory = [
      { stage: "Initial Ingestion", timestamp: "09:12:00Z", confidence: 35, trigger: "Ransomware detection on Finance workstation" },
      { stage: "After Hash Identification", timestamp: "09:14:00Z", confidence: 70, trigger: "SHA256 verified as WannaCrypt family" },
      { stage: "After SMB Exploit Correlation", timestamp: "09:16:00Z", confidence: 84, trigger: "MS17-010 lateral movement confirmed" },
      { stage: "After ACH & Bias Audit", timestamp: "09:20:00Z", confidence: 78, trigger: "Minor discount for autonomous worm propagation" }
    ];

    competingHypotheses = [
      {
        hypothesisId: "H1",
        title: "Lazarus Group Targeted Campaign",
        description: "Deliberate deployment of WannaCrypt tooling against enterprise financial assets.",
        type: "ACTOR_A",
        supportingEvidenceIds: ["ev_attr_ran_01", "ev_attr_ran_02"],
        contradictingEvidenceIds: [],
        neutralEvidenceIds: [],
        missingEvidenceNotes: ["Direct communication from extortion operators."],
        calculatedScore: 78,
        disconfirmingStrength: 15,
        isLeading: true,
        rationale: "Unambiguous binary overlap with known Lazarus codebase."
      },
      {
        hypothesisId: "H2",
        title: "Dormant Worm Resurgence / Uncoordinated Self-Propagation",
        description: "Legacy uncontained worm spreading autonomously across unpatched internal SMB shares.",
        type: "COMMODITY_TOOLING",
        supportingEvidenceIds: ["ev_attr_ran_02"],
        contradictingEvidenceIds: [],
        neutralEvidenceIds: ["ev_attr_ran_01"],
        missingEvidenceNotes: ["Evidence of manual operator keystroke commands."],
        calculatedScore: 42,
        disconfirmingStrength: 30,
        isLeading: false,
        rationale: "Explains lack of active operator interaction while sharing identical binary."
      }
    ];

    biasChecks = [
      { id: "b_ran_01", name: "Malware Family Overweighting Bias", description: "Verifies actor attribution did not rely exclusively on malware family signature without timeline evaluation.", status: "PASS", impactPenalty: 0, finding: "Evaluated autonomous worm resurgence hypothesis (H2) alongside active actor campaign.", recommendation: "Confirm if killswitch DNS sinkhole was queried." }
    ];

    nextBestEvidence = [
      { id: "nbe_ran_01", rank: 1, action: "Verify internal DNS logs for killswitch domain resolution", targetTelemetry: "Internal DNS Resolver Logs", expectedConfidenceImpact: "HIGH", expectedOutcome: "Confirm whether sample attempted sinkhole query (www.iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea.com).", rationale: "Definitively distinguishes standard build from patched copycat variants." }
    ];

    externalClaims = [
      {
        claimId: "claim_ran_01",
        vendor: "CISA / US-CERT Alert",
        claimedActor: "Lazarus Group (HIDDEN COBRA)",
        sourceReliability: { reliability: "A", credibility: "1", composite: "A1", reliabilityLabel: "Completely reliable", credibilityLabel: "Confirmed by other sources" },
        hasIndependentConfirmation: true,
        evidenceProvided: "Advisory AA17-148A attributing WannaCrypt core modules to Lazarus development cluster.",
        socAssessment: "Supported",
        analystCommentary: "Corroborated by internal hash and binary structure."
      }
    ];

    activityClusterSignals = {
      infrastructure: ["Local LAN port 445 SMB sweep", "Hardcoded sinkhole domain"],
      malware: ["WannaCrypt Encryptor PE", "Tasksche.exe dropper"],
      tooling: ["MS17-010 EternalBlue exploit payload", "DoublePulsar implant injector"],
      ttpSequence: ["Exploitation of Remote Services (T1210)", "Data Encrypted for Impact (T1486)", "Inhibit System Recovery (T1490)"],
      victimology: ["Corporate Finance & Payroll Subnet"],
      operationalTiming: "Continuous automated worm scanning (24/7)",
      configurationReuse: ["Embedded .WNCRY extension and ransom note layout"]
    };

  } else {
    // Custom Ingested Case
    leadingCandidate = "Undetermined";
    baseLifecycle = "UNDETERMINED";
    verdictLabel = "ATTRIBUTION UNDETERMINED — EVIDENCE FIRST (AWAITING CORROBORATION)";
    executiveSummary = "Insufficient cross-campaign correlation and missing adversary artifacts in current evidence. In accordance with strict SOC principles ('Evidence first, Attribution second'), attribution remains UNDETERMINED (22% confidence) pending further forensic extraction.";

    evidenceItems = [
      {
        id: "ev_attr_cust_01",
        title: "Ingested Telemetry Log Artifacts",
        source: "Custom Context Parser",
        sourceType: "SIEM",
        timestamp: new Date().toISOString(),
        diamondNode: "Infrastructure",
        rawArtifact: rawText.substring(0, 100) || "Raw context stream",
        admiralty: { reliability: "C", credibility: "3", composite: "C3", reliabilityLabel: "Fairly reliable", credibilityLabel: "Possibly true" },
        relevance: "LOW",
        persistence: "TRANSIENT",
        uniqueness: "SHARED_COMMODITY",
        independence: { isIndependent: true, lineageChain: ["Uploaded Log File"], originalSource: "Analyst Upload", circularReferenceRisk: false },
        provenance: "OBSERVED",
        firstObserved: new Date().toISOString().split("T")[0],
        lastObserved: new Date().toISOString().split("T")[0],
        campaignCount: 1,
        isUniqueArtifact: false,
        supportingRelationships: [],
        contradictingRelationships: [],
        weightScore: 40,
        contributionDelta: 5,
        analystNotes: "Awaiting deeper IOC extraction and relationship mapping."
      }
    ];

    candidateActors = [
      {
        actorId: "actor_unknown",
        actorName: "Undetermined / Novel Activity Cluster",
        aliases: ["Unattributed Group"],
        originOrMotivation: "Unknown",
        adversaryStrength: "None",
        capabilityStrength: "Weak",
        infrastructureStrength: "Weak",
        victimologyStrength: "Weak",
        temporalPersistence: "None",
        corroboration: "None",
        contradictions: "None",
        overallConfidence: 22,
        keyDifferentiator: "Insufficient distinct evidence across Diamond Model nodes."
      }
    ];

    confidenceDrivers = [
      { id: "cd_cust_01", label: "Initial Log Observables Ingested", delta: 10, type: "POSITIVE", diamondNode: "Infrastructure", description: "Raw observables parsed into structured data." },
      { id: "cd_cust_02", label: "Absence of Unique Capability Artifacts", delta: -15, type: "NEGATIVE", diamondNode: "Capability", description: "No custom payload or compiler artifacts identified." },
      { id: "cd_cust_03", label: "Zero Verified Historical Campaigns", delta: -10, type: "NEGATIVE", diamondNode: "Adversary", description: "No recurring campaign footprint found in knowledge base." }
    ];

    confidenceHistory = [
      { stage: "Initial Ingestion", timestamp: "00:00:00Z", confidence: 22, trigger: "Custom log parsed" }
    ];

    competingHypotheses = [
      {
        hypothesisId: "H1",
        title: "Attribution cannot currently be determined",
        description: "Evidence is insufficient to reliably identify or hypothesize a specific threat actor.",
        type: "UNDETERMINED",
        supportingEvidenceIds: ["ev_attr_cust_01"],
        contradictingEvidenceIds: [],
        neutralEvidenceIds: [],
        missingEvidenceNotes: ["Need binary samples, C2 network flows, or detailed victimology."],
        calculatedScore: 78,
        disconfirmingStrength: 0,
        isLeading: true,
        rationale: "Default objective analytical stance when evidence is sparse."
      }
    ];

    biasChecks = [
      { id: "b_cust_01", name: "Premature Closure Prevention", description: "Ensures the system does not invent or guess an actor without proof.", status: "PASS", impactPenalty: 0, finding: "System safely held attribution as Undetermined.", recommendation: "Ingest additional forensic memory or PCAP files." }
    ];

    nextBestEvidence = [
      { id: "nbe_cust_01", rank: 1, action: "Upload full binary samples or VirusTotal IOC list", targetTelemetry: "File Forensics / Sandbox", expectedConfidenceImpact: "HIGH", expectedOutcome: "Extract compile-time metadata and C2 infrastructure strings.", rationale: "Establishes Diamond Capability node foundation." }
    ];

    externalClaims = [];

    activityClusterSignals = {
      infrastructure: ["Pending extraction"],
      malware: ["Pending extraction"],
      tooling: ["Pending extraction"],
      ttpSequence: ["Pending extraction"],
      victimology: ["Pending extraction"],
      operationalTiming: "Pending evaluation",
      configurationReuse: []
    };
  }

  // Calculate Diamond Model Coverage Scores
  const advCount = evidenceItems.filter(e => e.diamondNode === "Adversary").length;
  const capCount = evidenceItems.filter(e => e.diamondNode === "Capability").length;
  const infCount = evidenceItems.filter(e => e.diamondNode === "Infrastructure").length;
  const vicCount = evidenceItems.filter(e => e.diamondNode === "Victim").length;

  const adversaryScore = Math.min(100, advCount * 35 + (isYomal ? 25 : isRansomware ? 30 : 0));
  const capabilityScore = Math.min(100, capCount * 30 + (isYomal || isRansomware ? 35 : isLateral ? 20 : 0));
  const infrastructureScore = Math.min(100, infCount * 35 + (isYomal || isLateral ? 25 : 0));
  const victimScore = Math.min(100, vicCount * 45 + (isYomal ? 20 : 0));

  const overallCoveragePct = Math.round((adversaryScore + capabilityScore + infrastructureScore + victimScore) / 4);

  // Overall Confidence Score (from leading candidate or base)
  let finalConfidence = candidateActors.length > 0 ? candidateActors[0].overallConfidence : 20;

  // Apply analyst override if present
  let activeStatus: AttributionLifecycleStatus = baseLifecycle;
  if (existingOverrides) {
    activeStatus = existingOverrides.newVerdict;
    if (existingOverrides.newCandidate) {
      leadingCandidate = existingOverrides.newCandidate;
    }
  }

  // Generate Relationship Graph Nodes and Edges
  const graphNodes: AttributionGraphNode[] = [];
  const graphEdges: AttributionGraphEdge[] = [];

  // Add Actor Node
  if (leadingCandidate !== "Undetermined") {
    graphNodes.push({
      id: "node_actor",
      label: leadingCandidate,
      type: "Actor",
      diamondNode: "Adversary",
      confidence: finalConfidence,
      details: "Leading candidate adversary based on multi-dimensional evidence correlation.",
      isLeadingCandidate: true
    });
  }

  // Add Cluster Node
  graphNodes.push({
    id: "node_cluster",
    label: clusterId,
    type: "Campaign",
    diamondNode: "Adversary",
    confidence: finalConfidence,
    details: `Activity Cluster ${clusterId} grouping correlated operational signals.`
  });

  // Add Evidence/Entity Nodes
  evidenceItems.forEach((ev, idx) => {
    const nId = `node_ev_${idx}`;
    let gType: GraphNodeType = "IOC";
    if (ev.diamondNode === "Capability") gType = "Malware";
    else if (ev.diamondNode === "Infrastructure") gType = "Infrastructure";
    else if (ev.diamondNode === "Victim") gType = "Victim";
    else if (ev.diamondNode === "Adversary") gType = "Campaign";

    graphNodes.push({
      id: nId,
      label: ev.title.length > 32 ? ev.title.substring(0, 30) + "..." : ev.title,
      type: gType,
      diamondNode: ev.diamondNode,
      confidence: ev.weightScore,
      details: `${ev.rawArtifact} [Admiralty ${ev.admiralty.composite}]`
    });

    // Add Edge from Evidence to Cluster
    graphEdges.push({
      id: `edge_ev_cluster_${idx}`,
      source: nId,
      target: "node_cluster",
      type: ev.diamondNode === "Capability" ? "USED" : ev.diamondNode === "Infrastructure" ? "HOSTED_ON" : ev.diamondNode === "Victim" ? "TARGETED" : "ASSOCIATED_WITH",
      confidence: ev.weightScore,
      evidenceSource: ev.source,
      timestamp: ev.timestamp,
      firstObserved: ev.firstObserved,
      lastObserved: ev.lastObserved,
      analyticalBasis: `Evidence artifact ${ev.id} correlated via ${ev.sourceType} observation.`,
      isSupporting: ev.contributionDelta > 0,
      isContradictory: ev.contributionDelta < 0
    });

    // If Actor exists, link to Actor
    if (leadingCandidate !== "Undetermined") {
      graphEdges.push({
        id: `edge_ev_actor_${idx}`,
        source: "node_cluster",
        target: "node_actor",
        type: "CORRELATED_WITH",
        confidence: finalConfidence,
        evidenceSource: "Correlation Engine",
        timestamp: ev.timestamp,
        firstObserved: ev.firstObserved,
        lastObserved: ev.lastObserved,
        analyticalBasis: "Activity cluster association with known actor tradecraft footprint.",
        isSupporting: true
      });
    }
  });

  const activityClusterObj: ActivityCluster = {
    clusterId,
    status: activeStatus === "ANALYST_CONFIRMED" ? "PROMOTED" : activeStatus === "UNDETERMINED" ? "UNATTRIBUTED" : "ASSOCIATED",
    firstSeen: evidenceItems[0]?.firstObserved || "2026-07-30",
    lastSeen: evidenceItems[0]?.lastObserved || "2026-07-30",
    confidence: finalConfidence,
    clusterReason: isYomal
      ? "Multiple related infrastructure and capability signals link custom Yomal XOR loader with European VPS hosting; adversary attribution is Probable."
      : isLateral
      ? "Living-off-the-land credential dumping observed via SOHO proxy relay; attribution remains Candidate level pending unique tooling."
      : isRansomware
      ? "WannaCrypt worm binary structure and MS17-010 exploit chain match historical Lazarus campaign repository."
      : "Insufficient distinct evidence signals; cluster initialized in unassigned state.",
    clusterSignals: activityClusterSignals,
    relatedIncidentIds: isYomal ? ["CAS-992112", "CAS-88192", "CAS-77391"] : [caseId],
    associatedCandidateActors: candidateActors.map(ca => ({
      actorId: ca.actorId,
      actorName: ca.actorName,
      probability: ca.overallConfidence,
      basis: ca.keyDifferentiator
    }))
  };

  const biasReport: BiasAuditReport = {
    timestamp: new Date().toISOString(),
    overallStatus: biasChecks.some(b => b.status === "FAIL")
      ? "CRITICAL_BIAS_DETECTED"
      : biasChecks.some(b => b.status === "WARNING")
      ? "WARNING_PENALTY_APPLIED"
      : "PASS",
    totalPenaltyApplied: biasChecks.reduce((sum, b) => sum + b.impactPenalty, 0),
    checks: biasChecks
  };

  return {
    investigationId: caseId,
    clusterId,
    lifecycleStatus: activeStatus,
    overallConfidence: finalConfidence,
    evaluatedTimestamp: new Date().toISOString(),
    executiveAssessment: executiveSummary,
    attributionVerdictLabel: verdictLabel,
    leadingCandidateActor: leadingCandidate,
    candidateActors,
    diamondCoverage: {
      adversaryScore,
      capabilityScore,
      infrastructureScore,
      victimScore,
      overallCoveragePct
    },
    evidenceItems,
    evidenceStrengthScore: Math.round(evidenceItems.reduce((acc, e) => acc + e.weightScore, 0) / Math.max(1, evidenceItems.length)),
    corroborationScore: isYomal ? 78 : isRansomware ? 85 : isLateral ? 54 : 20,
    alternativeConflictScore: isYomal ? 31 : isLateral ? 42 : isRansomware ? 18 : 65,
    graphNodes,
    graphEdges,
    activityCluster: activityClusterObj,
    competingHypotheses,
    biasReport,
    confidenceDrivers,
    confidenceHistory,
    nextBestEvidence,
    externalClaims,
    analystOverride: existingOverrides,
    isAnalystConfirmed: activeStatus === "ANALYST_CONFIRMED",
    auditTrail: [
      {
        timestamp: new Date().toISOString(),
        action: "Threat Attribution Assessment Evaluated",
        author: "SOC AI Threat Attribution Engine v4.2",
        details: `Initial assessment completed for Cluster ${clusterId}. Lifecycle status: ${activeStatus} (${finalConfidence}% confidence).`
      }
    ]
  };
}

// ==========================================
// 12. GENERATE STRUCTURED ATTRIBUTION REPORT
// ==========================================

export function generateStructuredAttributionMarkdown(assessment: ThreatAttributionAssessment): string {
  return `=== THREAT ATTRIBUTION ASSESSMENT ===
Activity Cluster: ${assessment.clusterId}
Attribution Level: ${assessment.lifecycleStatus}
Overall Confidence: ${assessment.overallConfidence}%
Leading Candidate: ${assessment.leadingCandidateActor || "Undetermined"}
Evaluated Timestamp: ${assessment.evaluatedTimestamp}

--- EXECUTIVE ASSESSMENT ---
${assessment.executiveAssessment}

--- DIAMOND MODEL COVERAGE ---
Adversary:      ${assessment.diamondCoverage.adversaryScore}%
Capability:     ${assessment.diamondCoverage.capabilityScore}%
Infrastructure: ${assessment.diamondCoverage.infrastructureScore}%
Victim:         ${assessment.diamondCoverage.victimScore}%
Overall Diamond Coverage: ${assessment.diamondCoverage.overallCoveragePct}%

--- EVIDENCE & ADMIRALTY SCORING ---
${assessment.evidenceItems.map(e => `• [${e.admiralty.composite}] ${e.title} (${e.diamondNode}) - Weight: ${e.weightScore}%, Persistence: ${e.persistence}, Source: ${e.source}`).join("\n")}

--- CONFIDENCE DRIVERS & WATERFALL ---
${assessment.confidenceDrivers.map(d => `${d.delta > 0 ? "+" : ""}${d.delta}%  ${d.label} [${d.diamondNode}] - ${d.description}`).join("\n")}

--- ANALYSIS OF COMPETING HYPOTHESES (ACH) ---
${assessment.competingHypotheses.map(h => `[${h.hypothesisId}] ${h.title} (Score: ${h.calculatedScore}%, Disconfirming Strength: ${h.disconfirmingStrength}%) - ${h.rationale}`).join("\n")}

--- BIAS & INDEPENDENCE AUDIT ---
Overall Status: ${assessment.biasReport.overallStatus} (Total Penalty: ${assessment.biasReport.totalPenaltyApplied}%)
${assessment.biasReport.checks.map(b => `• ${b.name}: ${b.status} (${b.finding})`).join("\n")}

--- NEXT BEST EVIDENCE RECOMMENDATIONS ---
${assessment.nextBestEvidence.map(n => `${n.rank}. ${n.action} (Target: ${n.targetTelemetry}) -> Impact: ${n.expectedConfidenceImpact}`).join("\n")}

--- ATTRIBUTION LIMITATIONS & STRICT EVIDENCE PRINCIPLE ---
Notice: In accordance with standard threat intelligence practices, attribution is analytical and probabilistic. Evidence first, attribution second. No threat actor is definitively confirmed without explicit human analyst verification.
`;
}
