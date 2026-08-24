import { MdeReferenceResult } from "./utils/mdeReferenceResolver";
import { ThreatAttributionAssessment } from "./utils/threatAttributionEngine";

export interface PipelineBlock {
  id: string;
  type: string;
  text: string;
  timestamp?: string;
  tables?: Array<{
    headers: string[];
    rows: string[][];
    title?: string;
  }>;
}

export interface EntityMention {
  value: string;
  type: "File" | "SHA256" | "Hostname" | "IP" | "User" | "URL" | "Process" | "ThreatFamily" | "YARA_L_RULE" | "YARA_L_RULE_REFERENCE";
  mentions: string[]; // ids or names of paragraphs/pages
}

export interface NormalizationRecord {
  field: string;
  original: string;
  normalized: string;
  explanation: string;
}

export interface EvidenceAttribution {
  id: string;
  field: string;
  value: string;
  source: string;
  page?: string | number;
  confidence: "Very High" | "High" | "Medium" | "Low";
}

export interface TimelineEvent {
  id: string;
  timestamp: string;
  event: string;
  source: string;
  importance: "Critical" | "High" | "Medium" | "Low";
}

export interface GraphNode {
  id: string;
  label: string;
  type: "File" | "SHA256" | "Hostname" | "IP" | "User" | "Alert" | "Verdict" | "Playbook";
  val: number; // size/weight
  source?: string;
  confidence?: "Very High" | "High" | "Medium" | "Low";
  attribution?: string;
}

export interface MitreTechniqueMapping {
  id: string; // e.g. "T1204.002"
  name: string; // e.g. "User Execution: Malicious File"
  tactic: "Initial Access" | "Execution" | "Persistence" | "Privilege Escalation" | "Defense Evasion" | "Credential Access" | "Discovery" | "Lateral Movement" | "Collection" | "Command and Control" | "Exfiltration" | "Impact";
  severity: "Critical" | "High" | "Medium" | "Low";
  description: string;
  matchedIndicators: Array<{
    value: string;
    type: string;
    source: string;
    confidence: string;
  }>;
  detectionGuidance: string;
  mitigationGuidance: string;
  ruleLogic?: string;
  analystReasoning?: string;
}

export interface GraphLink {
  source: string;
  target: string;
  label?: string;
  type?: string;
}

export interface ConflictRecord {
  id: string;
  field: string;
  sourceA: string;
  valueA: string;
  sourceB: string;
  valueB: string;
  resolution: string;
  resolvedValue: string;
}

export interface GapRecord {
  id: string;
  missing: string;
  impact: string;
  enrichment: string;
}

export interface ReliabilityRecord {
  rank: number;
  source: string;
  reliability: "Very High" | "High" | "Medium" | "Low" | "N/A";
  notes: string;
}

export interface DecisionNode {
  question: string;
  answer: string;
  nextStep?: string;
  evidence: string;
}

export interface SectionMappingRecord {
  section: string;
  source: string;
  description: string;
}

export interface KBRecord {
  id: string;
  repository: string;
  query: string;
  result: string;
}

export interface ValidationRecord {
  id: string;
  check: string;
  status: "Pass" | "Fail" | "Warning";
  evidence: string;
}

export interface SectionComment {
  sectionName: string;
  comment: string;
}

export interface ReportFeedback {
  id: string;
  reportTitle: string;
  pipelineRunId?: string;
  caseId?: string;
  rating: number; // 1 to 5 overall rating
  clarityRating: number; // 1 to 5 stars
  accuracyRating: number; // 1 to 5 stars
  generalComment: string;
  sectionComments: SectionComment[];
  timestamp: string;
}

export interface PrioritizationFactor {
  label: string;
  impact: string;
  type: "positive" | "negative" | "warning" | "neutral";
}

export interface PrioritizationResult {
  calculatedPriority: "Critical" | "High" | "Medium" | "Low";
  score: number; // 0 to 100
  reliabilityScore: number; // 0 to 100 based on source ranks & reliability tiers
  gapImpactScore: number; // 0 to 100 scarcity impact
  baseSeverityScore: number;
  factors: PrioritizationFactor[];
  explanation: string;
  recommendedAction: string;
}

export interface MitreTechniqueRef {
  id: string;
  name: string;
  tactic?: string;
}

export interface DetectionImprovementEntry {
  id: string;
  caseId: string;
  caseTitle: string;
  createdTimestamp: string;
  updatedTimestamp: string;
  verdictClassification: "False Negative";
  detectionGap: string;
  detectionRuleName?: string;
  missingTelemetry?: string[];
  mitreTechniques: MitreTechniqueRef[];
  recommendedRemediation: string[];
  priority?: "Low" | "Medium" | "High" | "Critical";
  status: "New" | "In Review" | "Rule Drafted" | "Deployed" | "Resolved";
  assignedEngineer?: string;
  notes?: string;
}

export interface IncidentReport {
  title: string;
  severity: "Critical" | "High" | "Medium" | "Low";
  verdict: "True Positive" | "False Positive" | "False Negative" | "True Negative" | "Suspicious" | "Undetermined" | "Requires Human Review" | "Insufficient Evidence";
  summary: string;
  introduction: string;
  objectives: string;
  initialAssessment: string;
  sourceRankingNotes: string;
  technicalFindings: string;
  conclusions: string;
  recommendations: string[];
  analystInvestigation?: string;
  analystRemediationAction?: string;
}

export type ProvenanceState = "VERIFIED" | "DERIVED" | "UNVERIFIED" | "NOT_AVAILABLE" | "ANALYST_CONFIRMED";

export type VerificationStatus = "FACT VERIFIED" | "PARTIALLY VERIFIED" | "REQUIRES HUMAN REVIEW" | "INSUFFICIENT EVIDENCE";

export interface ExecutiveSummaryStructured {
  finding: string;
  evidenceBasis: string[];
  confidence: "HIGH" | "MEDIUM" | "LOW";
  outstandingUncertainties: string[];
}

export interface TechnicalFindingStructured {
  id: string;
  finding: string;
  evidence: string;
  evidenceSource: string;
  verificationStatus: ProvenanceState;
  confidence: "HIGH" | "MEDIUM" | "LOW";
  interpretation: string;
}

export interface StructuredConflict {
  id: string;
  field: string;
  observedValue: string;
  conflictingEvidence: string;
  resolution: "Resolved" | "Unresolved" | "Partially Resolved";
  resolutionBasis: string;
  verificationStatus: ProvenanceState;
}

export interface StructuredGap {
  id: string;
  evidenceGap: string;
  whyItMatters: string;
  impact: string;
  recommendedCollection: string;
  priority: "Critical" | "High" | "Medium" | "Low";
}

export interface StructuredAnalystSignoff {
  aiInvestigationSummary: string;
  analystName: string;
  reviewDate: string;
  analystNotes: string;
  humanReviewCompleted: "YES" | "NO";
  analystAgreesWithFindings: "YES" | "NO" | "PARTIALLY" | "NOT COMPLETED";
  analystAgreesWithDetermination: "YES" | "NO" | "PARTIALLY" | "NOT COMPLETED";
}

export interface StructuredRecommendation {
  id: string;
  recommendation: string;
  classification: "EVIDENCE-BASED" | "ANALYST-SUGGESTED" | "AI-SUGGESTED";
  basis: string;
  confidence: "HIGH" | "MEDIUM" | "LOW";
}

export interface EvidenceAuditRow {
  id: string;
  item: string;
  present: "YES" | "NO";
  verified: "YES" | "NO";
  source: string;
  usedInFinding: "YES" | "NO";
  analystReviewed: "YES" | "NO";
}

export interface ValidationGateCheck {
  label: string;
  passed: boolean;
  detail?: string;
}

export interface Phase9GapVerificationItem {
  gapId: string;
  gapSource: "Evidence Gap (Phase 9)" | "Detection FN Improvement (Phase 9)";
  title: string;
  detail: string;
  missingTelemetryOrImpact: string;
  priority: "Critical" | "High" | "Medium" | "Low";
  status: "ADDRESSED" | "OPEN_UNADDRESSED";
  coverageNote: string;
  matchedRecommendation?: string;
  recommendedRemediation?: string;
}

export interface Phase14GapVerificationResult {
  scanTimestamp: string;
  totalPhase9Gaps: number;
  addressedGapsCount: number;
  openGapsCount: number;
  passed: boolean;
  gapItems: Phase9GapVerificationItem[];
  summaryText: string;
}

export interface StructuredDocumentModel {
  caseId: string;
  title: string;
  verdict: string;
  severity: string;
  verificationStatus: VerificationStatus;
  generatedTimestamp: string;
  aiConfidence: "HIGH" | "MEDIUM" | "LOW";
  humanReviewState: "NOT REVIEWED" | "REVIEWED";
  artifactCounts: { total: number; verified: number; unresolved: number };
  mdeReferences?: MdeReferenceResult;
  
  executiveSummary: ExecutiveSummaryStructured;
  technicalFindings: TechnicalFindingStructured[];
  conflicts: StructuredConflict[];
  evidenceGaps: StructuredGap[];
  analystSignoff: StructuredAnalystSignoff;
  recommendations: StructuredRecommendation[];
  evidenceAuditTable: EvidenceAuditRow[];
  validationGateChecks: ValidationGateCheck[];
  phase9GapScan?: Phase14GapVerificationResult;
}

export type ExecutionVerdict = 
  | "EXECUTED_SUCCESSFULLY"
  | "EXECUTION_ATTEMPTED"
  | "EXECUTION_BLOCKED"
  | "EXECUTION_FAILED"
  | "NO_EXECUTION_EVIDENCE"
  | "INSUFFICIENT_EVIDENCE";

export type ViabilityVerdict = 
  | "VIABLE"
  | "PARTIALLY_VIABLE"
  | "NOT_VIABLE"
  | "UNKNOWN"
  | "INSUFFICIENT_EVIDENCE";

export type DetectionRuleQuality = 
  | "EFFECTIVE"
  | "NEEDS_IMPROVEMENT"
  | "TOO_BROAD"
  | "TOO_NARROW"
  | "HIGH_FALSE_POSITIVE_RISK";

export interface ExecutionAssessment {
  verdict: ExecutionVerdict;
  confidence: number; // 0.0 to 1.0
  evidence: string[];
  execution_time?: string;
  executing_process?: string;
  parent_process?: string;
  command_line?: string;
  execution_chain?: string[];
  reasoning: string;
}

export interface ViabilityAssessment {
  verdict: ViabilityVerdict;
  confidence: number;
  target_os?: string;
  target_arch?: string;
  required_privileges?: string;
  required_conditions: string[];
  observed_conditions: string[];
  missing_conditions: string[];
  satisfied_conditions: string[];
  reasoning: string;
}

export interface RuleRecommendation {
  priority: "HIGH" | "MEDIUM" | "LOW";
  recommendation: string;
  reason: string;
  expected_effect: string;
}

export interface DetectionRuleAssessment {
  rule_name: string;
  rule_language: "YARA-L" | "KQL" | "Sigma" | "Defender Custom Rule";
  current_rule_quality: DetectionRuleQuality;
  strengths: string[];
  weaknesses: string[];
  false_positive_risk: "HIGH" | "MEDIUM" | "LOW" | "VERY_LOW";
  false_negative_risk: "HIGH" | "MEDIUM" | "LOW" | "VERY_LOW";
  current_rule_code?: string;
  proposed_rule_code?: string;
  proposed_rule_changes?: string[];
  recommendations: RuleRecommendation[];
}

export interface EvidenceCategorization {
  observed: string[];
  derived: string[];
  assumed: string[];
  unknown: string[];
}

export type RecurrenceClassification =
  | "NOT_PERSISTENT"
  | "RECURRING_ACTIVITY"
  | "PERSISTENCE_SUSPECTED"
  | "PERSISTENT_THREAT"
  | "REMEDIATION_FAILURE"
  | "DETECTION_DUPLICATION"
  | "UNKNOWN";

export type PersistenceConfidenceLevel = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

export type RemediationEffectiveness = "HIGH" | "MEDIUM" | "LOW" | "NOT_OBSERVED";

export type ObservationWindow = "24 hours" | "72 hours" | "7 days" | "14 days" | "30 days" | "Custom";

export interface PersistenceMechanismItem {
  id: string;
  name: string;
  mitreTechnique: string;
  status: "IDENTIFIED" | "SUSPECTED" | "CLEARED" | "UNCHECKED";
  artifactPath?: string;
  details?: string;
}

export interface CorrelationFactor {
  attribute: string;
  value: string;
  matched: boolean;
  impact: "HIGH" | "MEDIUM" | "LOW";
}

export interface RecurrenceEvent {
  id: string;
  timestamp: string;
  eventType:
    | "INITIAL_DETECTION"
    | "ALERT_GENERATED"
    | "REMEDIATION_ATTEMPT"
    | "THREAT_ABSENT"
    | "THREAT_REAPPEARED"
    | "REBOOT_LOGON"
    | "PERSISTENCE_VERIFIED";
  description: string;
  artifact: string;
  remediationAction?: string;
  timeIntervalFromPrevious?: string;
}

export interface AlertDeduplicationAnalysis {
  totalAlerts: number;
  duplicateDetections: number;
  trueRecurrences: number;
  continuousActivities: number;
  analysisNote: string;
  sampleDuplicates?: Array<{ alertId: string; timestamp: string; reason: string }>;
}

export interface DetectionRuleValidationResult {
  ruleName: string;
  ruleId: string;
  isRuleDuplicating: boolean;
  missingSuppressionLogic: boolean;
  incorrectThresholds: boolean;
  triggersOnBenignBehavior: boolean;
  recommendation: "THREAT_PERSISTENCE" | "DETECTION_REVIEW_REQUIRED";
  details: string;
}

export interface AnalystDecisionChecklist {
  isThreatRecurring: boolean;
  recurrenceReason: string;
  isPersistentOrDuplicate: "PERSISTENT" | "DUPLICATE_ALERTS" | "CONTINUOUS_ACTIVITY";
  duplicateReason: string;
  returnedAfterRemediation: boolean;
  returnDetails: string;
  returnTimeframe: string;
  evidenceOfPersistenceMechanism: boolean;
  mechanismDetails: string;
  ruleCausingRepeatedAlerts: boolean;
  ruleDetails: string;
  wasRemediationEffective: boolean;
  remediationDetails: string;
  requiresContinuedMonitoringOrContainment: boolean;
  actionDetails: string;
}

export interface PersistentThreatAssessment {
  device: string;
  user?: string;
  persistence_status: RecurrenceClassification;
  confidence: PersistenceConfidenceLevel;
  confidence_score: number; // 0 to 100
  first_detected: string;
  last_detected: string;
  occurrence_count: number;
  remediation_attempts: number;
  reappearances_after_remediation: number;
  persistence_mechanism_identified: boolean;
  persistence_mechanisms: string[];
  detailed_mechanisms?: PersistenceMechanismItem[];
  detection_duplication_likely: boolean;
  remediation_effectiveness: RemediationEffectiveness;
  observation_window: ObservationWindow;
  recommended_action: string;
  reappearance_timeline?: RecurrenceEvent[];
  correlation_factors?: CorrelationFactor[];
  deduplication_analysis?: AlertDeduplicationAnalysis;
  rule_validation?: DetectionRuleValidationResult;
  analyst_decisions?: AnalystDecisionChecklist;
}

export interface ThreatValidationAssessment {
  execution: ExecutionAssessment;
  viability: ViabilityAssessment;
  detection: DetectionRuleAssessment;
  evidenceCategorization?: EvidenceCategorization;
  persistentThreat?: PersistentThreatAssessment;
  overall_assessment: string;
  evidence_gaps: string[];
  recommended_actions: string[];
}

export interface ProcessTreeNode {
  id: string;
  name: string;
  pid: string;
  ppid: string;
  commandLine?: string;
  user?: string;
  timestamp?: string;
  status: "running" | "terminated" | "blocked" | "suspicious" | "malicious" | "clean" | "unknown";
  path?: string;
}

export type Phase0GateStatus = "INITIALIZED" | "PHASE_0_RUNNING" | "PHASE_0_VALIDATION" | "PASS" | "FAIL" | "ERROR";

export type PipelineWorkflowState =
  | "INITIALIZED"
  | "PHASE_0_RUNNING"
  | "PHASE_0_VALIDATION"
  | "PHASE_1_READY"
  | "WORKFLOW_BLOCKED"
  | "PROCESSING_DOWNSTREAM"
  | "WORKFLOW_COMPLETED";

export interface Phase0GateResult {
  status: Phase0GateStatus;
  workflowState: PipelineWorkflowState;
  isSecurityGatePassed: boolean;
  sensitiveDataDetected: number;
  successfullyMasked: number;
  residualFindings: number;
  partialLeaks: number;
  validationErrors: number;
  sanitizedText: string;
  consistencyMap: Record<string, string>;
  categoryBreakdown: Record<string, number>;
  validationChecklist: Array<{
    stepNumber: number;
    name: string;
    description: string;
    passed: boolean;
    details: string;
  }>;
  residualScanLogs: string[];
  inputHash?: string;
  timestamp: string;
  authorizationCertificate?: {
    certId: string;
    issuedAt: string;
    sha256Hash: string;
    authorizedScope: string;
  };
  errorMessage?: string;
}

export interface PipelineAnalysisResult {
  rawText: string;
  blocks: PipelineBlock[];
  entities: EntityMention[];
  normalized: NormalizationRecord[];
  attributions: EvidenceAttribution[];
  timeline: TimelineEvent[];
  nodes: GraphNode[];
  links: GraphLink[];
  conflicts: ConflictRecord[];
  gaps: GapRecord[];
  reliability: ReliabilityRecord[];
  decisionTree: DecisionNode[];
  mappings: SectionMappingRecord[];
  kbEnrichment: KBRecord[];
  validation: ValidationRecord[];
  mitreTechniques?: MitreTechniqueMapping[];
  report: IncidentReport;
  processTree?: ProcessTreeNode[];
  threatValidation?: ThreatValidationAssessment;
  persistentThreat?: PersistentThreatAssessment;
  phase0Gate?: Phase0GateResult;
  threatAttribution?: ThreatAttributionAssessment;
}

export interface SoftwareEntity {
  id: string;
  name: string;
  status: string; // "Approved" | "Blocklisted" | "Restricted" | "Suspicious" or custom
  publisher: string;
  hash: string;
  description: string;
  uploadedAt: string;
}

export interface WorkDiaryAttachment {
  id: string;
  type: "Screenshot" | "Document" | "CSV" | "Log File" | "Query Result" | "Report" | "URL" | "Evidence Object";
  name: string;
  reference?: string;
  description?: string;
  createdAt: string;
}

export interface WorkDiaryEntry {
  id: string;
  userId?: string;
  title: string;
  date: string; // YYYY-MM-DD
  startTime?: string; // HH:MM
  endTime?: string; // HH:MM
  durationMinutes: number;
  category: string;
  project?: string;
  caseId?: string;
  incidentId?: string;
  taskId?: string;
  investigationId?: string;
  whatIDid: string;
  whyItWasDone?: string;
  outcome?: string;
  nextAction?: string;
  blocker?: string;
  tags: string[];
  attachments: WorkDiaryAttachment[];
  source: "manual" | "automated";
  status: "In Progress" | "Completed" | "Pending Review";
  createdAt: string;
  updatedAt: string;
}

export interface WorkActivityEvent {
  id: string;
  userId?: string;
  timestamp: string;
  eventType:
    | "case_created"
    | "case_updated"
    | "case_closed"
    | "alert_reviewed"
    | "alert_updated"
    | "investigation_started"
    | "investigation_updated"
    | "investigation_closed"
    | "task_created"
    | "task_completed"
    | "query_executed"
    | "document_created"
    | "document_updated"
    | "report_generated"
    | "playbook_created"
    | "playbook_updated"
    | "evidence_added"
    | "sanitizer_executed"
    | "phase_rerun_executed"
    | "software_database_updated"
    | "google_drive_synced"
    | "work_diary_auto_created";
  source: string;
  entityType?: "Case" | "Incident" | "Alert" | "Investigation" | "Task" | "Project" | "Document" | "Query" | "Report";
  entityId?: string;
  entityName?: string;
  metadata?: Record<string, any>;
}

export interface WorkDiarySummary {
  id: string;
  dateRange: string;
  type: "daily" | "weekly";
  title: string;
  accomplishments: string[];
  secOpsMetrics: {
    alertsReviewed?: number;
    casesInvestigated?: number;
    investigationsClosed?: number;
    totalTimeLoggedMinutes?: number;
  };
  documentationNotes: string[];
  blockers: string[];
  followUps: string[];
  executiveView?: string;
  detailedView?: string;
  createdAt: string;
}

export interface TimerState {
  isRunning: boolean;
  isPaused: boolean;
  startTime: number | null;
  elapsedSeconds: number;
  category: string;
  title: string;
  caseId: string;
  taskId: string;
  project: string;
}

export interface SpecificMaskKeyword {
  id: string;
  keyword: string;
  enabled: boolean;
  match_mode: "exact" | "case_insensitive" | "whole_word" | "phrase_matching" | "partial_matching";
  created_at: string;
  updated_at: string;
  sync_status: "Synced" | "Pending Sync" | "Syncing" | "Sync Failed" | "Disabled";
  last_synced_at?: string;
  version: number;
  sync_error_reason?: string;
}



export interface PrivacyStats {
  mode: string;
  status: string;
  masked_fields: number;
  redacted_fields: number;
  removed_fields: number;
  preserved_fields: number;
}

export interface ChunkRecord {
  chunk_id: string;
  content: string;
  source_package: string;
  privacy_status: string;
}

export interface EmbeddingDocument {
  id: string;
  content: string;
  metadata: any;
}

export interface RAGDocument {
  id: string;
  content: string;
  metadata: any;
}

export interface ValidationRecordPayload {
  llm_boundary: "PASSED" | "FAILED";
  sensitive_data_detected: boolean;
  leakage_details?: string[];
}

export interface PayloadPackage {
  package_id: string;
  version: number;
  privacy_status: "ORIGINAL" | "PROTECTED" | "INVALIDATED";
  source_reference: string;
  generated_at?: string;
  generated_from?: string;
  privacy_policy_version?: number;
  privacy: PrivacyStats;
  payload: {
    events: any[];
    raw_evidence?: string;
    pipeline_result?: PipelineAnalysisResult;
  };
  chunks: ChunkRecord[];
  ai_context: Record<string, any>;
  embedding_documents: EmbeddingDocument[];
  rag_documents: RAGDocument[];
  validation: ValidationRecordPayload;
}
