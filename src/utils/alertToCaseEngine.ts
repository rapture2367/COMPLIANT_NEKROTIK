import { recordActivityEvent } from "./activityTracker";

export interface IndividualAlertMetadata {
  alertId: string;
  alertName: string;
  sourceSystem: string; // e.g., "Microsoft Defender", "CrowdStrike Falcon", "Palo Alto Networks", "AWS GuardDuty"
  alertGenerationTime: string; // ISO string
  delayMinutes: number;
  delayFormatted: string;
  exceededByFormatted?: string;
  status: "PASS" | "WARNING" | "HIGH_DELAY" | "CRITICAL_DELAY" | "ERROR_INTEGRITY" | "ERROR_MISSING";
  findingReason: string;
}

export interface AlertToCaseConfig {
  thresholdHours: number; // default 9
  enableAlertToCaseValidation: boolean; // default true
  enableEnrichmentValidation: boolean; // default true
  warnWhenExceeded: boolean; // default true
  requireAnalystAcknowledgement: boolean; // default true
  passMaxHours: number; // default 9
  warningMaxHours: number; // default 12
  highDelayMaxHours: number; // default 24
}

export interface AlertToCaseValidationResult {
  validationId: string;
  validationTimestamp: string;
  caseId: string;
  caseTitle?: string;
  status: "PASS" | "WARNING" | "HIGH_DELAY" | "CRITICAL_DELAY" | "ERROR_INTEGRITY" | "ERROR_MISSING";
  severityCategory: "PASS" | "WARNING" | "HIGH_DELAY" | "CRITICAL_DELAY" | "ERROR";
  
  // Explicit Timestamps
  alertGenerationTime: string; // Authoritative reference timestamp (earliest alert)
  latestAlertGenerationTime?: string;
  caseCreationTime: string;
  firstAnalystActivityTime: string;
  enrichmentTime: string;
  investigationStartTime: string;
  
  // Delay metrics
  elapsedMinutes: number;
  elapsedFormatted: string;
  configuredThresholdHours: number;
  exceededByMinutes?: number;
  exceededByFormatted?: string;
  
  // Multi-alert support
  alerts: IndividualAlertMetadata[];
  
  // SOC Enrichment Validation
  enrichmentValidationStatus: "PASSED" | "REVIEW_REQUIRED" | "NON_COMPLIANT";
  enrichmentReason: string;
  enrichmentReferenceTimestamp: string;
  investigationReferenceTimestamp: string;
  
  // Validation Findings & Recommended Actions
  finding: string;
  recommendedAction: string;
  
  // Analyst Acknowledgement
  isAcknowledged: boolean;
  acknowledgedBy?: string;
  acknowledgedAt?: string;
  acknowledgementNotes?: string;
}

export interface AlertToCaseAuditRecord {
  id: string;
  executionTimestamp: string;
  caseId: string;
  alertIds: string[];
  alertGenerationTimestamp: string;
  caseCreationTimestamp: string;
  calculatedDelayFormatted: string;
  configuredThresholdHours: number;
  validationStatus: string;
  enrichmentReferenceTimestamp: string;
  investigationReferenceTimestamp: string;
  userOrSystemResponsible: string;
  correctiveAction?: string;
  acknowledgementNotes?: string;
  notes?: string;
}

export const DEFAULT_ALERT_TO_CASE_CONFIG: AlertToCaseConfig = {
  thresholdHours: 9,
  enableAlertToCaseValidation: true,
  enableEnrichmentValidation: true,
  warnWhenExceeded: true,
  requireAnalystAcknowledgement: true,
  passMaxHours: 9,
  warningMaxHours: 12,
  highDelayMaxHours: 24
};

const STORAGE_KEY_CONFIG = "soc_alert_to_case_config";
const STORAGE_KEY_AUDIT = "soc_alert_to_case_audit_trail";
const STORAGE_KEY_ACK = "soc_alert_to_case_acknowledgements";

export function loadAlertToCaseConfig(): AlertToCaseConfig {
  try {
    const item = localStorage.getItem(STORAGE_KEY_CONFIG);
    if (item) {
      return { ...DEFAULT_ALERT_TO_CASE_CONFIG, ...JSON.parse(item) };
    }
  } catch (err) {
    console.warn("Failed to load Alert-to-Case config:", err);
  }
  return DEFAULT_ALERT_TO_CASE_CONFIG;
}

export function saveAlertToCaseConfig(config: AlertToCaseConfig): void {
  try {
    localStorage.setItem(STORAGE_KEY_CONFIG, JSON.stringify(config));
  } catch (err) {
    console.warn("Failed to save Alert-to-Case config:", err);
  }
}

export function loadAuditTrail(): AlertToCaseAuditRecord[] {
  try {
    const item = localStorage.getItem(STORAGE_KEY_AUDIT);
    if (item) {
      return JSON.parse(item);
    }
  } catch (err) {
    console.warn("Failed to load Alert-to-Case audit trail:", err);
  }
  return [];
}

export function saveAuditRecord(record: AlertToCaseAuditRecord): AlertToCaseAuditRecord[] {
  const current = loadAuditTrail();
  const updated = [record, ...current].slice(0, 100); // keep last 100 immutable records
  try {
    localStorage.setItem(STORAGE_KEY_AUDIT, JSON.stringify(updated));
  } catch (err) {
    console.warn("Failed to save Alert-to-Case audit record:", err);
  }
  return updated;
}

export function loadAcknowledgements(): Record<string, { acknowledgedBy: string; acknowledgedAt: string; notes: string }> {
  try {
    const item = localStorage.getItem(STORAGE_KEY_ACK);
    if (item) {
      return JSON.parse(item);
    }
  } catch (err) {
    console.warn("Failed to load acknowledgements:", err);
  }
  return {};
}

export function saveAcknowledgement(caseId: string, ackData: { acknowledgedBy: string; acknowledgedAt: string; notes: string }): void {
  const current = loadAcknowledgements();
  current[caseId] = ackData;
  try {
    localStorage.setItem(STORAGE_KEY_ACK, JSON.stringify(current));
  } catch (err) {
    console.warn("Failed to save acknowledgement:", err);
  }
}

// Utility to format duration in hours and minutes cleanly (e.g. "9h 45m" or "45m")
export function formatDuration(totalMinutes: number): string {
  if (isNaN(totalMinutes) || totalMinutes < 0) return "N/A";
  const hours = Math.floor(totalMinutes / 60);
  const mins = Math.round(totalMinutes % 60);
  if (hours === 0) return `${mins}m`;
  if (mins === 0) return `${hours}h`;
  return `${hours}h ${mins}m`;
}

// Case-specific preloaded telemetry data generator if no custom telemetry provided
export function getPreloadedTelemetryForCase(caseId: string): {
  caseCreationTime: string;
  firstAnalystActivityTime: string;
  enrichmentTime: string;
  investigationStartTime: string;
  alerts: Array<{
    alertId: string;
    alertName: string;
    sourceSystem: string;
    alertGenerationTime: string;
  }>;
} {
  const nowIso = new Date().toISOString();

  if (caseId === "vertivco_yomal") {
    // Case 1: Multiple alerts with varying delays
    // Alert A generated 11.5 hours before case creation -> WARNING / HIGH DELAY
    // Alert B generated 8 hours before case creation -> PASS
    // Alert C generated 2 hours before case creation -> PASS
    const caseTime = "2026-07-30T18:30:00.000Z";
    return {
      caseCreationTime: caseTime,
      firstAnalystActivityTime: "2026-07-30T18:35:00.000Z",
      enrichmentTime: "2026-07-30T18:32:00.000Z",
      investigationStartTime: "2026-07-30T18:31:00.000Z",
      alerts: [
        {
          alertId: "ALT-7739-A",
          alertName: "Trojan:Win32/Yomal!rfn Execution Attempt",
          sourceSystem: "Microsoft Defender for Endpoint",
          alertGenerationTime: "2026-07-30T07:15:00.000Z" // 11h 15m delay -> Exceeds 9h threshold!
        },
        {
          alertId: "ALT-7739-B",
          alertName: "Suspicious C2 Connection (194.9.109.20)",
          sourceSystem: "Palo Alto Networks Cortex XDR",
          alertGenerationTime: "2026-07-30T10:10:00.000Z" // 8h 20m delay -> PASS
        },
        {
          alertId: "ALT-7739-C",
          alertName: "Local Active Directory Lookup Timeout",
          sourceSystem: "Splunk Enterprise SIEM",
          alertGenerationTime: "2026-07-30T16:25:00.000Z" // 2h 05m delay -> PASS
        }
      ]
    };
  }

  if (caseId === "fin7_intrusion") {
    // Case 2: Severe delay (>26h) -> CRITICAL DELAY
    const caseTime = "2026-08-01T22:15:00.000Z";
    return {
      caseCreationTime: caseTime,
      firstAnalystActivityTime: "2026-08-01T22:30:00.000Z",
      enrichmentTime: "2026-08-01T22:20:00.000Z",
      investigationStartTime: "2026-08-01T22:18:00.000Z",
      alerts: [
        {
          alertId: "ALT-9041-FIN7",
          alertName: "FIN7 PowerShell Stager Injected into Memory",
          sourceSystem: "CrowdStrike Falcon EDR",
          alertGenerationTime: "2026-07-31T20:00:00.000Z" // 26h 15m delay -> CRITICAL DELAY!
        },
        {
          alertId: "ALT-9042-LSASS",
          alertName: "LSASS Memory Dump via ProcDump.exe",
          sourceSystem: "Microsoft Defender for Identity",
          alertGenerationTime: "2026-08-01T14:00:00.000Z" // 8h 15m delay -> PASS
        }
      ]
    };
  }

  if (caseId === "cozy_bear_apt29") {
    // Case 3: Prompt case creation (1h 15m delay) -> PASS
    const caseTime = "2026-08-01T15:30:00.000Z";
    return {
      caseCreationTime: caseTime,
      firstAnalystActivityTime: "2026-08-01T15:38:00.000Z",
      enrichmentTime: "2026-08-01T15:32:00.000Z",
      investigationStartTime: "2026-08-01T15:31:00.000Z",
      alerts: [
        {
          alertId: "ALT-2901-APT",
          alertName: "Cozy Bear DLL Side-Loading in ProgramData",
          sourceSystem: "SentinelOne EDR",
          alertGenerationTime: "2026-08-01T14:15:00.000Z" // 1h 15m delay -> PASS
        }
      ]
    };
  }

  // Default / Custom Log case
  const nowMs = Date.now();
  const alertGenMs = nowMs - (10 * 60 * 60 * 1000); // 10 hours ago -> WARNING
  return {
    caseCreationTime: new Date(nowMs).toISOString(),
    firstAnalystActivityTime: new Date(nowMs + (5 * 60 * 1000)).toISOString(),
    enrichmentTime: new Date(nowMs + (2 * 60 * 1000)).toISOString(),
    investigationStartTime: new Date(nowMs + (1 * 60 * 1000)).toISOString(),
    alerts: [
      {
        alertId: `ALT-CUSTOM-${caseId.toUpperCase()}`,
        alertName: "Custom Log Security Anomaly Detected",
        sourceSystem: "SOC Telemetry Pipeline",
        alertGenerationTime: new Date(alertGenMs).toISOString()
      }
    ]
  };
}

/**
 * Main Validation Engine
 * Evaluates temporal integrity between Alert Generation Time and Case Creation Time.
 */
export function validateAlertToCaseTransition(
  caseId: string,
  caseTitle: string | undefined,
  telemetryInput?: {
    caseCreationTime?: string;
    firstAnalystActivityTime?: string;
    enrichmentTime?: string;
    investigationStartTime?: string;
    alerts?: Array<{
      alertId: string;
      alertName: string;
      sourceSystem: string;
      alertGenerationTime: string;
    }>;
  },
  customConfig?: AlertToCaseConfig
): AlertToCaseValidationResult {
  const config = customConfig || loadAlertToCaseConfig();
  const defaults = getPreloadedTelemetryForCase(caseId);

  const caseCreationTime = telemetryInput?.caseCreationTime || defaults.caseCreationTime;
  const firstAnalystActivityTime = telemetryInput?.firstAnalystActivityTime || defaults.firstAnalystActivityTime;
  const enrichmentTime = telemetryInput?.enrichmentTime || defaults.enrichmentTime;
  const investigationStartTime = telemetryInput?.investigationStartTime || defaults.investigationStartTime;
  
  const rawAlerts = (telemetryInput?.alerts && telemetryInput.alerts.length > 0)
    ? telemetryInput.alerts
    : defaults.alerts;

  // Check missing data
  if (!caseCreationTime || !rawAlerts || rawAlerts.length === 0) {
    const result: AlertToCaseValidationResult = {
      validationId: `val_${Date.now()}`,
      validationTimestamp: new Date().toISOString(),
      caseId,
      caseTitle,
      status: "ERROR_MISSING",
      severityCategory: "ERROR",
      alertGenerationTime: "N/A",
      caseCreationTime: caseCreationTime || "N/A",
      firstAnalystActivityTime: firstAnalystActivityTime || "N/A",
      enrichmentTime: enrichmentTime || "N/A",
      investigationStartTime: investigationStartTime || "N/A",
      elapsedMinutes: 0,
      elapsedFormatted: "N/A",
      configuredThresholdHours: config.thresholdHours,
      alerts: [],
      enrichmentValidationStatus: "NON_COMPLIANT",
      enrichmentReason: "Validation halted: Missing required alert or case creation timestamp.",
      enrichmentReferenceTimestamp: "N/A",
      investigationReferenceTimestamp: "N/A",
      finding: "ERROR — Alert-to-case validation cannot be completed because a required timestamp is missing.",
      recommendedAction: "Verify raw SIEM/SOAR logs to ensure alert generation time and case creation time are populated.",
      isAcknowledged: false
    };
    return result;
  }

  const caseCreationMs = new Date(caseCreationTime).getTime();

  // Validate case creation date parsing
  if (isNaN(caseCreationMs)) {
    return {
      validationId: `val_${Date.now()}`,
      validationTimestamp: new Date().toISOString(),
      caseId,
      caseTitle,
      status: "ERROR_MISSING",
      severityCategory: "ERROR",
      alertGenerationTime: "N/A",
      caseCreationTime,
      firstAnalystActivityTime,
      enrichmentTime,
      investigationStartTime,
      elapsedMinutes: 0,
      elapsedFormatted: "Invalid Case Timestamp",
      configuredThresholdHours: config.thresholdHours,
      alerts: [],
      enrichmentValidationStatus: "NON_COMPLIANT",
      enrichmentReason: "Case creation timestamp could not be parsed into valid ISO/UTC date.",
      enrichmentReferenceTimestamp: "N/A",
      investigationReferenceTimestamp: "N/A",
      finding: "ERROR — Case creation timestamp format is invalid or unparseable.",
      recommendedAction: "Format timestamps as ISO 8601 (e.g. YYYY-MM-DDTHH:mm:ssZ).",
      isAcknowledged: false
    };
  }

  // Calculate individual alert delays
  let overallHasIntegrityError = false;
  let overallHasMissingTimestamp = false;
  let earliestAlertGenMs = Infinity;
  let latestAlertGenMs = -Infinity;

  const thresholdMins = config.thresholdHours * 60;

  const processedAlerts: IndividualAlertMetadata[] = rawAlerts.map(alt => {
    if (!alt.alertGenerationTime) {
      overallHasMissingTimestamp = true;
      return {
        alertId: alt.alertId,
        alertName: alt.alertName,
        sourceSystem: alt.sourceSystem,
        alertGenerationTime: "MISSING",
        delayMinutes: 0,
        delayFormatted: "N/A",
        status: "ERROR_MISSING",
        findingReason: "Missing alert generation timestamp"
      };
    }

    const alertGenMs = new Date(alt.alertGenerationTime).getTime();
    if (isNaN(alertGenMs)) {
      overallHasMissingTimestamp = true;
      return {
        alertId: alt.alertId,
        alertName: alt.alertName,
        sourceSystem: alt.sourceSystem,
        alertGenerationTime: alt.alertGenerationTime,
        delayMinutes: 0,
        delayFormatted: "Invalid Date",
        status: "ERROR_MISSING",
        findingReason: "Unparseable alert generation timestamp"
      };
    }

    if (alertGenMs < earliestAlertGenMs) earliestAlertGenMs = alertGenMs;
    if (alertGenMs > latestAlertGenMs) latestAlertGenMs = alertGenMs;

    // Check Timestamp Integrity Error: Case Creation precedes Alert Generation
    if (caseCreationMs < alertGenMs) {
      overallHasIntegrityError = true;
      const invalidDiffMins = Math.round((alertGenMs - caseCreationMs) / (60 * 1000));
      return {
        alertId: alt.alertId,
        alertName: alt.alertName,
        sourceSystem: alt.sourceSystem,
        alertGenerationTime: alt.alertGenerationTime,
        delayMinutes: -invalidDiffMins,
        delayFormatted: `-${formatDuration(invalidDiffMins)}`,
        status: "ERROR_INTEGRITY",
        findingReason: `Case creation time precedes alert generation time by ${formatDuration(invalidDiffMins)}.`
      };
    }

    // Calculate delay
    const delayMins = Math.round((caseCreationMs - alertGenMs) / (60 * 1000));
    const delayHoursDecimal = delayMins / 60;
    const delayFormatted = formatDuration(delayMins);

    let status: IndividualAlertMetadata["status"] = "PASS";
    let findingReason = "Alert-to-case creation occurred within the configured threshold.";
    let exceededByFormatted: string | undefined = undefined;

    if (delayHoursDecimal > config.highDelayMaxHours) {
      status = "CRITICAL_DELAY";
      const exceededMins = delayMins - thresholdMins;
      exceededByFormatted = formatDuration(exceededMins);
      findingReason = `CRITICAL DELAY: Alert-to-case delay (${delayFormatted}) exceeded 24 hours (Threshold: ${config.thresholdHours}h, Exceeded by ${exceededByFormatted}).`;
    } else if (delayHoursDecimal > config.warningMaxHours) {
      status = "HIGH_DELAY";
      const exceededMins = delayMins - thresholdMins;
      exceededByFormatted = formatDuration(exceededMins);
      findingReason = `HIGH DELAY: Alert-to-case delay (${delayFormatted}) exceeded 12 hours (Threshold: ${config.thresholdHours}h, Exceeded by ${exceededByFormatted}).`;
    } else if (delayMins > thresholdMins) {
      status = "WARNING";
      const exceededMins = delayMins - thresholdMins;
      exceededByFormatted = formatDuration(exceededMins);
      findingReason = `WARNING: Alert-to-case delay (${delayFormatted}) exceeded configured threshold of ${config.thresholdHours}h by ${exceededByFormatted}.`;
    }

    return {
      alertId: alt.alertId,
      alertName: alt.alertName,
      sourceSystem: alt.sourceSystem,
      alertGenerationTime: alt.alertGenerationTime,
      delayMinutes: delayMins,
      delayFormatted,
      exceededByFormatted,
      status,
      findingReason
    };
  });

  // Handle Timestamp Integrity Error
  if (overallHasIntegrityError) {
    const result: AlertToCaseValidationResult = {
      validationId: `val_${Date.now()}`,
      validationTimestamp: new Date().toISOString(),
      caseId,
      caseTitle,
      status: "ERROR_INTEGRITY",
      severityCategory: "ERROR",
      alertGenerationTime: new Date(earliestAlertGenMs).toISOString(),
      latestAlertGenerationTime: new Date(latestAlertGenMs).toISOString(),
      caseCreationTime,
      firstAnalystActivityTime,
      enrichmentTime,
      investigationStartTime,
      elapsedMinutes: 0,
      elapsedFormatted: "Invalid (Inverted Timestamps)",
      configuredThresholdHours: config.thresholdHours,
      alerts: processedAlerts,
      enrichmentValidationStatus: "NON_COMPLIANT",
      enrichmentReason: "ERROR: Case creation timestamp precedes alert generation timestamp. Clock skew or SIEM export corruption suspected.",
      enrichmentReferenceTimestamp: new Date(earliestAlertGenMs).toISOString(),
      investigationReferenceTimestamp: new Date(earliestAlertGenMs).toISOString(),
      finding: "ERROR — Case creation timestamp precedes alert generation timestamp.",
      recommendedAction: "Audit SIEM/SOAR system clocks and timestamp parsers. Do not calculate normal alert age from inverted timestamps.",
      isAcknowledged: false
    };
    return result;
  }

  // Handle missing data error
  if (overallHasMissingTimestamp || earliestAlertGenMs === Infinity) {
    const result: AlertToCaseValidationResult = {
      validationId: `val_${Date.now()}`,
      validationTimestamp: new Date().toISOString(),
      caseId,
      caseTitle,
      status: "ERROR_MISSING",
      severityCategory: "ERROR",
      alertGenerationTime: "MISSING",
      caseCreationTime,
      firstAnalystActivityTime,
      enrichmentTime,
      investigationStartTime,
      elapsedMinutes: 0,
      elapsedFormatted: "Missing Alert Timestamp",
      configuredThresholdHours: config.thresholdHours,
      alerts: processedAlerts,
      enrichmentValidationStatus: "NON_COMPLIANT",
      enrichmentReason: "Missing alert generation timestamp in telemetry stream.",
      enrichmentReferenceTimestamp: "N/A",
      investigationReferenceTimestamp: "N/A",
      finding: "ERROR — Alert-to-case validation cannot be completed because a required timestamp is missing.",
      recommendedAction: "Ensure raw detection feeds export the original Alert Generation Timestamp.",
      isAcknowledged: false
    };
    return result;
  }

  // Authoritative reference point: Earliest Alert Generation Time
  const earliestAlertGenTimeIso = new Date(earliestAlertGenMs).toISOString();
  const latestAlertGenTimeIso = new Date(latestAlertGenMs).toISOString();

  // Primary Delay = case creation time minus earliest alert generation time
  const primaryDelayMins = Math.round((caseCreationMs - earliestAlertGenMs) / (60 * 1000));
  const primaryDelayFormatted = formatDuration(primaryDelayMins);

  let overallStatus: AlertToCaseValidationResult["status"] = "PASS";
  let severityCategory: AlertToCaseValidationResult["severityCategory"] = "PASS";
  let finding = `PASS — Alert-to-case creation occurred within the configured threshold (${config.thresholdHours}h).`;
  let recommendedAction = "No action required. Temporal workflow integrity verified within SLA.";
  let exceededByMins: number | undefined = undefined;
  let exceededByFormatted: string | undefined = undefined;

  // Determine overall status based on worst individual alert status or total delay
  const hasCritical = processedAlerts.some(a => a.status === "CRITICAL_DELAY");
  const hasHigh = processedAlerts.some(a => a.status === "HIGH_DELAY");
  const hasWarning = processedAlerts.some(a => a.status === "WARNING");

  if (hasCritical || (primaryDelayMins / 60) > config.highDelayMaxHours) {
    overallStatus = "CRITICAL_DELAY";
    severityCategory = "CRITICAL_DELAY";
    exceededByMins = primaryDelayMins - thresholdMins;
    exceededByFormatted = formatDuration(exceededByMins);
    finding = `CRITICAL DELAY — Alert-to-case creation delay (${primaryDelayFormatted}) severely exceeded the threshold (${config.thresholdHours}h) by ${exceededByFormatted}.`;
    recommendedAction = "Escalate SOC ingestion workflow delay. Ensure threat hunting queries encompass full historical telemetry window anchored to original alert event time.";
  } else if (hasHigh || (primaryDelayMins / 60) > config.warningMaxHours) {
    overallStatus = "HIGH_DELAY";
    severityCategory = "HIGH_DELAY";
    exceededByMins = primaryDelayMins - thresholdMins;
    exceededByFormatted = formatDuration(exceededByMins);
    finding = `HIGH DELAY — Alert-to-case creation delay (${primaryDelayFormatted}) exceeded 12 hours (Configured threshold: ${config.thresholdHours}h, Exceeded by ${exceededByFormatted}).`;
    recommendedAction = "Review SOAR playbook dispatch rules and confirm enrichment window starts from original alert generation timestamp.";
  } else if (hasWarning || primaryDelayMins > thresholdMins) {
    overallStatus = "WARNING";
    severityCategory = "WARNING";
    exceededByMins = primaryDelayMins - thresholdMins;
    exceededByFormatted = formatDuration(exceededByMins);
    finding = `WARNING — Alert-to-case creation exceeded the configured threshold (${config.thresholdHours}h).`;
    recommendedAction = "Validate enrichment against the original alert generation time and confirm that no relevant telemetry was excluded because of the delay.";
  }

  // Enrichment Validation
  let enrichmentValidationStatus: "PASSED" | "REVIEW_REQUIRED" | "NON_COMPLIANT" = "PASSED";
  let enrichmentReason = "Enrichment & investigation window correctly anchored to original Alert Generation Timestamp.";

  if (overallStatus !== "PASS" && config.enableEnrichmentValidation) {
    enrichmentValidationStatus = "REVIEW_REQUIRED";
    enrichmentReason = "REVIEW REQUIRED: The case was created significantly later than the original alert. Confirm that enrichment and investigation queries use the original alert/event timestamp rather than the case creation timestamp.";
  }

  // Load acknowledgement status if previously saved
  const acks = loadAcknowledgements();
  const ack = acks[caseId];

  const result: AlertToCaseValidationResult = {
    validationId: `val_${Date.now()}`,
    validationTimestamp: new Date().toISOString(),
    caseId,
    caseTitle,
    status: overallStatus,
    severityCategory,
    alertGenerationTime: earliestAlertGenTimeIso,
    latestAlertGenerationTime: processedAlerts.length > 1 ? latestAlertGenTimeIso : undefined,
    caseCreationTime,
    firstAnalystActivityTime,
    enrichmentTime,
    investigationStartTime,
    elapsedMinutes: primaryDelayMins,
    elapsedFormatted: primaryDelayFormatted,
    configuredThresholdHours: config.thresholdHours,
    exceededByMinutes: exceededByMins,
    exceededByFormatted,
    alerts: processedAlerts,
    enrichmentValidationStatus,
    enrichmentReason,
    enrichmentReferenceTimestamp: earliestAlertGenTimeIso, // CRITICAL: Always original alert timestamp!
    investigationReferenceTimestamp: earliestAlertGenTimeIso, // CRITICAL: Always original alert timestamp!
    finding,
    recommendedAction,
    isAcknowledged: !!ack,
    acknowledgedBy: ack?.acknowledgedBy,
    acknowledgedAt: ack?.acknowledgedAt,
    acknowledgementNotes: ack?.notes
  };

  // Record activity event
  try {
    recordActivityEvent({
      eventType: "investigation_updated",
      source: "SYSTEM",
      entityType: "Investigation",
      entityId: caseId,
      entityName: `Alert-to-Case Validation (${overallStatus})`,
      metadata: {
        alertToCaseDelay: primaryDelayFormatted,
        configuredThresholdHours: config.thresholdHours,
        status: overallStatus,
        enrichmentRefTimestamp: earliestAlertGenTimeIso
      }
    });
  } catch(e) {}

  return result;
}
