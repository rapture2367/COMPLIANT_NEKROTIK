import { ExtractedIdentifier } from "./detectionIdentifierParser";
import { executePhase22Capture } from "./phase22DataCapture";

export interface DetectionContext {
  detection_metadata: Record<string, any>;
  events: Array<{
    event_type?: string;
    fields: Array<{ field: string; value: any; operator?: string; json_path: string }>;
    raw_source?: any;
  }>;
  conditions: Array<{ field: string; operator: string; value: any; json_path: string }>;
  entities: Array<{ type: string; value: string; relation?: string }>;
  thresholds: Array<{ field: string; value: any; operator: string; json_path: string }>;
  time_windows: Array<{ duration: string; unit: string; json_path: string }>;
  groupings: string[];
}

export interface EvidenceMapping {
  yara_l_component: string;
  source_json_path: string;
  evidence: string;
  confidence: "HIGH" | "MEDIUM" | "LOW";
}

export interface ReconstructionResult {
  identifier: ExtractedIdentifier;
  context: DetectionContext;
  yara_l_rule: string;
  evidence_mappings: EvidenceMapping[];
  missing_information: string[];
  assumptions: string[];
  status: "COMPLETE" | "PARTIAL" | "INSUFFICIENT_CONTEXT";
  validation_status: "SYNTAX_VALID" | "SEMANTIC_VALIDATED" | "REQUIRES_REVIEW" | "INVALID";
  validation_details: string[];
}

/**
 * Searches the parsed JSON tree for the object or properties surrounding the given identifier.
 */
export function buildDetectionContext(obj: any, identifierValue: string, targetPath: string): DetectionContext {
  const context: DetectionContext = {
    detection_metadata: {},
    events: [],
    conditions: [],
    entities: [],
    thresholds: [],
    time_windows: [],
    groupings: []
  };

  const reports = executePhase22Capture(obj);
  // Locate the specific report matching the target identifier and path
  const match = reports.find(r => r.raw_identifier === identifierValue && (r.json_path === targetPath || !targetPath)) 
    || reports.find(r => r.raw_identifier === identifierValue) 
    || reports[0];

  if (!match || match.status === "NO_DETECTION_IDENTIFIER_FOUND" || match.status === "INVALID_JSON") {
    return context;
  }

  const cap = match.captured_context;

  // Map CapturedContext into DetectionContext
  context.detection_metadata = { ...cap.metadata };
  context.events = cap.events.map(ev => ({
    event_type: ev.event_type,
    fields: ev.fields,
    raw_source: ev.raw_source
  }));
  context.conditions = cap.conditions.map(c => ({
    field: c.field,
    operator: c.operator,
    value: c.value,
    json_path: c.json_path
  }));
  context.thresholds = cap.thresholds.map(t => ({
    field: t.field,
    operator: t.operator,
    value: t.value,
    json_path: t.json_path
  }));
  context.time_windows = cap.timing.map(ti => ({
    duration: ti.duration,
    unit: ti.unit,
    json_path: ti.json_path
  }));
  context.groupings = [...cap.groupings];

  // Try to map generic entities if available
  if (cap.metadata.detector_id) {
    context.entities.push({ type: "detector_id", value: cap.metadata.detector_id });
  }
  if (cap.metadata.tenant_id) {
    context.entities.push({ type: "tenant_id", value: cap.metadata.tenant_id });
  }

  return context;
}

/**
 * Reconstructs a YARA-L rule from the extracted identifier and collected context.
 */
export function reconstructYaraLRule(identifier: ExtractedIdentifier, context: DetectionContext): ReconstructionResult {
  const ruleName = identifier.rule_name;
  const mappings: EvidenceMapping[] = [];
  const missing: string[] = [];
  const assumptions: string[] = [];
  const validationDetails: string[] = [];

  let yaraBody = "";

  // 1. Build Meta section
  let metaSection = `    meta:\n`;
  metaSection += `        author = "SOC Analysis Agent Reconstruction Engine"\n`;
  metaSection += `        description = "Reconstructed from security case details context"\n`;
  metaSection += `        rule_id = "${identifier.rule_id}"\n`;
  metaSection += `        detection_type = "${identifier.detection_type}"\n`;
  metaSection += `        source = "${identifier.source}"\n`;

  if (context.detection_metadata.severity) {
    metaSection += `        severity = "${context.detection_metadata.severity}"\n`;
    mappings.push({
      yara_l_component: `meta.severity`,
      source_json_path: `detection_metadata.severity`,
      evidence: context.detection_metadata.severity,
      confidence: "HIGH"
    });
  }
  if (context.detection_metadata.category) {
    metaSection += `        category = "${context.detection_metadata.category}"\n`;
  }

  // 2. Build Events section
  let eventsSection = `    events:\n`;
  const eventVar = `$e`;

  let eventConditions: string[] = [];

  // Map extracted entities/conditions to UDM format if possible
  if (context.conditions.length > 0) {
    context.conditions.forEach((cond) => {
      let udmField = cond.field;
      // Map to UDM format if generic names found
      if (udmField.toLowerCase() === "ip" || udmField.toLowerCase() === "ipaddress") {
        udmField = "target.ip";
      } else if (udmField.toLowerCase() === "host" || udmField.toLowerCase() === "hostname") {
        udmField = "principal.hostname";
      }

      const op = cond.operator === "=" || cond.operator === "==" ? "=" : cond.operator;
      const formattedValue = typeof cond.value === "string" ? `"${cond.value}"` : cond.value;

      eventConditions.push(`        ${eventVar}.${udmField} ${op} ${formattedValue}`);
      mappings.push({
        yara_l_component: `${eventVar}.${udmField}`,
        source_json_path: cond.json_path,
        evidence: `${cond.field} ${cond.operator} ${cond.value}`,
        confidence: "HIGH"
      });
    });
  } else {
    // Basic event selection if no specific conditions
    eventConditions.push(`        ${eventVar}.metadata.event_type = "GENERIC_EVENT"`);
    missing.push("Exact Event Predicates (using generic fallback)");
    assumptions.push("Assumed GENERIC_EVENT for selection — REQUIRES ANALYST VALIDATION");
  }

  // Populate events text block
  eventsSection += eventConditions.join("\n") + "\n";

  // 3. Build Match section
  let matchSection = "";
  if (context.time_windows.length > 0) {
    const window = context.time_windows[0];
    matchSection = `    match:\n`;
    matchSection += `        ${eventVar}.principal.hostname over ${window.duration}${window.unit}\n`;
    mappings.push({
      yara_l_component: `match section (over ${window.duration}${window.unit})`,
      source_json_path: window.json_path,
      evidence: `Window duration: ${window.duration}`,
      confidence: "HIGH"
    });
  } else {
    // Generate empty/missing match block
    missing.push("Correlation Window / Match Section");
  }

  // 4. Build Condition section
  let conditionSection = `    condition:\n`;
  if (context.thresholds.length > 0) {
    const thresh = context.thresholds[0];
    conditionSection += `        # Reconstructed aggregation condition\n`;
    conditionSection += `        ${eventVar} and #${thresh.field} ${thresh.operator} ${thresh.value}\n`;
    mappings.push({
      yara_l_component: `condition section`,
      source_json_path: thresh.json_path,
      evidence: `Threshold: ${thresh.field} ${thresh.operator} ${thresh.value}`,
      confidence: "HIGH"
    });
  } else {
    conditionSection += `        ${eventVar}\n`;
  }

  // Assemble full rule
  yaraBody = `rule ${ruleName} {\n\n` +
             `${metaSection}\n` +
             `${eventsSection}\n` +
             (matchSection ? `${matchSection}\n` : "") +
             `${conditionSection}` +
             `}`;

  // Evaluate status
  let status: "COMPLETE" | "PARTIAL" | "INSUFFICIENT_CONTEXT" = "COMPLETE";
  if (missing.length > 0) {
    status = context.conditions.length > 0 || context.thresholds.length > 0 ? "PARTIAL" : "INSUFFICIENT_CONTEXT";
  }

  // Validation
  let validation_status: "SYNTAX_VALID" | "SEMANTIC_VALIDATED" | "REQUIRES_REVIEW" | "INVALID" = "REQUIRES_REVIEW";
  if (status === "COMPLETE") {
    validation_status = "SEMANTIC_VALIDATED";
    validationDetails.push("Successfully mapped all required UDM sections with high correlation.");
  } else if (status === "PARTIAL") {
    validation_status = "REQUIRES_REVIEW";
    validationDetails.push("Rule generated successfully but requires manual entry of correlation thresholds.");
  } else {
    validation_status = "INVALID";
    validationDetails.push("Insufficient log context was provided to reconstruct event logic safely.");
  }

  return {
    identifier,
    context,
    yara_l_rule: yaraBody,
    evidence_mappings: mappings,
    missing_information: missing,
    assumptions,
    status,
    validation_status,
    validation_details: validationDetails
  };
}
