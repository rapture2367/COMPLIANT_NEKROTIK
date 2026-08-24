import { parseChronicleIdentifier, ExtractedIdentifier } from "./detectionIdentifierParser";

export type Phase22Status = 
  | "SUCCESS" 
  | "IDENTIFIER_FOUND_CONTEXT_INCOMPLETE" 
  | "NO_DETECTION_IDENTIFIER_FOUND" 
  | "INVALID_JSON" 
  | "CONTEXT_CAPTURED_RECONSTRUCTION_UNSUPPORTED";

export interface CapturedContext {
  metadata: {
    rule_name?: string;
    rule_id?: string;
    detector_id?: string;
    tenant_id?: string;
    title?: string;
    description?: string;
    severity?: string;
    priority?: string;
    category?: string;
    author?: string;
    tags?: string[];
    [key: string]: any;
  };
  events: Array<{
    event_type?: string;
    fields: Array<{ field: string; value: any; operator?: string; json_path: string }>;
    raw_source?: any;
  }>;
  udm_fields: string[];
  conditions: Array<{
    field: string;
    operator: string;
    value: any;
    json_path: string;
  }>;
  operators: string[];
  values: string[];
  thresholds: Array<{
    field: string;
    value: any;
    operator: string;
    json_path: string;
  }>;
  aggregations: Array<{
    type: string;
    field: string;
    json_path: string;
  }>;
  groupings: string[];
  timing: Array<{
    duration: string;
    unit: string;
    json_path: string;
  }>;
  relationships: Array<{
    source: string;
    target: string;
    relation_type: string;
    json_path: string;
  }>;
}

export interface Phase22MatchReport {
  status: Phase22Status;
  raw_identifier: string;
  json_path: string;
  parent_object_path: string;
  identifier_details: ExtractedIdentifier | null;
  captured_context: CapturedContext;
  raw_parent_object: any; // Immutable raw parent object copy
  error_message?: string;
  missing_information: string[];
}

export interface ProcessingTelemetry {
  objectsScanned: number;
  arraysScanned: number;
  stringsScanned: number;
  identifiersFound: number;
  uniqueRuleIds: number;
  duplicateOccurrences: number;
  parentObjectsCaptured: number;
  udmFieldsFound: number;
  conditionsFound: number;
  thresholdsFound: number;
  aggregationsFound: number;
  timeWindowsFound: number;
  parsingErrors: number;
}

/**
 * Searches the parsed JSON recursively for the target value, returning its parent object and parent path.
 */
function findParentAndPath(
  obj: any, 
  targetValue: string, 
  currentPath = "$"
): { parent: any; path: string } | null {
  if (obj === null || obj === undefined) return null;
  if (typeof obj !== "object") return null;

  if (Array.isArray(obj)) {
    for (let i = 0; i < obj.length; i++) {
      const item = obj[i];
      if (typeof item === "string" && item.trim() === targetValue) {
        return { parent: obj, path: currentPath };
      }
      const found = findParentAndPath(item, targetValue, `${currentPath}[${i}]`);
      if (found) return found;
    }
  } else {
    for (const [key, val] of Object.entries(obj)) {
      if (typeof val === "string" && val.trim() === targetValue) {
        return { parent: obj, path: currentPath };
      }
      if (typeof val === "object") {
        const found = findParentAndPath(val, targetValue, `${currentPath}.${key}`);
        if (found) return found;
      }
    }
  }
  return null;
}

/**
 * Maps simple JSON fields into formal UDM representation keys.
 */
export function mapToUdmField(field: string): string {
  const norm = field.toLowerCase().replace(/_/g, ".");
  if (norm.includes("event.type") || norm === "eventtype" || norm === "event_type") {
    return "metadata.event_type";
  }
  if (norm.includes("src.ip") || norm === "srcip" || norm === "sourceip") {
    return "principal.ip";
  }
  if (norm.includes("dest.ip") || norm === "destip" || norm === "destinationip") {
    return "target.ip";
  }
  if (norm.includes("bytes.sent") || norm === "bytessent" || norm.includes("sent.bytes")) {
    return "network.sent_bytes";
  }
  if (norm.includes("bytes.received") || norm === "bytesreceived" || norm.includes("received.bytes")) {
    return "network.received_bytes";
  }
  if (norm.includes("port") && (norm.includes("src") || norm.includes("source"))) {
    return "principal.port";
  }
  if (norm.includes("port") && (norm.includes("dest") || norm.includes("destination"))) {
    return "target.port";
  }
  if (norm.includes("protocol") || norm === "ip_protocol") {
    return "network.ip_protocol";
  }
  if (norm.includes("user") && (norm.includes("src") || norm.includes("principal"))) {
    return "principal.user.userid";
  }
  if (norm.includes("user") && (norm.includes("target") || norm.includes("dest"))) {
    return "target.user.userid";
  }
  
  // Return either original dot notation or synthesize dot structure
  return field.includes(".") ? field : `network.${field}`;
}

/**
 * Recursively scans the parent object or surrounding tree to extract specific context.
 */
function extractContextFromTree(
  obj: any, 
  context: CapturedContext, 
  path = "$"
) {
  if (obj === null || obj === undefined) return;

  if (Array.isArray(obj)) {
    obj.forEach((item, index) => {
      extractContextFromTree(item, context, `${path}[${index}]`);
    });
  } else if (typeof obj === "object") {
    // 1. Capture Metadata keys
    const metadataKeys = [
      "description", "severity", "priority", "author", "tags", 
      "detectorId", "tenantId", "title", "id", "category"
    ];
    metadataKeys.forEach(key => {
      if (obj[key] !== undefined && context.metadata[key] === undefined) {
        if (key === "tags" && Array.isArray(obj[key])) {
          context.metadata.tags = obj[key].map(String);
        } else {
          context.metadata[key] = obj[key];
        }
      }
    });

    // 2. Identify and collect potential logs/events structures
    const eventKeys = ["logs", "events", "records", "logs_context", "event_logs", "raw_logs"];
    eventKeys.forEach(key => {
      if (obj[key] !== undefined && Array.isArray(obj[key])) {
        obj[key].forEach((log: any, idx: number) => {
          const fields: Array<{ field: string; value: any; operator?: string; json_path: string }> = [];
          if (typeof log === "object" && log !== null) {
            Object.entries(log).forEach(([fKey, fVal]) => {
              if (typeof fVal !== "object") {
                const udmField = mapToUdmField(fKey);
                if (!context.udm_fields.includes(udmField)) {
                  context.udm_fields.push(udmField);
                }
                fields.push({
                  field: udmField,
                  value: fVal,
                  operator: "=",
                  json_path: `${path}.${key}[${idx}].${fKey}`
                });
                
                // Track captured values
                const valStr = String(fVal);
                if (!context.values.includes(valStr)) {
                  context.values.push(valStr);
                }
              }
            });

            const evType = log.event_type || log.eventType || "NETWORK_CONNECTION";
            context.events.push({
              event_type: evType,
              fields,
              raw_source: log
            });

            // Map relationship if source and dest IPs are present
            if (log.src_ip && log.dest_ip) {
              context.relationships.push({
                source: "principal.ip",
                target: "target.ip",
                relation_type: "network_connection",
                json_path: `${path}.${key}[${idx}]`
              });
            }
          }
        });
      }
    });

    // 3. Capture conditions/predicates
    if (obj.field && (obj.value !== undefined || obj.operator)) {
      const origField = String(obj.field);
      const udmField = mapToUdmField(origField);
      const operator = String(obj.operator || "=");
      const value = obj.value;
      const conditionPath = path;

      if (!context.udm_fields.includes(udmField)) {
        context.udm_fields.push(udmField);
      }

      const condition = {
        field: udmField,
        operator,
        value,
        json_path: conditionPath
      };

      // Keep operators list updated
      if (!context.operators.includes(operator)) {
        context.operators.push(operator);
      }

      // Keep values list updated
      const valStr = String(value);
      if (!context.values.includes(valStr)) {
        context.values.push(valStr);
      }

      // Check if it's a threshold or aggregate
      if (
        origField.toLowerCase().includes("threshold") || 
        origField.toLowerCase().includes("bytes") || 
        origField.toLowerCase().includes("count") ||
        origField.toLowerCase().includes("limit")
      ) {
        context.thresholds.push(condition);
        
        // Push aggregation type
        let aggType = "LIMIT";
        if (origField.toLowerCase().includes("count")) aggType = "COUNT";
        if (origField.toLowerCase().includes("sum") || origField.toLowerCase().includes("bytes")) aggType = "SUM";
        context.aggregations.push({
          type: aggType,
          field: udmField,
          json_path: conditionPath
        });
      } else {
        context.conditions.push(condition);
      }
    }

    // 4. Capture Timing elements
    const timingKeys = ["window", "duration", "timeWindow", "correlationWindow", "interval", "period"];
    timingKeys.forEach(key => {
      if (obj[key] !== undefined) {
        context.timing.push({
          duration: String(obj[key]),
          unit: obj.unit || obj.timeUnit || "s",
          json_path: `${path}.${key}`
        });
      }
    });

    // 5. Capture Groupings/Aggregations
    const groupingKeys = ["groupBy", "group_by", "aggregation_keys", "groupKeys"];
    groupingKeys.forEach(key => {
      if (obj[key] !== undefined) {
        if (Array.isArray(obj[key])) {
          obj[key].forEach((gk: any) => {
            const udmG = mapToUdmField(gk);
            if (typeof gk === "string" && !context.groupings.includes(udmG)) {
              context.groupings.push(udmG);
            }
          });
        } else if (typeof obj[key] === "string") {
          const udmG = mapToUdmField(obj[key]);
          if (!context.groupings.includes(udmG)) {
            context.groupings.push(udmG);
          }
        }
      }
    });

    // Recursively collect from all keys
    for (const [key, value] of Object.entries(obj)) {
      const newPath = path === "$" ? `$.${key}` : `${path}.${key}`;
      extractContextFromTree(value, context, newPath);
    }
  }
}

/**
 * Computes telemetry tracking parameters for Phase 22.
 */
export function calculateTelemetry(parsedJson: any, discoveredCount: number, reports: Phase22MatchReport[]): ProcessingTelemetry {
  let objectsScanned = 0;
  let arraysScanned = 0;
  let stringsScanned = 0;
  let parsingErrors = 0;

  function traverse(node: any) {
    if (node === null || node === undefined) return;
    if (typeof node === "object") {
      if (Array.isArray(node)) {
        arraysScanned++;
        node.forEach(traverse);
      } else {
        objectsScanned++;
        Object.values(node).forEach(traverse);
      }
    } else if (typeof node === "string") {
      stringsScanned++;
    }
  }

  try {
    traverse(parsedJson);
  } catch (e) {
    parsingErrors++;
  }

  // Count telemetry fields over all reports
  let udmFieldsFound = 0;
  let conditionsFound = 0;
  let thresholdsFound = 0;
  let aggregationsFound = 0;
  let timeWindowsFound = 0;
  const ruleIds: string[] = [];
  let duplicates = 0;

  reports.forEach(r => {
    if (r.identifier_details?.rule_id) {
      if (ruleIds.includes(r.identifier_details.rule_id)) {
        duplicates++;
      } else {
        ruleIds.push(r.identifier_details.rule_id);
      }
    }
    udmFieldsFound += r.captured_context.udm_fields.length;
    conditionsFound += r.captured_context.conditions.length;
    thresholdsFound += r.captured_context.thresholds.length;
    aggregationsFound += r.captured_context.aggregations.length;
    timeWindowsFound += r.captured_context.timing.length;
  });

  return {
    objectsScanned,
    arraysScanned,
    stringsScanned,
    identifiersFound: discoveredCount,
    uniqueRuleIds: ruleIds.length,
    duplicateOccurrences: duplicates,
    parentObjectsCaptured: reports.filter(r => r.parent_object_path && r.parent_object_path !== "$").length,
    udmFieldsFound,
    conditionsFound,
    thresholdsFound,
    aggregationsFound,
    timeWindowsFound,
    parsingErrors
  };
}

/**
 * Executes Phase 22 - Detection Data Capture on a parsed JSON object.
 */
export function executePhase22Capture(parsedJson: any): Phase22MatchReport[] {
  const reports: Phase22MatchReport[] = [];

  if (!parsedJson || typeof parsedJson !== "object") {
    return [{
      status: "INVALID_JSON",
      raw_identifier: "",
      json_path: "",
      parent_object_path: "",
      identifier_details: null,
      captured_context: {
        metadata: {},
        events: [],
        udm_fields: [],
        conditions: [],
        operators: [],
        values: [],
        thresholds: [],
        aggregations: [],
        groupings: [],
        timing: [],
        relationships: []
      },
      raw_parent_object: null,
      error_message: "The provided content is not a valid JSON structure.",
      missing_information: ["Entire document structure is invalid or unparseable."]
    }];
  }

  // 1. Recursive JSON Discovery to locate all Chronicle-style strings
  const discoveredStrings: Array<{ value: string; path: string }> = [];
  
  function scanForStrings(obj: any, path = "$") {
    if (obj === null || obj === undefined) return;
    if (typeof obj === "string") {
      if (obj.includes("_GCHRONICLE_") && obj.includes("__")) {
        discoveredStrings.push({ value: obj, path });
      }
    } else if (Array.isArray(obj)) {
      obj.forEach((item, index) => scanForStrings(item, `${path}[${index}]`));
    } else if (typeof obj === "object") {
      for (const [key, val] of Object.entries(obj)) {
        const subPath = path === "$" ? `$.${key}` : `${path}.${key}`;
        scanForStrings(val, subPath);
      }
    }
  }

  scanForStrings(parsedJson);

  if (discoveredStrings.length === 0) {
    return [{
      status: "NO_DETECTION_IDENTIFIER_FOUND",
      raw_identifier: "",
      json_path: "",
      parent_object_path: "",
      identifier_details: null,
      captured_context: {
        metadata: {},
        events: [],
        udm_fields: [],
        conditions: [],
        operators: [],
        values: [],
        thresholds: [],
        aggregations: [],
        groupings: [],
        timing: [],
        relationships: []
      },
      raw_parent_object: null,
      error_message: "No Chronicle-style detection identifiers matched the structural pattern.",
      missing_information: ["Chronicle Rule identifier is entirely missing from the JSON document."]
    }];
  }

  // 2. Build structured reports for each discovered identifier
  discoveredStrings.forEach(({ value, path }) => {
    const parsedId = parseChronicleIdentifier(value, path);
    if (!parsedId) return;

    // Find parent object and its path
    const parentResult = findParentAndPath(parsedJson, value);
    const parentObj = parentResult ? parentResult.parent : parsedJson;
    const parentPath = parentResult ? parentResult.path : "$";

    // Deep copy the parent object to preserve immutable evidence
    const rawParentObjectCopy = JSON.parse(JSON.stringify(parentObj));

    // Initialize captured context
    const capturedContext: CapturedContext = {
      metadata: {
        rule_name: parsedId.rule_name,
        rule_id: parsedId.rule_id,
        severity: "MEDIUM" // Default fallback
      },
      events: [],
      udm_fields: [],
      conditions: [],
      operators: ["="], // Default comparison operator
      values: [],
      thresholds: [],
      aggregations: [],
      groupings: [],
      timing: [],
      relationships: []
    };

    // Extract context recursively from the parent block and the global document
    extractContextFromTree(parentObj, capturedContext, parentPath);
    
    // Also scan globally to fetch general settings if parent was local
    if (parentPath !== "$") {
      extractContextFromTree(parsedJson, capturedContext, "$");
    }

    // Determine status of the evidence capture
    let status: Phase22Status = "SUCCESS";
    let error_message: string | undefined = undefined;
    const missing_information: string[] = [];

    // Classification criteria:
    const hasEvents = capturedContext.events.length > 0;
    const hasConditions = capturedContext.conditions.length > 0;
    const hasTiming = capturedContext.timing.length > 0;
    const hasThresholds = capturedContext.thresholds.length > 0;

    if (!hasEvents) {
      missing_information.push("No explicit UDM event arrays or logging structures discovered.");
    }
    if (!hasConditions) {
      missing_information.push("No conditional filter variables or logic gates present.");
    }
    if (!hasTiming) {
      missing_information.push("No correlation time-window variable (duration/interval) discovered.");
    }
    if (!hasThresholds) {
      missing_information.push("No aggregate threshold limits captured.");
    }

    // Check for explicit unsupported flags
    const isUnsupportedType = 
      parentObj.unsupported === true || 
      parentObj.reconstruction_supported === false ||
      String(parentObj.logic_type || "").toLowerCase().includes("multi_event_correlated_sequence") ||
      String(parentObj.logic_type || "").toLowerCase().includes("state_machine");

    if (isUnsupportedType) {
      status = "CONTEXT_CAPTURED_RECONSTRUCTION_UNSUPPORTED";
      error_message = "The case logic contains complex correlations (e.g. multi-event sequences) currently unsupported by automated reconstruction.";
    } else if (!hasEvents && !hasConditions) {
      status = "IDENTIFIER_FOUND_CONTEXT_INCOMPLETE";
      error_message = "Isolating raw detection ID was successful, but the source JSON does not contain explicit event lists or trigger conditions.";
    } else if (hasConditions && !hasTiming && capturedContext.thresholds.length > 0) {
      status = "IDENTIFIER_FOUND_CONTEXT_INCOMPLETE";
      error_message = "Found threshold aggregation logic, but no correlation window duration is declared in timing fields.";
    }

    reports.push({
      status,
      raw_identifier: value,
      json_path: path,
      parent_object_path: parentPath,
      identifier_details: parsedId,
      captured_context: capturedContext,
      raw_parent_object: rawParentObjectCopy,
      error_message,
      missing_information
    });
  });

  return reports;
}
