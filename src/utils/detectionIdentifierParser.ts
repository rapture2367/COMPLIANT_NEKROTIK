export interface ExtractedIdentifier {
  json_path: string;
  raw_value: string;
  rule_name: string;
  source: string;
  detection_type: string;
  rule_id: string;
  suffix: string;
}

export interface NonMatchingIdentifier {
  matched: false;
  raw_value: string;
}

/**
 * Parses a candidate string against the pattern:
 * _<RULE_NAME>_GCHRONICLE_<DETECTION_TYPE>_<RULE_ID>__<SUFFIX>
 * 
 * Delimiters:
 * - _GCHRONICLE_ separates the rule name from source & type
 * - __ separates the rule ID from the suffix
 * - UUID pattern identifies the rule ID within the middle portion
 */
export function parseChronicleIdentifier(value: string, path: string): ExtractedIdentifier | null {
  const trimmed = value.trim();
  
  if (!trimmed.includes("_GCHRONICLE_") || !trimmed.includes("__")) {
    return null;
  }
  
  const gChronIndex = trimmed.indexOf("_GCHRONICLE_");
  const doubleUnderscoreIndex = trimmed.lastIndexOf("__");
  
  if (gChronIndex === -1 || doubleUnderscoreIndex === -1 || doubleUnderscoreIndex <= gChronIndex) {
    return null;
  }
  
  // Extract rule_name
  let ruleNamePart = trimmed.substring(0, gChronIndex);
  if (ruleNamePart.startsWith("_")) {
    ruleNamePart = ruleNamePart.substring(1);
  }
  
  // Extract suffix
  const suffix = trimmed.substring(doubleUnderscoreIndex + 2);
  
  // Extract middle portion: <DETECTION_TYPE>_<RULE_ID>
  const middlePart = trimmed.substring(gChronIndex + 12, doubleUnderscoreIndex);
  
  // Detect UUID at the end of the middle portion
  const uuidRegex = /[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
  const uuidMatch = middlePart.match(uuidRegex);
  
  if (!uuidMatch) {
    return null;
  }
  
  const rule_id = uuidMatch[0];
  
  // Detection type is everything in the middle portion preceding the UUID
  let detection_type = middlePart.substring(0, middlePart.length - rule_id.length);
  if (detection_type.endsWith("_")) {
    detection_type = detection_type.substring(0, detection_type.length - 1);
  }
  if (detection_type.startsWith("_")) {
    detection_type = detection_type.substring(1);
  }
  
  return {
    json_path: path,
    raw_value: trimmed,
    rule_name: ruleNamePart,
    source: "GCHRONICLE",
    detection_type: detection_type,
    rule_id: rule_id,
    suffix: suffix
  };
}

/**
 * Recursively inspects any object to discover and extract all Chronicle identifiers.
 */
export function scanJsonForIdentifiers(obj: any, path = "$"): ExtractedIdentifier[] {
  const results: ExtractedIdentifier[] = [];
  
  if (obj === null || obj === undefined) {
    return results;
  }
  
  if (typeof obj === "string") {
    const parsed = parseChronicleIdentifier(obj, path);
    if (parsed) {
      results.push(parsed);
    }
  } else if (Array.isArray(obj)) {
    obj.forEach((item, index) => {
      results.push(...scanJsonForIdentifiers(item, `${path}[${index}]`));
    });
  } else if (typeof obj === "object") {
    for (const [key, value] of Object.entries(obj)) {
      const subPath = path === "$" ? `$.${key}` : `${path}.${key}`;
      results.push(...scanJsonForIdentifiers(value, subPath));
    }
  }
  
  return results;
}
