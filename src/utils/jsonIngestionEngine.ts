import { resolveYaraLRule, YaraLResolutionStatus } from "./yaraRepository";

export interface JsonValueContext {
  original_value: any;
  normalized_value: string;
  source_file: string;
  json_path: string;
  classification: string;
  confidence: "HIGH" | "MEDIUM" | "LOW";
  yaraStatus?: YaraLResolutionStatus;
}

export interface JsonCaseContext {
  case: Record<string, JsonValueContext>;
  alerts: JsonValueContext[];
  detections: JsonValueContext[];
  entities: JsonValueContext[];
  observables: JsonValueContext[];
  timeline: JsonValueContext[];
  hosts: JsonValueContext[];
  users: JsonValueContext[];
  processes: JsonValueContext[];
  files: JsonValueContext[];
  network: JsonValueContext[];
  urls: JsonValueContext[];
  domains: JsonValueContext[];
  ips: JsonValueContext[];
  hashes: JsonValueContext[];
  yara_l_rules: JsonValueContext[];
  mitre_attack: JsonValueContext[];
  playbooks: JsonValueContext[];
  actions: JsonValueContext[];
  enrichments: JsonValueContext[];
  comments: JsonValueContext[];
  tags: JsonValueContext[];
  sla: JsonValueContext[];
  domain_relations: JsonValueContext[];
  products: JsonValueContext[];
  flags: JsonValueContext[];
  unclassified: JsonValueContext[];
  metadata: Record<string, JsonValueContext>;
  raw_source: any;
  stats: {
    root_type: string;
    detected_sections: string[];
    record_count: number;
    field_count: number;
  };
}

export async function sha256(message: string) {
  const msgBuffer = new TextEncoder().encode(message);
  const hashBuffer = await crypto.subtle.digest('SHA-256', msgBuffer);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  const hashHex = hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
  return hashHex;
}

export async function processJsonCaseDetails(jsonText: string, filename: string): Promise<JsonCaseContext> {
  const parsed = JSON.parse(jsonText);
  let recordCount = 0;
  let fieldCount = 0;
  
  const ctx: JsonCaseContext = {
    case: {},
    alerts: [],
    detections: [],
    entities: [],
    observables: [],
    timeline: [],
    hosts: [],
    users: [],
    processes: [],
    files: [],
    network: [],
    urls: [],
    domains: [],
    ips: [],
    hashes: [],
    yara_l_rules: [],
    mitre_attack: [],
    playbooks: [],
    actions: [],
    enrichments: [],
    comments: [],
    tags: [],
    sla: [],
    domain_relations: [],
    products: [],
    flags: [],
    unclassified: [],
    metadata: {},
    raw_source: parsed,
    stats: {
      root_type: Array.isArray(parsed) ? "Array" : typeof parsed === "object" ? "Object" : "Scalar",
      detected_sections: [],
      record_count: 0,
      field_count: 0
    }
  };

  const sections = new Set<string>();
  
  function traverse(obj: any, path: string, parentKey: string) {
    if (obj === null || obj === undefined) {
      if (obj === null) classifyAndStore(obj, path, parentKey.toLowerCase(), "", ctx, filename);
      return;
    }
    
    if (Array.isArray(obj)) {
      recordCount++;
      obj.forEach((item, index) => {
        traverse(item, `${path}[${index}]`, parentKey);
      });
    } else if (typeof obj === "object") {
      recordCount++;
      for (const [key, value] of Object.entries(obj)) {
        fieldCount++;
        const newPath = path ? `${path}.${key}` : key;
        const lowerKey = key.toLowerCase();
        
        if (!path) {
          sections.add(key);
        }
        
        if (typeof value === "string") {
          const trimmed = value.trim();
          // Attempt to parse stringified JSON
          if ((trimmed.startsWith("{") && trimmed.endsWith("}")) || (trimmed.startsWith("[") && trimmed.endsWith("]"))) {
            try {
              const nestedJson = JSON.parse(trimmed);
              traverse(nestedJson, newPath, key);
              // We also want to classify the raw string just in case
              classifyAndStore(value, newPath, lowerKey, parentKey, ctx, filename);
              continue;
            } catch (e) {
              // Not valid JSON, process as string
            }
          }
          
          // Split semicolon-separated values (e.g. EntityIdentifier)
          if (value.includes(";") && (key === "EntityIdentifier" || key === "OriginalIdentifier" || key === "identifier")) {
             const parts = value.split(";").map(p => p.trim()).filter(Boolean);
             if (parts.length > 1) {
               parts.forEach((part, idx) => {
                  classifyAndStore(part, `${newPath}[split_${idx}]`, lowerKey, parentKey, ctx, filename);
               });
               continue; // Processed all parts
             }
          }
        }

        if (typeof value === "object" && value !== null) {
          traverse(value, newPath, key);
        } else {
          classifyAndStore(value, newPath, lowerKey, parentKey, ctx, filename);
        }
      }
    } else {
       classifyAndStore(obj, path, parentKey.toLowerCase(), "", ctx, filename);
    }
  }
  
  traverse(parsed, "", "");
  
  ctx.stats.record_count = recordCount;
  ctx.stats.field_count = fieldCount;
  ctx.stats.detected_sections = Array.from(sections);
  
  return ctx;
}

function classifyAndStore(value: any, path: string, keyName: string, parentName: string, ctx: JsonCaseContext, filename: string) {
  if (value === null) {
     const nullCtx: JsonValueContext = {
      original_value: null,
      normalized_value: "null",
      source_file: filename,
      json_path: path,
      classification: "NULL_VALUE",
      confidence: "MEDIUM"
     };
     ctx.metadata[keyName] = nullCtx;
     return;
  }
  
  const strVal = String(value);
  if (strVal === "") return;

  const valContext: JsonValueContext = {
    original_value: value,
    normalized_value: strVal.trim(),
    source_file: filename,
    json_path: path,
    classification: "UNCLASSIFIED_JSON_FIELDS",
    confidence: "MEDIUM"
  };

  const nameContext = `${parentName.toLowerCase()} ${keyName}`;
  
  // MITRE ATT&CK
  if (/^T\d{4}(\.\d{3})?$/i.test(strVal.trim())) {
    valContext.classification = "MITRE_ATTACK_TECHNIQUE";
    valContext.confidence = "HIGH";
    ctx.mitre_attack.push(valContext);
    return;
  }
  if (/T\d{4}(\.\d{3})?/.test(strVal) && !nameContext.includes("time") && !nameContext.includes("date")) {
    valContext.classification = "MITRE_ATTACK_TECHNIQUE";
    valContext.confidence = "HIGH";
    ctx.mitre_attack.push(valContext);
    return;
  }
  
  // YARA-L (Strictly bound to rule/detection context)
  const isExcludedFromYara = nameContext.includes("playbook") || nameContext.includes("action") || nameContext.includes("alert") || nameContext.includes("tag") || nameContext.includes("mitre") || nameContext.includes("entity") || nameContext.includes("integration") || nameContext.includes("tenant") || nameContext.includes("detector") || nameContext.includes("case") || nameContext.includes("activity");
  
  if ((nameContext.includes("rule_name") || nameContext.includes("yara") || (keyName.includes("rule") && parentName.toLowerCase().includes("detection"))) && !isExcludedFromYara) {
    valContext.classification = "YARA_L_RULE";
    valContext.confidence = "HIGH";
    const resolution = resolveYaraLRule(valContext.normalized_value);
    valContext.yaraStatus = resolution.status;
    ctx.yara_l_rules.push(valContext);
    return;
  } 

  // Heuristics for split identifiers
  if (keyName.includes("split_") || keyName === "identifier" || keyName === "entityidentifier" || keyName === "originalidentifier" || keyName === "from_identifier" || keyName === "to_identifier") {
    const cleanStr = strVal.trim();
    if (/^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$/.test(cleanStr)) {
       if (cleanStr.startsWith("10.") || cleanStr.startsWith("192.168.") || cleanStr.match(/^172\.(1[6-9]|2[0-9]|3[0-1])\./)) {
          valContext.classification = "PRIVATE_IPV4";
       } else {
          valContext.classification = "PUBLIC_IPV4";
       }
       ctx.ips.push(valContext);
       return;
    } else if (/^[0-9a-fA-F:]+$/.test(cleanStr) && cleanStr.includes(":") && cleanStr.length > 8 && !cleanStr.includes("-")) {
       valContext.classification = "IPV6";
       ctx.ips.push(valContext);
       return;
    } else if (cleanStr.includes("@") && cleanStr.includes(".")) {
       valContext.classification = "EMAIL";
       ctx.users.push(valContext);
       return;
    } else if (/^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$/.test(cleanStr)) {
       valContext.classification = "HASH";
       ctx.hashes.push(valContext);
       return;
    }
  }
  
  // Boolean Flags and Attributes
  if (typeof value === "boolean" || keyName.startsWith("is") || ["suspicious", "attacker", "pivot", "internal", "artifact", "enriched", "vulnerable"].includes(keyName)) {
    valContext.classification = "FLAG";
    ctx.flags.push(valContext);
    return;
  }

  // Products
  if (nameContext.includes("product")) {
    valContext.classification = "PRODUCT";
    ctx.products.push(valContext);
    return;
  }

  // Domain Relations
  if (nameContext.includes("relation") || parentName === "domain_relations") {
    valContext.classification = "DOMAIN_RELATION";
    ctx.domain_relations.push(valContext);
    return;
  }

  // Networking / Host / Identifiers
  if (keyName === "ip" || keyName.includes("ip_address") || keyName === "destination_ip" || keyName === "source_ip" || keyName === "source_address" || keyName === "destination_address") {
    valContext.classification = "IP_ADDRESS";
    ctx.ips.push(valContext);
  } else if (keyName === "domain" || keyName.includes("domain_name") || keyName.includes("dns_domain")) {
    valContext.classification = "DOMAIN";
    ctx.domains.push(valContext);
  } else if (keyName === "url" || keyName.includes("web_url") || keyName.includes("link") || keyName.includes("weburl")) {
    valContext.classification = "URL";
    ctx.urls.push(valContext);
  } else if (keyName.includes("hash") || keyName === "md5" || keyName === "sha256" || keyName === "sha1") {
    valContext.classification = "HASH";
    ctx.hashes.push(valContext);
  } else if (keyName.includes("host") || keyName.includes("computer") || keyName.includes("device")) {
    valContext.classification = "HOSTNAME";
    ctx.hosts.push(valContext);
  } else if (keyName.includes("user") || keyName.includes("account") || keyName.includes("assignee") || keyName.includes("email")) {
    valContext.classification = "USER";
    ctx.users.push(valContext);
  } else if (keyName.includes("process") || keyName.includes("cmdline") || keyName.includes("command")) {
    valContext.classification = "PROCESS";
    ctx.processes.push(valContext);
  } else if (keyName.includes("file") && !keyName.includes("profile")) {
    valContext.classification = "FILE";
    ctx.files.push(valContext);
  } 
  
  // Case Metadata
  else if (keyName === "id" || keyName === "caseid" || keyName.includes("incident") || keyName === "priority" || keyName === "stage" || keyName === "environment" || keyName === "status" || keyName === "name" || keyName.includes("description") || keyName === "type") {
    if (path.toLowerCase().startsWith("case.") || parentName.toLowerCase() === "case" || path.split(".").length <= 2) {
      valContext.classification = "CASE_METADATA";
      ctx.case[keyName] = valContext;
    } else {
      valContext.classification = "METADATA";
      ctx.metadata[keyName] = valContext;
    }
  } 
  
  // Alerts
  else if (nameContext.includes("alert")) {
    valContext.classification = "ALERT_DATA";
    ctx.alerts.push(valContext);
  }
  
  // Playbooks / Actions / Enrichments
  else if (nameContext.includes("playbook")) {
    valContext.classification = "PLAYBOOK";
    ctx.playbooks.push(valContext);
  } else if (nameContext.includes("actionresult")) {
    valContext.classification = "SOAR_ACTION_RESULT";
    ctx.actions.push(valContext);
  } else if (nameContext.includes("action") || nameContext.includes("integration") || nameContext.includes("parameter") || nameContext.includes("enrichment")) {
    valContext.classification = "ACTION_METADATA";
    ctx.actions.push(valContext);
  }
  
  // Comments / Tags / SLA
  else if (nameContext.includes("comment")) {
    valContext.classification = "CASE_COMMENT";
    ctx.comments.push(valContext);
  } else if (nameContext.includes("tag")) {
    valContext.classification = "CASE_TAG";
    ctx.tags.push(valContext);
  } else if (nameContext.includes("sla")) {
    valContext.classification = "SLA_DATA";
    ctx.sla.push(valContext);
  } 
  
  // Timeline
  else if (keyName.includes("time") || keyName.includes("date")) {
    valContext.classification = "TIMESTAMP";
    ctx.timeline.push(valContext);
  } 
  
  // Entities
  else if (nameContext.includes("entity") || nameContext.includes("identifier")) {
    valContext.classification = "ENTITY";
    ctx.entities.push(valContext);
  }
  
  // Fallback
  else {
    ctx.unclassified.push(valContext);
  }
}
