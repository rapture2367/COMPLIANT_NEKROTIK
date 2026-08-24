import { markPendingChange } from "./googleDriveSync";

export type YaraLResolutionStatus = 
  | "LEARNED" 
  | "NOT_YET_LEARNED" 
  | "AMBIGUOUS_RULE_REFERENCE" 
  | "UNCONFIRMED_REFERENCE"
  | "NO_YARA_L_REFERENCE" 
  | "UNAVAILABLE";

export type YaraLMatchMethod = 
  | "EXACT_RULE_ID"
  | "EXACT_RULE_NAME"
  | "EXACT_CUSTOM_IDENTIFIER"
  | "CASE_INSENSITIVE_RULE_NAME"
  | "NORMALIZED_RULE_NAME"
  | "NONE";

export type YaraLConfidence = "HIGH" | "MEDIUM" | "LOW";

export interface YaraLRuleHistory {
  version: string;
  rule_content: string;
  modified_by: string;
  modified_at: string;
  change_description: string;
}

export interface YaraLRuleRecord {
  rule_id: string;
  rule_name: string;
  rule_version: string;
  rule_content: string;
  description: string;
  detection_purpose: string;
  severity: string;
  confidence: string;
  mitre_attack: string[];
  tags: string[];
  log_source: string;
  data_type: string;
  source: string;
  author: string;
  status: "ENABLED" | "DISABLED" | "DELETED";
  created_at: string;
  updated_at: string;
  repository_record_id: string;
  custom_identification_fields: Record<string, string>;
  history?: YaraLRuleHistory[];
}

export interface YaraLConfig {
  authoritativeFields: string[];
}

export interface YaraLAuditLog {
  id: string;
  action: "CREATE" | "EDIT" | "DELETE" | "RESTORE" | "ENABLE" | "DISABLE" | "IMPORT" | "VALIDATE" | "LEARN";
  rule_id: string;
  rule_name: string;
  version: string;
  user: string;
  timestamp: string;
  change_description: string;
}

const STORAGE_KEY_YARA_CONFIG = "soc_yaral_config_v1";
const STORAGE_KEY_YARAL_REPOSITORY = "soc_yaral_repository_v2";
const STORAGE_KEY_YARAL_AUDIT = "soc_yaral_audit_v1";

export function getYaraLConfig(): YaraLConfig {
  try {
    const raw = localStorage.getItem(STORAGE_KEY_YARA_CONFIG);
    if (raw) return JSON.parse(raw);
  } catch (e) {
    console.error("Failed to load YARA-L config", e);
  }
  return { authoritativeFields: ["rule_id", "rule_name", "id", "name"] };
}

export function saveYaraLConfig(config: YaraLConfig) {
  try {
    localStorage.setItem(STORAGE_KEY_YARA_CONFIG, JSON.stringify(config));
  } catch (e) {
    console.error("Failed to save YARA-L config", e);
  }
}

export const MOCK_YARA_L_REPOSITORY: YaraLRuleRecord[] = [
  {
    rule_id: "YARAL-00127",
    rule_name: "SUSPICIOUS_POWERSHELL_EXECUTION",
    rule_version: "2.1",
    rule_content: `rule SUSPICIOUS_POWERSHELL_EXECUTION {\n  meta:\n    author = "Google SecOps SOC"\n    description = "Detects suspicious PowerShell execution potentially indicating a memory-resident loader"\n    severity = "High"\n  events:\n    $e.metadata.event_type = "PROCESS_LAUNCH"\n    $e.principal.hostname = $hostname\n    $e.target.process.command_line = /powershell\\\\.exe -nop -w hidden -c/ nocase\n    $e.target.process.command_line = /Invoke-Expression/ nocase\n  match:\n    $hostname over 5m\n  condition:\n    $e\n}`,
    description: "Detects suspicious PowerShell execution utilizing hidden windows and Invoke-Expression.",
    detection_purpose: "Identify initial access or execution stages of memory-resident loaders.",
    severity: "HIGH",
    confidence: "MEDIUM",
    mitre_attack: ["T1059.001", "T1027"],
    tags: ["powershell", "loader", "fileless"],
    log_source: "EDR",
    data_type: "PROCESS_LAUNCH",
    source: "Internal Repo",
    author: "Threat Intel Team",
    status: "ENABLED",
    created_at: "2025-01-10T12:00:00Z",
    updated_at: "2026-03-14T09:00:00Z",
    repository_record_id: "REC-992384A",
    custom_identification_fields: { id: "YARAL-00127", name: "SUSPICIOUS_POWERSHELL_EXECUTION" },
    history: [
      {
        version: "2.1",
        rule_content: "rule SUSPICIOUS_POWERSHELL_EXECUTION { ... }",
        modified_by: "Threat Intel Team",
        modified_at: "2026-03-14T09:00:00Z",
        change_description: "Added extra conditions"
      }
    ]
  },
  {
    rule_id: "YARAL-00205",
    rule_name: "APT_COBALT_STRIKE_BEACON_NETWORK",
    rule_version: "2.1",
    rule_content: `rule APT_COBALT_STRIKE_BEACON_NETWORK {\n  meta:\n    author = "Intel Provider"\n    description = "Detects Cobalt Strike Beacon default network C2 profiles"\n    severity = "Critical"\n  events:\n    $net.metadata.event_type = "NETWORK_CONNECTION"\n    $net.principal.hostname = $hostname\n    $net.target.url = /\\\\/jquery-3\\\\.3\\\\.1\\\\.min\\\\.js/ nocase\n    $net.about.labels["user_agent"] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"\n  match:\n    $hostname over 10m\n  condition:\n    #net > 5\n}`,
    description: "Detects Cobalt Strike beacon C2 polling behavior over HTTP/S.",
    detection_purpose: "Identify active C2 implant communication.",
    severity: "CRITICAL",
    confidence: "HIGH",
    mitre_attack: ["T1071.001"],
    tags: ["cobaltstrike", "beacon", "c2", "network"],
    log_source: "Proxy",
    data_type: "NETWORK_CONNECTION",
    source: "Commercial Feed",
    author: "Intel Provider",
    status: "ENABLED",
    created_at: "2024-11-20T10:00:00Z",
    updated_at: "2026-01-05T08:30:00Z",
    repository_record_id: "REC-119334B",
    custom_identification_fields: { id: "YARAL-00205", name: "APT_COBALT_STRIKE_BEACON_NETWORK" },
    history: []
  }
];

export function getAllRules(): YaraLRuleRecord[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEY_YARAL_REPOSITORY);
    if (raw) {
      return JSON.parse(raw);
    } else {
      // Migrate from old format if exists
      const oldRaw = localStorage.getItem("soc_yaral_learned_rules_v1");
      let initialRules = [...MOCK_YARA_L_REPOSITORY];
      if (oldRaw) {
        const parsed = JSON.parse(oldRaw);
        initialRules = [...initialRules, ...parsed.map((r: any) => ({ ...r, status: r.enabled ? "ENABLED" : "DISABLED", history: [] }))];
      }
      localStorage.setItem(STORAGE_KEY_YARAL_REPOSITORY, JSON.stringify(initialRules));
      return initialRules;
    }
  } catch (e) {
    console.error("Failed to load YARA-L rules", e);
    return MOCK_YARA_L_REPOSITORY;
  }
}

export function saveAllRules(rules: YaraLRuleRecord[]) {
  try {
    localStorage.setItem(STORAGE_KEY_YARAL_REPOSITORY, JSON.stringify(rules));
  } catch (e) {
    console.error("Failed to save YARA-L rules", e);
  }
}

export function getAuditLogs(): YaraLAuditLog[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEY_YARAL_AUDIT);
    if (raw) return JSON.parse(raw);
  } catch (e) {
    console.error("Failed to load YARA-L audit logs", e);
  }
  return [];
}

export function logAuditAction(action: YaraLAuditLog["action"], rule: YaraLRuleRecord, user: string, description: string) {
  const logs = getAuditLogs();
  logs.unshift({
    id: `AUDIT-${Date.now()}-${Math.floor(Math.random()*1000)}`,
    action,
    rule_id: rule.rule_id,
    rule_name: rule.rule_name,
    version: rule.rule_version,
    user,
    timestamp: new Date().toISOString(),
    change_description: description
  });
  try {
    localStorage.setItem(STORAGE_KEY_YARAL_AUDIT, JSON.stringify(logs));
  } catch (e) {
    console.error("Failed to save audit log", e);
  }
}

export function learnNewRule(rule: YaraLRuleRecord) {
  const existing = getAllRules();
  existing.push({ ...rule, status: "ENABLED" });
  saveAllRules(existing);
  logAuditAction("LEARN", rule, "SOC Analyst", "Learned YARA-L rule from case workflow.");
  markPendingChange(1);
}

export function addRule(rule: YaraLRuleRecord, user: string) {
  const existing = getAllRules();
  existing.push(rule);
  saveAllRules(existing);
  logAuditAction("CREATE", rule, user, "Manually created new YARA-L rule.");
  markPendingChange(1);
}

export function updateRule(rule: YaraLRuleRecord, user: string, description: string) {
  const existing = getAllRules();
  const idx = existing.findIndex(r => r.rule_id === rule.rule_id);
  if (idx !== -1) {
    existing[idx] = rule;
    saveAllRules(existing);
    logAuditAction("EDIT", rule, user, description);
    markPendingChange(0);
  }
}

export function deleteRule(ruleId: string, user: string) {
  const existing = getAllRules();
  const rule = existing.find(r => r.rule_id === ruleId);
  if (rule) {
    rule.status = "DELETED";
    rule.updated_at = new Date().toISOString();
    saveAllRules(existing);
    logAuditAction("DELETE", rule, user, "Soft deleted YARA-L rule.");
    markPendingChange(0);
  }
}

export function toggleRuleStatus(ruleId: string, user: string, status: "ENABLED" | "DISABLED") {
  const existing = getAllRules();
  const rule = existing.find(r => r.rule_id === ruleId);
  if (rule) {
    rule.status = status;
    rule.updated_at = new Date().toISOString();
    saveAllRules(existing);
    logAuditAction(status === "ENABLED" ? "ENABLE" : "DISABLE", rule, user, `Rule status changed to ${status}.`);
    markPendingChange(0);
  }
}

export function getLearnedRules(): YaraLRuleRecord[] {
  // Legacy compatibility for computeYaraLCorrelation
  return getAllRules().filter(r => r.status !== "DELETED");
}

export function resolveYaraLRule(identifier: string, version?: string): { rule: YaraLRuleRecord | null; status: YaraLResolutionStatus; matchMethod: YaraLMatchMethod } {
  const config = getYaraLConfig();
  const fields = config.authoritativeFields;
  const allRules = getAllRules().filter(r => r.status !== "DELETED");

  let matchMethod: YaraLMatchMethod = "NONE";

  // 1. Try Exact Rule ID
  let matches = allRules.filter(r => r.rule_id === identifier);
  if (matches.length > 0) {
    matchMethod = "EXACT_RULE_ID";
  }

  // 2. Try Exact Rule Name
  if (matches.length === 0) {
    matches = allRules.filter(r => r.rule_name === identifier);
    if (matches.length > 0) {
      matchMethod = "EXACT_RULE_NAME";
    }
  }

  // 3. Try Case Insensitive Rule Name
  if (matches.length === 0) {
    matches = allRules.filter(r => r.rule_name.toLowerCase() === identifier.toLowerCase());
    if (matches.length > 0) {
      matchMethod = "CASE_INSENSITIVE_RULE_NAME";
    }
  }

  // 4. Try Normalized Rule Name (remove spaces, etc)
  if (matches.length === 0) {
    const normalizedId = identifier.replace(/[\s"'\n\r]/g, "");
    matches = allRules.filter(r => r.rule_name.replace(/[\s"'\n\r]/g, "") === normalizedId);
    if (matches.length > 0) {
      matchMethod = "NORMALIZED_RULE_NAME";
    }
  }

  // 5. Try Custom Identification Fields
  if (matches.length === 0) {
     matches = allRules.filter(r => {
      let matched = false;
      Object.keys(r.custom_identification_fields).forEach(key => {
        if (fields.includes(key) && r.custom_identification_fields[key] === identifier) {
          matched = true;
        }
      });
      return matched;
    });
    if (matches.length > 0) {
      matchMethod = "EXACT_CUSTOM_IDENTIFIER";
    }
  }

  if (matches.length === 0) {
    return { rule: null, status: "NOT_YET_LEARNED", matchMethod: "NONE" };
  }

  if (matches.length > 1) {
    if (version) {
      const versionMatches = matches.filter(r => r.rule_version === version);
      if (versionMatches.length === 1) return { rule: versionMatches[0], status: "LEARNED", matchMethod };
      return { rule: null, status: "AMBIGUOUS_RULE_REFERENCE", matchMethod: "NONE" };
    }
    return { rule: null, status: "AMBIGUOUS_RULE_REFERENCE", matchMethod: "NONE" };
  }

  return { rule: matches[0], status: "LEARNED", matchMethod };
}
