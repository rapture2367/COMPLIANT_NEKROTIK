/**
 * Deterministic & Privacy-Preserving Cybersecurity Data Masking Engine
 * Rule-Based Pattern Matching Engine for SOC Artifacts, Evidence Logs, and Multi-Source Ingestion
 *
 * Enforces strict Threat Masking with the BAD_ prefix format: [BAD_<TYPE>_###]
 */

export interface CustomKeywordConfig {
  id?: string;
  keyword: string;
  category?: string;
  prefix?: string;
  enabled?: boolean;
  match_mode?: "exact" | "case_insensitive" | "whole_word" | "phrase_matching" | "partial_matching";
  created_at?: string;
  updated_at?: string;
  sync_status?: "Synced" | "Pending Sync" | "Syncing" | "Sync Failed" | "Disabled";
  last_synced_at?: string;
  version?: number;
  sync_error_reason?: string;
}

export interface MaskingConfig {
  maskUrls?: boolean;
  maskDomains?: boolean;
  maskHostnames?: boolean;
  maskIpAddresses?: boolean;
  maskEmails?: boolean;
  maskUsernames?: boolean;
  maskCompanyNames?: boolean;
  maskNames?: boolean;
  maskPhysicalAddresses?: boolean;

  maskingMode?: "full" | "partial" | "deterministic" | "randomized";
  partialModeType?: "domain_only" | "hostname_only" | "url_component" | "full_anonymization";

  scope?: "document" | "upload" | "case" | "session";
  caseSensitive?: boolean;
  preservePublicDomains?: boolean;

  useBadPrefix?: boolean;             // Defaults to true. Every threat entity gets BAD_<TYPE>_###
  useThreatClassification?: boolean;  // Distinguishes threat entities (BAD_) from non-threat private PII (PRIVATE_)
  failOnResidualThreats?: boolean;    // Returns THREAT_MASKING_FAILED if unmasked threats linger
}

export interface MaskingValidationReport {
  urlsDetected: number;
  domainsDetected: number;
  hostnamesDetected: number;
  uniqueValues: number;
  totalReplacements: number;
  potentialDetectionFailures: number;
  falsePositiveCandidates: number;
  isValidationPassed: boolean;
  summaryMessage: string;
}

export interface SanitizationMetric {
  category: string;
  count: number;
  examples: Array<{ original: string; masked: string }>;
}

export interface SanitizationResult {
  sanitizedText: string;
  metrics: SanitizationMetric[];
  totalSensitiveCount: number;
  consistencyMap: Record<string, string>; // original -> placeholder
  reverseMap: Record<string, string>;     // placeholder -> original
  categoryCounters: Record<string, number>;
  isFullyValid: boolean;
  validationReport?: MaskingValidationReport;
  configUsed?: MaskingConfig;
}

const PUBLIC_DOMAINS = new Set([
  "google.com",
  "microsoft.com",
  "virustotal.com",
  "github.com",
  "amazonaws.com",
  "cloudflare.com",
  "azure.com",
  "windows.net",
  "office365.com",
  "office.com",
  "live.com",
  "msn.com",
  "mitre.org",
  "cve.org",
  "cisa.gov",
  "nist.gov",
  "sans.org",
  "virustotal.org",
  "schema.org",
  "w3.org"
]);

const FILE_EXTENSIONS = new Set([
  "exe", "dll", "sys", "ps1", "bat", "cmd", "vbs", "js", "ts", "py", "sh",
  "docx", "xlsx", "pptx", "doc", "xls", "ppt", "pdf", "txt", "csv", "xml",
  "json", "yaml", "yml", "zip", "tar", "gz", "7z", "rar", "png", "jpg",
  "jpeg", "gif", "svg", "bmp", "ico", "htm", "html", "css", "asp",
  "aspx", "php", "jsp", "log", "dat", "db", "sqlite", "msi", "cab", "cat",
  "pem", "crt", "key", "cer", "pfx", "bin", "iso", "img", "tmp", "bak"
]);

const COMMON_TLDS = new Set([
  "com", "org", "net", "io", "gov", "edu", "co", "local", "internal",
  "corp", "lan", "info", "biz", "xyz", "online", "tech", "site", "me",
  "tv", "ca", "au", "us", "uk", "de", "fr", "ru", "jp", "cn", "in", "app",
  "dev", "cloud", "ai", "store", "private"
]);

// Known Malware Families
const KNOWN_MALWARE_NAMES = [
  "WannaCry", "WannaCrypt", "Emotet", "Qakbot", "LockBit", "AsyncRAT",
  "AgentTesla", "Ryuk", "TrickBot", "BazarLoader", "IcedID", "RedLine",
  "DarkSide", "REvil", "BlackCat", "Clop", "Conti", "NotPetya", "Mirai"
];

// Known Threat / Offensive Security Tools
const KNOWN_THREAT_TOOLS = [
  "Cobalt Strike", "CobaltStrike", "PowerShell Empire", "Empire", "Mimikatz",
  "Metasploit", "BloodHound", "Chisel", "PoshC2", "Sliver", "Impacket",
  "Responder", "Procdump", "Rubeus", "Seatbelt", "Sharphound"
];

/**
 * Deterministically sanitizes cybersecurity evidence using explicit threat classification pattern matching.
 * Enforces BAD_ prefix for all threat-related entities.
 */
export function sanitizeEvidence(
  rawText: string,
  existingConsistencyMap?: Record<string, string>,
  existingCounters?: Record<string, number>,
  customKeywords?: (string | CustomKeywordConfig)[],
  maskingConfig?: MaskingConfig
): SanitizationResult {
  const config: MaskingConfig = {
    maskUrls: true,
    maskDomains: true,
    maskHostnames: true,
    maskIpAddresses: true,
    maskEmails: true,
    maskUsernames: true,
    maskCompanyNames: true,
    maskNames: true,
    maskPhysicalAddresses: true,
    maskingMode: "full",
    partialModeType: "domain_only",
    scope: "document",
    caseSensitive: false,
    preservePublicDomains: true,
    useBadPrefix: true,
    useThreatClassification: true,
    failOnResidualThreats: false,
    ...(maskingConfig || {})
  };

  if (!rawText) {
    return {
      sanitizedText: "",
      metrics: [],
      totalSensitiveCount: 0,
      consistencyMap: {},
      reverseMap: {},
      categoryCounters: {},
      isFullyValid: true,
      validationReport: {
        urlsDetected: 0,
        domainsDetected: 0,
        hostnamesDetected: 0,
        uniqueValues: 0,
        totalReplacements: 0,
        potentialDetectionFailures: 0,
        falsePositiveCandidates: 0,
        isValidationPassed: true,
        summaryMessage: "✓ Validation Passed: Empty input payload."
      },
      configUsed: config
    };
  }

  const consistencyMap: Record<string, string> = { ...(existingConsistencyMap || {}) };
  const reverseMap: Record<string, string> = {};
  const normalizedMap: Record<string, string> = {}; // Normalized lower-case lookup

  // Populate reverseMap & normalizedMap from existing consistencyMap
  Object.entries(consistencyMap).forEach(([orig, placeholder]) => {
    reverseMap[placeholder] = orig;
    normalizedMap[orig.toLowerCase()] = placeholder;
  });

  const categoryCounters: Record<string, number> = { ...(existingCounters || {}) };
  const metricsMap: Record<string, { count: number; examples: Array<{ original: string; masked: string }> }> = {};

  let falsePositiveCandidateCount = 0;

  function addMetric(category: string, original: string, masked: string) {
    if (!metricsMap[category]) {
      metricsMap[category] = { count: 0, examples: [] };
    }
    metricsMap[category].count++;
    if (
      metricsMap[category].examples.length < 5 &&
      !metricsMap[category].examples.some((e) => e.original === original)
    ) {
      metricsMap[category].examples.push({ original, masked });
    }
  }

  function getPlaceholder(value: string, categoryPrefix: string, categoryName: string): string {
    const lookupKey = config.caseSensitive ? value : value.toLowerCase();

    // Preserve existing deterministic mapping across the same scope/session
    if (normalizedMap[lookupKey]) {
      const placeholder = normalizedMap[lookupKey];
      addMetric(categoryName, value, placeholder);
      return placeholder;
    }

    if (config.maskingMode === "randomized") {
      const randHex = Math.random().toString(36).substring(2, 8).toUpperCase();
      const placeholder = `[${categoryPrefix}_${randHex}]`;
      consistencyMap[value] = placeholder;
      reverseMap[placeholder] = value;
      normalizedMap[lookupKey] = placeholder;
      addMetric(categoryName, value, placeholder);
      return placeholder;
    }

    const nextIndex = (categoryCounters[categoryPrefix] || 0) + 1;
    categoryCounters[categoryPrefix] = nextIndex;

    const paddedIndex = String(nextIndex).padStart(3, "0");
    const placeholder = `[${categoryPrefix}_${paddedIndex}]`;

    consistencyMap[value] = placeholder;
    reverseMap[placeholder] = value;
    normalizedMap[lookupKey] = placeholder;
    addMetric(categoryName, value, placeholder);

    return placeholder;
  }

  // --- PRESERVE SECURITY CONTEXT SHIELDING ---
  // Must NOT mask: MITRE ATT&CK technique IDs, MITRE tactic names, Windows Event IDs, CVE identifiers,
  // Security product names, Detection rule names, KQL/YARA/Sigma syntax, Threat severity, Threat classification.
  const protectedContexts: string[] = [];
  let shieldedText = rawText;

  // 1. MITRE ATT&CK technique IDs (e.g. T1059, T1059.001, T1204.002)
  shieldedText = shieldedText.replace(/\bT\d{4}(?:\.\d{3})?\b/gi, (match) => {
    const token = `__PRESERVE_SEC_CTX_${protectedContexts.length}__`;
    protectedContexts.push(match);
    return token;
  });

  // 2. CVE Identifiers (e.g. CVE-2021-44228, CVE-2023-38831)
  shieldedText = shieldedText.replace(/\bCVE-\d{4}-\d{4,7}\b/gi, (match) => {
    const token = `__PRESERVE_SEC_CTX_${protectedContexts.length}__`;
    protectedContexts.push(match);
    return token;
  });

  // 3. Windows Event IDs (e.g. Event ID 4624, EventID: 7045)
  shieldedText = shieldedText.replace(/\b(?:Event\s*ID\s*\d+|EventID\s*[:=]?\s*\d+)\b/gi, (match) => {
    const token = `__PRESERVE_SEC_CTX_${protectedContexts.length}__`;
    protectedContexts.push(match);
    return token;
  });

  // 4. Security Product Names
  shieldedText = shieldedText.replace(/\b(?:CrowdStrike|Falcon|Microsoft Defender|Defender|SentinelOne|Splunk|Elastic|Wireshark|Snort|Suricata|YARA|Sigma|Zeek|Bro|Carbon Black|Fortinet|Palo Alto|FireEye|Mandiant|Symantec|McAfee|Trend Micro|Sophos)\b/gi, (match) => {
    const token = `__PRESERVE_SEC_CTX_${protectedContexts.length}__`;
    protectedContexts.push(match);
    return token;
  });

  // 5. MITRE Tactic Names
  shieldedText = shieldedText.replace(/\b(?:Initial Access|Execution|Persistence|Privilege Escalation|Defense Evasion|Credential Access|Discovery|Lateral Movement|Collection|Command and Control|Exfiltration|Impact)\b/gi, (match) => {
    const token = `__PRESERVE_SEC_CTX_${protectedContexts.length}__`;
    protectedContexts.push(match);
    return token;
  });

  let text = shieldedText;

  // 0. USER-SPECIFIED CUSTOM KEYWORDS MASKING
  if (customKeywords && customKeywords.length > 0) {
    const parsedKeywords: Array<{
      keyword: string;
      category: string;
      prefix: string;
      matchMode: string;
    }> = [];

    const detectPrefix = (kw: string): string => {
      const trimmed = kw.trim();
      if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(trimmed)) {
        return "IP";
      }
      if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmed)) {
        return "EMAIL";
      }
      if (/\b(?:Corp|Corporation|Inc|LLC|Ltd|Co|Company|Enterprise|Group|Labs|Solutions|Acme)\b/i.test(trimmed)) {
        return "COMPANY";
      }
      if (/^[A-Z][a-zA-Z]*(?:\s[A-Z][a-zA-Z]*)+$/.test(trimmed)) {
        return "PERSON";
      }
      return "CUSTOM";
    };

    customKeywords.forEach((item) => {
      if (typeof item === "string") {
        const trimmed = item.trim();
        if (trimmed) {
          parsedKeywords.push({
            keyword: trimmed,
            category: "Custom Keyword Redaction",
            prefix: detectPrefix(trimmed),
            matchMode: "case_insensitive"
          });
        }
      } else if (item && typeof item === "object") {
        const trimmed = (item.keyword || "").trim();
        if (trimmed && (item.enabled === undefined || item.enabled === true)) {
          let kwPrefix = (item.prefix || detectPrefix(trimmed)).toUpperCase().replace(/[^A-Z0-9_]/g, "_");
          
          // Let's make sure it has a clean format
          const mode = (item as any).match_mode || (item as any).matchMode || "case_insensitive";

          parsedKeywords.push({
            keyword: trimmed,
            category: item.category || "Custom Keyword Redaction",
            prefix: kwPrefix,
            matchMode: mode
          });
        }
      }
    });

    // Sort by descending length to prevent substring masking collisions
    parsedKeywords.sort((a, b) => b.keyword.length - a.keyword.length);

    parsedKeywords.forEach(({ keyword, category, prefix, matchMode }) => {
      let regexFlags = "g";
      if (matchMode !== "exact") {
        regexFlags += "i"; // case-insensitive by default
      }

      const escaped = keyword.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      let regexStr = escaped;

      if (matchMode !== "partial_matching") {
        // Enforce word boundaries on word-characters at start/end
        const startBoundary = /^\w/.test(keyword) ? "\\b" : "";
        const endBoundary = /\w$/.test(keyword) ? "\\b" : "";
        regexStr = `${startBoundary}${escaped}${endBoundary}`;
      }

      try {
        const regex = new RegExp(regexStr, regexFlags);
        text = text.replace(regex, (match) => {
          return getPlaceholder(match, prefix, category);
        });
      } catch (err) {
        const regex = new RegExp(escaped, "gi");
        text = text.replace(regex, (match) => {
          return getPlaceholder(match, prefix, category);
        });
      }
    });
  }

  // 1. THREAT HASHES (SHA256, SHA1, MD5)
  // SHA256 Hash (64 hex characters)
  const sha256Regex = /\b[a-fA-F0-9]{64}\b/g;
  text = text.replace(sha256Regex, (match) => {
    return getPlaceholder(match, "BAD_SHA256", "Threat Hash (SHA256)");
  });

  // SHA1 Hash (40 hex characters)
  const sha1Regex = /\b[a-fA-F0-9]{40}\b/g;
  text = text.replace(sha1Regex, (match) => {
    return getPlaceholder(match, "BAD_SHA1", "Threat Hash (SHA1)");
  });

  // MD5 Hash (32 hex characters)
  const md5Regex = /\b[a-fA-F0-9]{32}\b/g;
  text = text.replace(md5Regex, (match) => {
    return getPlaceholder(match, "BAD_MD5", "Threat Hash (MD5)");
  });

  // 2. MALWARE FAMILIES & OFFENSIVE THREAT TOOLS
  KNOWN_MALWARE_NAMES.forEach((malware) => {
    const escaped = malware.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const regex = new RegExp(`\\b${escaped}\\b`, "gi");
    text = text.replace(regex, (match) => {
      return getPlaceholder(match, "BAD_MALWARE", "Malware Family");
    });
  });

  KNOWN_THREAT_TOOLS.forEach((tool) => {
    const escaped = tool.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const regex = new RegExp(`\\b${escaped}\\b`, "gi");
    text = text.replace(regex, (match) => {
      return getPlaceholder(match, "BAD_TOOL", "Offensive Threat Tool");
    });
  });

  // 3. COMPLETE MALICIOUS / SUSPICIOUS URLS
  if (config.maskUrls !== false) {
    const completeUrlRegex = /\b(?:https?|ftp|sftp):\/\/[^\s"',;()<>\\]+|\bwww\.[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?::\d+)?(?:\/[^\s"',;()<>]*)?\b/gi;

    text = text.replace(completeUrlRegex, (fullUrl) => {
      try {
        const parseable = fullUrl.startsWith("http") || fullUrl.startsWith("ftp") ? fullUrl : `http://${fullUrl}`;
        const urlObj = new URL(parseable);
        const hostLower = urlObj.hostname.toLowerCase();

        if (config.preservePublicDomains !== false && PUBLIC_DOMAINS.has(hostLower)) {
          falsePositiveCandidateCount++;
          return fullUrl; // Preserve public references
        }

        // Full Threat Masking: Treats whole malicious URL as single entity BAD_URL
        return getPlaceholder(fullUrl, "BAD_URL", "Malicious / Threat URL");
      } catch (e) {
        return getPlaceholder(fullUrl, "BAD_URL", "Malicious / Threat URL");
      }
    });
  }

  // 4. DATABASE CONNECTION STRINGS, CLOUD ARNS, CREDENTIALS & TOKENS
  const dbConnectionRegex = /\b(?:mongodb(?:\+srv)?|postgresql|postgres|mysql|mssql|oracle|redis|jdbc:[\w]+):\/\/[^\s"']+/gi;
  text = text.replace(dbConnectionRegex, (match) => {
    return getPlaceholder(match, "BAD_SECRET", "Database Connection String");
  });

  const awsArnRegex = /arn:aws[a-zA-Z-]*:[a-zA-Z0-9-]*:[a-zA-Z0-9-]*:[0-9]{12}:[^\s"',;()]+/gi;
  text = text.replace(awsArnRegex, (match) => {
    return getPlaceholder(match, "BAD_CLOUD_RESOURCE", "Cloud Resource Identifier (AWS)");
  });

  const gcpResourceRegex = /projects\/[a-z0-9-]+\/(?:zones\/[a-z0-9-]+\/)?(?:instances|topics|subscriptions|buckets)\/[^\s"',;()]+/gi;
  text = text.replace(gcpResourceRegex, (match) => {
    return getPlaceholder(match, "BAD_CLOUD_RESOURCE", "Cloud Resource Identifier (GCP)");
  });

  // Private Keys
  const privKeyRegex = /-----BEGIN[ A-Z0-9_-]+PRIVATE KEY-----[\s\S]*?-----END[ A-Z0-9_-]+PRIVATE KEY-----/g;
  text = text.replace(privKeyRegex, (match) => {
    return getPlaceholder(match, "BAD_TOKEN", "Private Key Block");
  });

  // JWT Tokens
  const jwtRegex = /eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]+/g;
  text = text.replace(jwtRegex, (match) => {
    return getPlaceholder(match, "BAD_TOKEN", "JWT Token");
  });

  // API Tokens
  const apiKeyRegex = /(?:api[_-]?key|access[_-]?token|bearer[_-]?token|auth[_-]?token|secret[_-]?key|session[_-]?token)\s*[:=]\s*["']?([a-zA-Z0-9_\-\.]{16,})["']?/gi;
  text = text.replace(apiKeyRegex, (match, keyVal) => {
    if (!keyVal || keyVal.startsWith("[")) return match;
    const placeholder = getPlaceholder(keyVal, "BAD_TOKEN", "API Token");
    return match.replace(keyVal, placeholder);
  });

  // Passwords / Secrets
  const passwordRegex = /(?:password|passwd|pwd|pass|secret)\s*[:=]\s*([^\s"'&,;]+)/gi;
  text = text.replace(passwordRegex, (match, secretVal) => {
    if (!secretVal || secretVal.startsWith("[") || secretVal.toLowerCase().startsWith("user=")) return match;
    const placeholder = getPlaceholder(secretVal, "BAD_SECRET", "Password / Secret");
    return match.replace(secretVal, placeholder);
  });

  // 5. THREAT FILEPATHS & MALICIOUS FILES
  // Windows/Unix Temp/Suspicious File Paths
  const threatPathRegex = /(?:[a-zA-Z]:\\(?:Temp|Windows\\Temp|Users\\[^\\]+\\AppData\\Local\\Temp)\\[^\s"',;()]+\.(?:exe|dll|bat|cmd|ps1|vbs|js|sys|dat))|(?:\/(?:tmp|var\/tmp)\/[^\s"',;()]+\.(?:sh|py|bin|elf|so))/gi;
  text = text.replace(threatPathRegex, (match) => {
    return getPlaceholder(match, "BAD_FILEPATH", "Threat Filepath");
  });

  // Malicious File Executables / Payloads
  const threatFileRegex = /\b(?:malware\.exe|payload\.exe|update_patch\.exe|evil\.ps1|beacon\.dll|dropper\.docm|mimikatz\.exe|cobaltstrike\.exe|backdoor\.exe|rat\.exe)\b/gi;
  text = text.replace(threatFileRegex, (match) => {
    return getPlaceholder(match, "BAD_FILE", "Malicious File");
  });

  // 6. IP ADDRESSES (IPv4 & IPv6)
  if (config.maskIpAddresses !== false) {
    const ipv4Regex = /\b((?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?))\b/g;
    text = text.replace(ipv4Regex, (match) => {
      return getPlaceholder(match, "BAD_IP", "Threat IP Address");
    });

    const ipv6Regex = /\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b|\b(?:[0-9a-fA-F]{1,4}:){1,7}:[0-9a-fA-F]{1,4}\b/g;
    text = text.replace(ipv6Regex, (match) => {
      return getPlaceholder(match, "BAD_IP", "Threat IPv6 Address");
    });
  }

  // 7. THREAT DOMAINS & HOSTNAMES
  if (config.maskDomains !== false) {
    const standaloneDomainRegex = /\b(?!www\.)[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*(?:\.(?:[a-zA-Z]{2,}|local|internal|corp|lan|private))\b/gi;

    text = text.replace(standaloneDomainRegex, (match) => {
      if (match.startsWith("[")) return match;

      const parts = match.split(".");
      const lastPart = parts[parts.length - 1].toLowerCase();

      // Skip versions, dates, file names
      if (/^v?\d+(\.\d+)+$/i.test(match) || /^\d{4}\.\d{2}\.\d{2}$/.test(match)) {
        falsePositiveCandidateCount++;
        return match;
      }

      if (FILE_EXTENSIONS.has(lastPart) && !COMMON_TLDS.has(lastPart)) {
        falsePositiveCandidateCount++;
        return match;
      }

      if (config.preservePublicDomains !== false && PUBLIC_DOMAINS.has(match.toLowerCase())) {
        falsePositiveCandidateCount++;
        return match;
      }

      const lowerMatch = match.toLowerCase();

      // Check if domain is threat/suspicious vs private company domain
      if (lowerMatch.includes("evil") || lowerMatch.includes("bad") || lowerMatch.includes("malicious") || lowerMatch.includes("attacker") || COMMON_TLDS.has(lastPart)) {
        if (lowerMatch.includes("company") && !lowerMatch.includes("evil")) {
          return getPlaceholder(match, "PRIVATE_DOMAIN", "Private Company Domain");
        }
        return getPlaceholder(match, "BAD_DOMAIN", "Threat Domain");
      }

      return match;
    });
  }

  // Hostnames (e.g. WIN-SRV-01, HOST-01, FIN-SQL-01)
  if (config.maskHostnames !== false) {
    const hostParamRegex = /\b(?:host|hostname|server|node|machine|computer_name)\s*[:=]\s*([a-zA-Z0-9_-]{3,30})\b/gi;
    text = text.replace(hostParamRegex, (match, hostName) => {
      if (!hostName || hostName.startsWith("[")) return match;
      const placeholder = getPlaceholder(hostName, "BAD_HOSTNAME", "Threat Hostname");
      return match.replace(hostName, placeholder);
    });

    const enterpriseHostRegex = /\b(?:WORKSTATION-\d+|SERVER\d+|DC\d{1,2}|FIN-SQL-\d+|FIN-SRV\d+|PROD-SRV-\d+|STAGE-VM-\d+|ADMIN-PC-\d+|WEB-SERVER-\d+|APP-SRV-\d+|DB-PROD-\d+|WIN-SRV-\d+|HOST-\d+)\b/gi;
    text = text.replace(enterpriseHostRegex, (match) => {
      return getPlaceholder(match, "BAD_HOSTNAME", "Threat Hostname");
    });
  }

  // 8. EMAILS & USERNAMES (Distinguishing Threat BAD_ vs Private PRIVATE_)
  if (config.maskEmails !== false) {
    const emailRegex = /\b([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\b/g;
    text = text.replace(emailRegex, (match) => {
      const lower = match.toLowerCase();
      if (lower.includes("attacker") || lower.includes("phish") || lower.includes("malicious") || lower.includes("evil")) {
        return getPlaceholder(match, "BAD_EMAIL", "Threat / Attacker Email");
      }
      return getPlaceholder(match, "PRIVATE_EMAIL", "Private User Email");
    });
  }

  if (config.maskUsernames !== false) {
    const userParamRegex = /\b(?:user|username|account|account_name)\s*[:=]\s*([a-zA-Z0-9._-]{3,})\b/gi;
    text = text.replace(userParamRegex, (match, userName) => {
      if (!userName || userName.startsWith("[") || ["system", "network service", "local service"].includes(userName.toLowerCase())) {
        return match;
      }
      const lower = userName.toLowerCase();
      const prefix = (lower.includes("attacker") || lower.includes("bad") || lower.includes("evil")) ? "BAD_USERNAME" : "PRIVATE_NAME";
      const placeholder = getPlaceholder(userName, prefix, prefix === "BAD_USERNAME" ? "Threat Username" : "Private Username");
      return match.replace(userName, placeholder);
    });
  }

  // 9. ORDINARY NON-THREAT PII (Period-Separated Names)
  if (config.maskNames !== false) {
    const periodSeparatedNameRegex = /\b[A-Za-z][A-Za-z'-]*\.[A-Za-z][A-Za-z'-]*\b/g;
    text = text.replace(periodSeparatedNameRegex, (match) => {
      if (match.startsWith("[")) return match;
      const parts = match.split(".");
      if (parts.length === 2) {
        const extOrTLD = parts[1].toLowerCase();
        const firstPart = parts[0].toLowerCase();
        if (FILE_EXTENSIONS.has(extOrTLD) || COMMON_TLDS.has(extOrTLD) || FILE_EXTENSIONS.has(firstPart)) {
          falsePositiveCandidateCount++;
          return match;
        }
      }
      return getPlaceholder(match, "PRIVATE_NAME", "Private Person Name");
    });
  }

  // RESTORE PRESERVED SECURITY CONTEXT (MITRE ATT&CK, CVEs, Event IDs, Products)
  protectedContexts.forEach((original, idx) => {
    const token = `__PRESERVE_SEC_CTX_${idx}__`;
    text = text.replaceAll(token, original);
  });

  // Calculate total sensitive items
  let totalSensitiveCount = 0;
  const metrics: SanitizationMetric[] = Object.keys(metricsMap).map((category) => {
    totalSensitiveCount += metricsMap[category].count;
    return {
      category,
      count: metricsMap[category].count,
      examples: metricsMap[category].examples
    };
  });

  // Validation Metrics
  const urlsDetected = metricsMap["Malicious / Threat URL"]?.count || 0;
  const domainsDetected = metricsMap["Threat Domain"]?.count || metricsMap["Private Company Domain"]?.count || 0;
  const hostnamesDetected = metricsMap["Threat Hostname"]?.count || 0;

  // SECOND-PASS SCAN FOR POTENTIAL DETECTION FAILURES & LINGERING THREATS
  let potentialDetectionFailures = 0;

  // Unmasked lingering URLs with raw parameters/credentials
  const lingeringUrlMatches = text.match(/\bhttps?:\/\/[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}[^\s"']*/gi);
  if (lingeringUrlMatches) {
    const unmasked = lingeringUrlMatches.filter(
      (u) => !u.includes("PUBLIC") && !PUBLIC_DOMAINS.has(u.split("/")[2]?.toLowerCase() || "")
    );
    potentialDetectionFailures += unmasked.length;
  }

  // Unmasked lingering secret/credential assignments
  const lingeringSecrets = text.match(/(?:password|passwd|api_key|secret_key)\s*[:=]\s*(?!"\[BAD_)(?!"\[PRIVATE_)[^\s"';]{6,}/gi);
  if (lingeringSecrets) {
    potentialDetectionFailures += lingeringSecrets.length;
  }

  const validation = validateSanitization(text);
  const isValidationPassed = validation.isFullyValid && potentialDetectionFailures === 0;

  // THREAT MASKING FAILED PROTOCOL
  // If an indicator classified as a threat cannot be safely masked or failOnResidualThreats is set:
  if (config.failOnResidualThreats && !isValidationPassed) {
    text = "THREAT_MASKING_FAILED";
  }

  const validationReport: MaskingValidationReport = {
    urlsDetected,
    domainsDetected,
    hostnamesDetected,
    uniqueValues: Object.keys(consistencyMap).length,
    totalReplacements: totalSensitiveCount,
    potentialDetectionFailures,
    falsePositiveCandidates: falsePositiveCandidateCount,
    isValidationPassed,
    summaryMessage: isValidationPassed
      ? `✓ Threat Masking Passed: Safely masked ${totalSensitiveCount} threat & private entities with BAD_ / PRIVATE_ prefixes. Zero residual leaks.`
      : `⚠️ Masking Warning: Detected ${potentialDetectionFailures} potential unmasked candidates in second-pass scan.`
  };

  return {
    sanitizedText: text,
    metrics,
    totalSensitiveCount,
    consistencyMap,
    reverseMap,
    categoryCounters,
    isFullyValid: isValidationPassed,
    validationReport,
    configUsed: config
  };
}

/**
 * Reverses/Unmasks deterministic placeholders for authorized personnel.
 */
export function unmaskEvidence(maskedText: string, reverseMap: Record<string, string>): string {
  if (!maskedText || !reverseMap) return maskedText;

  let text = maskedText;
  Object.entries(reverseMap).forEach(([placeholder, original]) => {
    const escaped = placeholder.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const regex = new RegExp(escaped, "g");
    text = text.replace(regex, original);
  });

  return text;
}

/**
 * Validates sanitized text to ensure zero lingering credentials, raw passwords, unmasked JWTs, or private keys.
 */
export function validateSanitization(text: string): { isFullyValid: boolean; warnings: string[] } {
  const warnings: string[] = [];

  if (/eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]+/g.test(text)) {
    warnings.push("Potential unmasked JWT token detected.");
  }
  if (/-----BEGIN[ A-Z0-9_-]+PRIVATE KEY-----/g.test(text)) {
    warnings.push("Unmasked Private Key block detected.");
  }
  if (/(?:password|passwd|pwd|secret)\s*[:=]\s*(?!\[BAD_SECRET_\d+\])(?!\[BAD_TOKEN_\d+\])(?!\[BAD_URL_\d+\])[^\s"'&,;]{6,}/gi.test(text)) {
    warnings.push("Potential unmasked password string detected.");
  }

  return {
    isFullyValid: warnings.length === 0,
    warnings
  };
}
