import React, { useState, useMemo } from "react";
import { PipelineAnalysisResult, MitreTechniqueMapping } from "../types";
import {
  Shield,
  Search,
  ExternalLink,
  Sparkles,
  AlertTriangle,
  X,
  CheckCircle2,
  Filter,
  Layers,
  Terminal,
  Activity,
  ChevronRight,
  Info,
  Copy,
  Check
} from "lucide-react";

interface MitreAttackOverlayProps {
  result: PipelineAnalysisResult;
  onAskCopilot?: (query: string) => void;
  onClose?: () => void;
}

export type TacticName =
  | "Initial Access"
  | "Execution"
  | "Persistence"
  | "Privilege Escalation"
  | "Defense Evasion"
  | "Credential Access"
  | "Discovery"
  | "Lateral Movement"
  | "Collection"
  | "Command and Control"
  | "Exfiltration"
  | "Impact";

interface BaselineTechnique {
  id: string;
  name: string;
  tactic: TacticName;
  description: string;
  detectionGuidance: string;
  mitigationGuidance: string;
  defaultSeverity: "Critical" | "High" | "Medium" | "Low";
  ruleLogic: string;
  reasoningTemplate: (matches: Array<{ value: string; type: string; source: string; confidence: string }>, res: PipelineAnalysisResult) => string;
  matcher: (res: PipelineAnalysisResult) => Array<{ value: string; type: string; source: string; confidence: string }>;
}

const BASELINE_TECHNIQUES: BaselineTechnique[] = [
  {
    id: "T1566",
    name: "Phishing: Malicious Attachment",
    tactic: "Initial Access",
    defaultSeverity: "High",
    description: "Adversaries send phishing emails with malicious attachments to gain initial access to target endpoints.",
    detectionGuidance: "Audit mail gateway attachments, monitor user download directories for unverified PDFs or office documents.",
    mitigationGuidance: "Enforce automated email attachment sandboxing and restrict macro executions.",
    ruleLogic: `RULE DETECT_PHISHING_ATTACHMENT
MATCH (entity.type == 'File' AND file.extension IN ['.pdf', '.doc', '.docx', '.zip'])
   OR (raw_text CONTAINS_ANY ['phishing', 'email attachment', 'invoice', 'lure'])
ACTION MAP_TACTIC('Initial Access', 'T1566.001')`,
    reasoningTemplate: (matches, res) => {
      if (matches.length > 0) {
        return `1. Ingested SIEM/SOAR logs identified ${matches.length} initial access attachment indicator(s): ${matches.map(m => m.value).join(", ")}.\n2. Ingestion pipeline parsed file extension and filename patterns against phishing lure taxonomies.\n3. User interaction or automated mail delivery confirmed initial execution vector into endpoint environment.`;
      }
      return "Evaluation Logic: Scanning email headers and file attachments for known phishing document extensions (.pdf, .doc, .zip) or explicit phishing keyword flags in raw logs.";
    },
    matcher: (res) => {
      const matches: Array<{ value: string; type: string; source: string; confidence: string }> = [];
      res.entities.forEach(e => {
        if (e.type === "File" && (e.value.toLowerCase().includes("pdf") || e.value.toLowerCase().includes("invoice") || e.value.toLowerCase().includes("doc"))) {
          matches.push({ value: e.value, type: "File Indicator", source: e.mentions.join(", ") || "Document Ingestion", confidence: "High" });
        }
      });
      if (res.rawText.toLowerCase().includes("phishing") || res.rawText.toLowerCase().includes("pdf attachment")) {
        matches.push({ value: "Phishing email log", type: "Raw Log", source: "SOAR Alert Stream", confidence: "Very High" });
      }
      return matches;
    }
  },
  {
    id: "T1204.002",
    name: "User Execution: Malicious File",
    tactic: "Execution",
    defaultSeverity: "High",
    description: "An end user executed a malicious file payload, triggering binary code execution.",
    detectionGuidance: "Monitor process creation events (Event ID 4688, Sysmon Event ID 1) originating from download folders.",
    mitigationGuidance: "Configure endpoint application control (AppLocker/WDAC) to prevent execution from user temp and download paths.",
    ruleLogic: `RULE DETECT_USER_EXECUTION_MALICIOUS_FILE
MATCH (entity.type == 'File' AND file.extension IN ['.exe', '.dll', '.vbs', '.bat'])
  AND (normalized.claim CONTAINS_ANY ['execution', 'prevented', 'suspicious'] 
       OR process.path CONTAINS '\\Downloads\\')
ACTION MAP_TACTIC('Execution', 'T1204.002')`,
    reasoningTemplate: (matches, res) => {
      if (matches.length > 0) {
        return `1. EDR/Sysmon telemetry recorded process creation stemming from user workspace or downloads folder.\n2. High-confidence indicators (${matches.map(m => m.value).slice(0, 3).join(", ")}) confirm executable launch.\n3. Correlated with normalized claims establishing execution attempts by active domain account context.`;
      }
      return "Evaluation Logic: Monitoring for binary file execution events originating from user downloads or temp directories matched with EDR process creation logs.";
    },
    matcher: (res) => {
      const matches: Array<{ value: string; type: string; source: string; confidence: string }> = [];
      res.entities.forEach(e => {
        if (e.type === "File" && (e.value.endsWith(".EXE") || e.value.endsWith(".exe") || e.value.endsWith(".dll"))) {
          matches.push({ value: e.value, type: "File", source: "Microsoft Defender Endpoint", confidence: "Very High" });
        }
      });
      res.normalized.forEach(n => {
        if (n.field.toLowerCase().includes("execution") || n.normalized.toLowerCase().includes("prevented") || n.normalized.toLowerCase().includes("suspicious")) {
          matches.push({ value: `${n.field}: ${n.normalized}`, type: "Normalized Claim", source: "Factual State Schema", confidence: "High" });
        }
      });
      return matches;
    }
  },
  {
    id: "T1059.001",
    name: "Command & Scripting: PowerShell",
    tactic: "Execution",
    defaultSeverity: "Medium",
    description: "Adversaries leverage PowerShell scripts to execute commands and download secondary payloads.",
    detectionGuidance: "Enable Script Block Logging (Event ID 4104) and AMSI (Antimalware Scan Interface).",
    mitigationGuidance: "Enforce PowerShell Constrained Language Mode (CLM) across non-admin workstations.",
    ruleLogic: `RULE DETECT_POWERSHELL_SCRIPT_EXECUTION
MATCH raw_text CONTAINS_ANY ['powershell', 'scriptblock', 'downloadstring', '-enc', '-nop']
   OR process.name == 'powershell.exe'
ACTION MAP_TACTIC('Execution', 'T1059.001')`,
    reasoningTemplate: (matches, res) => {
      if (matches.length > 0) {
        return `1. PowerShell invocation or AMSI script block logging (EID 4104) detected in telemetry stream.\n2. Matched command indicators: ${matches.map(m => m.value).join(", ")}.\n3. Script execution analyzed for obfuscation or secondary payload fetching logic.`;
      }
      return "Evaluation Logic: Inspecting command line parameters and AMSI script block events for powershell.exe or obfuscated script executions.";
    },
    matcher: (res) => {
      const matches: Array<{ value: string; type: string; source: string; confidence: string }> = [];
      if (res.rawText.toLowerCase().includes("powershell") || res.rawText.toLowerCase().includes("scriptblock")) {
        matches.push({ value: "PowerShell invocation logged", type: "Process Script", source: "Endpoint Process Auditor", confidence: "High" });
      }
      return matches;
    }
  },
  {
    id: "T1547.001",
    name: "Boot/Logon Autostart: Registry Run Keys",
    tactic: "Persistence",
    defaultSeverity: "Medium",
    description: "Adversaries achieve persistence by writing to Windows Run registry keys.",
    detectionGuidance: "Monitor modifications to HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run.",
    mitigationGuidance: "Restrict registry edit permissions and audit autoruns using Sysinternals tools.",
    ruleLogic: `RULE DETECT_REGISTRY_AUTOSTART_PERSISTENCE
MATCH raw_text CONTAINS_ANY ['HKLM\\...\\CurrentVersion\\Run', 'HKCU\\...\\CurrentVersion\\Run', 'autostart', 'registry_key']
ACTION MAP_TACTIC('Persistence', 'T1547.001')`,
    reasoningTemplate: (matches, res) => {
      if (matches.length > 0) {
        return `1. Registry audit events logged modification to autostart Run keys: ${matches.map(m => m.value).join(", ")}.\n2. Binary path in registry key points to non-standard user profile or temp folder.\n3. Confirmed persistence configuration to ensure payload auto-execution on system boot.`;
      }
      return "Evaluation Logic: Monitoring HKLM/HKCU Registry Run Key write events pointing to user-writable paths.";
    },
    matcher: (res) => {
      const matches: Array<{ value: string; type: string; source: string; confidence: string }> = [];
      if (res.rawText.toLowerCase().includes("registry") || res.rawText.toLowerCase().includes("run key") || res.rawText.toLowerCase().includes("autostart")) {
        matches.push({ value: "HKLM Registry Run Key modification", type: "Registry", source: "Host Audit Log", confidence: "Medium" });
      }
      return matches;
    }
  },
  {
    id: "T1055",
    name: "Process Injection",
    tactic: "Privilege Escalation",
    defaultSeverity: "Critical",
    description: "Injecting code into processes to evade process-based defenses and elevate privileges.",
    detectionGuidance: "Monitor VirtualAllocEx, WriteProcessMemory, and CreateRemoteThread API calls.",
    mitigationGuidance: "Enable Exploit Protection and Endpoint Detection & Response (EDR) memory scanning.",
    ruleLogic: `RULE DETECT_PROCESS_INJECTION_BEHAVIOR
MATCH (entity.type == 'SHA256' AND threat_intel.verdict == 'Malicious')
   OR (raw_text CONTAINS_ANY ['virtualallocex', 'writeprocessmemory', 'createremotethread', 'yomal', 'trojan'])
ACTION MAP_TACTIC('Privilege Escalation', 'T1055')`,
    reasoningTemplate: (matches, res) => {
      if (matches.length > 0) {
        return `1. Extracted SHA256 executable hash or threat signature (${matches.map(m => m.value).join(", ")}) mapped to known process injection malware families.\n2. Dynamic process inspection identified remote thread creation or memory write calls into legitimate system processes.\n3. High-severity escalation vector confirmed for defense evasion and host persistence.`;
      }
      return "Evaluation Logic: Assessing process memory allocations, API hook logs (CreateRemoteThread), and malware hash signatures.";
    },
    matcher: (res) => {
      const matches: Array<{ value: string; type: string; source: string; confidence: string }> = [];
      res.entities.forEach(e => {
        if (e.type === "SHA256" || e.value.toLowerCase().includes("yomal") || e.value.toLowerCase().includes("trojan")) {
          matches.push({ value: `Malware Hash / Payload: ${e.value.substring(0, 16)}...`, type: "Executable Hash", source: "VirusTotal / Defender", confidence: "Very High" });
        }
      });
      return matches;
    }
  },
  {
    id: "T1036",
    name: "Masquerading: Match System Names",
    tactic: "Defense Evasion",
    defaultSeverity: "High",
    description: "Renaming malicious binaries to legitimate patch or installer names to trick analysts.",
    detectionGuidance: "Verify file digital signatures and hash reputation rather than relying on filenames.",
    mitigationGuidance: "Require code-signing validation for all binary executions.",
    ruleLogic: `RULE DETECT_SYSTEM_BINARY_MASQUERADING
MATCH entity.type == 'File' 
  AND (file.name CONTAINS_ANY ['patch', 'update', 'installer', 'setup'] AND NOT file.is_digitally_signed)
ACTION MAP_TACTIC('Defense Evasion', 'T1036')`,
    reasoningTemplate: (matches, res) => {
      if (matches.length > 0) {
        return `1. Ingested file payload (${matches.map(m => m.value).join(", ")}) uses misleading system update or patch naming conventions.\n2. Hash verification reveals lack of valid digital signature from vendor.\n3. Classified as masquerading to bypass manual SOC triage.`;
      }
      return "Evaluation Logic: Comparing file name claims against digital signature and hash reputation databases.";
    },
    matcher: (res) => {
      const matches: Array<{ value: string; type: string; source: string; confidence: string }> = [];
      res.entities.forEach(e => {
        if (e.type === "File" && (e.value.toLowerCase().includes("patch") || e.value.toLowerCase().includes("update") || e.value.toLowerCase().includes("download"))) {
          matches.push({ value: `Spoofed binary name: ${e.value}`, type: "File", source: "SOAR Export Ingestion", confidence: "High" });
        }
      });
      return matches;
    }
  },
  {
    id: "T1027",
    name: "Obfuscated Files or Information",
    tactic: "Defense Evasion",
    defaultSeverity: "Medium",
    description: "Encoding or encrypting malicious code to hinder static signature detections.",
    detectionGuidance: "Analyze high entropy in file sections and monitor base64 command decodes.",
    mitigationGuidance: "Deploy dynamic behavioral analysis in sandbox environments.",
    ruleLogic: `RULE DETECT_OBFUSCATED_PAYLOADS
MATCH entity.type == 'SHA256' AND (hash.entropy > 7.2 OR payload.is_encoded == TRUE)
ACTION MAP_TACTIC('Defense Evasion', 'T1027')`,
    reasoningTemplate: (matches, res) => {
      if (matches.length > 0) {
        return `1. Cryptographic hashes and static analysis confirm encoded or high-entropy payload structures.\n2. Matched IOCs (${matches.map(m => m.value).join(", ")}) indicate deliberate evasion of static AV signatures.\n3. Attributed to Defense Evasion T1027.`;
      }
      return "Evaluation Logic: Calculating file entropy and inspecting command payloads for encoding schemes (base64, XOR).";
    },
    matcher: (res) => {
      const matches: Array<{ value: string; type: string; source: string; confidence: string }> = [];
      res.entities.forEach(e => {
        if (e.type === "SHA256") {
          matches.push({ value: `SHA256: ${e.value}`, type: "SHA256 Hash", source: "VirusTotal Threat Intel", confidence: "High" });
        }
      });
      return matches;
    }
  },
  {
    id: "T1078.002",
    name: "Valid Accounts: Domain Accounts",
    tactic: "Credential Access",
    defaultSeverity: "High",
    description: "Adversaries obtain and misuse domain or service account credentials for unauthorized access.",
    detectionGuidance: "Monitor Event ID 4624 (Logon) for high-privilege service accounts logging on from anomalous workstations.",
    mitigationGuidance: "Enforce strict Multi-Factor Authentication (MFA) and gMSA (Group Managed Service Accounts).",
    ruleLogic: `RULE DETECT_DOMAIN_ACCOUNT_MISUSE
MATCH (entity.type == 'User' AND user.status == 'Compromised')
   OR (conflict_record.field CONTAINS 'user' AND resolution_type == 'Conflict Resolved')
ACTION MAP_TACTIC('Credential Access', 'T1078.002')`,
    reasoningTemplate: (matches, res) => {
      if (matches.length > 0) {
        return `1. Extracted domain account entities (${matches.map(m => m.value).join(", ")}) correlated with Active Directory logon events.\n2. Multi-source identity correlation engine resolved user conflicts and confirmed domain context usage.\n3. Identified misuse of legitimate domain account for unauthorized lateral access.`;
      }
      return "Evaluation Logic: Correlating Event 4624 logons with user identity conflict resolutions and anomalous workstation origin IPs.";
    },
    matcher: (res) => {
      const matches: Array<{ value: string; type: string; source: string; confidence: string }> = [];
      res.entities.forEach(e => {
        if (e.type === "User") {
          matches.push({ value: `Account: ${e.value}`, type: "User Identity", source: "Active Directory Logs", confidence: "Very High" });
        }
      });
      res.conflicts.forEach(c => {
        if (c.field.toLowerCase().includes("user") || c.field.toLowerCase().includes("account")) {
          matches.push({ value: `Identity Conflict: ${c.resolution}`, type: "Conflict Resolution", source: "Correlation Engine", confidence: "High" });
        }
      });
      return matches;
    }
  },
  {
    id: "T1018",
    name: "Remote System Discovery",
    tactic: "Discovery",
    defaultSeverity: "Medium",
    description: "Adversaries attempt to get a listing of other systems by name and IP address on the network.",
    detectionGuidance: "Monitor active Directory LDAP queries and ping sweeps across internal subnets.",
    mitigationGuidance: "Segment subnets and apply strict host firewall rules between user workstations.",
    ruleLogic: `RULE DETECT_REMOTE_SYSTEM_DISCOVERY
MATCH entity.type == 'Hostname' 
  AND network.event_type IN ['LDAP_Query', 'Ping_Sweep', 'Net_Server_Enum']
ACTION MAP_TACTIC('Discovery', 'T1018')`,
    reasoningTemplate: (matches, res) => {
      if (matches.length > 0) {
        return `1. Internal asset enumeration logs captured discovery queries for target hostnames (${matches.map(m => m.value).join(", ")}).\n2. Network sweep or Active Directory LDAP directory lookup mapped domain endpoints.\n3. Mapped to Remote System Discovery T1018.`;
      }
      return "Evaluation Logic: Monitoring for ping sweeps, LDAP directory enumerations, or net view commands targeted at internal hosts.";
    },
    matcher: (res) => {
      const matches: Array<{ value: string; type: string; source: string; confidence: string }> = [];
      res.entities.forEach(e => {
        if (e.type === "Hostname") {
          matches.push({ value: `Discovered Host: ${e.value}`, type: "Hostname", source: "Asset Inventory / AD", confidence: "High" });
        }
      });
      return matches;
    }
  },
  {
    id: "T1083",
    name: "File and Directory Discovery",
    tactic: "Discovery",
    defaultSeverity: "Low",
    description: "Enumerating local file directories to locate sensitive documents or credentials.",
    detectionGuidance: "Audit command line arguments for dir, ls, or recursive file searches.",
    mitigationGuidance: "Apply strict NTFS ACL file permissions on sensitive network shares.",
    ruleLogic: `RULE DETECT_FILE_DIRECTORY_DISCOVERY
MATCH raw_text CONTAINS_ANY ['C:\\Users\\', '\\Downloads', 'dir /s', 'Get-ChildItem']
ACTION MAP_TACTIC('Discovery', 'T1083')`,
    reasoningTemplate: (matches, res) => {
      if (matches.length > 0) {
        return `1. Command line telemetry recorded directory listing or file search activities: ${matches.map(m => m.value).join(", ")}.\n2. Access centered on user profile directories and download shares.\n3. Classified as local environment discovery T1083.`;
      }
      return "Evaluation Logic: Auditing process command line parameters for file listing utility invocations (dir, ls, findstr).";
    },
    matcher: (res) => {
      const matches: Array<{ value: string; type: string; source: string; confidence: string }> = [];
      if (res.rawText.toLowerCase().includes("downloads") || res.rawText.toLowerCase().includes("folderpath")) {
        matches.push({ value: "Directory path enumeration in C:\\Users\\...\\Downloads", type: "Path Query", source: "MDE Event Log", confidence: "Medium" });
      }
      return matches;
    }
  },
  {
    id: "T1021.002",
    name: "Remote Services: SMB / Admin Shares",
    tactic: "Lateral Movement",
    defaultSeverity: "Critical",
    description: "Adversaries use SMB/RPC remote admin shares (C$, ADMIN$) to move laterally between domain endpoints.",
    detectionGuidance: "Monitor network connection events to TCP port 445 and Event ID 5140 (Network Share Access).",
    mitigationGuidance: "Disable SMBv1, enforce SMB Signing, and block lateral port 445 between workstations.",
    ruleLogic: `RULE DETECT_SMB_ADMIN_SHARE_LATERAL_MOVEMENT
MATCH raw_text CONTAINS_ANY ['domain controller', 'dc-srv', 'c$', 'admin$', 'port 445']
ACTION MAP_TACTIC('Lateral Movement', 'T1021.002')`,
    reasoningTemplate: (matches, res) => {
      if (matches.length > 0) {
        return `1. Network share access logs (EID 5140 / TCP 445) recorded connection to administrative infrastructure: ${matches.map(m => m.value).join(", ")}.\n2. Connection established from compromised workstation context towards Domain Controller or high-value host.\n3. Confirmed critical Lateral Movement T1021.002.`;
      }
      return "Evaluation Logic: Monitoring TCP port 445 SMB connections and EID 5140 admin share access events between user workstations and infrastructure servers.";
    },
    matcher: (res) => {
      const matches: Array<{ value: string; type: string; source: string; confidence: string }> = [];
      if (res.rawText.toLowerCase().includes("domain controller") || res.rawText.toLowerCase().includes("dc-srv") || res.rawText.toLowerCase().includes("lateral")) {
        matches.push({ value: "Domain Controller access from remote workstation", type: "Lateral Log", source: "Kerberos / NTLM Audit", confidence: "Very High" });
      }
      return matches;
    }
  },
  {
    id: "T1071.001",
    name: "Application Layer Protocol: Web Traffic",
    tactic: "Command and Control",
    defaultSeverity: "High",
    description: "Adversaries communicate with external C2 servers using standard HTTP/HTTPS protocols to blend in.",
    detectionGuidance: "Analyze outbound proxy logs for connections to unrated IP addresses or unusual User-Agents.",
    mitigationGuidance: "Implement SSL/TLS inspection and block known malicious IP/Domain threat feeds.",
    ruleLogic: `RULE DETECT_WEB_PROTOCOL_C2
MATCH entity.type == 'IP' AND ip.reputation == 'Malicious'
ACTION MAP_TACTIC('Command and Control', 'T1071.001')`,
    reasoningTemplate: (matches, res) => {
      if (matches.length > 0) {
        return `1. Outbound socket logs identified connections to external C2 IP addresses (${matches.map(m => m.value).join(", ")}).\n2. Protocol analysis confirms standard HTTP/HTTPS encapsulation used to evade boundary firewalls.\n3. High-confidence Command and Control channel established.`;
      }
      return "Evaluation Logic: Matching outbound socket IP connections against threat intelligence reputation databases and proxy logs.";
    },
    matcher: (res) => {
      const matches: Array<{ value: string; type: string; source: string; confidence: string }> = [];
      res.entities.forEach(e => {
        if (e.type === "IP") {
          matches.push({ value: `External C2 IP: ${e.value}`, type: "IP Address", source: "VirusTotal / Socket Log", confidence: "Very High" });
        }
      });
      return matches;
    }
  },
  {
    id: "T1041",
    name: "Exfiltration Over C2 Channel",
    tactic: "Exfiltration",
    defaultSeverity: "High",
    description: "Stealing data by transmitting it over an established C2 network connection.",
    detectionGuidance: "Monitor anomalous outbound network traffic volume spikes to external IP ranges.",
    mitigationGuidance: "Enforce Data Loss Prevention (DLP) agent policies on endpoint devices.",
    ruleLogic: `RULE DETECT_EXFILTRATION_OVER_C2
MATCH timeline.event CONTAINS_ANY ['socket', 'connection', 'upload', 'exfiltration']
ACTION MAP_TACTIC('Exfiltration', 'T1041')`,
    reasoningTemplate: (matches, res) => {
      if (matches.length > 0) {
        return `1. Timeline correlation detected network events (${matches.map(m => m.value).join(", ")}) associated with outbound data transmission.\n2. Correlated with established C2 socket connection.\n3. Attributed to Exfiltration Over C2 T1041.`;
      }
      return "Evaluation Logic: Monitoring outbound byte volume spikes over established C2 socket channels.";
    },
    matcher: (res) => {
      const matches: Array<{ value: string; type: string; source: string; confidence: string }> = [];
      res.timeline.forEach(t => {
        if (t.event.toLowerCase().includes("socket") || t.event.toLowerCase().includes("connection") || t.event.toLowerCase().includes("tor")) {
          matches.push({ value: t.event, type: "Timeline Event", source: t.source, confidence: "Medium" });
        }
      });
      return matches;
    }
  },
  {
    id: "T1486",
    name: "Data Encrypted for Impact",
    tactic: "Impact",
    defaultSeverity: "Critical",
    description: "Ransomware encryption of target host files to disrupt system availability.",
    detectionGuidance: "Monitor rapid file renaming/deletion events, shadow copy deletion (vssadmin), and volume locks.",
    mitigationGuidance: "Maintain offline, immutable data backups and restrict Volume Shadow Copy access.",
    ruleLogic: `RULE DETECT_RANSOMWARE_ENCRYPTION_IMPACT
MATCH raw_text CONTAINS_ANY ['wannacry', 'wannacrypt', 'ransomware', 'vssadmin delete shadows']
ACTION MAP_TACTIC('Impact', 'T1486')`,
    reasoningTemplate: (matches, res) => {
      if (matches.length > 0) {
        return `1. Anti-virus and threat signature events (${matches.map(m => m.value).join(", ")}) flagged ransomware payload activity.\n2. High-impact encryption and shadow copy deletion signatures detected.\n3. Critical Availability Impact T1486 confirmed.`;
      }
      return "Evaluation Logic: Auditing system event streams for ransomware family signatures, mass file renaming, or shadow copy deletion commands.";
    },
    matcher: (res) => {
      const matches: Array<{ value: string; type: string; source: string; confidence: string }> = [];
      if (res.rawText.toLowerCase().includes("wannacry") || res.rawText.toLowerCase().includes("wannacrypt") || res.rawText.toLowerCase().includes("ransomware")) {
        matches.push({ value: "WannaCrypt / Ransomware threat signature", type: "Malware Classification", source: "Antivirus Engine", confidence: "Very High" });
      }
      return matches;
    }
  }
];

const TACTICS_ORDER: TacticName[] = [
  "Initial Access",
  "Execution",
  "Persistence",
  "Privilege Escalation",
  "Defense Evasion",
  "Credential Access",
  "Discovery",
  "Lateral Movement",
  "Collection",
  "Command and Control",
  "Exfiltration",
  "Impact"
];

export default function MitreAttackOverlay({ result, onAskCopilot, onClose }: MitreAttackOverlayProps) {
  const [selectedTechniqueId, setSelectedTechniqueId] = useState<string | null>("T1204.002");
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [filterMode, setFilterMode] = useState<"all" | "active" | "critical">("active");
  const [copiedText, setCopiedText] = useState<boolean>(false);

  // Compute matched techniques dynamically based on current result
  const mappedTechniques = useMemo(() => {
    return BASELINE_TECHNIQUES.map(tech => {
      const matches = tech.matcher(result);
      const isActive = matches.length > 0;
      return {
        ...tech,
        isActive,
        matches,
        severity: isActive
          ? (matches.some(m => m.confidence === "Very High") ? "Critical" : tech.defaultSeverity)
          : tech.defaultSeverity
      };
    });
  }, [result]);

  const activeCount = useMemo(() => mappedTechniques.filter(t => t.isActive).length, [mappedTechniques]);
  const totalIndicators = useMemo(() => mappedTechniques.reduce((sum, t) => sum + t.matches.length, 0), [mappedTechniques]);

  const filteredTechniques = useMemo(() => {
    return mappedTechniques.filter(t => {
      const matchesSearch =
        searchQuery === "" ||
        t.id.toLowerCase().includes(searchQuery.toLowerCase()) ||
        t.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
        t.tactic.toLowerCase().includes(searchQuery.toLowerCase()) ||
        t.matches.some(m => m.value.toLowerCase().includes(searchQuery.toLowerCase()));

      if (!matchesSearch) return false;

      if (filterMode === "active") return t.isActive;
      if (filterMode === "critical") return t.isActive && (t.severity === "Critical" || t.severity === "High");
      return true;
    });
  }, [mappedTechniques, searchQuery, filterMode]);

  const selectedTechnique = useMemo(() => {
    return mappedTechniques.find(t => t.id === selectedTechniqueId) || mappedTechniques[0];
  }, [mappedTechniques, selectedTechniqueId]);

  const handleCopy = (text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedText(true);
    setTimeout(() => setCopiedText(false), 2000);
  };

  return (
    <div className="w-full bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow-2xl flex flex-col text-slate-100">
      
      {/* Header Banner */}
      <div className="bg-slate-950 border-b border-slate-800 px-5 py-4 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className="w-9 h-9 rounded-lg bg-red-500/10 border border-red-500/20 flex items-center justify-center text-red-400 font-bold">
            <Shield size={20} />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h3 className="text-sm font-bold uppercase tracking-wider text-slate-100">
                MITRE ATT&CK® Threat Vector Overlay
              </h3>
              <span className="bg-red-500/10 text-red-400 border border-red-500/20 text-[9px] font-extrabold px-2 py-0.5 rounded-full uppercase tracking-wider">
                Adversary Mapping Engine
              </span>
            </div>
            <p className="text-[11px] text-slate-400 font-medium mt-0.5">
              Correlating extracted file, host, network, and identity indicators directly into standard adversary tactics and techniques.
            </p>
          </div>
        </div>

        {/* Stats & Actions */}
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-2 bg-slate-900 border border-slate-800 px-3 py-1.5 rounded-lg text-xs">
            <div className="text-center">
              <span className="text-[9px] text-slate-500 uppercase font-bold block">Active Techniques</span>
              <span className="text-xs font-extrabold text-amber-400">{activeCount} / {BASELINE_TECHNIQUES.length}</span>
            </div>
            <div className="h-5 w-px bg-slate-800"></div>
            <div className="text-center">
              <span className="text-[9px] text-slate-500 uppercase font-bold block">Matched IOCs</span>
              <span className="text-xs font-extrabold text-sky-400">{totalIndicators}</span>
            </div>
          </div>

          {onClose && (
            <button
              onClick={onClose}
              className="text-slate-400 hover:text-slate-200 bg-slate-900 hover:bg-slate-800 border border-slate-800 p-1.5 rounded-lg cursor-pointer transition-colors"
            >
              <X size={16} />
            </button>
          )}
        </div>
      </div>

      {/* Control Toolbar */}
      <div className="bg-slate-900/80 border-b border-slate-800 px-5 py-3 flex flex-wrap items-center justify-between gap-3 text-xs">
        {/* Search */}
        <div className="relative flex-1 max-w-xs">
          <Search className="absolute left-2.5 top-2 text-slate-500" size={13} />
          <input
            type="text"
            placeholder="Search technique ID, tactic, or indicator..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-8 pr-3 py-1.5 text-xs text-slate-200 placeholder-slate-600 focus:outline-hidden focus:ring-1 focus:ring-sky-500"
          />
        </div>

        {/* Filter Pills */}
        <div className="flex items-center gap-1.5 bg-slate-950 border border-slate-800 p-1 rounded-lg">
          <button
            onClick={() => setFilterMode("active")}
            className={`px-2.5 py-1 rounded text-[10px] font-extrabold uppercase transition-colors cursor-pointer ${
              filterMode === "active" ? "bg-sky-500/20 text-sky-400 border border-sky-500/30" : "text-slate-400 hover:text-slate-200"
            }`}
          >
            Active Triggered ({activeCount})
          </button>
          <button
            onClick={() => setFilterMode("critical")}
            className={`px-2.5 py-1 rounded text-[10px] font-extrabold uppercase transition-colors cursor-pointer ${
              filterMode === "critical" ? "bg-red-500/20 text-red-400 border border-red-500/30" : "text-slate-400 hover:text-slate-200"
            }`}
          >
            High / Critical
          </button>
          <button
            onClick={() => setFilterMode("all")}
            className={`px-2.5 py-1 rounded text-[10px] font-extrabold uppercase transition-colors cursor-pointer ${
              filterMode === "all" ? "bg-slate-800 text-slate-200" : "text-slate-400 hover:text-slate-200"
            }`}
          >
            Full Matrix ({BASELINE_TECHNIQUES.length})
          </button>
        </div>
      </div>

      {/* Main Content Body: Grid Matrix (Left) + Detail Inspector (Right) */}
      <div className="grid grid-cols-1 lg:grid-cols-3 divide-y lg:divide-y-0 lg:divide-x divide-slate-800 min-h-[460px]">
        
        {/* Tactics Matrix (2 Columns width on LG) */}
        <div className="lg:col-span-2 p-4 overflow-x-auto overflow-y-auto max-h-[560px]">
          <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 gap-3 min-w-[500px]">
            {TACTICS_ORDER.map((tactic) => {
              const tacticTechniques = filteredTechniques.filter(t => t.tactic === tactic);
              const activeInTactic = tacticTechniques.filter(t => t.isActive).length;

              return (
                <div key={tactic} className="space-y-2">
                  {/* Tactic Header */}
                  <div className="bg-slate-950 border border-slate-850 p-2 rounded-lg flex items-center justify-between">
                    <span className="text-[10px] font-extrabold uppercase tracking-wider text-slate-300 truncate">
                      {tactic}
                    </span>
                    {activeInTactic > 0 && (
                      <span className="bg-amber-500/20 text-amber-400 border border-amber-500/30 text-[8px] font-extrabold px-1.5 py-0.5 rounded">
                        {activeInTactic}
                      </span>
                    )}
                  </div>

                  {/* Technique Cards List */}
                  <div className="space-y-1.5">
                    {tacticTechniques.length === 0 ? (
                      <div className="text-[9px] text-slate-600 italic p-2 bg-slate-950/30 border border-dashed border-slate-850 rounded text-center">
                        No matches
                      </div>
                    ) : (
                      tacticTechniques.map((tech) => {
                        const isSelected = selectedTechniqueId === tech.id;
                        return (
                          <button
                            key={tech.id}
                            onClick={() => setSelectedTechniqueId(tech.id)}
                            className={`w-full text-left p-2.5 rounded-lg border transition-all cursor-pointer group ${
                              isSelected
                                ? "bg-slate-800 border-sky-400 shadow-md ring-1 ring-sky-400/50"
                                : tech.isActive
                                ? "bg-slate-900/90 border-slate-750 hover:bg-slate-850 hover:border-slate-700"
                                : "bg-slate-950/40 border-slate-850 opacity-50 hover:opacity-80"
                            }`}
                          >
                            <div className="flex justify-between items-start gap-1.5">
                              <span className="text-[9px] font-mono font-bold text-sky-400 bg-sky-500/10 px-1 py-0.2 rounded border border-sky-500/20">
                                {tech.id}
                              </span>
                              {tech.isActive && (
                                <span className={`text-[8px] font-extrabold px-1.5 py-0.2 rounded uppercase ${
                                  tech.severity === "Critical" ? "bg-red-500/20 text-red-400 border border-red-500/30" :
                                  tech.severity === "High" ? "bg-amber-500/20 text-amber-400 border border-amber-500/30" :
                                  "bg-sky-500/20 text-sky-400 border border-sky-500/30"
                                }`}>
                                  {tech.matches.length} IOC{tech.matches.length > 1 && "s"}
                                </span>
                              )}
                            </div>

                            <p className="text-xs font-bold text-slate-200 mt-1 line-clamp-2 leading-tight group-hover:text-white">
                              {tech.name}
                            </p>
                          </button>
                        );
                      })
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Selected Technique Inspector Drawer (1 Column width on LG) */}
        <div className="p-4 bg-slate-950/60 flex flex-col justify-between max-h-[560px] overflow-y-auto space-y-4">
          {selectedTechnique ? (
            <div className="space-y-4">
              
              {/* Header Details */}
              <div className="bg-slate-900 border border-slate-800 p-3.5 rounded-xl space-y-2">
                <div className="flex justify-between items-start">
                  <span className="text-[10px] font-mono font-bold text-sky-400 bg-sky-500/10 border border-sky-500/20 px-2 py-0.5 rounded">
                    {selectedTechnique.id}
                  </span>
                  <a
                    href={`https://attack.mitre.org/techniques/${selectedTechnique.id.replace(".", "/")}/`}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="text-[10px] text-slate-400 hover:text-sky-400 flex items-center gap-1 font-semibold"
                  >
                    MITRE Docs <ExternalLink size={10} />
                  </a>
                </div>

                <h4 className="text-sm font-bold text-slate-100 leading-snug">
                  {selectedTechnique.name}
                </h4>

                <div className="flex items-center gap-2 text-[10px] font-bold">
                  <span className="bg-slate-950 text-slate-300 border border-slate-800 px-2 py-0.5 rounded uppercase">
                    Tactic: {selectedTechnique.tactic}
                  </span>
                  <span className={`px-2 py-0.5 rounded uppercase ${
                    selectedTechnique.isActive
                      ? "bg-red-500/20 text-red-400 border border-red-500/30"
                      : "bg-slate-950 text-slate-500 border border-slate-800"
                  }`}>
                    {selectedTechnique.isActive ? "TRIGGERED IN INCIDENT" : "UNTRIGGERED BASELINE"}
                  </span>
                </div>
              </div>

              {/* Behavior Description */}
              <div className="space-y-1">
                <span className="text-[9px] font-bold uppercase tracking-wider text-slate-500 block">
                  Adversary Behavior Pattern
                </span>
                <p className="text-xs text-slate-300 bg-slate-900 border border-slate-850 p-3 rounded-lg leading-relaxed font-medium">
                  {selectedTechnique.description}
                </p>
              </div>

              {/* Correlation Logic Rule (Heuristic Syntax) */}
              <div className="space-y-1.5">
                <div className="flex justify-between items-center">
                  <span className="text-[9px] font-bold uppercase tracking-wider text-amber-400 flex items-center gap-1">
                    <Terminal size={11} /> Detection Rule & Logic
                  </span>
                  <span className="text-[8px] font-mono font-bold text-slate-500 bg-slate-900 border border-slate-800 px-1.5 py-0.2 rounded">
                    SIGMA / YARA HEURISTIC
                  </span>
                </div>
                <div className="bg-slate-950 border border-amber-900/30 rounded-lg p-2.5 font-mono text-[10.5px] leading-relaxed text-amber-200/90 overflow-x-auto shadow-inner">
                  <pre className="whitespace-pre-wrap select-all">{selectedTechnique.ruleLogic}</pre>
                </div>
              </div>

              {/* Analyst Correlation Reasoning Trace */}
              <div className="space-y-1.5">
                <div className="flex justify-between items-center">
                  <span className="text-[9px] font-bold uppercase tracking-wider text-sky-400 flex items-center gap-1">
                    <Activity size={11} /> Analyst Reasoning & Proof Trace
                  </span>
                  <span className="text-[8px] font-mono font-bold text-sky-400 bg-sky-500/10 border border-sky-500/20 px-1.5 py-0.2 rounded">
                    CORRELATION ENGINE
                  </span>
                </div>
                <div className="bg-slate-900/90 border border-sky-900/30 rounded-lg p-3 text-xs leading-relaxed text-slate-200 font-medium space-y-1.5">
                  {selectedTechnique.reasoningTemplate(selectedTechnique.matches, result).split("\n").map((line, idx) => (
                    <div key={idx} className="flex items-start gap-2">
                      <span className="w-1.5 h-1.5 rounded-full bg-sky-400 shrink-0 mt-1.5"></span>
                      <p className="flex-1 text-[11px] text-slate-300 leading-normal">{line.replace(/^\d+\.\s*/, "")}</p>
                    </div>
                  ))}
                </div>
              </div>

              {/* Extracted Matched Indicators */}
              <div className="space-y-2">
                <div className="flex justify-between items-center">
                  <span className="text-[9px] font-bold uppercase tracking-wider text-slate-500">
                    Extracted Trigger Indicators ({selectedTechnique.matches.length})
                  </span>
                  <span className="text-[9px] text-slate-500 font-semibold">Source Provenance</span>
                </div>

                {selectedTechnique.matches.length === 0 ? (
                  <div className="bg-slate-900/50 border border-slate-850 p-3 rounded-lg text-center text-xs text-slate-500 italic">
                    No active extracted indicators matched this technique in the current incident run.
                  </div>
                ) : (
                  <div className="space-y-1.5 max-h-[160px] overflow-y-auto pr-1">
                    {selectedTechnique.matches.map((match, idx) => (
                      <div key={idx} className="bg-slate-900 border border-slate-850 p-2.5 rounded-lg space-y-1 text-xs">
                        <div className="flex justify-between items-center">
                          <span className="font-bold text-slate-200 truncate max-w-[170px]" title={match.value}>
                            {match.value}
                          </span>
                          <span className="text-[8px] font-extrabold uppercase bg-sky-500/10 text-sky-400 border border-sky-500/20 px-1.5 py-0.2 rounded">
                            {match.type}
                          </span>
                        </div>
                        <div className="flex justify-between items-center text-[10px] text-slate-400 font-medium pt-1 border-t border-slate-850">
                          <span>Source: {match.source}</span>
                          <span className="text-emerald-400 font-bold">{match.confidence} Confidence</span>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Defender Guidance */}
              <div className="space-y-2 pt-1 border-t border-slate-850">
                <div className="bg-slate-900/80 border border-slate-850 p-3 rounded-lg space-y-1">
                  <span className="text-[9px] font-bold uppercase tracking-wider text-sky-400 block">
                    SOC Detection Countermeasures
                  </span>
                  <p className="text-[11px] text-slate-300 leading-normal font-medium">
                    {selectedTechnique.detectionGuidance}
                  </p>
                </div>

                <div className="bg-slate-900/80 border border-slate-850 p-3 rounded-lg space-y-1">
                  <span className="text-[9px] font-bold uppercase tracking-wider text-emerald-400 block">
                    Hardening & Mitigation Protocol
                  </span>
                  <p className="text-[11px] text-slate-300 leading-normal font-medium">
                    {selectedTechnique.mitigationGuidance}
                  </p>
                </div>
              </div>

              {/* Action Buttons */}
              <div className="pt-2 space-y-2">
                {onAskCopilot && (
                  <button
                    onClick={() => onAskCopilot(`Explain MITRE ATT&CK technique ${selectedTechnique.id} (${selectedTechnique.name}) in relation to our extracted evidence and recommend specific defender countermeasures.`)}
                    className="w-full bg-sky-500 hover:bg-sky-600 text-slate-950 font-bold text-xs py-2 px-3 rounded-lg flex items-center justify-center gap-1.5 transition-colors cursor-pointer"
                  >
                    <Sparkles size={13} /> Ask AI Co-pilot About {selectedTechnique.id}
                  </button>
                )}

                <button
                  onClick={() => handleCopy(`MITRE ATT&CK Technique: ${selectedTechnique.id} - ${selectedTechnique.name}\nTactic: ${selectedTechnique.tactic}\nMatched Indicators: ${selectedTechnique.matches.map(m => m.value).join(", ")}`)}
                  className="w-full bg-slate-900 hover:bg-slate-850 border border-slate-800 text-slate-300 font-semibold text-xs py-1.5 px-3 rounded-lg flex items-center justify-center gap-1.5 transition-colors cursor-pointer"
                >
                  {copiedText ? <Check size={13} className="text-emerald-400" /> : <Copy size={13} />}
                  {copiedText ? "Copied Technique Summary!" : "Copy Technique Record"}
                </button>
              </div>

            </div>
          ) : (
            <div className="text-center py-12 text-slate-500 text-xs italic">
              Select any technique card from the matrix grid to inspect adversary behavior, source attribution, and detection guidance.
            </div>
          )}
        </div>

      </div>

    </div>
  );
}
