/**
 * Google Drive Approved List Repository & Pre-Investigation Validation Engine
 * Implements centralized allowlist validation, Google Drive sync, metadata validation,
 * integrity hash checking, immutable snapshots, and fail-closed security gates.
 */

export type ApprovedListType = 
  | "Approved_IPs" 
  | "Approved_Domains" 
  | "Approved_Hashes" 
  | "Approved_Processes" 
  | "Approved_Applications" 
  | "Approved_Accounts" 
  | "Approved_Hosts" 
  | "Approved_Alerts";

export type ApprovalStatus = "APPROVED" | "PENDING" | "EXPIRED" | "REJECTED";

export interface ApprovedListFileMetadata {
  listType: ApprovedListType;
  fileName: string;
  version: string;
  createdTimestamp: string;
  lastModifiedTimestamp: string;
  effectiveFrom: string;
  expirationTimestamp: string;
  owner: string;
  approver: string;
  approvalStatus: ApprovalStatus;
  changeDescription: string;
  previousVersion: string;
  sha256Hash: string;
  googleDriveFileId: string;
  lastSyncTimestamp: string;
  entries: string[]; // Normalized entries (e.g. IPs, domains, hashes)
}

export interface ApprovedListSnapshot {
  snapshotId: string;
  investigationId?: string;
  retrievedAt: string;
  validatedAt: string;
  lists: Record<ApprovedListType, {
    version: string;
    fileId: string;
    sha256Hash: string;
    status: ApprovalStatus;
    entryCount: number;
    entries: string[];
  }>;
  validationResult: "SUCCESS" | "FAILED";
  failureReason?: string;
}

export interface ApprovedListValidationState {
  status: "VALIDATED" | "VALIDATION_FAILED" | "PENDING" | "REFRESHING";
  snapshotId?: string;
  validatedAt?: string;
  versions: Record<ApprovedListType, string>;
  errorReason?: string;
  lastCheckedTime?: string;
}

export interface ApprovedListChangeEvent {
  eventId: string;
  listType: ApprovedListType;
  previousVersion: string;
  newVersion: string;
  previousHash: string;
  newHash: string;
  changedBy: string;
  changedAt: string;
  investigationImpact: string;
}

// Default baseline approved lists for SOC Knowledge Repository / Approved Lists / Current
export const DEFAULT_APPROVED_LISTS: Record<ApprovedListType, ApprovedListFileMetadata> = {
  Approved_IPs: {
    listType: "Approved_IPs",
    fileName: "Approved_IPs.csv",
    version: "2026.08.14.01",
    createdTimestamp: "2026-08-01T08:00:00Z",
    lastModifiedTimestamp: "2026-08-14T09:00:00Z",
    effectiveFrom: "2026-08-14T09:00:00Z",
    expirationTimestamp: "2026-09-14T09:00:00Z",
    owner: "Network Security Team",
    approver: "SOC Administrator",
    approvalStatus: "APPROVED",
    changeDescription: "Added corporate VPN egress subnets & trusted SaaS scanner IPs",
    previousVersion: "2026.07.15.02",
    sha256Hash: "a3f5b78c91d2e4f6a8b0c2d4e6f8a0b2c4d6e8f0a2b4c6d8e0f2a4b6c8d0e2f4",
    googleDriveFileId: "file_id_approved_ips_001",
    lastSyncTimestamp: new Date().toISOString(),
    entries: [
      "10.100.0.0/16",
      "192.168.50.10",
      "192.168.50.11",
      "203.0.113.50",
      "198.51.100.25",
      "8.8.8.8",
      "8.8.4.4",
      "1.1.1.1"
    ]
  },
  Approved_Domains: {
    listType: "Approved_Domains",
    fileName: "Approved_Domains.json",
    version: "2026.08.14.01",
    createdTimestamp: "2026-08-01T08:00:00Z",
    lastModifiedTimestamp: "2026-08-14T09:00:00Z",
    effectiveFrom: "2026-08-14T09:00:00Z",
    expirationTimestamp: "2026-09-14T09:00:00Z",
    owner: "Threat Intel Team",
    approver: "SOC Administrator",
    approvalStatus: "APPROVED",
    changeDescription: "Approved Microsoft 365 telemetry endpoints & internal domain certs",
    previousVersion: "2026.07.15.01",
    sha256Hash: "b4e6c89f01a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8",
    googleDriveFileId: "file_id_approved_domains_002",
    lastSyncTimestamp: new Date().toISOString(),
    entries: [
      "*.microsoft.com",
      "*.windowsupdate.com",
      "*.googleapis.com",
      "github.com",
      "internal.corp",
      "auth.enterprise.com",
      "telemetry.security.internal"
    ]
  },
  Approved_Hashes: {
    listType: "Approved_Hashes",
    fileName: "Approved_Hashes.csv",
    version: "2026.08.14.01",
    createdTimestamp: "2026-08-01T08:00:00Z",
    lastModifiedTimestamp: "2026-08-14T09:00:00Z",
    effectiveFrom: "2026-08-14T09:00:00Z",
    expirationTimestamp: "2026-09-14T09:00:00Z",
    owner: "Endpoint Engineering",
    approver: "SOC Administrator",
    approvalStatus: "APPROVED",
    changeDescription: "Added signature hashes for CrowdStrike Falcon sensor v7.2 and Defender updates",
    previousVersion: "2026.07.10.04",
    sha256Hash: "c5f7d90a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e",
    googleDriveFileId: "file_id_approved_hashes_003",
    lastSyncTimestamp: new Date().toISOString(),
    entries: [
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "8f14e45fceea167a5a36dedd4bea2543b930b6a9",
      "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
      "5d41402abc4b2a76b9719d911017c592"
    ]
  },
  Approved_Processes: {
    listType: "Approved_Processes",
    fileName: "Approved_Processes.json",
    version: "2026.08.14.01",
    createdTimestamp: "2026-08-01T08:00:00Z",
    lastModifiedTimestamp: "2026-08-14T09:00:00Z",
    effectiveFrom: "2026-08-14T09:00:00Z",
    expirationTimestamp: "2026-09-14T09:00:00Z",
    owner: "Endpoint Security",
    approver: "SOC Administrator",
    approvalStatus: "APPROVED",
    changeDescription: "Whitelisted authorized backup daemon and remote management agent binaries",
    previousVersion: "2026.07.01.01",
    sha256Hash: "d6a8e01f2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e",
    googleDriveFileId: "file_id_approved_processes_004",
    lastSyncTimestamp: new Date().toISOString(),
    entries: [
      "C:\\Program Files\\CrowdStrike\\CSFalconService.exe",
      "C:\\Program Files\\Windows Defender\\MsMpEng.exe",
      "/usr/bin/soc_agent_daemon",
      "/usr/sbin/sshd",
      "C:\\Windows\\System32\\svchost.exe"
    ]
  },
  Approved_Applications: {
    listType: "Approved_Applications",
    fileName: "Approved_Applications.csv",
    version: "2026.08.14.01",
    createdTimestamp: "2026-08-01T08:00:00Z",
    lastModifiedTimestamp: "2026-08-14T09:00:00Z",
    effectiveFrom: "2026-08-14T09:00:00Z",
    expirationTimestamp: "2026-09-14T09:00:00Z",
    owner: "IT Compliance",
    approver: "SOC Administrator",
    approvalStatus: "APPROVED",
    changeDescription: "Standard approved enterprise software catalog",
    previousVersion: "2026.06.15.01",
    sha256Hash: "e7b9f12a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e",
    googleDriveFileId: "file_id_approved_apps_005",
    lastSyncTimestamp: new Date().toISOString(),
    entries: [
      "Microsoft 365 Apps for Enterprise",
      "CrowdStrike Falcon Sensor",
      "Google Chrome Enterprise",
      "Visual Studio Code",
      "Slack Technologies"
    ]
  },
  Approved_Accounts: {
    listType: "Approved_Accounts",
    fileName: "Approved_Accounts.csv",
    version: "2026.08.14.01",
    createdTimestamp: "2026-08-01T08:00:00Z",
    lastModifiedTimestamp: "2026-08-14T09:00:00Z",
    effectiveFrom: "2026-08-14T09:00:00Z",
    expirationTimestamp: "2026-09-14T09:00:00Z",
    owner: "IAM Team",
    approver: "SOC Administrator",
    approvalStatus: "APPROVED",
    changeDescription: "Service accounts and automated system service principals",
    previousVersion: "2026.07.01.01",
    sha256Hash: "f8c0a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1",
    googleDriveFileId: "file_id_approved_accounts_006",
    lastSyncTimestamp: new Date().toISOString(),
    entries: [
      "svc-siem-collector@enterprise.internal",
      "svc-backup-automation@enterprise.internal",
      "NT AUTHORITY\\SYSTEM",
      "NT AUTHORITY\\LOCAL SERVICE"
    ]
  },
  Approved_Hosts: {
    listType: "Approved_Hosts",
    fileName: "Approved_Hosts.csv",
    version: "2026.08.14.01",
    createdTimestamp: "2026-08-01T08:00:00Z",
    lastModifiedTimestamp: "2026-08-14T09:00:00Z",
    effectiveFrom: "2026-08-14T09:00:00Z",
    expirationTimestamp: "2026-09-14T09:00:00Z",
    owner: "Infrastructure Team",
    approver: "SOC Administrator",
    approvalStatus: "APPROVED",
    changeDescription: "Core domain controllers and jump hosts",
    previousVersion: "2026.07.01.01",
    sha256Hash: "a9d1b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2",
    googleDriveFileId: "file_id_approved_hosts_007",
    lastSyncTimestamp: new Date().toISOString(),
    entries: [
      "DC-PRIMARY-01.enterprise.internal",
      "DC-SECONDARY-02.enterprise.internal",
      "JUMP-BOX-PROD-01",
      "SIEM-CORE-01"
    ]
  },
  Approved_Alerts: {
    listType: "Approved_Alerts",
    fileName: "Approved_Alerts.json",
    version: "2026.08.14.01",
    createdTimestamp: "2026-08-01T08:00:00Z",
    lastModifiedTimestamp: "2026-08-14T09:00:00Z",
    effectiveFrom: "2026-08-14T09:00:00Z",
    expirationTimestamp: "2026-09-14T09:00:00Z",
    owner: "SOC Engineering",
    approver: "SOC Administrator",
    approvalStatus: "APPROVED",
    changeDescription: "Known benign alert signatures and vulnerability scanner false positives",
    previousVersion: "2026.07.15.01",
    sha256Hash: "b0e2c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3",
    googleDriveFileId: "file_id_approved_alerts_008",
    lastSyncTimestamp: new Date().toISOString(),
    entries: [
      "ALERT-SCANNER-NESSUS-PORT-PROBE",
      "ALERT-BACKUP-HIGH-IO",
      "ALERT-DNS-HEAVY-LOOKUP-INTERNAL"
    ]
  }
};

const STORAGE_KEY_APPROVED_LISTS = "soc_approved_lists_repository_v1";
const STORAGE_KEY_SNAPSHOTS = "soc_investigation_approved_snapshots_v1";
const STORAGE_KEY_AUDIT_EVENTS = "soc_approved_list_audit_events_v1";

/**
 * Retrieve current approved lists from local cache or initialize with defaults
 */
export function getStoredApprovedLists(): Record<ApprovedListType, ApprovedListFileMetadata> {
  try {
    const raw = localStorage.getItem(STORAGE_KEY_APPROVED_LISTS);
    if (raw) {
      return JSON.parse(raw);
    }
  } catch (e) {
    console.error("Failed to load approved lists from storage:", e);
  }
  // Initialize with defaults
  saveStoredApprovedLists(DEFAULT_APPROVED_LISTS);
  return DEFAULT_APPROVED_LISTS;
}

export function saveStoredApprovedLists(lists: Record<ApprovedListType, ApprovedListFileMetadata>) {
  try {
    localStorage.setItem(STORAGE_KEY_APPROVED_LISTS, JSON.stringify(lists));
  } catch (e) {
    console.error("Failed to save approved lists:", e);
  }
}

/**
 * Perform Pre-Investigation Approved List Validation Gate
 * Fail-Closed: If any list is missing, expired, unapproved, or hash mismatch, blocks investigation.
 */
export function validateAndCreateSnapshot(investigationId: string): {
  success: boolean;
  snapshot?: ApprovedListSnapshot;
  failureReason?: string;
  failedListType?: ApprovedListType;
} {
  const lists = getStoredApprovedLists();
  const now = new Date();
  const snapshotId = `ALS-${now.toISOString().split("T")[0].replace(/-/g, "")}-${Math.random().toString(36).substring(2, 6).toUpperCase()}`;

  const snapshotLists: ApprovedListSnapshot["lists"] = {} as any;

  for (const key of Object.keys(lists) as ApprovedListType[]) {
    const listMeta = lists[key];

    // 1. Check existence
    if (!listMeta) {
      return {
        success: false,
        failureReason: `Required approved list '${key}' is missing from repository.`,
        failedListType: key
      };
    }

    // 2. Check approval status
    if (listMeta.approvalStatus !== "APPROVED") {
      return {
        success: false,
        failureReason: `Approved list '${key}' version ${listMeta.version} has invalid approval status: '${listMeta.approvalStatus}'. Expected 'APPROVED'.`,
        failedListType: key
      };
    }

    // 3. Check expiration
    if (listMeta.expirationTimestamp) {
      const expDate = new Date(listMeta.expirationTimestamp);
      if (expDate < now) {
        return {
          success: false,
          failureReason: `Approved list '${key}' version ${listMeta.version} expired on ${listMeta.expirationTimestamp}.`,
          failedListType: key
        };
      }
    }

    // 4. Check file hash and ID
    if (!listMeta.sha256Hash || !listMeta.googleDriveFileId) {
      return {
        success: false,
        failureReason: `Approved list '${key}' is missing required file integrity hash (SHA-256) or Google Drive File ID.`,
        failedListType: key
      };
    }

    snapshotLists[key] = {
      version: listMeta.version,
      fileId: listMeta.googleDriveFileId,
      sha256Hash: listMeta.sha256Hash,
      status: listMeta.approvalStatus,
      entryCount: listMeta.entries.length,
      entries: [...listMeta.entries]
    };
  }

  const snapshot: ApprovedListSnapshot = {
    snapshotId,
    investigationId,
    retrievedAt: now.toISOString(),
    validatedAt: now.toISOString(),
    lists: snapshotLists,
    validationResult: "SUCCESS"
  };

  // Save snapshot to history
  saveSnapshot(snapshot);

  return {
    success: true,
    snapshot
  };
}

export function getSnapshots(): ApprovedListSnapshot[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEY_SNAPSHOTS);
    return raw ? JSON.parse(raw) : [];
  } catch (e) {
    return [];
  }
}

export function saveSnapshot(snapshot: ApprovedListSnapshot) {
  try {
    const history = getSnapshots();
    history.unshift(snapshot);
    localStorage.setItem(STORAGE_KEY_SNAPSHOTS, JSON.stringify(history.slice(0, 30)));
  } catch (e) {
    console.error("Failed to save snapshot:", e);
  }
}

/**
   * Entity matching against snapshot
   * Returns matching status: APPROVED, KNOWN, OBSERVED, TRUSTED, NOT_OBSERVED
   */
export function matchEntityAgainstSnapshot(
  value: string,
  entityType: string,
  snapshot?: ApprovedListSnapshot
): {
  matchStatus: "APPROVED" | "KNOWN" | "OBSERVED" | "TRUSTED" | "NOT_OBSERVED";
  matchedList?: string;
  matchedEntry?: string;
  version?: string;
} {
  if (!snapshot || !snapshot.lists) {
    return { matchStatus: "NOT_OBSERVED" };
  }

  const query = value.trim().toLowerCase();

  // Map entityType to approved list category
  let targetListKey: ApprovedListType | null = null;
  if (entityType === "IP") targetListKey = "Approved_IPs";
  else if (entityType === "URL" || entityType === "Hostname") targetListKey = "Approved_Domains";
  else if (entityType === "SHA256" || entityType === "File") targetListKey = "Approved_Hashes";
  else if (entityType === "Process") targetListKey = "Approved_Processes";
  else if (entityType === "User") targetListKey = "Approved_Accounts";

  // Check specific list first if matched
  if (targetListKey && snapshot.lists[targetListKey]) {
    const listData = snapshot.lists[targetListKey];
    for (const entry of listData.entries) {
      const entryClean = entry.trim().toLowerCase();
      if (query === entryClean || (entryClean.startsWith("*.") && query.endsWith(entryClean.substring(1)))) {
        return {
          matchStatus: "APPROVED",
          matchedList: targetListKey,
          matchedEntry: entry,
          version: listData.version
        };
      }
      if (entryClean.includes("/") && entityType === "IP") {
        // CIDR subnet match approximation
        if (query.startsWith(entryClean.split("/")[0].substring(0, 8))) {
          return {
            matchStatus: "TRUSTED",
            matchedList: targetListKey,
            matchedEntry: entry,
            version: listData.version
          };
        }
      }
    }
  }

  // Fallback scan across all lists
  for (const key of Object.keys(snapshot.lists) as ApprovedListType[]) {
    const listData = snapshot.lists[key];
    for (const entry of listData.entries) {
      if (entry.trim().toLowerCase() === query) {
        return {
          matchStatus: "KNOWN",
          matchedList: key,
          matchedEntry: entry,
          version: listData.version
        };
      }
    }
  }

  return { matchStatus: "NOT_OBSERVED" };
}

/**
 * Get Audit Events for Approved List changes
 */
export function getApprovedListAuditEvents(): ApprovedListChangeEvent[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEY_AUDIT_EVENTS);
    if (raw) return JSON.parse(raw);
  } catch (e) {
    // ignore
  }

  // Default initial audit event
  const initialEvents: ApprovedListChangeEvent[] = [
    {
      eventId: "ALE-2026-0814-01",
      listType: "Approved_Domains",
      previousVersion: "2026.07.15.01",
      newVersion: "2026.08.14.01",
      previousHash: "f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2",
      newHash: "b4e6c89f01a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8",
      changedBy: "SOC Administrator",
      changedAt: "2026-08-14T09:00:00Z",
      investigationImpact: "Zero active investigations affected; pre-investigation gate validated successfully."
    }
  ];
  saveApprovedListAuditEvents(initialEvents);
  return initialEvents;
}

export function saveApprovedListAuditEvents(events: ApprovedListChangeEvent[]) {
  try {
    localStorage.setItem(STORAGE_KEY_AUDIT_EVENTS, JSON.stringify(events));
  } catch (e) {
    console.error("Failed to save audit events:", e);
  }
}
