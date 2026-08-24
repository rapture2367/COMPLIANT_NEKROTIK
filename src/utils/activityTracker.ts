import { WorkDiaryEntry, WorkActivityEvent, WorkDiarySummary } from "../types";

export const LOCAL_STORAGE_WORK_DIARY = {
  ENTRIES: "soc_work_diary_entries",
  EVENTS: "soc_work_activity_events",
  SUMMARIES: "soc_work_diary_summaries",
  TIMER: "soc_work_diary_timer",
  CATEGORIES: "soc_work_diary_categories"
};

export const DEFAULT_CATEGORIES = [
  "SOC Operations",
  "Incident Response",
  "Investigation",
  "Threat Hunting",
  "Detection Engineering",
  "Automation",
  "Documentation",
  "Meetings",
  "Research",
  "Development",
  "Administration",
  "Training",
  "Other"
];

// Seed initial realistic SOC diary entries for first time use
export const INITIAL_DIARY_ENTRIES: WorkDiaryEntry[] = [
  {
    id: "wd_001",
    userId: "analyst_primary",
    title: "Investigated suspicious PowerShell execution & credential harvesting",
    date: new Date().toISOString().split("T")[0],
    startTime: "08:30",
    endTime: "09:45",
    durationMinutes: 75,
    category: "Incident Response",
    project: "SOC Incident Triage",
    caseId: "vertivco_yomal",
    incidentId: "INC-2026-0810",
    taskId: "TSK-4091",
    investigationId: "INV-9901",
    whatIDid: "Analyzed process lineage tree for suspicious powershell.exe execution spawning encoded commands. Reconciled MDE telemetry with SIEM event logs and verified AD user account status.",
    whyItWasDone: "Triggered high-severity Defender alert for potential Mimikatz LSASS credential memory scraping.",
    outcome: "Confirmed True Positive malware activity. Isolated endpoint PROD-SRV-99 and revoked compromised user token.",
    nextAction: "Recommend tuning detection rules for EncodedCommand parameters and updating firewall egress blocklists.",
    blocker: "",
    tags: ["MDE", "PowerShell", "IncidentResponse", "Mimikatz", "TruePositive"],
    attachments: [
      {
        id: "att_1",
        type: "Screenshot",
        name: "PowerShell_Lineage_Tree.png",
        reference: "process_tree_b1",
        description: "Parent-child lineage showing cmd.exe -> powershell.exe -enc",
        createdAt: new Date().toISOString()
      },
      {
        id: "att_2",
        type: "Log File",
        name: "MDE_Process_Events.csv",
        reference: "mde_telemetry_0810",
        description: "Raw telemetry export from Defender for Endpoint",
        createdAt: new Date().toISOString()
      }
    ],
    source: "manual",
    status: "Completed",
    createdAt: new Date(Date.now() - 3600000 * 3).toISOString(),
    updatedAt: new Date(Date.now() - 3600000 * 3).toISOString()
  },
  {
    id: "wd_002",
    userId: "analyst_primary",
    title: "Reviewed and triaged Chronicle & SOAR security alerts",
    date: new Date().toISOString().split("T")[0],
    startTime: "10:00",
    endTime: "11:15",
    durationMinutes: 75,
    category: "SOC Operations",
    project: "Daily Alert Clearance",
    caseId: "admin_lateral_movement",
    incidentId: "INC-2026-0809",
    taskId: "TSK-4092",
    investigationId: "INV-9902",
    whatIDid: "Triaged 47 queued alerts in SOAR. Validated 44 false positives related to authorized IT maintenance scripts and escalated 3 alerts for deeper correlation.",
    whyItWasDone: "Daily operational queue hygiene and SLA compliance.",
    outcome: "Cleaned queue, reduced backlog, and updated alert disposition scores in SIEM.",
    nextAction: "Submit feedback ratings for automated SOAR playbook classification accuracy.",
    blocker: "Endpoint telemetry delayed for secondary branch subnet.",
    tags: ["Chronicle", "SOAR", "AlertTriage", "SOCOperations"],
    attachments: [
      {
        id: "att_3",
        type: "Query Result",
        name: "SOAR_Triage_Summary.json",
        description: "Batch export of processed alert IDs and dispositions",
        createdAt: new Date().toISOString()
      }
    ],
    source: "manual",
    status: "Completed",
    createdAt: new Date(Date.now() - 3600000 * 2).toISOString(),
    updatedAt: new Date(Date.now() - 3600000 * 2).toISOString()
  },
  {
    id: "wd_003",
    userId: "analyst_primary",
    title: "Updated malware investigation playbook & SOC automation rules",
    date: new Date().toISOString().split("T")[0],
    startTime: "11:30",
    endTime: "12:30",
    durationMinutes: 60,
    category: "Automation",
    project: "SOC Automation & Playbooks",
    caseId: "ransomware_phishing",
    taskId: "TSK-4095",
    whatIDid: "Authored auto-containment playbook logic for WannaCrypt ransomware variants. Integrated deterministic software whitelist checks prior to triggering host isolation.",
    whyItWasDone: "To minimize false-positive host isolation during routine patch deployments.",
    outcome: "Playbook successfully deployed to staging environment with 100% test case pass rate.",
    nextAction: "Promote playbook to production SIEM orchestrator after peer review.",
    blocker: "",
    tags: ["Automation", "Playbook", "WannaCrypt", "Whitelisting", "SOAR"],
    attachments: [],
    source: "manual",
    status: "Completed",
    createdAt: new Date(Date.now() - 3600000 * 1).toISOString(),
    updatedAt: new Date(Date.now() - 3600000 * 1).toISOString()
  }
];

export const INITIAL_ACTIVITY_EVENTS: WorkActivityEvent[] = [
  {
    id: "evt_001",
    userId: "analyst_primary",
    timestamp: new Date(Date.now() - 3600000 * 4).toISOString(),
    eventType: "case_created",
    source: "SOC Workspace",
    entityType: "Case",
    entityId: "vertivco_yomal",
    entityName: "Case 1: Yomal Malware (Vertivco)",
    metadata: { severity: "High", environment: "Cloud Run Container" }
  },
  {
    id: "evt_002",
    userId: "analyst_primary",
    timestamp: new Date(Date.now() - 3600000 * 3.5).toISOString(),
    eventType: "alert_reviewed",
    source: "Correlation Pipeline",
    entityType: "Alert",
    entityId: "ALT-9081",
    entityName: "Suspicious PowerShell Execution with Encoded Command",
    metadata: { host: "PROD-SRV-99", user: "yomal" }
  },
  {
    id: "evt_003",
    userId: "analyst_primary",
    timestamp: new Date(Date.now() - 3600000 * 3).toISOString(),
    eventType: "investigation_started",
    source: "Evidence Graph",
    entityType: "Investigation",
    entityId: "INV-9901",
    entityName: "PowerShell & Mimikatz Correlation",
    metadata: { techniques: ["T1059.001", "T1003.001"] }
  },
  {
    id: "evt_004",
    userId: "analyst_primary",
    timestamp: new Date(Date.now() - 3600000 * 2.5).toISOString(),
    eventType: "sanitizer_executed",
    source: "Evidence Sanitizer",
    entityType: "Document",
    entityId: "doc_mask_1",
    entityName: "VertivCo_SOAR_Log.txt",
    metadata: { maskedItemsCount: 14, categories: ["IP", "Username", "Hostname"] }
  },
  {
    id: "evt_005",
    userId: "analyst_primary",
    timestamp: new Date(Date.now() - 3600000 * 1.5).toISOString(),
    eventType: "report_generated",
    source: "DocIntel Report Engine",
    entityType: "Report",
    entityId: "REP-VERTIVCO",
    entityName: "VertivCo Yomal Incident Final Verification Report",
    metadata: { severity: "High", verdict: "True Positive" }
  }
];

// Helper to load entries
export function loadWorkDiaryEntries(): WorkDiaryEntry[] {
  try {
    const saved = localStorage.getItem(LOCAL_STORAGE_WORK_DIARY.ENTRIES);
    if (saved) {
      const parsed = JSON.parse(saved);
      if (Array.isArray(parsed) && parsed.length > 0) return parsed;
    }
  } catch (e) {
    console.warn("Error loading diary entries from localStorage", e);
  }
  return INITIAL_DIARY_ENTRIES;
}

// Helper to save entries
export function saveWorkDiaryEntries(entries: WorkDiaryEntry[]): void {
  try {
    localStorage.setItem(LOCAL_STORAGE_WORK_DIARY.ENTRIES, JSON.stringify(entries));
  } catch (e) {
    console.warn("Error saving diary entries to localStorage", e);
  }
}

// Helper to load activity events
export function loadActivityEvents(): WorkActivityEvent[] {
  try {
    const saved = localStorage.getItem(LOCAL_STORAGE_WORK_DIARY.EVENTS);
    if (saved) {
      const parsed = JSON.parse(saved);
      if (Array.isArray(parsed) && parsed.length > 0) return parsed;
    }
  } catch (e) {
    console.warn("Error loading activity events from localStorage", e);
  }
  return INITIAL_ACTIVITY_EVENTS;
}

// Helper to record activity event
export function recordActivityEvent(event: Omit<WorkActivityEvent, "id" | "timestamp">): WorkActivityEvent {
  const newEvt: WorkActivityEvent = {
    id: `evt_${Date.now()}_${Math.random().toString(36).substring(2, 6)}`,
    timestamp: new Date().toISOString(),
    ...event
  };

  const existing = loadActivityEvents();
  const updated = [newEvt, ...existing].slice(0, 200); // keep last 200 events
  
  try {
    localStorage.setItem(LOCAL_STORAGE_WORK_DIARY.EVENTS, JSON.stringify(updated));
    // Also post asynchronously to backend API if available
    fetch("/api/work-diary/events", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(newEvt)
    }).catch(() => {});
  } catch (e) {
    console.warn("Failed to persist activity event", e);
  }

  return newEvt;
}
