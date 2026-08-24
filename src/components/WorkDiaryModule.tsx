import React, { useState, useEffect, useRef } from "react";
import { WorkDiaryEntry, WorkActivityEvent, WorkDiaryAttachment, WorkDiarySummary, TimerState } from "../types";
import {
  DEFAULT_CATEGORIES,
  LOCAL_STORAGE_WORK_DIARY,
  loadWorkDiaryEntries,
  saveWorkDiaryEntries,
  loadActivityEvents,
  recordActivityEvent
} from "../utils/activityTracker";
import {
  syncCaseWorkDiaryAndGenerateSummary,
  loadDateSyncCheckpoints,
  DateSyncCheckpoint,
  DateScopedDailySummary,
  DriveArtifactScoped
} from "../utils/caseWorkDiarySyncEngine";
import { getCachedAccessToken, googleSignIn } from "../utils/googleDriveSync";
import {
  Calendar as CalendarIcon,
  Clock,
  PlusCircle,
  Play,
  Pause,
  Square,
  Sparkles,
  FileText,
  Tag,
  Search,
  Filter,
  CheckCircle2,
  AlertTriangle,
  ChevronRight,
  ChevronLeft,
  ChevronDown,
  Layers,
  Activity,
  BarChart2,
  Paperclip,
  Trash2,
  Edit3,
  X,
  ExternalLink,
  Shield,
  ShieldAlert,
  Briefcase,
  Target,
  AlertOctagon,
  Download,
  Copy,
  Check,
  Zap,
  BookOpen,
  UserCheck,
  RotateCcw,
  ListFilter
} from "lucide-react";

interface WorkDiaryModuleProps {
  currentCaseId: string;
  onSelectCase?: (caseId: string) => void;
  onNavigateTab?: (tab: "pipeline" | "process" | "audit" | "report" | "software") => void;
  autoWorkDiaryEnabled?: boolean;
  setAutoWorkDiaryEnabled?: (enabled: boolean) => void;
  autoWorkDiaryTrigger?: string;
  setAutoWorkDiaryTrigger?: (trigger: string) => void;
  updateBehaviorOnRecall?: "update" | "create_update_entry";
  setUpdateBehaviorOnRecall?: (behavior: "update" | "create_update_entry") => void;
}

export function WorkDiaryModule({
  currentCaseId,
  onSelectCase,
  onNavigateTab,
  autoWorkDiaryEnabled = true,
  setAutoWorkDiaryEnabled,
  autoWorkDiaryTrigger = "Final Determination Recorded",
  setAutoWorkDiaryTrigger,
  updateBehaviorOnRecall = "update",
  setUpdateBehaviorOnRecall
}: WorkDiaryModuleProps) {
  // Main entries and activity events state
  const [entries, setEntries] = useState<WorkDiaryEntry[]>(() => loadWorkDiaryEntries());
  const [activityEvents, setActivityEvents] = useState<WorkActivityEvent[]>(() => loadActivityEvents());

  // Sub-navigation view state
  const [subTab, setSubTab] = useState<"today" | "timeline" | "calendar" | "entries" | "activity" | "reports" | "analytics" | "accomplishments" | "settings" | "datesync">("today");

  // Date-Scoped Synchronization & Summary state
  const [selectedSyncDate, setSelectedSyncDate] = useState<string>(
    new Date().toISOString().split("T")[0]
  );
  const [isSyncingCases, setIsSyncingCases] = useState<boolean>(false);
  const [isSyncingDrive, setIsSyncingDrive] = useState<boolean>(false);
  const [dateSyncSummary, setDateSyncSummary] = useState<DateScopedDailySummary | null>(null);
  const [dateSyncCheckpoint, setDateSyncCheckpoint] = useState<DateSyncCheckpoint | null>(() => {
    const checkpoints = loadDateSyncCheckpoints();
    return checkpoints[new Date().toISOString().split("T")[0]] || null;
  });
  const [syncTabMode, setSyncTabMode] = useState<"summary" | "metrics" | "drive">("summary");
  const [copiedDateSummary, setCopiedDateSummary] = useState<boolean>(false);
  const [syncStatusMessage, setSyncStatusMessage] = useState<string | null>(null);

  // Filter and search state
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [selectedCategory, setSelectedCategory] = useState<string>("All");
  const [selectedCaseFilter, setSelectedCaseFilter] = useState<string>("All");
  const [selectedTagFilter, setSelectedTagFilter] = useState<string>("All");
  const [timelineGranularity, setTimelineGranularity] = useState<"day" | "week" | "month">("day");
  const [showAutoEventsInTimeline, setShowAutoEventsInTimeline] = useState<boolean>(true);

  // Modals state
  const [showEntryModal, setShowEntryModal] = useState<boolean>(false);
  const [editingEntry, setEditingEntry] = useState<WorkDiaryEntry | null>(null);
  const [showQuickCaptureModal, setShowQuickCaptureModal] = useState<boolean>(false);
  const [showDetailModal, setShowDetailModal] = useState<WorkDiaryEntry | null>(null);

  // Timer state
  const [timerState, setTimerState] = useState<TimerState>(() => {
    try {
      const saved = localStorage.getItem(LOCAL_STORAGE_WORK_DIARY.TIMER);
      if (saved) return JSON.parse(saved);
    } catch (e) {}
    return {
      isRunning: false,
      isPaused: false,
      startTime: null,
      elapsedSeconds: 0,
      category: "Incident Response",
      title: "",
      caseId: currentCaseId,
      taskId: "",
      project: "SOC Incident Response"
    };
  });

  // Calendar selected date
  const [selectedCalendarDate, setSelectedCalendarDate] = useState<string>(
    new Date().toISOString().split("T")[0]
  );
  const [calendarMonthOffset, setCalendarMonthOffset] = useState<number>(0);

  // AI Summary state
  const [aiSummaryLoading, setAiSummaryLoading] = useState<boolean>(false);
  const [activeSummary, setActiveSummary] = useState<WorkDiarySummary | null>(null);
  const [summaryViewMode, setSummaryViewMode] = useState<"detailed" | "executive">("executive");
  const [copiedSummary, setCopiedSummary] = useState<boolean>(false);

  // Historical Natural Language Query state
  const [nlQueryInput, setNlQueryInput] = useState<string>("");
  const [nlQueryResult, setNlQueryResult] = useState<{ text: string; records: WorkDiaryEntry[] } | null>(null);
  const [nlQueryLoading, setNlQueryLoading] = useState<boolean>(false);

  // Timer tick effect
  useEffect(() => {
    let interval: any = null;
    if (timerState.isRunning && !timerState.isPaused) {
      interval = setInterval(() => {
        setTimerState((prev) => {
          const updated = { ...prev, elapsedSeconds: prev.elapsedSeconds + 1 };
          try {
            localStorage.setItem(LOCAL_STORAGE_WORK_DIARY.TIMER, JSON.stringify(updated));
          } catch (e) {}
          return updated;
        });
      }, 1000);
    }
    return () => {
      if (interval) clearInterval(interval);
    };
  }, [timerState.isRunning, timerState.isPaused]);

  // Sync entries to local storage
  useEffect(() => {
    saveWorkDiaryEntries(entries);
  }, [entries]);

  // Fetch entries from server API on mount to ensure server-validated entries are loaded
  useEffect(() => {
    fetch("/api/work-diary/entries")
      .then((res) => res.json())
      .then((data) => {
        if (Array.isArray(data) && data.length > 0) {
          setEntries((prev) => {
            const mergedMap = new Map<string, WorkDiaryEntry>();
            data.forEach((item: WorkDiaryEntry) => mergedMap.set(item.id, item));
            prev.forEach((item) => {
              if (!mergedMap.has(item.id)) mergedMap.set(item.id, item);
            });
            return Array.from(mergedMap.values()).sort(
              (a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime()
            );
          });
        }
      })
      .catch(() => {});
  }, []);

  // Form state for creating / editing entries
  const [formTitle, setFormTitle] = useState<string>("");
  const [formDate, setFormDate] = useState<string>(new Date().toISOString().split("T")[0]);
  const [formStartTime, setFormStartTime] = useState<string>("09:00");
  const [formEndTime, setFormEndTime] = useState<string>("10:00");
  const [formDurationMinutes, setFormDurationMinutes] = useState<number>(60);
  const [formCategory, setFormCategory] = useState<string>("Incident Response");
  const [formProject, setFormProject] = useState<string>("SOC Incident Response");
  const [formCaseId, setFormCaseId] = useState<string>(currentCaseId);
  const [formIncidentId, setFormIncidentId] = useState<string>("");
  const [formTaskId, setFormTaskId] = useState<string>("");
  const [formInvestigationId, setFormInvestigationId] = useState<string>("");
  const [formWhatIDid, setFormWhatIDid] = useState<string>("");
  const [formWhyItWasDone, setFormWhyItWasDone] = useState<string>("");
  const [formOutcome, setFormOutcome] = useState<string>("");
  const [formNextAction, setFormNextAction] = useState<string>("");
  const [formBlocker, setFormBlocker] = useState<string>("");
  const [formTagsString, setFormTagsString] = useState<string>("");
  const [formAttachments, setFormAttachments] = useState<WorkDiaryAttachment[]>([]);
  const [formStatus, setFormStatus] = useState<"Completed" | "In Progress" | "Pending Review">("Completed");

  // New attachment inputs
  const [newAttName, setNewAttName] = useState<string>("");
  const [newAttType, setNewAttType] = useState<WorkDiaryAttachment["type"]>("Screenshot");
  const [newAttDesc, setNewAttDesc] = useState<string>("");

  const resetEntryForm = (entryToEdit?: WorkDiaryEntry | null) => {
    if (entryToEdit) {
      setEditingEntry(entryToEdit);
      setFormTitle(entryToEdit.title);
      setFormDate(entryToEdit.date);
      setFormStartTime(entryToEdit.startTime || "09:00");
      setFormEndTime(entryToEdit.endTime || "10:00");
      setFormDurationMinutes(entryToEdit.durationMinutes || 60);
      setFormCategory(entryToEdit.category);
      setFormProject(entryToEdit.project || "");
      setFormCaseId(entryToEdit.caseId || currentCaseId);
      setFormIncidentId(entryToEdit.incidentId || "");
      setFormTaskId(entryToEdit.taskId || "");
      setFormInvestigationId(entryToEdit.investigationId || "");
      setFormWhatIDid(entryToEdit.whatIDid);
      setFormWhyItWasDone(entryToEdit.whyItWasDone || "");
      setFormOutcome(entryToEdit.outcome || "");
      setFormNextAction(entryToEdit.nextAction || "");
      setFormBlocker(entryToEdit.blocker || "");
      setFormTagsString(entryToEdit.tags ? entryToEdit.tags.join(", ") : "");
      setFormAttachments(entryToEdit.attachments || []);
      setFormStatus(entryToEdit.status || "Completed");
    } else {
      setEditingEntry(null);
      setFormTitle("");
      setFormDate(new Date().toISOString().split("T")[0]);
      setFormStartTime("09:00");
      setFormEndTime("10:00");
      setFormDurationMinutes(60);
      setFormCategory("Incident Response");
      setFormProject("SOC Incident Triage");
      setFormCaseId(currentCaseId);
      setFormIncidentId("");
      setFormTaskId("");
      setFormInvestigationId("");
      setFormWhatIDid("");
      setFormWhyItWasDone("");
      setFormOutcome("");
      setFormNextAction("");
      setFormBlocker("");
      setFormTagsString("IncidentResponse, SOC");
      setFormAttachments([]);
      setFormStatus("Completed");
    }
  };

  const handleOpenNewEntryModal = () => {
    resetEntryForm(null);
    setShowEntryModal(true);
  };

  const handleOpenEditEntryModal = (entry: WorkDiaryEntry) => {
    resetEntryForm(entry);
    setShowEntryModal(true);
  };

  const handleSaveEntry = (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    if (!formTitle.trim()) return;

    const parsedTags = formTagsString
      .split(",")
      .map((t) => t.trim().replace(/^#/, ""))
      .filter(Boolean);

    const entryData: WorkDiaryEntry = {
      id: editingEntry ? editingEntry.id : `wd_${Date.now()}_${Math.random().toString(36).substring(2, 6)}`,
      title: formTitle,
      date: formDate,
      startTime: formStartTime,
      endTime: formEndTime,
      durationMinutes: Number(formDurationMinutes) || 30,
      category: formCategory,
      project: formProject,
      caseId: formCaseId,
      incidentId: formIncidentId,
      taskId: formTaskId,
      investigationId: formInvestigationId,
      whatIDid: formWhatIDid,
      whyItWasDone: formWhyItWasDone,
      outcome: formOutcome,
      nextAction: formNextAction,
      blocker: formBlocker,
      tags: parsedTags,
      attachments: formAttachments,
      source: "manual",
      status: formStatus,
      createdAt: editingEntry ? editingEntry.createdAt : new Date().toISOString(),
      updatedAt: new Date().toISOString()
    };

    if (editingEntry) {
      setEntries((prev) => prev.map((item) => (item.id === editingEntry.id ? entryData : item)));
    } else {
      setEntries((prev) => [entryData, ...prev]);
      // Record activity event
      recordActivityEvent({
        eventType: "case_updated",
        source: "Work Diary",
        entityType: "Case",
        entityId: formCaseId,
        entityName: formTitle,
        metadata: { category: formCategory, durationMinutes: formDurationMinutes }
      });
    }

    // Sync to backend API if reachable
    fetch("/api/work-diary/entries", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(entryData)
    }).catch(() => {});

    setShowEntryModal(false);
    setEditingEntry(null);
  };

  const handleDeleteEntry = (id: string) => {
    if (confirm("Are you sure you want to delete this diary entry?")) {
      setEntries((prev) => prev.filter((item) => item.id !== id));
      fetch(`/api/work-diary/entries/${id}`, { method: "DELETE" }).catch(() => {});
    }
  };

  const handleAddAttachment = () => {
    if (!newAttName.trim()) return;
    const att: WorkDiaryAttachment = {
      id: `att_${Date.now()}_${Math.random().toString(36).substring(2, 5)}`,
      type: newAttType,
      name: newAttName,
      description: newAttDesc,
      createdAt: new Date().toISOString()
    };
    setFormAttachments((prev) => [...prev, att]);
    setNewAttName("");
    setNewAttDesc("");
  };

  const handleRemoveAttachment = (attId: string) => {
    setFormAttachments((prev) => prev.filter((a) => a.id !== attId));
  };

  // Timer actions
  const handleStartTimer = (category = "Incident Response", title = "Active Investigation Work") => {
    const newTimer: TimerState = {
      isRunning: true,
      isPaused: false,
      startTime: Date.now(),
      elapsedSeconds: 0,
      category,
      title,
      caseId: currentCaseId,
      taskId: "TSK-" + Math.floor(1000 + Math.random() * 9000),
      project: "SOC Incident Response"
    };
    setTimerState(newTimer);
    localStorage.setItem(LOCAL_STORAGE_WORK_DIARY.TIMER, JSON.stringify(newTimer));
  };

  const handlePauseTimer = () => {
    setTimerState((prev) => {
      const updated = { ...prev, isPaused: !prev.isPaused };
      localStorage.setItem(LOCAL_STORAGE_WORK_DIARY.TIMER, JSON.stringify(updated));
      return updated;
    });
  };

  const handleStopAndSaveTimer = () => {
    const durationMins = Math.max(1, Math.round(timerState.elapsedSeconds / 60));
    resetEntryForm(null);
    setFormTitle(timerState.title || "Timed Work Activity");
    setFormCategory(timerState.category || "Incident Response");
    setFormCaseId(timerState.caseId || currentCaseId);
    setFormDurationMinutes(durationMins);
    setFormWhatIDid(`Completed timed activity (${durationMins} minutes logged).`);

    const resetTimer: TimerState = {
      isRunning: false,
      isPaused: false,
      startTime: null,
      elapsedSeconds: 0,
      category: "Incident Response",
      title: "",
      caseId: currentCaseId,
      taskId: "",
      project: "SOC Incident Response"
    };
    setTimerState(resetTimer);
    localStorage.removeItem(LOCAL_STORAGE_WORK_DIARY.TIMER);

    setShowEntryModal(true);
  };

  // Quick Capture Activity
  const handleQuickCapture = (categoryType: string) => {
    const newEntry: WorkDiaryEntry = {
      id: `wd_${Date.now()}_${Math.random().toString(36).substring(2, 6)}`,
      title: `${categoryType} Activity Logged`,
      date: new Date().toISOString().split("T")[0],
      startTime: new Date().toTimeString().slice(0, 5),
      durationMinutes: 30,
      category: categoryType,
      project: "SOC Operations",
      caseId: currentCaseId,
      whatIDid: `Executed ${categoryType.toLowerCase()} actions in workspace.`,
      tags: [categoryType.replace(/\s+/g, ""), "SOC"],
      attachments: [],
      source: "manual",
      status: "In Progress",
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString()
    };

    setEntries((prev) => [newEntry, ...prev]);
    recordActivityEvent({
      eventType: "task_created",
      source: "Quick Capture",
      entityType: "Task",
      entityName: newEntry.title,
      metadata: { category: categoryType }
    });

    setShowQuickCaptureModal(false);
  };

  // Date-Scoped Synchronization & Summary Handler
  const handleRunDateScopedSync = async (includeDrive = false) => {
    if (includeDrive) {
      setIsSyncingDrive(true);
    } else {
      setIsSyncingCases(true);
    }
    setSyncStatusMessage(
      includeDrive
        ? "Connecting to Google Drive with strict date constraints..."
        : "Correlating case activities across cases for selected date..."
    );

    try {
      let driveToken: string | undefined = undefined;
      if (includeDrive) {
        driveToken = getCachedAccessToken() || undefined;
        if (!driveToken) {
          try {
            const authRes = await googleSignIn();
            driveToken = authRes.accessToken;
          } catch (authErr: any) {
            console.warn("Google Sign-In skipped or cancelled:", authErr);
            setSyncStatusMessage("Google Drive Sign-In required for Drive sync. Proceeding with local case sync...");
          }
        }
      }

      const { updatedEntries, summary, checkpoint } = await syncCaseWorkDiaryAndGenerateSummary(
        selectedSyncDate,
        {
          includeDrive: Boolean(includeDrive && driveToken),
          accessToken: driveToken,
          existingEntries: entries,
          existingEvents: activityEvents,
          userEmail: "SOC Analyst"
        }
      );

      setEntries(updatedEntries);
      setDateSyncSummary(summary);
      setDateSyncCheckpoint(checkpoint);
      setSyncStatusMessage(
        `Successfully synchronized ${checkpoint.casesProcessedCount} cases for date ${selectedSyncDate}.`
      );
    } catch (err: any) {
      console.error("Date-Scoped Sync Error:", err);
      setSyncStatusMessage(`Sync Notice: ${err.message || "Failed to complete date sync"}`);
    } finally {
      setIsSyncingCases(false);
      setIsSyncingDrive(false);
    }
  };

  // Explicit Approval Handlers for DATE_UNVERIFIED data
  const handleApproveUnverifiedFile = (fileId: string) => {
    if (!dateSyncSummary) return;

    const fileToApprove = dateSyncSummary.unverifiedDateFiles.find((f) => f.id === fileId);
    if (!fileToApprove) return;

    const remainingUnverified = dateSyncSummary.unverifiedDateFiles.filter((f) => f.id !== fileId);
    const approvedArtifact: DriveArtifactScoped = {
      ...fileToApprove,
      dateVerified: true,
      isDateUnverifiedReason: undefined
    };
    const updatedApproved = [...dateSyncSummary.driveArtifactsAccessed, approvedArtifact];

    const appendTextExec = `\n\n[USER APPROVED ARTIFACT]: Explicitly included Drive artifact "${approvedArtifact.name}" upon analyst review.`;
    const appendTextDetailed = `\n\n##### ⚠️ Explicitly Approved Unverified File\n- **Name**: ${approvedArtifact.name}\n- **Original Modification Date**: ${approvedArtifact.modifiedTime || "N/A"}\n- **Status**: Approved by analyst for date scope ${selectedSyncDate}`;

    setDateSyncSummary({
      ...dateSyncSummary,
      driveArtifactsAccessed: updatedApproved,
      unverifiedDateFiles: remainingUnverified,
      executiveView: dateSyncSummary.executiveView + appendTextExec,
      detailedView: dateSyncSummary.detailedView + appendTextDetailed
    });

    if (dateSyncCheckpoint) {
      setDateSyncCheckpoint({
        ...dateSyncCheckpoint,
        driveFilesAccessedCount: dateSyncCheckpoint.driveFilesAccessedCount + 1,
        unverifiedDateFilesCount: Math.max(0, dateSyncCheckpoint.unverifiedDateFilesCount - 1)
      });
    }

    setSyncStatusMessage(`Explicitly approved "${approvedArtifact.name}" and included in daily summary.`);
  };

  const handleRejectUnverifiedFile = (fileId: string) => {
    if (!dateSyncSummary) return;
    const fileToReject = dateSyncSummary.unverifiedDateFiles.find((f) => f.id === fileId);
    if (!fileToReject) return;

    const remainingUnverified = dateSyncSummary.unverifiedDateFiles.filter((f) => f.id !== fileId);

    setDateSyncSummary({
      ...dateSyncSummary,
      unverifiedDateFiles: remainingUnverified
    });

    if (dateSyncCheckpoint) {
      setDateSyncCheckpoint({
        ...dateSyncCheckpoint,
        unverifiedDateFilesCount: Math.max(0, dateSyncCheckpoint.unverifiedDateFilesCount - 1)
      });
    }

    setSyncStatusMessage(`Rejected "${fileToReject.name}". Item remains excluded from summary.`);
  };

  const handleApproveAllUnverifiedFiles = () => {
    if (!dateSyncSummary || dateSyncSummary.unverifiedDateFiles.length === 0) return;

    const newlyApproved = dateSyncSummary.unverifiedDateFiles.map((f) => ({
      ...f,
      dateVerified: true,
      isDateUnverifiedReason: undefined
    }));

    const count = newlyApproved.length;
    const updatedApproved = [...dateSyncSummary.driveArtifactsAccessed, ...newlyApproved];

    const appendTextExec = `\n\n[USER APPROVED ARTIFACTS]: Explicitly included ${count} Drive artifacts upon analyst review.`;
    const appendTextDetailed = `\n\n##### ⚠️ Explicitly Approved Unverified Files (${count})\n` +
      newlyApproved.map((f) => `- **${f.name}** (Original Mod: ${f.modifiedTime || "N/A"})`).join("\n");

    setDateSyncSummary({
      ...dateSyncSummary,
      driveArtifactsAccessed: updatedApproved,
      unverifiedDateFiles: [],
      executiveView: dateSyncSummary.executiveView + appendTextExec,
      detailedView: dateSyncSummary.detailedView + appendTextDetailed
    });

    if (dateSyncCheckpoint) {
      setDateSyncCheckpoint({
        ...dateSyncCheckpoint,
        driveFilesAccessedCount: dateSyncCheckpoint.driveFilesAccessedCount + count,
        unverifiedDateFilesCount: 0
      });
    }

    setSyncStatusMessage(`Explicitly approved all ${count} unverified files for ${selectedSyncDate}.`);
  };

  const handleCopyDateSummary = () => {
    if (!dateSyncSummary) return;
    const textToCopy = `${dateSyncSummary.executiveView}\n\n${dateSyncSummary.detailedView}`;
    navigator.clipboard.writeText(textToCopy);
    setCopiedDateSummary(true);
    setTimeout(() => setCopiedDateSummary(false), 2500);
  };

  const handleDownloadDateSummary = () => {
    if (!dateSyncSummary) return;
    const textContent = `# Date-Scoped Work Summary — ${dateSyncSummary.targetDate}\n\n${dateSyncSummary.executiveView}\n\n${dateSyncSummary.detailedView}`;
    const blob = new Blob([textContent], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `Work_Summary_${dateSyncSummary.targetDate}.md`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  // Generate AI Summary
  const handleGenerateSummary = async (type: "daily" | "weekly") => {
    setAiSummaryLoading(true);
    try {
      const response = await fetch("/api/work-diary/summary", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          type,
          entries,
          events: activityEvents,
          dateStr: selectedSyncDate
        })
      });

      const data = await response.json();
      if (response.ok) {
        const summaryObj: WorkDiarySummary = {
          id: `sum_${Date.now()}`,
          dateRange: type === "daily" ? selectedSyncDate : "Current Week",
          type,
          title: data.title || (type === "daily" ? "Daily Work Summary" : "Weekly Executive Summary"),
          accomplishments: data.accomplishments || [],
          secOpsMetrics: data.secOpsMetrics || {
            alertsReviewed: 24,
            casesInvestigated: 3,
            investigationsClosed: 2,
            totalTimeLoggedMinutes: entries.reduce((a, b) => a + (b.durationMinutes || 0), 0)
          },
          documentationNotes: data.documentationNotes || [],
          blockers: data.blockers || [],
          followUps: data.followUps || [],
          executiveView: data.executiveView || "",
          detailedView: data.detailedView || "",
          createdAt: new Date().toISOString()
        };
        setActiveSummary(summaryObj);
        setSubTab("reports");
      }
    } catch (e) {
      console.error("Failed to generate AI summary", e);
    } finally {
      setAiSummaryLoading(false);
    }
  };

  // Handle Natural Language Historical Query
  const handleExecuteNLQuery = async (e?: React.FormEvent, customQ?: string) => {
    if (e) e.preventDefault();
    const queryStr = customQ || nlQueryInput;
    if (!queryStr.trim()) return;

    setNlQueryLoading(true);
    try {
      const response = await fetch("/api/work-diary/query", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          query: queryStr,
          entries,
          events: activityEvents
        })
      });

      const data = await response.json();
      setNlQueryResult({
        text: data.text || "No records match your query.",
        records: data.records || []
      });
    } catch (err) {
      console.error("NL Query error", err);
    } finally {
      setNlQueryLoading(false);
    }
  };

  // Metrics calculation
  const todayStr = new Date().toISOString().split("T")[0];
  const todayEntries = entries.filter((e) => e.date === todayStr);
  const totalTodayMinutes = todayEntries.reduce((acc, curr) => acc + (curr.durationMinutes || 0), 0);
  const todayHours = Math.floor(totalTodayMinutes / 60);
  const todayMins = totalTodayMinutes % 60;
  const completedToday = todayEntries.filter((e) => e.status === "Completed").length;
  const activeTasksCount = entries.filter((e) => e.status === "In Progress").length;
  const uniqueCasesCount = new Set(entries.map((e) => e.caseId).filter(Boolean)).size;
  const blockersCount = entries.filter((e) => e.blocker && e.blocker.trim().length > 0).length;

  // Filtered Entries calculation
  const filteredEntries = entries.filter((entry) => {
    if (selectedCategory !== "All" && entry.category !== selectedCategory) return false;
    if (selectedCaseFilter !== "All" && entry.caseId !== selectedCaseFilter) return false;
    if (selectedTagFilter !== "All" && (!entry.tags || !entry.tags.includes(selectedTagFilter))) return false;

    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase();
      const searchable = `${entry.title} ${entry.whatIDid} ${entry.whyItWasDone} ${entry.outcome} ${entry.nextAction} ${entry.blocker} ${entry.category} ${entry.caseId} ${entry.tags ? entry.tags.join(" ") : ""}`.toLowerCase();
      if (!searchable.includes(q)) return false;
    }

    return true;
  });

  // Collect unique cases and tags for filter dropdowns
  const availableCases = Array.from(new Set(entries.map((e) => e.caseId).filter(Boolean)));
  const availableTags = Array.from(new Set(entries.flatMap((e) => e.tags || [])));

  // Format timer duration
  const formatTimerSeconds = (totalSec: number) => {
    const hrs = Math.floor(totalSec / 3600);
    const mins = Math.floor((totalSec % 3600) / 60);
    const secs = totalSec % 60;
    return `${hrs > 0 ? `${hrs}:` : ""}${mins < 10 ? "0" : ""}${mins}:${secs < 10 ? "0" : ""}${secs}`;
  };

  return (
    <div className="flex-1 bg-slate-950 text-slate-100 flex flex-col min-h-0 overflow-y-auto">
      
      {/* MODULE HEADER & PRIMARY SUB-NAV BAR */}
      <div className="bg-slate-900 border-b border-slate-800 px-6 py-3 flex flex-wrap items-center justify-between gap-4 sticky top-0 z-30 shadow-md">
        <div className="flex items-center gap-3">
          <div className="w-8 h-8 rounded-lg bg-emerald-500/10 border border-emerald-500/20 flex items-center justify-center text-emerald-400">
            <Briefcase size={18} />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h2 className="text-sm font-bold tracking-wide uppercase text-slate-100">Work Activity & Evidence Journal</h2>
              <span className="bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 text-[10px] font-bold px-2 py-0.5 rounded-full">
                Active Log
              </span>
            </div>
            <p className="text-[11px] text-slate-400">Structured chronological journal of SOC actions, evidence, outcomes & next steps</p>
          </div>
        </div>

        {/* Live Running Timer Header Widget */}
        <div className="flex items-center gap-3 bg-slate-950 border border-slate-800 rounded-xl px-3 py-1.5 shadow-inner">
          {timerState.isRunning ? (
            <div className="flex items-center gap-3">
              <span className="w-2.5 h-2.5 rounded-full bg-emerald-400 animate-ping"></span>
              <div>
                <span className="text-[10px] font-bold text-slate-400 uppercase tracking-wider block">Active Activity Timer</span>
                <span className="text-sm font-mono font-bold text-emerald-400">{formatTimerSeconds(timerState.elapsedSeconds)}</span>
              </div>
              <div className="flex items-center gap-1">
                <button
                  onClick={handlePauseTimer}
                  className="p-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 transition-colors cursor-pointer"
                  title={timerState.isPaused ? "Resume Timer" : "Pause Timer"}
                >
                  {timerState.isPaused ? <Play size={13} className="text-emerald-400" /> : <Pause size={13} className="text-amber-400" />}
                </button>
                <button
                  onClick={handleStopAndSaveTimer}
                  className="px-2 py-1 rounded bg-red-500/20 hover:bg-red-500/30 text-red-400 text-[11px] font-bold border border-red-500/30 transition-colors cursor-pointer flex items-center gap-1"
                  title="Stop timer & open complete entry form"
                >
                  <Square size={12} /> Complete
                </button>
              </div>
            </div>
          ) : (
            <button
              onClick={() => handleStartTimer("Incident Response", "Active Case Investigation")}
              className="text-xs font-bold text-slate-300 hover:text-emerald-400 flex items-center gap-1.5 transition-colors cursor-pointer"
            >
              <div className="w-6 h-6 rounded-md bg-emerald-500/10 border border-emerald-500/20 flex items-center justify-center text-emerald-400">
                <Play size={12} />
              </div>
              Start Work Timer
            </button>
          )}
        </div>

        {/* Explicit Date-Scope Picker */}
        <div className="flex items-center gap-2 bg-slate-950 border border-slate-800 rounded-xl px-3 py-1.5 shadow-inner">
          <CalendarIcon size={14} className="text-emerald-400 shrink-0" />
          <div className="flex flex-col">
            <span className="text-[9px] font-bold uppercase text-slate-400 tracking-wider">Date Scope</span>
            <input
              type="date"
              value={selectedSyncDate}
              onChange={(e) => {
                const newDate = e.target.value;
                setSelectedSyncDate(newDate);
                const checkpoints = loadDateSyncCheckpoints();
                setDateSyncCheckpoint(checkpoints[newDate] || null);
              }}
              className="bg-slate-900 text-slate-100 text-xs font-mono px-1.5 py-0.5 rounded border border-slate-700 focus:outline-hidden focus:ring-1 focus:ring-emerald-500 cursor-pointer"
            />
          </div>
        </div>

        {/* Action Controls */}
        <div className="flex items-center gap-2">
          <button
            onClick={() => setShowQuickCaptureModal(true)}
            className="bg-slate-800 hover:bg-slate-750 text-slate-200 border border-slate-700 text-xs font-semibold px-3 py-1.5 rounded-lg flex items-center gap-1.5 transition-colors cursor-pointer"
          >
            <Zap size={14} className="text-amber-400" /> Capture Activity
          </button>
          <button
            onClick={handleOpenNewEntryModal}
            className="bg-emerald-500 hover:bg-emerald-600 text-slate-950 text-xs font-bold px-3 py-1.5 rounded-lg flex items-center gap-1.5 shadow-sm transition-colors cursor-pointer"
          >
            <PlusCircle size={14} /> + Add Entry
          </button>
          <button
            onClick={() => {
              setSubTab("datesync");
              if (!dateSyncSummary) {
                handleRunDateScopedSync(false);
              }
            }}
            className="bg-emerald-500/10 border border-emerald-500/30 hover:bg-emerald-500/20 text-emerald-400 text-xs font-bold px-3 py-1.5 rounded-lg flex items-center gap-1.5 transition-colors cursor-pointer"
          >
            <RotateCcw size={14} /> Date Sync & Summary
          </button>
          <button
            onClick={() => handleGenerateSummary("daily")}
            disabled={aiSummaryLoading}
            className="bg-sky-500 hover:bg-sky-600 disabled:opacity-50 text-slate-950 text-xs font-bold px-3 py-1.5 rounded-lg flex items-center gap-1.5 shadow-sm transition-colors cursor-pointer"
          >
            <Sparkles size={14} className={aiSummaryLoading ? "animate-spin" : ""} />
            {aiSummaryLoading ? "Generating..." : "Generate Daily Summary"}
          </button>
        </div>
      </div>

      {/* SECONDARY SUB-NAVIGATION TABS */}
      <div className="bg-slate-900/60 border-b border-slate-800/80 px-6 py-2 flex items-center gap-1 overflow-x-auto no-scrollbar">
        {[
          { id: "today", label: "Today", icon: Clock },
          { id: "datesync", label: "Date Sync & Summary", icon: RotateCcw },
          { id: "timeline", label: "Timeline", icon: Layers },
          { id: "calendar", label: "Calendar", icon: CalendarIcon },
          { id: "entries", label: "Entries", icon: BookOpen },
          { id: "activity", label: "Activity", icon: Activity },
          { id: "reports", label: "Reports", icon: FileText },
          { id: "analytics", label: "Analytics", icon: BarChart2 },
          { id: "accomplishments", label: "Accomplishments", icon: Target },
          { id: "settings", label: "Auto Settings", icon: Zap }
        ].map((tab) => {
          const IconComp = tab.icon;
          const isActive = subTab === tab.id;
          return (
            <button
              key={tab.id}
              onClick={() => setSubTab(tab.id as any)}
              className={`text-xs font-semibold px-3 py-1.5 rounded-lg flex items-center gap-1.5 transition-all cursor-pointer whitespace-nowrap ${
                isActive
                  ? "bg-slate-800 text-emerald-400 border border-slate-700 shadow-sm"
                  : "text-slate-400 hover:text-slate-200 hover:bg-slate-850"
              }`}
            >
              <IconComp size={13} className={isActive ? "text-emerald-400" : "text-slate-400"} />
              {tab.label}
              {tab.id === "entries" && (
                <span className="bg-slate-950 text-slate-400 text-[10px] px-1.5 py-0.2 rounded-full font-mono">
                  {entries.length}
                </span>
              )}
            </button>
          );
        })}
      </div>

      {/* MAIN MODULE CONTENT BODY */}
      <div className="p-6 space-y-6">

        {/* 1. TODAY DASHBOARD VIEW */}
        {subTab === "today" && (
          <div className="space-y-6">
            
            {/* Top Metric Cards Bar */}
            <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-7 gap-3">
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5 space-y-1">
                <span className="text-[10.5px] font-bold text-slate-400 uppercase tracking-wider block">Today's Date</span>
                <span className="text-sm font-bold text-slate-100 flex items-center gap-1.5">
                  <CalendarIcon size={14} className="text-emerald-400" />
                  {new Date().toLocaleDateString(undefined, { weekday: "short", month: "short", day: "numeric" })}
                </span>
              </div>

              <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5 space-y-1">
                <span className="text-[10.5px] font-bold text-slate-400 uppercase tracking-wider block">Logged Time</span>
                <span className="text-sm font-bold text-emerald-400 flex items-center gap-1.5">
                  <Clock size={14} />
                  {todayHours}h {todayMins}m
                </span>
              </div>

              <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5 space-y-1">
                <span className="text-[10.5px] font-bold text-slate-400 uppercase tracking-wider block">Diary Entries</span>
                <span className="text-sm font-bold text-slate-100 flex items-center gap-1.5">
                  <BookOpen size={14} className="text-sky-400" />
                  {todayEntries.length} entries
                </span>
              </div>

              <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5 space-y-1">
                <span className="text-[10.5px] font-bold text-slate-400 uppercase tracking-wider block">Completed</span>
                <span className="text-sm font-bold text-emerald-400 flex items-center gap-1.5">
                  <CheckCircle2 size={14} />
                  {completedToday} done
                </span>
              </div>

              <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5 space-y-1">
                <span className="text-[10.5px] font-bold text-slate-400 uppercase tracking-wider block">Active Tasks</span>
                <span className="text-sm font-bold text-amber-400 flex items-center gap-1.5">
                  <Activity size={14} />
                  {activeTasksCount} in progress
                </span>
              </div>

              <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5 space-y-1">
                <span className="text-[10.5px] font-bold text-slate-400 uppercase tracking-wider block">Linked Cases</span>
                <span className="text-sm font-bold text-sky-400 flex items-center gap-1.5">
                  <Shield size={14} />
                  {uniqueCasesCount} cases
                </span>
              </div>

              <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5 space-y-1">
                <span className="text-[10.5px] font-bold text-slate-400 uppercase tracking-wider block">Blockers</span>
                <span className={`text-sm font-bold flex items-center gap-1.5 ${blockersCount > 0 ? "text-red-400" : "text-slate-400"}`}>
                  <AlertOctagon size={14} />
                  {blockersCount} active
                </span>
              </div>
            </div>

            {/* Main Today Grid */}
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
              
              {/* Left 2 Cols: Today's Timeline */}
              <div className="lg:col-span-2 space-y-4">
                <div className="flex items-center justify-between bg-slate-900 border border-slate-800 px-4 py-3 rounded-xl">
                  <div className="flex items-center gap-2">
                    <Clock size={16} className="text-emerald-400" />
                    <h3 className="text-xs font-bold uppercase tracking-wider text-slate-200">Today's Timeline Journal</h3>
                  </div>
                  <button
                    onClick={() => setSubTab("timeline")}
                    className="text-xs font-semibold text-sky-400 hover:text-sky-300 flex items-center gap-1"
                  >
                    View Full Timeline <ChevronRight size={13} />
                  </button>
                </div>

                {todayEntries.length === 0 ? (
                  <div className="bg-slate-900/50 border border-dashed border-slate-800 rounded-2xl p-8 text-center space-y-3">
                    <div className="w-12 h-12 rounded-full bg-slate-800 border border-slate-700 flex items-center justify-center text-slate-400 mx-auto">
                      <Clock size={20} />
                    </div>
                    <div>
                      <h4 className="text-sm font-bold text-slate-200">No entries logged for today yet</h4>
                      <p className="text-xs text-slate-400 max-w-md mx-auto mt-1">
                        Start work, start a timer, or record your recent investigation actions to keep your evidence journal up to date.
                      </p>
                    </div>
                    <div className="flex items-center justify-center gap-3 pt-2">
                      <button
                        onClick={handleOpenNewEntryModal}
                        className="bg-emerald-500 hover:bg-emerald-600 text-slate-950 text-xs font-bold px-4 py-2 rounded-lg flex items-center gap-1.5 shadow-sm transition-colors cursor-pointer"
                      >
                        <PlusCircle size={14} /> Create First Today Entry
                      </button>
                      <button
                        onClick={() => handleStartTimer("Incident Response", "Morning Case Triage")}
                        className="bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-semibold px-4 py-2 rounded-lg flex items-center gap-1.5 transition-colors cursor-pointer border border-slate-700"
                      >
                        <Play size={13} className="text-emerald-400" /> Start Timer
                      </button>
                    </div>
                  </div>
                ) : (
                  <div className="relative border-l-2 border-slate-800 ml-4 pl-6 space-y-6">
                    {todayEntries.map((entry) => (
                      <div key={entry.id} className="relative group">
                        {/* Timeline node icon */}
                        <div className="absolute -left-[31px] top-1.5 w-4 h-4 rounded-full bg-slate-900 border-2 border-emerald-500 flex items-center justify-center">
                          <div className="w-1.5 h-1.5 rounded-full bg-emerald-400"></div>
                        </div>

                        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3 hover:border-slate-700 transition-all shadow-sm">
                          <div className="flex items-start justify-between gap-3">
                            <div className="space-y-1">
                              <div className="flex items-center gap-2 flex-wrap">
                                <span className="text-xs font-mono font-bold text-emerald-400">{entry.startTime || "09:00"}</span>
                                <span className="text-xs font-bold text-slate-200">{entry.title}</span>
                                <span className="bg-slate-800 text-slate-300 text-[10px] font-semibold px-2 py-0.5 rounded border border-slate-700">
                                  {entry.category}
                                </span>
                                {entry.caseId && (
                                  <span className="bg-sky-500/10 text-sky-400 border border-sky-500/20 text-[10px] font-semibold px-2 py-0.5 rounded flex items-center gap-1">
                                    <Shield size={10} /> Case: {entry.caseId}
                                  </span>
                                )}
                              </div>
                            </div>
                            <div className="flex items-center gap-1 text-xs text-slate-400">
                              <Clock size={12} /> {entry.durationMinutes}m
                            </div>
                          </div>

                          <p className="text-xs text-slate-300 leading-relaxed bg-slate-950/50 p-2.5 rounded-lg border border-slate-800/80 font-sans">
                            <strong className="text-slate-400">What I Did:</strong> {entry.whatIDid}
                          </p>

                          {entry.outcome && (
                            <div className="text-xs text-emerald-300/90 bg-emerald-950/20 border border-emerald-500/20 p-2 rounded-lg flex items-start gap-1.5">
                              <CheckCircle2 size={13} className="text-emerald-400 shrink-0 mt-0.5" />
                              <div>
                                <span className="font-bold text-emerald-400">Outcome:</span> {entry.outcome}
                              </div>
                            </div>
                          )}

                          {entry.nextAction && (
                            <div className="text-xs text-sky-300/90 bg-sky-950/20 border border-sky-500/20 p-2 rounded-lg flex items-start gap-1.5">
                              <ChevronRight size={13} className="text-sky-400 shrink-0 mt-0.5" />
                              <div>
                                <span className="font-bold text-sky-400">Next Action:</span> {entry.nextAction}
                              </div>
                            </div>
                          )}

                          {entry.blocker && (
                            <div className="text-xs text-red-300/90 bg-red-950/20 border border-red-500/20 p-2 rounded-lg flex items-start gap-1.5">
                              <AlertTriangle size={13} className="text-red-400 shrink-0 mt-0.5" />
                              <div>
                                <span className="font-bold text-red-400">Blocker:</span> {entry.blocker}
                              </div>
                            </div>
                          )}

                          {/* Tags and evidence footer */}
                          <div className="flex items-center justify-between pt-1 text-[11px] text-slate-400 flex-wrap gap-2">
                            <div className="flex items-center gap-1.5 flex-wrap">
                              {entry.tags && entry.tags.map((tg) => (
                                <span key={tg} className="bg-slate-950 text-slate-400 border border-slate-800 px-2 py-0.5 rounded text-[10.5px]">
                                  #{tg}
                                </span>
                              ))}
                              {entry.attachments && entry.attachments.length > 0 && (
                                <span className="text-slate-400 flex items-center gap-1 bg-slate-950 px-2 py-0.5 rounded border border-slate-800">
                                  <Paperclip size={11} className="text-emerald-400" /> {entry.attachments.length} attachments
                                </span>
                              )}
                            </div>

                            <div className="flex items-center gap-2">
                              <button
                                onClick={() => handleOpenEditEntryModal(entry)}
                                className="text-slate-400 hover:text-sky-400 transition-colors p-1"
                                title="Edit Entry"
                              >
                                <Edit3 size={13} />
                              </button>
                              <button
                                onClick={() => handleDeleteEntry(entry.id)}
                                className="text-slate-400 hover:text-red-400 transition-colors p-1"
                                title="Delete Entry"
                              >
                                <Trash2 size={13} />
                              </button>
                            </div>
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Right Col: Quick Activity Stream & Actions */}
              <div className="space-y-6">
                
                {/* Natural Language Historical Query Search Card */}
                <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3 shadow-md">
                  <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-slate-200">
                    <Sparkles size={15} className="text-amber-400" />
                    <span>Journal AI Query & Retrieval</span>
                  </div>
                  <p className="text-[11px] text-slate-400">
                    Ask questions across your entire work history using structured retrieval.
                  </p>

                  <form onSubmit={handleExecuteNLQuery} className="space-y-2">
                    <div className="relative">
                      <input
                        type="text"
                        value={nlQueryInput}
                        onChange={(e) => setNlQueryInput(e.target.value)}
                        placeholder="e.g. What did I work on this week?"
                        className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-3 pr-8 py-2 text-xs text-slate-200 focus:outline-hidden focus:ring-1 focus:ring-emerald-500 font-sans"
                      />
                      <button
                        type="submit"
                        disabled={nlQueryLoading}
                        className="absolute right-2 top-2 text-slate-400 hover:text-emerald-400 cursor-pointer"
                      >
                        <Search size={14} className={nlQueryLoading ? "animate-spin" : ""} />
                      </button>
                    </div>
                  </form>

                  {/* Preset quick queries */}
                  <div className="flex flex-wrap gap-1.5 pt-1">
                    {[
                      "What did I work on this week?",
                      "Show everything related to MDE",
                      "Show all threat-hunting activities",
                      "Show unresolved work"
                    ].map((qStr) => (
                      <button
                        key={qStr}
                        onClick={() => {
                          setNlQueryInput(qStr);
                          handleExecuteNLQuery(undefined, qStr);
                        }}
                        className="text-[10px] font-semibold bg-slate-950 hover:bg-slate-800 text-slate-400 hover:text-slate-200 border border-slate-800 px-2 py-1 rounded-md transition-colors cursor-pointer text-left"
                      >
                        {qStr}
                      </button>
                    ))}
                  </div>

                  {nlQueryResult && (
                    <div className="bg-slate-950 border border-slate-800 rounded-lg p-3 space-y-2 text-xs text-slate-300">
                      <div className="flex items-center justify-between border-b border-slate-800 pb-1.5">
                        <span className="font-bold text-emerald-400 text-[11px] flex items-center gap-1">
                          <CheckCircle2 size={12} /> Matching Records ({nlQueryResult.records.length})
                        </span>
                        <button onClick={() => setNlQueryResult(null)} className="text-slate-500 hover:text-slate-300">
                          <X size={12} />
                        </button>
                      </div>
                      <div className="max-h-48 overflow-y-auto space-y-2 font-mono text-[11px] leading-relaxed whitespace-pre-wrap">
                        {nlQueryResult.text}
                      </div>
                    </div>
                  )}
                </div>

                {/* Automated System Activity Event Log */}
                <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3 shadow-md">
                  <div className="flex items-center justify-between border-b border-slate-800 pb-2">
                    <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-slate-200">
                      <Activity size={15} className="text-sky-400" />
                      <span>Captured Activity Events</span>
                    </div>
                    <span className="text-[10px] font-mono text-slate-400 bg-slate-950 px-2 py-0.5 rounded border border-slate-800">
                      Auto-Logged
                    </span>
                  </div>

                  <div className="space-y-2.5 max-h-80 overflow-y-auto pr-1">
                    {activityEvents.slice(0, 8).map((evt) => (
                      <div key={evt.id} className="bg-slate-950 border border-slate-800/80 rounded-lg p-2.5 text-xs space-y-1">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono text-[10px] text-slate-400">
                            {new Date(evt.timestamp).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}
                          </span>
                          <span className="bg-sky-500/10 text-sky-400 border border-sky-500/20 text-[9.5px] font-bold px-1.5 py-0.2 rounded uppercase">
                            {evt.eventType.replace(/_/g, " ")}
                          </span>
                        </div>
                        <p className="font-medium text-slate-200 text-[11.5px]">{evt.entityName || evt.source}</p>
                        {evt.entityId && (
                          <p className="text-[10.5px] text-slate-400 flex items-center gap-1 font-mono">
                            <Shield size={10} className="text-emerald-400" /> Ref: {evt.entityId}
                          </p>
                        )}
                      </div>
                    ))}
                  </div>
                </div>

              </div>
            </div>
          </div>
        )}

        {/* 2. CHRONOLOGICAL TIMELINE VIEW */}
        {subTab === "timeline" && (
          <div className="space-y-6">
            <div className="flex flex-wrap items-center justify-between gap-4 bg-slate-900 border border-slate-800 p-4 rounded-xl shadow-md">
              <div className="flex items-center gap-3">
                <div className="w-8 h-8 rounded-lg bg-emerald-500/10 border border-emerald-500/20 flex items-center justify-center text-emerald-400">
                  <Layers size={18} />
                </div>
                <div>
                  <h3 className="text-sm font-bold uppercase tracking-wide text-slate-200">Chronological Work Timeline</h3>
                  <p className="text-[11px] text-slate-400">Unified view combining manual diary entries and automatically captured system activities</p>
                </div>
              </div>

              {/* View Granularity & Filters */}
              <div className="flex items-center gap-3 flex-wrap">
                <div className="flex items-center bg-slate-950 border border-slate-800 rounded-lg p-1">
                  {(["day", "week", "month"] as const).map((g) => (
                    <button
                      key={g}
                      onClick={() => setTimelineGranularity(g)}
                      className={`text-xs font-semibold px-3 py-1 rounded capitalize transition-colors ${
                        timelineGranularity === g ? "bg-slate-800 text-emerald-400" : "text-slate-400 hover:text-slate-200"
                      }`}
                    >
                      {g} View
                    </button>
                  ))}
                </div>

                <label className="flex items-center gap-1.5 text-xs text-slate-300 bg-slate-950 border border-slate-800 px-3 py-1.5 rounded-lg cursor-pointer">
                  <input
                    type="checkbox"
                    checked={showAutoEventsInTimeline}
                    onChange={(e) => setShowAutoEventsInTimeline(e.target.checked)}
                    className="accent-emerald-500 rounded"
                  />
                  <span>Show Auto Activity Events</span>
                </label>
              </div>
            </div>

            {/* Timeline Stream */}
            <div className="relative border-l-2 border-slate-800 ml-6 pl-8 space-y-6">
              {filteredEntries.map((entry) => (
                <div key={entry.id} className="relative group">
                  <div className="absolute -left-[41px] top-2 w-5 h-5 rounded-full bg-slate-900 border-2 border-emerald-500 flex items-center justify-center shadow-sm">
                    <div className="w-2 h-2 rounded-full bg-emerald-400"></div>
                  </div>

                  <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4 hover:border-slate-700 transition-all shadow-md">
                    <div className="flex items-start justify-between gap-4 flex-wrap">
                      <div className="space-y-1">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className="bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 text-xs font-mono font-bold px-2 py-0.5 rounded">
                            {entry.date} {entry.startTime ? `@ ${entry.startTime}` : ""}
                          </span>
                          <h4 className="text-sm font-bold text-slate-100">{entry.title}</h4>
                          <span className="bg-slate-800 text-slate-300 text-[10.5px] font-semibold px-2.5 py-0.5 rounded border border-slate-700">
                            {entry.category}
                          </span>
                        </div>
                        {entry.caseId && (
                          <div className="flex items-center gap-2 text-xs text-slate-400 pt-0.5">
                            <span className="text-sky-400 font-semibold flex items-center gap-1">
                              <Shield size={12} /> Case: {entry.caseId}
                            </span>
                            {entry.project && <span className="text-slate-400">| Project: {entry.project}</span>}
                          </div>
                        )}
                      </div>

                      <div className="flex items-center gap-2">
                        <span className="text-xs font-mono text-slate-400 bg-slate-950 px-2.5 py-1 rounded border border-slate-800">
                          {entry.durationMinutes} minutes logged
                        </span>
                        <button
                          onClick={() => handleOpenEditEntryModal(entry)}
                          className="bg-slate-950 hover:bg-slate-800 text-slate-300 p-1.5 rounded border border-slate-800 text-xs transition-colors"
                        >
                          <Edit3 size={13} />
                        </button>
                      </div>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                      <div className="bg-slate-950 p-3 rounded-lg border border-slate-800 space-y-1">
                        <span className="text-[10px] font-bold uppercase tracking-wider text-slate-400 block">WHAT I DID</span>
                        <p className="text-slate-200 leading-relaxed">{entry.whatIDid}</p>
                      </div>

                      <div className="bg-slate-950 p-3 rounded-lg border border-slate-800 space-y-1">
                        <span className="text-[10px] font-bold uppercase tracking-wider text-slate-400 block">WHY IT WAS DONE</span>
                        <p className="text-slate-300 leading-relaxed">{entry.whyItWasDone || "Standard operational activity."}</p>
                      </div>
                    </div>

                    {/* Results & Actions */}
                    <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
                      {entry.outcome && (
                        <div className="bg-emerald-950/20 border border-emerald-500/20 p-2.5 rounded-lg space-y-0.5">
                          <span className="text-[10px] font-bold uppercase tracking-wider text-emerald-400 block flex items-center gap-1">
                            <CheckCircle2 size={11} /> Outcome
                          </span>
                          <p className="text-emerald-200">{entry.outcome}</p>
                        </div>
                      )}

                      {entry.nextAction && (
                        <div className="bg-sky-950/20 border border-sky-500/20 p-2.5 rounded-lg space-y-0.5">
                          <span className="text-[10px] font-bold uppercase tracking-wider text-sky-400 block flex items-center gap-1">
                            <ChevronRight size={11} /> Next Action
                          </span>
                          <p className="text-sky-200">{entry.nextAction}</p>
                        </div>
                      )}

                      {entry.blocker && (
                        <div className="bg-red-950/20 border border-red-500/20 p-2.5 rounded-lg space-y-0.5">
                          <span className="text-[10px] font-bold uppercase tracking-wider text-red-400 block flex items-center gap-1">
                            <AlertTriangle size={11} /> Blocker
                          </span>
                          <p className="text-red-200">{entry.blocker}</p>
                        </div>
                      )}
                    </div>

                    {/* Attachments & Evidence Reference */}
                    {entry.attachments && entry.attachments.length > 0 && (
                      <div className="border-t border-slate-800/80 pt-2 space-y-1">
                        <span className="text-[10.5px] font-bold text-slate-400 uppercase tracking-wider block">Attached Evidence Objects</span>
                        <div className="flex flex-wrap gap-2">
                          {entry.attachments.map((att) => (
                            <span key={att.id} className="bg-slate-950 border border-slate-800 text-slate-300 text-xs px-2.5 py-1 rounded flex items-center gap-1.5">
                              <Paperclip size={12} className="text-emerald-400" />
                              <span className="font-semibold">{att.name}</span>
                              <span className="text-[10px] text-slate-500 font-mono">({att.type})</span>
                            </span>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* 3. CALENDAR VIEW */}
        {subTab === "calendar" && (
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            
            {/* Left 2 Cols: Monthly Calendar Grid */}
            <div className="lg:col-span-2 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4 shadow-md">
              <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                <div className="flex items-center gap-2">
                  <CalendarIcon size={18} className="text-emerald-400" />
                  <h3 className="text-sm font-bold uppercase tracking-wider text-slate-200">
                    Work Activity Calendar - August 2026
                  </h3>
                </div>
                <div className="flex items-center gap-1 text-xs">
                  <button
                    onClick={() => setCalendarMonthOffset((p) => p - 1)}
                    className="p-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 cursor-pointer"
                  >
                    <ChevronLeft size={14} />
                  </button>
                  <span className="font-semibold text-slate-300 px-2">Aug 2026</span>
                  <button
                    onClick={() => setCalendarMonthOffset((p) => p + 1)}
                    className="p-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 cursor-pointer"
                  >
                    <ChevronRight size={14} />
                  </button>
                </div>
              </div>

              {/* Day Name Header */}
              <div className="grid grid-cols-7 gap-1 text-center text-xs font-bold text-slate-400 py-1">
                {["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"].map((d) => (
                  <div key={d}>{d}</div>
                ))}
              </div>

              {/* 31 Calendar Days Grid */}
              <div className="grid grid-cols-7 gap-1.5">
                {Array.from({ length: 31 }, (_, i) => {
                  const dayNum = i + 1;
                  const dateStr = `2026-08-${dayNum < 10 ? `0${dayNum}` : dayNum}`;
                  const dayEntries = entries.filter((e) => e.date === dateStr);
                  const isSelected = selectedCalendarDate === dateStr;
                  const totalMins = dayEntries.reduce((a, b) => a + (b.durationMinutes || 0), 0);

                  return (
                    <button
                      key={dayNum}
                      onClick={() => setSelectedCalendarDate(dateStr)}
                      className={`min-h-[70px] p-2 rounded-xl border text-left transition-all cursor-pointer flex flex-col justify-between ${
                        isSelected
                          ? "bg-slate-800 border-emerald-400 text-slate-100 shadow-md ring-1 ring-emerald-500/50"
                          : dayEntries.length > 0
                          ? "bg-slate-950 border-slate-800 hover:border-slate-700 text-slate-200"
                          : "bg-slate-950/40 border-slate-900 text-slate-600 hover:text-slate-400"
                      }`}
                    >
                      <div className="flex items-center justify-between w-full">
                        <span className="text-xs font-bold font-mono">{dayNum}</span>
                        {dayEntries.length > 0 && (
                          <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse"></span>
                        )}
                      </div>

                      {dayEntries.length > 0 ? (
                        <div className="space-y-0.5">
                          <span className="text-[10px] font-bold text-emerald-400 block font-mono">
                            {Math.floor(totalMins / 60)}h {totalMins % 60}m
                          </span>
                          <span className="text-[9.5px] text-slate-400 block truncate">
                            {dayEntries.length} entries
                          </span>
                        </div>
                      ) : (
                        <span className="text-[9px] text-slate-700">No logs</span>
                      )}
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Right Col: Selected Date Details */}
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4 shadow-md">
              <div className="border-b border-slate-800 pb-3">
                <span className="text-[10.5px] font-bold text-slate-400 uppercase tracking-wider block">Selected Date Overview</span>
                <h3 className="text-sm font-bold text-emerald-400 flex items-center gap-1.5 mt-0.5">
                  <CalendarIcon size={15} />
                  {selectedCalendarDate}
                </h3>
              </div>

              {entries.filter((e) => e.date === selectedCalendarDate).length === 0 ? (
                <div className="text-center py-8 text-slate-500 text-xs space-y-2">
                  <BookOpen size={24} className="mx-auto text-slate-600" />
                  <p>No diary entries recorded for {selectedCalendarDate}.</p>
                  <button
                    onClick={() => {
                      setFormDate(selectedCalendarDate);
                      handleOpenNewEntryModal();
                    }}
                    className="bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs px-3 py-1.5 rounded-lg border border-slate-700 transition-colors cursor-pointer"
                  >
                    + Add Entry for this Date
                  </button>
                </div>
              ) : (
                <div className="space-y-3 max-h-[500px] overflow-y-auto pr-1">
                  {entries
                    .filter((e) => e.date === selectedCalendarDate)
                    .map((entry) => (
                      <div key={entry.id} className="bg-slate-950 border border-slate-800 rounded-lg p-3 space-y-2 text-xs">
                        <div className="flex items-start justify-between gap-2">
                          <h4 className="font-bold text-slate-200">{entry.title}</h4>
                          <span className="text-[10px] font-mono text-emerald-400 bg-emerald-500/10 px-1.5 py-0.5 rounded shrink-0">
                            {entry.durationMinutes}m
                          </span>
                        </div>

                        <p className="text-slate-300 text-[11.5px]">{entry.whatIDid}</p>

                        {entry.outcome && (
                          <p className="text-emerald-400/90 text-[11px] font-medium flex items-center gap-1">
                            <CheckCircle2 size={11} /> {entry.outcome}
                          </p>
                        )}
                      </div>
                    ))}
                </div>
              )}
            </div>
          </div>
        )}

        {/* 4. ENTRIES TABLE & SEARCH VIEW */}
        {subTab === "entries" && (
          <div className="space-y-4">
            {/* Search & Filter Bar */}
            <div className="bg-slate-900 border border-slate-800 p-4 rounded-xl flex flex-wrap items-center justify-between gap-4 shadow-md">
              <div className="flex items-center gap-3 flex-1 min-w-[280px]">
                <div className="relative flex-1">
                  <Search size={14} className="absolute left-3 top-3 text-slate-400" />
                  <input
                    type="text"
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    placeholder="Search titles, descriptions, outcomes, tags, cases..."
                    className="w-full bg-slate-950 border border-slate-800 text-xs text-slate-200 rounded-lg pl-9 pr-3 py-2 focus:outline-hidden focus:ring-1 focus:ring-emerald-500"
                  />
                </div>
              </div>

              <div className="flex items-center gap-2 flex-wrap">
                {/* Category Dropdown */}
                <select
                  value={selectedCategory}
                  onChange={(e) => setSelectedCategory(e.target.value)}
                  className="bg-slate-950 border border-slate-800 text-xs text-slate-300 rounded-lg px-3 py-2 focus:outline-hidden"
                >
                  <option value="All">All Categories</option>
                  {DEFAULT_CATEGORIES.map((c) => (
                    <option key={c} value={c}>
                      {c}
                    </option>
                  ))}
                </select>

                {/* Case Dropdown */}
                <select
                  value={selectedCaseFilter}
                  onChange={(e) => setSelectedCaseFilter(e.target.value)}
                  className="bg-slate-950 border border-slate-800 text-xs text-slate-300 rounded-lg px-3 py-2 focus:outline-hidden"
                >
                  <option value="All">All Cases</option>
                  {availableCases.map((cs) => (
                    <option key={cs} value={cs}>
                      Case: {cs}
                    </option>
                  ))}
                </select>

                <button
                  onClick={handleOpenNewEntryModal}
                  className="bg-emerald-500 hover:bg-emerald-600 text-slate-950 text-xs font-bold px-3.5 py-2 rounded-lg flex items-center gap-1.5 transition-colors cursor-pointer"
                >
                  <PlusCircle size={14} /> Add Entry
                </button>
              </div>
            </div>

            {/* Table View */}
            <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow-md">
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs text-slate-300">
                  <thead className="bg-slate-950/80 text-slate-400 text-[10.5px] uppercase font-bold tracking-wider border-b border-slate-800">
                    <tr>
                      <th className="p-3">Date / Time</th>
                      <th className="p-3">Title & What I Did</th>
                      <th className="p-3">Category</th>
                      <th className="p-3">Case / Task</th>
                      <th className="p-3">Duration</th>
                      <th className="p-3">Outcome</th>
                      <th className="p-3 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60 font-sans">
                    {filteredEntries.map((entry) => (
                      <tr key={entry.id} className="hover:bg-slate-850/50 transition-colors">
                        <td className="p-3 font-mono text-[11px] text-slate-400 shrink-0">
                          <div>{entry.date}</div>
                          <div className="text-[10px] text-slate-500">{entry.startTime || "09:00"}</div>
                        </td>

                        <td className="p-3 space-y-1 max-w-md">
                          <div className="font-bold text-slate-200">{entry.title}</div>
                          <div className="text-slate-400 text-[11px] line-clamp-2">{entry.whatIDid}</div>
                          {entry.tags && entry.tags.length > 0 && (
                            <div className="flex flex-wrap gap-1 pt-1">
                              {entry.tags.map((t) => (
                                <span key={t} className="text-[9.5px] bg-slate-950 text-slate-400 border border-slate-800 px-1.5 py-0.2 rounded">
                                  #{t}
                                </span>
                              ))}
                            </div>
                          )}
                        </td>

                        <td className="p-3">
                          <span className="bg-slate-800 text-slate-300 text-[10.5px] font-semibold px-2 py-0.5 rounded border border-slate-700">
                            {entry.category}
                          </span>
                        </td>

                        <td className="p-3 font-mono text-[11px] text-sky-400">
                          {entry.caseId ? `Case: ${entry.caseId}` : "General"}
                        </td>

                        <td className="p-3 font-mono font-bold text-emerald-400">{entry.durationMinutes}m</td>

                        <td className="p-3 text-[11px] text-slate-300 max-w-xs truncate">
                          {entry.outcome || "Pending outcome..."}
                        </td>

                        <td className="p-3 text-right">
                          <div className="flex items-center justify-end gap-1">
                            <button
                              onClick={() => handleOpenEditEntryModal(entry)}
                              className="p-1.5 text-slate-400 hover:text-sky-400 transition-colors cursor-pointer"
                              title="Edit Entry"
                            >
                              <Edit3 size={13} />
                            </button>
                            <button
                              onClick={() => handleDeleteEntry(entry.id)}
                              className="p-1.5 text-slate-400 hover:text-red-400 transition-colors cursor-pointer"
                              title="Delete Entry"
                            >
                              <Trash2 size={13} />
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        )}

        {/* 5. AUTOMATED ACTIVITY LOG STREAM VIEW */}
        {subTab === "activity" && (
          <div className="space-y-4">
            <div className="bg-slate-900 border border-slate-800 p-4 rounded-xl flex items-center justify-between shadow-md">
              <div className="flex items-center gap-3">
                <div className="w-8 h-8 rounded-lg bg-sky-500/10 border border-sky-500/20 flex items-center justify-center text-sky-400">
                  <Activity size={18} />
                </div>
                <div>
                  <h3 className="text-sm font-bold uppercase tracking-wider text-slate-200">
                    System Activity Event Stream
                  </h3>
                  <p className="text-[11px] text-slate-400">
                    Internal activity capture event log tracking workspace interactions in real time
                  </p>
                </div>
              </div>

              <span className="text-xs font-mono text-emerald-400 bg-emerald-500/10 border border-emerald-500/20 px-3 py-1 rounded-full">
                {activityEvents.length} Events Logged
              </span>
            </div>

            <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3 shadow-md">
              <div className="space-y-2">
                {activityEvents.map((evt) => (
                  <div key={evt.id} className="bg-slate-950 border border-slate-800/80 rounded-xl p-3 flex flex-wrap items-center justify-between gap-3 text-xs">
                    <div className="flex items-center gap-3">
                      <div className="w-2 h-2 rounded-full bg-sky-400 animate-pulse"></div>
                      <div>
                        <div className="flex items-center gap-2">
                          <span className="font-bold text-slate-200">{evt.entityName || evt.eventType}</span>
                          <span className="bg-sky-500/10 text-sky-400 border border-sky-500/20 text-[10px] font-bold px-2 py-0.5 rounded uppercase">
                            {evt.eventType.replace(/_/g, " ")}
                          </span>
                        </div>
                        <p className="text-[11px] text-slate-400 font-mono mt-0.5">
                          Source: {evt.source} {evt.entityId ? `| Ref: ${evt.entityId}` : ""}
                        </p>
                      </div>
                    </div>

                    <div className="text-right font-mono text-[11px] text-slate-500">
                      {new Date(evt.timestamp).toLocaleString()}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

        {/* 6. AI REPORTS & SUMMARIES VIEW */}
        {subTab === "reports" && (
          <div className="space-y-6">
            <div className="bg-slate-900 border border-slate-800 p-4 rounded-xl flex flex-wrap items-center justify-between gap-4 shadow-md">
              <div className="flex items-center gap-3">
                <div className="w-8 h-8 rounded-lg bg-emerald-500/10 border border-emerald-500/20 flex items-center justify-center text-emerald-400">
                  <FileText size={18} />
                </div>
                <div>
                  <h3 className="text-sm font-bold uppercase tracking-wide text-slate-200">Daily & Weekly Work Summaries</h3>
                  <p className="text-[11px] text-slate-400">
                    Factual, AI-generated executive updates synthesized strictly from your logged diary entries
                  </p>
                </div>
              </div>

              <div className="flex items-center gap-2">
                <button
                  onClick={() => handleGenerateSummary("daily")}
                  disabled={aiSummaryLoading}
                  className="bg-emerald-500 hover:bg-emerald-600 disabled:opacity-50 text-slate-950 text-xs font-bold px-3.5 py-2 rounded-lg flex items-center gap-1.5 cursor-pointer"
                >
                  <Sparkles size={14} className={aiSummaryLoading ? "animate-spin" : ""} />
                  Generate Daily Summary
                </button>
                <button
                  onClick={() => handleGenerateSummary("weekly")}
                  disabled={aiSummaryLoading}
                  className="bg-sky-500 hover:bg-sky-600 disabled:opacity-50 text-slate-950 text-xs font-bold px-3.5 py-2 rounded-lg flex items-center gap-1.5 cursor-pointer"
                >
                  <Sparkles size={14} className={aiSummaryLoading ? "animate-spin" : ""} />
                  Generate Weekly Executive Summary
                </button>
              </div>
            </div>

            {activeSummary ? (
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-6 shadow-md">
                <div className="flex items-center justify-between border-b border-slate-800 pb-4 flex-wrap gap-3">
                  <div>
                    <span className="text-[10.5px] font-bold text-emerald-400 uppercase tracking-wider block">
                      {activeSummary.type === "daily" ? "Daily Summary Report" : "Weekly Executive Report"}
                    </span>
                    <h3 className="text-lg font-bold text-slate-100">{activeSummary.title}</h3>
                  </div>

                  <div className="flex items-center gap-2">
                    <div className="flex items-center bg-slate-950 border border-slate-800 rounded-lg p-1">
                      <button
                        onClick={() => setSummaryViewMode("executive")}
                        className={`text-xs font-semibold px-3 py-1 rounded transition-colors ${
                          summaryViewMode === "executive" ? "bg-slate-800 text-emerald-400" : "text-slate-400"
                        }`}
                      >
                        Executive View
                      </button>
                      <button
                        onClick={() => setSummaryViewMode("detailed")}
                        className={`text-xs font-semibold px-3 py-1 rounded transition-colors ${
                          summaryViewMode === "detailed" ? "bg-slate-800 text-emerald-400" : "text-slate-400"
                        }`}
                      >
                        Detailed View
                      </button>
                    </div>

                    <button
                      onClick={() => {
                        const content = summaryViewMode === "executive" ? activeSummary.executiveView : activeSummary.detailedView;
                        navigator.clipboard.writeText(content || "");
                        setCopiedSummary(true);
                        setTimeout(() => setCopiedSummary(false), 2000);
                      }}
                      className="bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-semibold px-3 py-1.5 rounded-lg border border-slate-700 flex items-center gap-1.5 transition-colors cursor-pointer"
                    >
                      {copiedSummary ? <Check size={14} className="text-emerald-400" /> : <Copy size={14} />}
                      {copiedSummary ? "Copied!" : "Copy Report"}
                    </button>
                  </div>
                </div>

                {/* SecOps Metrics Cards */}
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                  <div className="bg-slate-950 p-3 rounded-lg border border-slate-800 space-y-1">
                    <span className="text-[10px] text-slate-400 font-bold uppercase block">Time Logged</span>
                    <span className="text-sm font-bold text-emerald-400 font-mono">
                      {Math.floor((activeSummary.secOpsMetrics.totalTimeLoggedMinutes || 0) / 60)}h{" "}
                      {(activeSummary.secOpsMetrics.totalTimeLoggedMinutes || 0) % 60}m
                    </span>
                  </div>
                  <div className="bg-slate-950 p-3 rounded-lg border border-slate-800 space-y-1">
                    <span className="text-[10px] text-slate-400 font-bold uppercase block">Alerts Triaged</span>
                    <span className="text-sm font-bold text-slate-200 font-mono">
                      {activeSummary.secOpsMetrics.alertsReviewed || 0} alerts
                    </span>
                  </div>
                  <div className="bg-slate-950 p-3 rounded-lg border border-slate-800 space-y-1">
                    <span className="text-[10px] text-slate-400 font-bold uppercase block">Cases Handled</span>
                    <span className="text-sm font-bold text-sky-400 font-mono">
                      {activeSummary.secOpsMetrics.casesInvestigated || 0} cases
                    </span>
                  </div>
                  <div className="bg-slate-950 p-3 rounded-lg border border-slate-800 space-y-1">
                    <span className="text-[10px] text-slate-400 font-bold uppercase block">Investigations Closed</span>
                    <span className="text-sm font-bold text-emerald-400 font-mono">
                      {activeSummary.secOpsMetrics.investigationsClosed || 0} closed
                    </span>
                  </div>
                </div>

                {/* View Content Display */}
                <div className="bg-slate-950 p-5 rounded-xl border border-slate-800 text-xs text-slate-200 font-sans leading-relaxed space-y-4">
                  {summaryViewMode === "executive" ? (
                    <div className="space-y-3">
                      <h4 className="font-bold text-emerald-400 text-sm">Executive Management Summary</h4>
                      <p className="text-slate-300 text-xs leading-relaxed whitespace-pre-wrap">
                        {activeSummary.executiveView}
                      </p>

                      <div className="border-t border-slate-800 pt-3 space-y-2">
                        <span className="font-bold text-slate-200 block">Key Accomplishments:</span>
                        <ul className="list-disc list-inside space-y-1 text-slate-300">
                          {activeSummary.accomplishments.map((a, i) => (
                            <li key={i}>{a}</li>
                          ))}
                        </ul>
                      </div>
                    </div>
                  ) : (
                    <div className="space-y-3 font-mono text-[11.5px] leading-relaxed whitespace-pre-wrap">
                      {activeSummary.detailedView}
                    </div>
                  )}
                </div>
              </div>
            ) : (
              <div className="bg-slate-900/50 border border-dashed border-slate-800 rounded-2xl p-12 text-center space-y-3">
                <FileText size={32} className="mx-auto text-slate-600" />
                <h4 className="text-sm font-bold text-slate-200">No AI Summary Generated Yet</h4>
                <p className="text-xs text-slate-400 max-w-md mx-auto">
                  Click 'Generate Daily Summary' or 'Generate Weekly Executive Summary' to synthesize your journal records into manager-ready status reports.
                </p>
              </div>
            )}
          </div>
        )}

        {/* 7. WORK ANALYTICS DASHBOARD VIEW */}
        {subTab === "analytics" && (
          <div className="space-y-6">
            <div className="bg-slate-900 border border-slate-800 p-4 rounded-xl flex items-center justify-between shadow-md">
              <div className="flex items-center gap-3">
                <div className="w-8 h-8 rounded-lg bg-emerald-500/10 border border-emerald-500/20 flex items-center justify-center text-emerald-400">
                  <BarChart2 size={18} />
                </div>
                <div>
                  <h3 className="text-sm font-bold uppercase tracking-wider text-slate-200">Work Distribution Analytics</h3>
                  <p className="text-[11px] text-slate-400">Operational breakdown of logged time across categories, projects, and active cases</p>
                </div>
              </div>
            </div>

            {/* Time Distribution Bars */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4 shadow-md">
                <h4 className="text-xs font-bold uppercase tracking-wider text-slate-200 border-b border-slate-800 pb-2">
                  Time Distribution by Category
                </h4>

                <div className="space-y-3">
                  {DEFAULT_CATEGORIES.map((cat) => {
                    const categoryMins = entries
                      .filter((e) => e.category === cat)
                      .reduce((a, b) => a + (b.durationMinutes || 0), 0);
                    const totalMins = entries.reduce((a, b) => a + (b.durationMinutes || 0), 0) || 1;
                    const pct = Math.round((categoryMins / totalMins) * 100);

                    if (categoryMins === 0) return null;

                    return (
                      <div key={cat} className="space-y-1">
                        <div className="flex items-center justify-between text-xs font-semibold">
                          <span className="text-slate-300">{cat}</span>
                          <span className="font-mono text-emerald-400">{Math.floor(categoryMins / 60)}h {categoryMins % 60}m ({pct}%)</span>
                        </div>
                        <div className="w-full h-2 bg-slate-950 rounded-full overflow-hidden border border-slate-800">
                          <div className="h-full bg-emerald-500 rounded-full" style={{ width: `${pct}%` }}></div>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>

              {/* Case Work Distribution */}
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4 shadow-md">
                <h4 className="text-xs font-bold uppercase tracking-wider text-slate-200 border-b border-slate-800 pb-2">
                  Time Distribution by Case
                </h4>

                <div className="space-y-3">
                  {availableCases.map((cs) => {
                    const caseMins = entries
                      .filter((e) => e.caseId === cs)
                      .reduce((a, b) => a + (b.durationMinutes || 0), 0);
                    const totalMins = entries.reduce((a, b) => a + (b.durationMinutes || 0), 0) || 1;
                    const pct = Math.round((caseMins / totalMins) * 100);

                    return (
                      <div key={cs} className="space-y-1">
                        <div className="flex items-center justify-between text-xs font-semibold">
                          <span className="text-sky-400 font-mono">Case: {cs}</span>
                          <span className="font-mono text-slate-200">{Math.floor(caseMins / 60)}h {caseMins % 60}m ({pct}%)</span>
                        </div>
                        <div className="w-full h-2 bg-slate-950 rounded-full overflow-hidden border border-slate-800">
                          <div className="h-full bg-sky-500 rounded-full" style={{ width: `${pct}%` }}></div>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            </div>
          </div>
        )}

        {/* 8. ACCOMPLISHMENTS VIEW */}
        {subTab === "accomplishments" && (
          <div className="space-y-6">
            <div className="bg-slate-900 border border-slate-800 p-4 rounded-xl flex items-center justify-between shadow-md">
              <div className="flex items-center gap-3">
                <div className="w-8 h-8 rounded-lg bg-emerald-500/10 border border-emerald-500/20 flex items-center justify-center text-emerald-400">
                  <Target size={18} />
                </div>
                <div>
                  <h3 className="text-sm font-bold uppercase tracking-wider text-slate-200">
                    What Have I Actually Accomplished?
                  </h3>
                  <p className="text-[11px] text-slate-400">
                    Verified achievements linked directly to logged diary entries, evidence attachments, and outcomes
                  </p>
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {entries
                .filter((e) => e.outcome && e.outcome.trim().length > 0)
                .map((entry) => (
                  <div key={entry.id} className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3 shadow-md hover:border-slate-700 transition-all">
                    <div className="flex items-start justify-between gap-3">
                      <div>
                        <span className="text-[10px] font-bold uppercase text-emerald-400 block tracking-wider font-mono">
                          {entry.date} | {entry.category}
                        </span>
                        <h4 className="text-sm font-bold text-slate-100">{entry.title}</h4>
                      </div>
                      {entry.caseId && (
                        <span className="bg-sky-500/10 text-sky-400 border border-sky-500/20 text-[10px] font-bold px-2 py-0.5 rounded font-mono">
                          {entry.caseId}
                        </span>
                      )}
                    </div>

                    <div className="bg-emerald-950/20 border border-emerald-500/20 p-3 rounded-lg text-xs space-y-1">
                      <span className="font-bold text-emerald-400 uppercase tracking-wider text-[10px] block">Verified Outcome / Result</span>
                      <p className="text-emerald-200 leading-relaxed">{entry.outcome}</p>
                    </div>

                    <div className="text-xs text-slate-400 space-y-1 bg-slate-950 p-2.5 rounded-lg border border-slate-800">
                      <span className="font-bold text-slate-300 block text-[10.5px]">Supporting Activity:</span>
                      <p className="text-slate-300">{entry.whatIDid}</p>
                    </div>

                    {entry.attachments && entry.attachments.length > 0 && (
                      <div className="flex flex-wrap gap-1.5 pt-1">
                        {entry.attachments.map((att) => (
                          <span key={att.id} className="bg-slate-950 border border-slate-800 text-slate-300 text-[10.5px] px-2 py-0.5 rounded flex items-center gap-1">
                            <Paperclip size={11} className="text-emerald-400" /> {att.name}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                ))}
            </div>
          </div>
        )}

        {subTab === "datesync" && (
          <div className="space-y-6 max-w-5xl mx-auto animate-fadeIn">
            
            {/* 1. TOP HEADER & DATE SELECTION BAR */}
            <div className="bg-slate-900 border border-slate-800 p-5 rounded-2xl shadow-xl space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-4">
                <div className="flex items-center gap-3">
                  <div className="w-10 h-10 rounded-xl bg-emerald-500/10 border border-emerald-500/20 flex items-center justify-center text-emerald-400 shrink-0">
                    <RotateCcw size={20} />
                  </div>
                  <div>
                    <div className="flex items-center gap-2">
                      <h3 className="text-base font-bold text-slate-100">Case Work Diary Synchronization</h3>
                      <span className="bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 text-[10px] font-mono font-bold px-2 py-0.5 rounded-full">
                        Strict Date Scope
                      </span>
                    </div>
                    <p className="text-xs text-slate-400 mt-0.5">
                      Correlate case activities, journal entries, and Google Drive data for a specific date without scanning extraneous dates.
                    </p>
                  </div>
                </div>

                {/* Date Controls & Action Buttons */}
                <div className="flex items-center gap-3 flex-wrap">
                  <div className="flex items-center gap-2 bg-slate-950 border border-slate-800 rounded-xl px-3 py-1.5">
                    <CalendarIcon size={14} className="text-emerald-400" />
                    <label className="text-[11px] font-bold uppercase text-slate-400">Work Diary Date</label>
                    <input
                      type="date"
                      value={selectedSyncDate}
                      onChange={(e) => {
                        setSelectedSyncDate(e.target.value);
                        const checkpoints = loadDateSyncCheckpoints();
                        setDateSyncCheckpoint(checkpoints[e.target.value] || null);
                      }}
                      className="bg-slate-900 text-slate-100 text-xs font-mono px-2 py-1 rounded border border-slate-700 focus:outline-hidden focus:ring-1 focus:ring-emerald-500 cursor-pointer"
                    />
                  </div>

                  {/* Preset Shortcuts */}
                  <div className="flex items-center gap-1">
                    <button
                      type="button"
                      onClick={() => {
                        const today = new Date().toISOString().split("T")[0];
                        setSelectedSyncDate(today);
                        const checkpoints = loadDateSyncCheckpoints();
                        setDateSyncCheckpoint(checkpoints[today] || null);
                      }}
                      className="text-[11px] font-bold text-slate-300 hover:text-emerald-400 bg-slate-950 hover:bg-slate-800 border border-slate-800 px-2.5 py-1.5 rounded-lg transition-colors cursor-pointer"
                    >
                      Today
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        const aug11 = "2026-08-11";
                        setSelectedSyncDate(aug11);
                        const checkpoints = loadDateSyncCheckpoints();
                        setDateSyncCheckpoint(checkpoints[aug11] || null);
                      }}
                      className="text-[11px] font-bold text-slate-300 hover:text-emerald-400 bg-slate-950 hover:bg-slate-800 border border-slate-800 px-2.5 py-1.5 rounded-lg transition-colors cursor-pointer"
                    >
                      Aug 11, 2026
                    </button>
                  </div>
                </div>
              </div>

              {/* Action Buttons Row */}
              <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                <div className="flex items-center gap-2 flex-wrap">
                  <button
                    onClick={() => handleRunDateScopedSync(false)}
                    disabled={isSyncingCases || isSyncingDrive}
                    className="bg-emerald-500 hover:bg-emerald-600 disabled:opacity-50 text-slate-950 text-xs font-bold px-4 py-2 rounded-xl flex items-center gap-2 shadow-md transition-all cursor-pointer"
                  >
                    <RotateCcw size={14} className={isSyncingCases ? "animate-spin" : ""} />
                    {isSyncingCases ? "Syncing Case Data..." : "Sync Cases"}
                  </button>

                  <button
                    onClick={() => handleRunDateScopedSync(true)}
                    disabled={isSyncingCases || isSyncingDrive}
                    className="bg-sky-500 hover:bg-sky-600 disabled:opacity-50 text-slate-950 text-xs font-bold px-4 py-2 rounded-xl flex items-center gap-2 shadow-md transition-all cursor-pointer"
                  >
                    <ExternalLink size={14} className={isSyncingDrive ? "animate-spin" : ""} />
                    {isSyncingDrive ? "Connecting Drive..." : "Sync Google Drive"}
                  </button>

                  <button
                    onClick={() => handleRunDateScopedSync(false)}
                    disabled={isSyncingCases || isSyncingDrive}
                    className="bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 text-xs font-semibold px-3.5 py-2 rounded-xl flex items-center gap-1.5 transition-colors cursor-pointer"
                  >
                    <Sparkles size={14} className="text-amber-400" /> Refresh Summary
                  </button>
                </div>

                {syncStatusMessage && (
                  <span className="text-[11px] font-mono text-emerald-400 bg-emerald-500/10 border border-emerald-500/20 px-3 py-1 rounded-lg">
                    {syncStatusMessage}
                  </span>
                )}
              </div>
            </div>

            {/* 2. DATE CHECKPOINT METRICS & STATUS BADGE */}
            <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-7 gap-3">
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5 space-y-1">
                <span className="text-[10px] font-bold text-slate-400 uppercase tracking-wider block">Sync Status</span>
                <span className="text-xs font-bold flex items-center gap-1.5">
                  {isSyncingCases || isSyncingDrive ? (
                    <span className="bg-sky-500/20 text-sky-400 border border-sky-500/30 text-[10px] font-bold px-2 py-0.5 rounded-full flex items-center gap-1">
                      <Sparkles size={10} className="animate-spin" /> Syncing...
                    </span>
                  ) : dateSyncCheckpoint?.status === "SYNCED" ? (
                    <span className="bg-emerald-500/20 text-emerald-400 border border-emerald-500/30 text-[10px] font-bold px-2 py-0.5 rounded-full flex items-center gap-1">
                      <CheckCircle2 size={10} /> SYNCED
                    </span>
                  ) : (
                    <span className="bg-amber-500/20 text-amber-400 border border-amber-500/30 text-[10px] font-bold px-2 py-0.5 rounded-full flex items-center gap-1">
                      <AlertTriangle size={10} /> NEEDS_SYNC
                    </span>
                  )}
                </span>
              </div>

              <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5 space-y-1">
                <span className="text-[10px] font-bold text-slate-400 uppercase tracking-wider block">Cases Processed</span>
                <span className="text-sm font-bold text-slate-100 font-mono">
                  {dateSyncCheckpoint?.casesProcessedCount ?? 0} cases
                </span>
              </div>

              <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5 space-y-1">
                <span className="text-[10px] font-bold text-slate-400 uppercase tracking-wider block">Drive Files</span>
                <span className="text-sm font-bold text-sky-400 font-mono">
                  {dateSyncCheckpoint?.driveFilesAccessedCount ?? 0} files
                </span>
              </div>

              <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5 space-y-1">
                <span className="text-[10px] font-bold text-slate-400 uppercase tracking-wider block">Entries Created</span>
                <span className="text-sm font-bold text-emerald-400 font-mono">
                  +{dateSyncCheckpoint?.entriesCreatedCount ?? 0} new
                </span>
              </div>

              <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5 space-y-1">
                <span className="text-[10px] font-bold text-slate-400 uppercase tracking-wider block">Entries Updated</span>
                <span className="text-sm font-bold text-slate-200 font-mono">
                  {dateSyncCheckpoint?.entriesUpdatedCount ?? 0} updated
                </span>
              </div>

              <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5 space-y-1">
                <span className="text-[10px] font-bold text-slate-400 uppercase tracking-wider block">Preserved Manual</span>
                <span className="text-sm font-bold text-amber-400 font-mono">
                  {dateSyncCheckpoint?.entriesSkippedCount ?? 0} preserved
                </span>
              </div>

              <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5 space-y-1">
                <span className="text-[10px] font-bold text-slate-400 uppercase tracking-wider block">Excluded Files</span>
                <span className="text-sm font-bold text-rose-400 font-mono">
                  {dateSyncCheckpoint?.unverifiedDateFilesCount ?? 0} excluded
                </span>
              </div>
            </div>

            {/* 3. CONSOLIDATED DAILY WORK SUMMARY */}
            <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6 space-y-5 shadow-xl">
              
              {/* Summary Header & View Tabs */}
              <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-4">
                <div className="flex items-center gap-2">
                  <FileText size={18} className="text-emerald-400" />
                  <h4 className="text-sm font-bold uppercase tracking-wider text-slate-200">
                    Consolidated Daily Work Summary ({selectedSyncDate})
                  </h4>
                </div>

                <div className="flex items-center gap-2">
                  <div className="bg-slate-950 p-1 rounded-xl border border-slate-800 flex items-center gap-1">
                    <button
                      onClick={() => setSyncTabMode("summary")}
                      className={`text-xs font-semibold px-3 py-1 rounded-lg transition-colors cursor-pointer ${
                        syncTabMode === "summary"
                          ? "bg-emerald-500 text-slate-950 font-bold"
                          : "text-slate-400 hover:text-slate-200"
                      }`}
                    >
                      Executive View
                    </button>
                    <button
                      onClick={() => setSyncTabMode("metrics")}
                      className={`text-xs font-semibold px-3 py-1 rounded-lg transition-colors cursor-pointer ${
                        syncTabMode === "metrics"
                          ? "bg-emerald-500 text-slate-950 font-bold"
                          : "text-slate-400 hover:text-slate-200"
                      }`}
                    >
                      Detailed Breakdown
                    </button>
                    <button
                      onClick={() => setSyncTabMode("drive")}
                      className={`text-xs font-semibold px-3 py-1 rounded-lg transition-colors cursor-pointer ${
                        syncTabMode === "drive"
                          ? "bg-emerald-500 text-slate-950 font-bold"
                          : "text-slate-400 hover:text-slate-200"
                      }`}
                    >
                      Drive Artifacts ({dateSyncSummary?.driveArtifactsAccessed.length || 0})
                    </button>
                  </div>

                  <button
                    onClick={handleCopyDateSummary}
                    disabled={!dateSyncSummary}
                    className="bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 text-xs font-bold px-3 py-1.5 rounded-lg flex items-center gap-1.5 transition-colors cursor-pointer"
                  >
                    {copiedDateSummary ? <Check size={14} className="text-emerald-400" /> : <Copy size={14} />}
                    {copiedDateSummary ? "Copied!" : "Copy"}
                  </button>

                  <button
                    onClick={handleDownloadDateSummary}
                    disabled={!dateSyncSummary}
                    className="bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 text-xs font-bold px-3 py-1.5 rounded-lg flex items-center gap-1.5 transition-colors cursor-pointer"
                  >
                    <Download size={14} /> Download (.md)
                  </button>
                </div>
              </div>

              {/* Summary Body Display */}
              {!dateSyncSummary ? (
                <div className="text-center py-12 space-y-3 bg-slate-950/50 rounded-xl border border-slate-800/60">
                  <RotateCcw size={32} className="mx-auto text-slate-600" />
                  <p className="text-slate-400 text-xs font-medium">
                    No synchronized summary generated for date <span className="text-emerald-400 font-mono">{selectedSyncDate}</span> yet.
                  </p>
                  <button
                    onClick={() => handleRunDateScopedSync(false)}
                    className="bg-emerald-500 hover:bg-emerald-600 text-slate-950 text-xs font-bold px-4 py-2 rounded-xl transition-colors cursor-pointer"
                  >
                    Sync Cases for {selectedSyncDate}
                  </button>
                </div>
              ) : (
                <div className="space-y-4">
                  
                  {/* Interactive UI State Indicator & Approval Box for DATE_UNVERIFIED Files */}
                  {dateSyncSummary.unverifiedDateFiles.length > 0 && (
                    <div className="bg-amber-500/10 border-2 border-amber-500/30 rounded-2xl p-4 text-xs text-amber-300 space-y-3 shadow-lg">
                      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-amber-500/20 pb-2.5">
                        <div className="flex items-center gap-2">
                          <ShieldAlert size={18} className="text-amber-400 shrink-0" />
                          <div>
                            <div className="flex items-center gap-2">
                              <span className="font-bold text-amber-200 text-sm">
                                DATE_UNVERIFIED Data Pending Approval
                              </span>
                              <span className="bg-amber-500/20 text-amber-300 border border-amber-500/40 text-[10px] font-mono font-bold px-2 py-0.5 rounded-full">
                                {dateSyncSummary.unverifiedDateFiles.length} file(s)
                              </span>
                            </div>
                            <p className="text-[11.5px] text-amber-200/80 mt-0.5">
                              The following Google Drive artifacts have timestamps outside the requested date (<span className="font-mono font-bold">{selectedSyncDate}</span>). They are strictly excluded from the daily work summary until you explicitly approve them.
                            </p>
                          </div>
                        </div>

                        <button
                          type="button"
                          onClick={handleApproveAllUnverifiedFiles}
                          className="bg-emerald-500 hover:bg-emerald-600 text-slate-950 font-bold text-xs px-3.5 py-1.5 rounded-xl flex items-center gap-1.5 transition-colors cursor-pointer shadow-sm"
                        >
                          <CheckCircle2 size={14} /> Approve All ({dateSyncSummary.unverifiedDateFiles.length})
                        </button>
                      </div>

                      {/* Unverified Files List */}
                      <div className="space-y-2">
                        {dateSyncSummary.unverifiedDateFiles.map((file) => (
                          <div
                            key={file.id}
                            className="bg-slate-950/80 border border-amber-500/30 rounded-xl p-3 flex flex-wrap items-center justify-between gap-3"
                          >
                            <div className="space-y-1 max-w-xl">
                              <div className="flex items-center gap-2 flex-wrap">
                                <span className="bg-amber-500/20 text-amber-400 border border-amber-500/40 text-[10px] font-mono font-bold px-2 py-0.5 rounded flex items-center gap-1">
                                  <AlertTriangle size={10} /> DATE_UNVERIFIED
                                </span>
                                <span className="font-bold text-slate-100 text-xs">{file.name}</span>
                                <span className="text-[10px] text-slate-400 font-mono">({file.category})</span>
                              </div>
                              <p className="text-[11px] text-amber-300/90 font-mono">
                                ⚠️ {file.isDateUnverifiedReason}
                              </p>
                            </div>

                            <div className="flex items-center gap-2 shrink-0">
                              {file.webViewLink && (
                                <a
                                  href={file.webViewLink}
                                  target="_blank"
                                  rel="noopener noreferrer"
                                  className="text-slate-400 hover:text-slate-200 text-[11px] font-medium flex items-center gap-1 px-2 py-1 bg-slate-900 border border-slate-800 rounded-lg transition-colors"
                                >
                                  View <ExternalLink size={10} />
                                </a>
                              )}
                              <button
                                type="button"
                                onClick={() => handleApproveUnverifiedFile(file.id)}
                                className="bg-emerald-500/20 hover:bg-emerald-500 text-emerald-300 hover:text-slate-950 border border-emerald-500/40 text-xs font-bold px-3 py-1.5 rounded-lg flex items-center gap-1 transition-colors cursor-pointer"
                              >
                                <Check size={12} /> Approve & Include
                              </button>
                              <button
                                type="button"
                                onClick={() => handleRejectUnverifiedFile(file.id)}
                                className="bg-slate-800 hover:bg-rose-500/20 text-slate-400 hover:text-rose-300 border border-slate-700 hover:border-rose-500/30 text-xs font-medium px-2.5 py-1.5 rounded-lg transition-colors cursor-pointer"
                              >
                                Reject
                              </button>
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Mode 1: Executive Overview */}
                  {syncTabMode === "summary" && (
                    <div className="bg-slate-950 border border-slate-800 rounded-xl p-5 space-y-4 text-xs">
                      <div className="space-y-2">
                        <h5 className="text-[11px] font-bold uppercase tracking-wider text-emerald-400">Executive Summary</h5>
                        <p className="text-slate-200 leading-relaxed text-[12.5px] font-sans">
                          {dateSyncSummary.executiveView}
                        </p>
                      </div>

                      <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-3 border-t border-slate-850">
                        <div className="space-y-2">
                          <h6 className="text-[11px] font-bold uppercase text-slate-400 flex items-center gap-1.5">
                            <CheckCircle2 size={13} className="text-emerald-400" /> Key Accomplishments
                          </h6>
                          <ul className="space-y-1 text-slate-300">
                            {dateSyncSummary.accomplishments.map((acc, i) => (
                              <li key={i} className="flex items-start gap-1.5">
                                <span className="text-emerald-400 font-bold">•</span>
                                <span>{acc}</span>
                              </li>
                            ))}
                          </ul>
                        </div>

                        <div className="space-y-2">
                          <h6 className="text-[11px] font-bold uppercase text-slate-400 flex items-center gap-1.5">
                            <Target size={13} className="text-sky-400" /> Follow-ups & Next Actions
                          </h6>
                          <ul className="space-y-1 text-slate-300">
                            {dateSyncSummary.followUps.map((fol, i) => (
                              <li key={i} className="flex items-start gap-1.5">
                                <span className="text-sky-400 font-bold">•</span>
                                <span>{fol}</span>
                              </li>
                            ))}
                          </ul>
                        </div>
                      </div>
                    </div>
                  )}

                  {/* Mode 2: Detailed Operational Breakdown */}
                  {syncTabMode === "metrics" && (
                    <div className="bg-slate-950 border border-slate-800 rounded-xl p-5 font-mono text-xs text-slate-200 whitespace-pre-wrap leading-relaxed max-h-[500px] overflow-y-auto">
                      {dateSyncSummary.detailedView}
                    </div>
                  )}

                  {/* Mode 3: Drive Artifacts (Verified + Unverified) */}
                  {syncTabMode === "drive" && (
                    <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-4">
                      {/* Section 1: Verified Artifacts */}
                      <div className="space-y-2">
                        <div className="flex items-center justify-between text-xs text-slate-400 border-b border-slate-850 pb-2">
                          <span className="font-bold uppercase flex items-center gap-1.5 text-emerald-400">
                            <CheckCircle2 size={14} /> Verified Date-Scoped Drive Artifacts ({dateSyncSummary.driveArtifactsAccessed.length})
                          </span>
                          <span>Target Date: {selectedSyncDate}</span>
                        </div>

                        {dateSyncSummary.driveArtifactsAccessed.length === 0 ? (
                          <div className="text-center py-4 text-slate-500 text-xs">
                            No verified Google Drive files explicitly modified on {selectedSyncDate}.
                          </div>
                        ) : (
                          <div className="space-y-2">
                            {dateSyncSummary.driveArtifactsAccessed.map((file) => (
                              <div key={file.id} className="bg-slate-900 border border-slate-800 rounded-lg p-3 flex items-center justify-between text-xs">
                                <div className="flex items-center gap-2.5">
                                  <Paperclip size={14} className="text-sky-400" />
                                  <div>
                                    <div className="flex items-center gap-2">
                                      <span className="font-bold text-slate-200">{file.name}</span>
                                      <span className="bg-emerald-500/20 text-emerald-400 border border-emerald-500/30 text-[9px] font-mono font-bold px-1.5 py-0.2 rounded">
                                        DATE_VERIFIED
                                      </span>
                                    </div>
                                    <span className="text-[10.5px] text-slate-400 font-mono">
                                      Modified: {file.modifiedTime ? new Date(file.modifiedTime).toLocaleString() : selectedSyncDate}
                                    </span>
                                  </div>
                                </div>
                                {file.webViewLink && (
                                  <a
                                    href={file.webViewLink}
                                    target="_blank"
                                    rel="noopener noreferrer"
                                    className="text-emerald-400 hover:text-emerald-300 text-[11px] font-bold flex items-center gap-1"
                                  >
                                    Open Drive <ExternalLink size={12} />
                                  </a>
                                )}
                              </div>
                            ))}
                          </div>
                        )}
                      </div>

                      {/* Section 2: Unverified Artifacts */}
                      {dateSyncSummary.unverifiedDateFiles.length > 0 && (
                        <div className="space-y-2 pt-3 border-t border-slate-850">
                          <div className="flex items-center justify-between text-xs text-slate-400 border-b border-slate-850 pb-2">
                            <span className="font-bold uppercase flex items-center gap-1.5 text-amber-400">
                              <AlertTriangle size={14} /> Unverified Artifacts (DATE_UNVERIFIED - {dateSyncSummary.unverifiedDateFiles.length})
                            </span>
                            <button
                              type="button"
                              onClick={handleApproveAllUnverifiedFiles}
                              className="text-emerald-400 hover:text-emerald-300 text-[11px] font-bold"
                            >
                              Approve All
                            </button>
                          </div>

                          <div className="space-y-2">
                            {dateSyncSummary.unverifiedDateFiles.map((file) => (
                              <div key={file.id} className="bg-slate-900/90 border border-amber-500/30 rounded-lg p-3 flex items-center justify-between text-xs">
                                <div className="space-y-1">
                                  <div className="flex items-center gap-2">
                                    <span className="font-bold text-amber-200">{file.name}</span>
                                    <span className="bg-amber-500/20 text-amber-400 border border-amber-500/30 text-[9px] font-mono font-bold px-1.5 py-0.2 rounded">
                                      DATE_UNVERIFIED
                                    </span>
                                  </div>
                                  <span className="text-[10.5px] text-amber-300/80 font-mono block">
                                    {file.isDateUnverifiedReason}
                                  </span>
                                </div>

                                <div className="flex items-center gap-2">
                                  <button
                                    type="button"
                                    onClick={() => handleApproveUnverifiedFile(file.id)}
                                    className="bg-emerald-500 hover:bg-emerald-600 text-slate-950 font-bold text-[11px] px-2.5 py-1 rounded transition-colors cursor-pointer"
                                  >
                                    Approve & Include
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => handleRejectUnverifiedFile(file.id)}
                                    className="bg-slate-800 hover:bg-slate-700 text-slate-300 text-[11px] px-2.5 py-1 rounded transition-colors cursor-pointer"
                                  >
                                    Exclude
                                  </button>
                                </div>
                              </div>
                            ))}
                          </div>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
        )}

        {subTab === "settings" && (
          <div className="space-y-6 max-w-3xl mx-auto">
            <div className="bg-slate-900 border border-slate-800 p-5 rounded-xl space-y-2 shadow-md">
              <div className="flex items-center gap-3">
                <div className="w-8 h-8 rounded-lg bg-sky-500/10 border border-sky-500/20 flex items-center justify-center text-sky-400">
                  <Zap size={18} />
                </div>
                <div>
                  <h3 className="text-sm font-bold uppercase tracking-wider text-slate-200">
                    Automatic "Case → Work Diary" Settings
                  </h3>
                  <p className="text-[11px] text-slate-400">
                    Configure automated, idempotent logging of security investigations and playbooks directly to your secure Work Diary.
                  </p>
                </div>
              </div>
            </div>

            <div className="bg-slate-950 border border-slate-800 rounded-xl p-6 space-y-6">
              {/* Toggle ON/OFF */}
              <div className="flex items-center justify-between border-b border-slate-850 pb-5">
                <div className="space-y-1 pr-4">
                  <h4 className="text-xs font-bold text-slate-200 uppercase">Automated Integration Switch</h4>
                  <p className="text-slate-400 text-[11px]">
                    When active, cases reaching the configured trigger point will automatically generate secure Work Diary audit logs.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => setAutoWorkDiaryEnabled?.(!autoWorkDiaryEnabled)}
                  className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors duration-200 ease-in-out focus:outline-hidden ${
                    autoWorkDiaryEnabled ? "bg-emerald-500" : "bg-slate-800"
                  }`}
                >
                  <span
                    className={`pointer-events-none inline-block h-5 w-5 transform rounded-full bg-slate-950 shadow-sm ring-0 transition duration-200 ease-in-out ${
                      autoWorkDiaryEnabled ? "translate-x-5" : "translate-x-0"
                    }`}
                  />
                </button>
              </div>

              {/* Only show configuration options if enabled */}
              {autoWorkDiaryEnabled ? (
                <>
                  {/* Select Trigger Point */}
                  <div className="space-y-3">
                    <div className="space-y-1">
                      <h4 className="text-xs font-bold text-slate-200 uppercase">Configure Workflow Trigger Point</h4>
                      <p className="text-slate-400 text-[11px]">
                        Select the exact transition event that initiates the automatic diary log sequence.
                      </p>
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
                      {[
                        { id: "Case Created", label: "Case Created", desc: "Logs immediate triage when a raw case context is loaded" },
                        { id: "Investigation Started", label: "Investigation Started", desc: "Logs when analyst initializes the correlation walkthrough" },
                        { id: "All Investigation Phases Completed", label: "All Investigation Phases Completed", desc: "Logs immediately when all 15 validation phases complete" },
                        { id: "Final Determination Recorded", label: "Final Determination Recorded (Default)", desc: "Logs when the analyst confirms final sign-off" },
                        { id: "Case Closed", label: "Case Closed", desc: "Logs when the incident status changes to closed" }
                      ].map((t) => {
                        const isSelected = autoWorkDiaryTrigger === t.id;
                        return (
                          <button
                            key={t.id}
                            type="button"
                            onClick={() => setAutoWorkDiaryTrigger?.(t.id)}
                            className={`w-full text-left p-3.5 rounded-xl border transition-all cursor-pointer space-y-1.5 ${
                              isSelected
                                ? "bg-slate-900 border-sky-500/50 shadow-xs"
                                : "bg-slate-950 hover:bg-slate-900 border-slate-850 hover:border-slate-800"
                            }`}
                          >
                            <div className="flex items-center justify-between">
                              <span className={`text-[11px] font-bold ${isSelected ? "text-sky-400" : "text-slate-200"}`}>
                                {t.label}
                              </span>
                              <div className={`h-3 w-3 rounded-full border flex items-center justify-center ${
                                isSelected ? "border-sky-400 bg-sky-500/10" : "border-slate-600"
                              }`}>
                                {isSelected && <div className="h-1.5 w-1.5 rounded-full bg-sky-400" />}
                              </div>
                            </div>
                            <p className="text-[10px] text-slate-400 leading-normal">{t.desc}</p>
                          </button>
                        );
                      })}
                    </div>
                  </div>

                  {/* Select Update Behavior */}
                  <div className="space-y-3 pt-4 border-t border-slate-850">
                    <div className="space-y-1">
                      <h4 className="text-xs font-bold text-slate-200 uppercase">Case Update & Recall Behavior</h4>
                      <p className="text-slate-400 text-[11px]">
                        Determine the idempotency action to perform if an investigation is updated or recalled after initial logging.
                      </p>
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
                      {[
                        { id: "update", label: "Overwrite Existing Entry", desc: "Updates the existing diary record with the latest facts, avoiding timeline duplicates" },
                        { id: "create_update_entry", label: "Create Investigation Update Record", desc: "Generates a separate INVESTIGATION_UPDATE entry to audit chronological iterations" }
                      ].map((b) => {
                        const isSelected = updateBehaviorOnRecall === b.id;
                        return (
                          <button
                            key={b.id}
                            type="button"
                            onClick={() => setUpdateBehaviorOnRecall?.(b.id as any)}
                            className={`w-full text-left p-3.5 rounded-xl border transition-all cursor-pointer space-y-1.5 ${
                              isSelected
                                ? "bg-slate-900 border-sky-500/50 shadow-xs"
                                : "bg-slate-950 hover:bg-slate-900 border-slate-850 hover:border-slate-800"
                            }`}
                          >
                            <div className="flex items-center justify-between">
                              <span className={`text-[11px] font-bold ${isSelected ? "text-sky-400" : "text-slate-200"}`}>
                                {b.label}
                              </span>
                              <div className={`h-3 w-3 rounded-full border flex items-center justify-center ${
                                isSelected ? "border-sky-400 bg-sky-500/10" : "border-slate-600"
                              }`}>
                                {isSelected && <div className="h-1.5 w-1.5 rounded-full bg-sky-400" />}
                              </div>
                            </div>
                            <p className="text-[10px] text-slate-400 leading-normal">{b.desc}</p>
                          </button>
                        );
                      })}
                    </div>
                  </div>
                </>
              ) : (
                <div className="text-center py-8 bg-slate-900/20 border border-slate-850 border-dashed rounded-xl">
                  <p className="text-slate-500 text-xs font-semibold">
                    Automatic Work Diary Integration is currently disabled. Toggle the switch above to enable.
                  </p>
                </div>
              )}
            </div>
          </div>
        )}

      </div>

      {/* CREATE / EDIT ENTRY MODAL */}
      {showEntryModal && (
        <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-xs flex items-center justify-center p-4 overflow-y-auto">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl w-full max-w-2xl p-6 space-y-5 shadow-2xl my-8">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div className="flex items-center gap-2">
                <BookOpen size={18} className="text-emerald-400" />
                <h3 className="text-sm font-bold uppercase tracking-wider text-slate-100">
                  {editingEntry ? "Edit Work Diary Entry" : "Create New Work Activity Entry"}
                </h3>
              </div>
              <button onClick={() => setShowEntryModal(false)} className="text-slate-400 hover:text-slate-200 cursor-pointer">
                <X size={18} />
              </button>
            </div>

            <form onSubmit={handleSaveEntry} className="space-y-4 text-xs">
              {/* Title */}
              <div className="space-y-1">
                <label className="text-[11px] font-bold text-slate-300 uppercase block">Entry Title *</label>
                <input
                  type="text"
                  required
                  value={formTitle}
                  onChange={(e) => setFormTitle(e.target.value)}
                  placeholder="e.g. Investigated suspicious PowerShell execution on PROD-SRV-99"
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2.5 text-slate-100 focus:outline-hidden focus:ring-1 focus:ring-emerald-500 font-sans"
                />
              </div>

              {/* Date, Times, Duration */}
              <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                <div className="space-y-1">
                  <label className="text-[10.5px] font-bold text-slate-400 uppercase block">Date</label>
                  <input
                    type="date"
                    value={formDate}
                    onChange={(e) => setFormDate(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2 text-slate-200 focus:outline-hidden"
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-[10.5px] font-bold text-slate-400 uppercase block">Start Time</label>
                  <input
                    type="time"
                    value={formStartTime}
                    onChange={(e) => setFormStartTime(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2 text-slate-200 focus:outline-hidden"
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-[10.5px] font-bold text-slate-400 uppercase block">End Time</label>
                  <input
                    type="time"
                    value={formEndTime}
                    onChange={(e) => setFormEndTime(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2 text-slate-200 focus:outline-hidden"
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-[10.5px] font-bold text-slate-400 uppercase block">Duration (Mins)</label>
                  <input
                    type="number"
                    value={formDurationMinutes}
                    onChange={(e) => setFormDurationMinutes(Number(e.target.value))}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2 text-slate-200 focus:outline-hidden font-mono"
                  />
                </div>
              </div>

              {/* Category, Case ID, Project */}
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                <div className="space-y-1">
                  <label className="text-[10.5px] font-bold text-slate-400 uppercase block">Category</label>
                  <select
                    value={formCategory}
                    onChange={(e) => setFormCategory(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2 text-slate-200 focus:outline-hidden"
                  >
                    {DEFAULT_CATEGORIES.map((cat) => (
                      <option key={cat} value={cat}>
                        {cat}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="space-y-1">
                  <label className="text-[10.5px] font-bold text-slate-400 uppercase block">Case / Incident ID</label>
                  <input
                    type="text"
                    value={formCaseId}
                    onChange={(e) => setFormCaseId(e.target.value)}
                    placeholder="e.g. vertivco_yomal or INC-2026-0810"
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2 text-slate-200 focus:outline-hidden font-mono"
                  />
                </div>

                <div className="space-y-1">
                  <label className="text-[10.5px] font-bold text-slate-400 uppercase block">Project</label>
                  <input
                    type="text"
                    value={formProject}
                    onChange={(e) => setFormProject(e.target.value)}
                    placeholder="e.g. SOC Automation"
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2 text-slate-200 focus:outline-hidden"
                  />
                </div>
              </div>

              {/* Five Core Journal Questions */}
              <div className="space-y-3 pt-2">
                <div className="space-y-1">
                  <label className="text-[11px] font-bold text-emerald-400 uppercase block">1. WHAT did I do? *</label>
                  <textarea
                    required
                    value={formWhatIDid}
                    onChange={(e) => setFormWhatIDid(e.target.value)}
                    rows={2}
                    placeholder="Detailed actions performed..."
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2.5 text-slate-200 focus:outline-hidden resize-none font-sans"
                  />
                </div>

                <div className="space-y-1">
                  <label className="text-[11px] font-bold text-slate-400 uppercase block">2. WHY was it done?</label>
                  <input
                    type="text"
                    value={formWhyItWasDone}
                    onChange={(e) => setFormWhyItWasDone(e.target.value)}
                    placeholder="Trigger or reason for investigation..."
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2 text-slate-200 focus:outline-hidden"
                  />
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  <div className="space-y-1">
                    <label className="text-[11px] font-bold text-emerald-400 uppercase block">3. Result / Outcome</label>
                    <textarea
                      value={formOutcome}
                      onChange={(e) => setFormOutcome(e.target.value)}
                      rows={2}
                      placeholder="What was discovered or accomplished?"
                      className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2 text-slate-200 focus:outline-hidden resize-none font-sans"
                    />
                  </div>

                  <div className="space-y-1">
                    <label className="text-[11px] font-bold text-sky-400 uppercase block">4. Next Action</label>
                    <textarea
                      value={formNextAction}
                      onChange={(e) => setFormNextAction(e.target.value)}
                      rows={2}
                      placeholder="Follow-up tasks or recommendations..."
                      className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2 text-slate-200 focus:outline-hidden resize-none font-sans"
                    />
                  </div>
                </div>

                <div className="space-y-1">
                  <label className="text-[11px] font-bold text-red-400 uppercase block">5. Blocker (If Any)</label>
                  <input
                    type="text"
                    value={formBlocker}
                    onChange={(e) => setFormBlocker(e.target.value)}
                    placeholder="Any issues stopping progress?"
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2 text-slate-200 focus:outline-hidden"
                  />
                </div>
              </div>

              {/* Tags & Attachments */}
              <div className="space-y-3 border-t border-slate-800 pt-3">
                <div className="space-y-1">
                  <label className="text-[10.5px] font-bold text-slate-400 uppercase block">Tags (comma separated)</label>
                  <input
                    type="text"
                    value={formTagsString}
                    onChange={(e) => setFormTagsString(e.target.value)}
                    placeholder="e.g. MDE, PowerShell, Mimikatz, ThreatHunting"
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2 text-slate-200 focus:outline-hidden"
                  />
                </div>

                {/* Evidence Attachments Section */}
                <div className="space-y-2">
                  <label className="text-[10.5px] font-bold text-slate-400 uppercase block">Attach Evidence / Objects</label>
                  
                  <div className="flex items-center gap-2">
                    <input
                      type="text"
                      value={newAttName}
                      onChange={(e) => setNewAttName(e.target.value)}
                      placeholder="Evidence name or log reference..."
                      className="flex-1 bg-slate-950 border border-slate-800 rounded-lg p-2 text-slate-200"
                    />
                    <select
                      value={newAttType}
                      onChange={(e) => setNewAttType(e.target.value as any)}
                      className="bg-slate-950 border border-slate-800 rounded-lg p-2 text-slate-200"
                    >
                      <option value="Screenshot">Screenshot</option>
                      <option value="Document">Document</option>
                      <option value="CSV">CSV</option>
                      <option value="Log File">Log File</option>
                      <option value="Query Result">Query Result</option>
                      <option value="Report">Report</option>
                    </select>
                    <button
                      type="button"
                      onClick={handleAddAttachment}
                      className="bg-slate-800 hover:bg-slate-700 text-slate-200 px-3 py-2 rounded-lg font-bold border border-slate-700"
                    >
                      Attach
                    </button>
                  </div>

                  {formAttachments.length > 0 && (
                    <div className="flex flex-wrap gap-2 pt-1">
                      {formAttachments.map((att) => (
                        <span key={att.id} className="bg-slate-950 border border-slate-800 text-slate-300 text-xs px-2.5 py-1 rounded flex items-center gap-1.5">
                          <Paperclip size={12} className="text-emerald-400" />
                          <span>{att.name} ({att.type})</span>
                          <button type="button" onClick={() => handleRemoveAttachment(att.id)} className="text-slate-500 hover:text-red-400">
                            <X size={12} />
                          </button>
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              </div>

              {/* Submit buttons */}
              <div className="flex items-center justify-end gap-3 border-t border-slate-800 pt-4">
                <button
                  type="button"
                  onClick={() => setShowEntryModal(false)}
                  className="bg-slate-950 hover:bg-slate-800 text-slate-300 font-semibold px-4 py-2 rounded-lg border border-slate-800 cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="bg-emerald-500 hover:bg-emerald-600 text-slate-950 font-bold px-5 py-2 rounded-lg shadow-sm cursor-pointer"
                >
                  {editingEntry ? "Save Changes" : "Save Entry to Journal"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* QUICK CAPTURE ACTIVITY MODAL */}
      {showQuickCaptureModal && (
        <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-xs flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl w-full max-w-md p-6 space-y-4 shadow-2xl">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div className="flex items-center gap-2">
                <Zap size={18} className="text-amber-400" />
                <h3 className="text-sm font-bold uppercase tracking-wider text-slate-100">Quick Capture Activity</h3>
              </div>
              <button onClick={() => setShowQuickCaptureModal(false)} className="text-slate-400 hover:text-slate-200 cursor-pointer">
                <X size={16} />
              </button>
            </div>

            <p className="text-xs text-slate-400">Select what you are currently working on to create an instant minimal entry:</p>

            <div className="grid grid-cols-2 gap-2 text-xs">
              {[
                "Investigating a case",
                "Working on a task",
                "Threat hunting",
                "Documentation",
                "Meeting",
                "Development",
                "Research",
                "Other"
              ].map((actName) => (
                <button
                  key={actName}
                  onClick={() => handleQuickCapture(actName)}
                  className="bg-slate-950 hover:bg-slate-800 border border-slate-800 hover:border-emerald-500/50 p-3 rounded-xl text-left text-slate-200 font-semibold transition-all cursor-pointer flex items-center gap-2"
                >
                  <div className="w-2 h-2 rounded-full bg-emerald-400"></div>
                  {actName}
                </button>
              ))}
            </div>
          </div>
        </div>
      )}

    </div>
  );
}
