import React, { useState } from "react";
import { 
  ShieldCheck, 
  ShieldAlert, 
  RefreshCw, 
  FolderGit2, 
  FileText, 
  Hash, 
  CheckCircle2, 
  AlertTriangle, 
  Clock, 
  UserCheck, 
  Layers, 
  ExternalLink,
  History,
  Lock
} from "lucide-react";
import { 
  getStoredApprovedLists, 
  saveStoredApprovedLists, 
  validateAndCreateSnapshot, 
  getSnapshots, 
  getApprovedListAuditEvents,
  ApprovedListFileMetadata,
  ApprovedListType,
  ApprovedListSnapshot,
  ApprovedListChangeEvent
} from "../utils/approvedListRepository";

interface ApprovedListWorkspaceModalProps {
  isOpen: boolean;
  onClose: () => void;
  onValidationSuccess: (snapshot: ApprovedListSnapshot) => void;
  currentValidationState: {
    status: "VALIDATED" | "VALIDATION_FAILED" | "PENDING" | "REFRESHING";
    snapshotId?: string;
    validatedAt?: string;
    errorReason?: string;
  };
  onTriggerValidation: () => void;
}

export const ApprovedListWorkspaceModal: React.FC<ApprovedListWorkspaceModalProps> = ({
  isOpen,
  onClose,
  onValidationSuccess,
  currentValidationState,
  onTriggerValidation
}) => {
  const [activeTab, setActiveTab] = useState<"current" | "snapshots" | "audit">("current");
  const [selectedListKey, setSelectedListKey] = useState<ApprovedListType>("Approved_Domains");
  const [isRefreshing, setIsRefreshing] = useState(false);

  if (!isOpen) return null;

  const lists = getStoredApprovedLists();
  const snapshots = getSnapshots();
  const auditEvents = getApprovedListAuditEvents();
  const activeListMeta = lists[selectedListKey];

  const handleRefreshFromDrive = () => {
    setIsRefreshing(true);
    setTimeout(() => {
      // Simulate sync with Google Drive
      const result = validateAndCreateSnapshot("INVESTIGATION-MANUAL-REFRESH");
      setIsRefreshing(false);
      if (result.success && result.snapshot) {
        onValidationSuccess(result.snapshot);
      }
      onTriggerValidation();
    }, 800);
  };

  return (
    <div className="fixed inset-0 z-50 bg-slate-900/70 backdrop-blur-sm flex items-center justify-center p-4">
      <div className="bg-white dark:bg-slate-900 rounded-2xl shadow-2xl border border-slate-200 dark:border-slate-800 w-full max-w-5xl max-h-[90vh] flex flex-col overflow-hidden">
        
        {/* Header */}
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between bg-slate-50 dark:bg-slate-900/50">
          <div className="flex items-center space-x-3">
            <div className="p-2 bg-indigo-50 dark:bg-indigo-950/50 rounded-xl text-indigo-600 dark:text-indigo-400">
              <FolderGit2 className="w-6 h-6" />
            </div>
            <div>
              <h2 className="text-lg font-bold text-slate-900 dark:text-white flex items-center space-x-2">
                <span>Google Drive Approved List Repository & Gate</span>
                <span className="text-xs px-2 py-0.5 bg-emerald-100 text-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-300 rounded-full font-medium">
                  Authoritative Sync
                </span>
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Mandatory pre-investigation validation gate backed by Google Drive immutable snapshots.
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 text-sm font-medium px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700"
          >
            Close
          </button>
        </div>

        {/* Status Banner */}
        <div className={`px-6 py-3 border-b flex items-center justify-between text-sm ${
          currentValidationState.status === "VALIDATED" 
            ? "bg-emerald-50 dark:bg-emerald-950/30 border-emerald-200 dark:border-emerald-800/50 text-emerald-900 dark:text-emerald-200"
            : "bg-rose-50 dark:bg-rose-950/30 border-rose-200 dark:border-rose-800/50 text-rose-900 dark:text-rose-200"
        }`}>
          <div className="flex items-center space-x-3">
            {currentValidationState.status === "VALIDATED" ? (
              <ShieldCheck className="w-5 h-5 text-emerald-600 dark:text-emerald-400 shrink-0" />
            ) : (
              <ShieldAlert className="w-5 h-5 text-rose-600 dark:text-rose-400 shrink-0" />
            )}
            <div>
              <span className="font-semibold">
                {currentValidationState.status === "VALIDATED" ? "Approved List Gate: VALIDATED" : "Approved List Gate: VALIDATION FAILED"}
              </span>
              <span className="ml-2 text-xs opacity-80">
                {currentValidationState.snapshotId && `Snapshot: ${currentValidationState.snapshotId}`}
                {currentValidationState.validatedAt && ` • Validated: ${new Date(currentValidationState.validatedAt).toLocaleTimeString()}`}
              </span>
              {currentValidationState.errorReason && (
                <div className="text-xs text-rose-700 dark:text-rose-300 mt-0.5 font-mono">
                  Reason: {currentValidationState.errorReason}
                </div>
              )}
            </div>
          </div>
          <div className="flex items-center space-x-2">
            <button
              onClick={handleRefreshFromDrive}
              disabled={isRefreshing}
              className="px-3 py-1.5 bg-white dark:bg-slate-800 hover:bg-slate-100 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-600 flex items-center space-x-1.5 shadow-sm transition-colors"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${isRefreshing ? "animate-spin" : ""}`} />
              <span>{isRefreshing ? "Syncing Drive..." : "Refresh & Re-validate"}</span>
            </button>
          </div>
        </div>

        {/* Navigation Tabs */}
        <div className="flex border-b border-slate-200 dark:border-slate-800 px-6 bg-slate-50/50 dark:bg-slate-900/30">
          <button
            onClick={() => setActiveTab("current")}
            className={`py-3 px-4 text-sm font-medium border-b-2 transition-colors flex items-center space-x-2 ${
              activeTab === "current"
                ? "border-indigo-600 text-indigo-600 dark:text-indigo-400"
                : "border-transparent text-slate-600 dark:text-slate-400 hover:text-slate-900"
            }`}
          >
            <FolderGit2 className="w-4 h-4" />
            <span>Repository Files & Metadata</span>
          </button>
          <button
            onClick={() => setActiveTab("snapshots")}
            className={`py-3 px-4 text-sm font-medium border-b-2 transition-colors flex items-center space-x-2 ${
              activeTab === "snapshots"
                ? "border-indigo-600 text-indigo-600 dark:text-indigo-400"
                : "border-transparent text-slate-600 dark:text-slate-400 hover:text-slate-900"
            }`}
          >
            <Layers className="w-4 h-4" />
            <span>Investigation Snapshots ({snapshots.length})</span>
          </button>
          <button
            onClick={() => setActiveTab("audit")}
            className={`py-3 px-4 text-sm font-medium border-b-2 transition-colors flex items-center space-x-2 ${
              activeTab === "audit"
                ? "border-indigo-600 text-indigo-600 dark:text-indigo-400"
                : "border-transparent text-slate-600 dark:text-slate-400 hover:text-slate-900"
            }`}
          >
            <History className="w-4 h-4" />
            <span>Change Audit Trail ({auditEvents.length})</span>
          </button>
        </div>

        {/* Body Content */}
        <div className="flex-1 overflow-y-auto p-6 bg-slate-50/30 dark:bg-slate-950/20">
          {activeTab === "current" && (
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
              {/* Left Column: List Selector */}
              <div className="bg-white dark:bg-slate-800/80 rounded-xl border border-slate-200 dark:border-slate-700 p-4 shadow-sm space-y-2">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 px-2">
                  SOC Knowledge Repository / Current
                </h3>
                <div className="space-y-1">
                  {(Object.keys(lists) as ApprovedListType[]).map((key) => {
                    const item = lists[key];
                    const isSelected = selectedListKey === key;
                    return (
                      <button
                        key={key}
                        onClick={() => setSelectedListKey(key)}
                        className={`w-full text-left px-3 py-2.5 rounded-lg text-sm font-medium flex items-center justify-between transition-colors ${
                          isSelected
                            ? "bg-indigo-50 dark:bg-indigo-950/60 text-indigo-900 dark:text-indigo-200 border border-indigo-200 dark:border-indigo-800"
                            : "hover:bg-slate-100 dark:hover:bg-slate-700/50 text-slate-700 dark:text-slate-300"
                        }`}
                      >
                        <div className="flex items-center space-x-2.5 truncate">
                          <FileText className={`w-4 h-4 shrink-0 ${isSelected ? "text-indigo-600 dark:text-indigo-400" : "text-slate-400"}`} />
                          <span className="truncate">{item.fileName}</span>
                        </div>
                        <span className="text-xs font-mono bg-slate-200 dark:bg-slate-700 text-slate-700 dark:text-slate-300 px-1.5 py-0.5 rounded shrink-0">
                          v{item.version}
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Right Columns: Metadata & Entries Inspector */}
              <div className="lg:col-span-2 space-y-6">
                {activeListMeta && (
                  <div className="bg-white dark:bg-slate-800/80 rounded-xl border border-slate-200 dark:border-slate-700 p-6 shadow-sm space-y-6">
                    <div className="flex items-start justify-between border-b border-slate-200 dark:border-slate-700 pb-4">
                      <div>
                        <h4 className="text-base font-bold text-slate-900 dark:text-white flex items-center space-x-2">
                          <span>{activeListMeta.fileName}</span>
                          <span className="text-xs px-2 py-0.5 bg-indigo-100 text-indigo-800 dark:bg-indigo-950 dark:text-indigo-300 rounded font-mono">
                            v{activeListMeta.version}
                          </span>
                        </h4>
                        <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                          {activeListMeta.changeDescription}
                        </p>
                      </div>
                      <span className="px-2.5 py-1 text-xs font-semibold rounded-full bg-emerald-100 text-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-300 flex items-center space-x-1">
                        <CheckCircle2 className="w-3.5 h-3.5" />
                        <span>{activeListMeta.approvalStatus}</span>
                      </span>
                    </div>

                    {/* Metadata Grid */}
                    <div className="grid grid-cols-2 md:grid-cols-3 gap-4 text-xs">
                      <div className="bg-slate-50 dark:bg-slate-900/50 p-3 rounded-lg border border-slate-200 dark:border-slate-700/60">
                        <span className="text-slate-400 block mb-1">Effective From</span>
                        <span className="font-medium text-slate-800 dark:text-slate-200 flex items-center space-x-1">
                          <Clock className="w-3.5 h-3.5 text-slate-400" />
                          <span>{new Date(activeListMeta.effectiveFrom).toLocaleString()}</span>
                        </span>
                      </div>
                      <div className="bg-slate-50 dark:bg-slate-900/50 p-3 rounded-lg border border-slate-200 dark:border-slate-700/60">
                        <span className="text-slate-400 block mb-1">Review Due Date</span>
                        <span className="font-medium text-slate-800 dark:text-slate-200 flex items-center space-x-1">
                          <Clock className="w-3.5 h-3.5 text-amber-500" />
                          <span>{new Date(activeListMeta.expirationTimestamp).toLocaleDateString()}</span>
                        </span>
                      </div>
                      <div className="bg-slate-50 dark:bg-slate-900/50 p-3 rounded-lg border border-slate-200 dark:border-slate-700/60">
                        <span className="text-slate-400 block mb-1">Owner & Approver</span>
                        <span className="font-medium text-slate-800 dark:text-slate-200 flex items-center space-x-1">
                          <UserCheck className="w-3.5 h-3.5 text-indigo-500" />
                          <span>{activeListMeta.approver}</span>
                        </span>
                      </div>
                      <div className="bg-slate-50 dark:bg-slate-900/50 p-3 rounded-lg border border-slate-200 dark:border-slate-700/60">
                        <span className="text-slate-400 block mb-1">Previous Version</span>
                        <span className="font-mono font-medium text-slate-800 dark:text-slate-200">
                          {activeListMeta.previousVersion}
                        </span>
                      </div>
                      <div className="bg-slate-50 dark:bg-slate-900/50 p-3 rounded-lg border border-slate-200 dark:border-slate-700/60 col-span-2">
                        <span className="text-slate-400 block mb-1">Google Drive File ID</span>
                        <span className="font-mono text-indigo-600 dark:text-indigo-400 truncate block">
                          {activeListMeta.googleDriveFileId}
                        </span>
                      </div>
                    </div>

                    {/* SHA-256 Integrity Hash */}
                    <div className="bg-slate-900 text-slate-200 p-3.5 rounded-xl font-mono text-xs flex items-center justify-between">
                      <div className="flex items-center space-x-2 truncate">
                        <Hash className="w-4 h-4 text-emerald-400 shrink-0" />
                        <span className="truncate">SHA-256: {activeListMeta.sha256Hash}</span>
                      </div>
                      <span className="px-2 py-0.5 bg-emerald-950 text-emerald-400 rounded text-[10px] uppercase font-bold shrink-0">
                        Verified Valid
                      </span>
                    </div>

                    {/* Entries List Preview */}
                    <div>
                      <h5 className="text-xs font-semibold text-slate-500 dark:text-slate-400 uppercase tracking-wider mb-2">
                        Normalized Allowlist Entries ({activeListMeta.entries.length})
                      </h5>
                      <div className="bg-slate-50 dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-700 p-3 max-h-48 overflow-y-auto space-y-1 font-mono text-xs">
                        {activeListMeta.entries.map((entry, idx) => (
                          <div key={idx} className="flex items-center justify-between text-slate-700 dark:text-slate-300 py-1 px-2 hover:bg-slate-200/50 dark:hover:bg-slate-800 rounded">
                            <span>{entry}</span>
                            <span className="text-[10px] text-emerald-600 dark:text-emerald-400 bg-emerald-50 dark:bg-emerald-950/60 px-1.5 py-0.5 rounded">
                              APPROVED
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}

          {activeTab === "snapshots" && (
            <div className="space-y-4">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                  Immutable Investigation Snapshots
                </h3>
                <span className="text-xs text-slate-500">
                  Each investigation freezes the approved list state at startup to guarantee reproducibility.
                </span>
              </div>
              <div className="space-y-3">
                {snapshots.map((snap, i) => (
                  <div key={i} className="bg-white dark:bg-slate-800 rounded-xl border border-slate-200 dark:border-slate-700 p-4 shadow-sm flex items-center justify-between">
                    <div className="space-y-1">
                      <div className="flex items-center space-x-2">
                        <Lock className="w-4 h-4 text-indigo-600 dark:text-indigo-400" />
                        <span className="font-bold text-sm text-slate-900 dark:text-white">{snap.snapshotId}</span>
                        <span className="text-xs bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300 px-2 py-0.5 rounded-full font-medium">
                          {snap.validationResult}
                        </span>
                      </div>
                      <p className="text-xs text-slate-500 dark:text-slate-400">
                        Retrieved & Validated at: {new Date(snap.validatedAt).toLocaleString()} {snap.investigationId ? `• Investigation: ${snap.investigationId}` : ""}
                      </p>
                    </div>
                    <div className="text-right text-xs text-slate-600 dark:text-slate-300 font-mono">
                      {Object.keys(snap.lists).length} lists indexed
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {activeTab === "audit" && (
            <div className="space-y-4">
              <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                Approved List Change Audit Trail
              </h3>
              <div className="space-y-3">
                {auditEvents.map((evt, idx) => (
                  <div key={idx} className="bg-white dark:bg-slate-800 rounded-xl border border-slate-200 dark:border-slate-700 p-4 shadow-sm space-y-2">
                    <div className="flex items-center justify-between">
                      <div className="flex items-center space-x-2">
                        <span className="text-xs font-mono font-bold text-indigo-600 dark:text-indigo-400">{evt.eventId}</span>
                        <span className="text-xs font-semibold text-slate-800 dark:text-slate-200 bg-slate-100 dark:bg-slate-700 px-2 py-0.5 rounded">
                          {evt.listType}
                        </span>
                      </div>
                      <span className="text-xs text-slate-500">
                        {new Date(evt.changedAt).toLocaleString()} by {evt.changedBy}
                      </span>
                    </div>
                    <div className="grid grid-cols-2 gap-4 text-xs font-mono bg-slate-50 dark:bg-slate-900 p-2.5 rounded-lg border border-slate-200 dark:border-slate-700">
                      <div>
                        <span className="text-slate-400 block">Previous (v{evt.previousVersion})</span>
                        <span className="truncate block text-slate-600 dark:text-slate-400">{evt.previousHash}</span>
                      </div>
                      <div>
                        <span className="text-slate-400 block">New (v{evt.newVersion})</span>
                        <span className="truncate block text-emerald-600 dark:text-emerald-400">{evt.newHash}</span>
                      </div>
                    </div>
                    <p className="text-xs text-slate-600 dark:text-slate-300">
                      <strong>Impact:</strong> {evt.investigationImpact}
                    </p>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="px-6 py-4 border-t border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/50 flex items-center justify-between">
          <span className="text-xs text-slate-500 dark:text-slate-400">
            Authoritative Google Drive Repository Path: <code className="font-mono">SOC Knowledge Repository / Approved Lists / Current</code>
          </span>
          <button
            onClick={onClose}
            className="px-4 py-2 bg-indigo-600 hover:bg-indigo-700 text-white text-sm font-medium rounded-xl shadow-sm transition-colors"
          >
            Done
          </button>
        </div>

      </div>
    </div>
  );
};
