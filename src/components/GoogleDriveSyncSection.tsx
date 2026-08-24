import React, { useState, useEffect } from "react";
import {
  Cloud,
  CloudUpload,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  Folder,
  FileText,
  RefreshCw,
  ExternalLink,
  Settings,
  ShieldCheck,
  FileCode,
  ListFilter,
  UserCheck,
  LogOut,
  Info,
  Clock,
  History,
  Check,
  Sparkles
} from "lucide-react";
import {
  googleSignIn,
  initGoogleDriveAuth,
  logoutGoogleDrive,
  getCachedAccessToken,
  syncCaseReportToGoogleDrive,
  formatFolderName,
  DEFAULT_NAMING_CONFIG,
  FolderNamingConfig,
  CaseRecordDriveMeta,
  DriveAuditTrailRecord,
  DriveSyncArtifact,
  getAuditTrailHistory
} from "../utils/googleDriveSync";
import { User } from "firebase/auth";

interface GoogleDriveSyncSectionProps {
  caseData: {
    caseId: string;
    title: string;
    severity?: string;
    status?: string;
    caseType?: string;
    investigationDate?: string;
    customerId?: string;
  };
  reportContent: {
    markdown?: string;
    htmlText?: string;
    jsonDocument?: object;
  };
  supportingArtifacts?: DriveSyncArtifact[];
  isMasked?: boolean;
  initialDriveMeta?: CaseRecordDriveMeta | null;
  onSyncComplete?: (meta: CaseRecordDriveMeta) => void;
}

export function GoogleDriveSyncSection({
  caseData,
  reportContent,
  supportingArtifacts = [],
  isMasked = true,
  initialDriveMeta = null,
  onSyncComplete
}: GoogleDriveSyncSectionProps) {
  const [currentUser, setCurrentUser] = useState<User | null>(null);
  const [accessToken, setAccessToken] = useState<string | null>(getCachedAccessToken());
  const [isAuthInitializing, setIsAuthInitializing] = useState<boolean>(true);
  const [isSigningIn, setIsSigningIn] = useState<boolean>(false);

  const [syncStatus, setSyncStatus] = useState<
    "NOT_SYNCED" | "SYNCING" | "SUCCESS" | "FAILED" | "PENDING"
  >(() => initialDriveMeta?.syncStatus || "NOT_SYNCED");

  const [driveMeta, setDriveMeta] = useState<CaseRecordDriveMeta | null>(() => initialDriveMeta || null);

  useEffect(() => {
    if (initialDriveMeta) {
      setDriveMeta(initialDriveMeta);
      setSyncStatus(initialDriveMeta.syncStatus || "SUCCESS");
    } else {
      setDriveMeta(null);
      setSyncStatus("NOT_SYNCED");
    }
  }, [caseData.caseId, initialDriveMeta]);
  const [activeAuditRecord, setActiveAuditRecord] = useState<DriveAuditTrailRecord | null>(null);

  const [showConfigModal, setShowConfigModal] = useState<boolean>(false);
  const [showAuditModal, setShowAuditModal] = useState<boolean>(false);

  const [namingConfig, setNamingConfig] = useState<FolderNamingConfig>(() => {
    try {
      const saved = localStorage.getItem("soc_drive_naming_config");
      return saved ? JSON.parse(saved) : DEFAULT_NAMING_CONFIG;
    } catch (e) {
      return DEFAULT_NAMING_CONFIG;
    }
  });

  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [auditHistory, setAuditHistory] = useState<DriveAuditTrailRecord[]>([]);

  // Initialize Firebase Google Auth listener
  useEffect(() => {
    const unsubscribe = initGoogleDriveAuth(
      (user, token) => {
        setCurrentUser(user);
        setAccessToken(token);
        setIsAuthInitializing(false);
      },
      () => {
        setCurrentUser(null);
        setAccessToken(null);
        setIsAuthInitializing(false);
      }
    );

    setAuditHistory(getAuditTrailHistory());
    return () => unsubscribe();
  }, []);

  const handleSaveConfig = () => {
    localStorage.setItem("soc_drive_naming_config", JSON.stringify(namingConfig));
    setShowConfigModal(false);
  };

  const getFriendlyAuthErrorMessage = (error: any): string => {
    if (!error) return "An unexpected authentication error occurred.";
    if (
      error.code === "auth/popup-closed-by-user" ||
      (error.message && error.message.includes("popup-closed-by-user"))
    ) {
      return "The sign-in window was closed before completing authentication. Please keep the window open and complete the Google login to sync your cases.";
    }
    if (
      error.code === "auth/popup-blocked" ||
      (error.message && error.message.includes("popup-blocked"))
    ) {
      return "The Google sign-in popup was blocked by your browser. Please allow popups for this application and try again.";
    }
    if (
      error.code === "auth/cancelled-popup-request" ||
      (error.message && error.message.includes("cancelled-popup-request"))
    ) {
      return "Authentication is already in progress in another window.";
    }
    if (
      error.code === "auth/network-request-failed" ||
      (error.message && error.message.includes("network-request-failed"))
    ) {
      return "Network error. Please check your connection and try again.";
    }
    return error.message || "Failed to sign in with Google.";
  };

  const handleGoogleSignIn = async () => {
    setIsSigningIn(true);
    setErrorMessage(null);
    try {
      const result = await googleSignIn();
      setCurrentUser(result.user);
      setAccessToken(result.accessToken);
    } catch (err: any) {
      setErrorMessage(getFriendlyAuthErrorMessage(err));
    } finally {
      setIsSigningIn(false);
    }
  };

  const handleGoogleSignOut = async () => {
    await logoutGoogleDrive();
    setCurrentUser(null);
    setAccessToken(null);
  };

  const handleTriggerSync = async () => {
    setErrorMessage(null);

    // If no access token, prompt sign-in first
    if (!accessToken) {
      try {
        const result = await googleSignIn();
        setCurrentUser(result.user);
        setAccessToken(result.accessToken);
        await executeSync(result.accessToken, result.user.email || "SOC Analyst");
      } catch (err: any) {
        setErrorMessage(getFriendlyAuthErrorMessage(err));
      }
      return;
    }

    await executeSync(accessToken, currentUser?.email || "SOC Analyst");
  };

  const executeSync = async (token: string, email: string) => {
    setSyncStatus("SYNCING");

    // Prepare default artifacts if none explicitly passed
    const artifactsToUpload: DriveSyncArtifact[] = [...supportingArtifacts];

    // If no custom artifacts passed, create default case artifacts
    if (artifactsToUpload.length === 0) {
      artifactsToUpload.push(
        {
          name: `${caseData.caseId}_IOC_List.csv`,
          category: "Indicators",
          mimeType: "text/csv",
          content: `Type,Value,ThreatLevel,Classification\nHash,247c7d4602c3d941864082e66608298f247e13203f538a7c29367e0e8e89b21d,High,BAD_SHA256\nDomain,evil-example.com,Critical,BAD_DOMAIN\nIP,192.168.1.25,High,BAD_IP`
        },
        {
          name: `${caseData.caseId}_Investigation_Timeline.json`,
          category: "Investigation",
          mimeType: "application/json",
          content: JSON.stringify(
            [
              { timestamp: "2026-08-07T14:10:05Z", event: "PowerShell execution detected", importance: "Critical" },
              { timestamp: "2026-08-07T14:10:12Z", event: "Outbound connection to evil-example.com", importance: "High" }
            ],
            null,
            2
          )
        },
        {
          name: `${caseData.caseId}_Forensic_Package_Summary.txt`,
          category: "Evidence",
          mimeType: "text/plain",
          content: `=== CASE EVIDENCE PACKAGE METADATA ===\nCase ID: ${caseData.caseId}\nGenerated: ${new Date().toISOString()}\nMasking Enforced: ${isMasked ? "YES (BAD_ / PRIVATE_)" : "NO"}\nCollected Items: Process Logs, Memory Dump Hash, EVTX Export`
        }
      );
    }

    try {
      const { meta, auditRecord } = await syncCaseReportToGoogleDrive(
        caseData,
        reportContent,
        artifactsToUpload,
        namingConfig,
        token,
        email
      );

      setActiveAuditRecord(auditRecord);
      setAuditHistory(getAuditTrailHistory());

      if (meta.syncStatus === "SUCCESS") {
        setDriveMeta(meta);
        setSyncStatus("SUCCESS");
        if (onSyncComplete) onSyncComplete(meta);
      } else {
        setSyncStatus("FAILED");
        setErrorMessage(meta.lastErrorMessage || "Google Drive upload failed.");
      }
    } catch (syncErr: any) {
      console.error("[GoogleDriveSync] Error during sync workflow:", syncErr);
      setSyncStatus("FAILED");
      setErrorMessage(syncErr.message || "Google Drive upload failed. Report generation was not impacted.");
    }
  };

  const previewFolderName = formatFolderName(namingConfig.folderTemplate, caseData, namingConfig);

  return (
    <div id="google-drive-sync-section" className="bg-slate-900 border border-slate-800 rounded-xl p-6 text-slate-100 shadow-xl space-y-6">
      {/* HEADER SECTION */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-lg bg-blue-500/10 border border-blue-500/20 flex items-center justify-center text-blue-400">
            <Cloud className="w-5 h-5" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h3 className="text-lg font-semibold text-white">Google Drive Automation</h3>
              {isMasked && (
                <span className="inline-flex items-center gap-1 text-[11px] font-medium px-2 py-0.5 rounded-full bg-emerald-500/10 border border-emerald-500/20 text-emerald-400">
                  <ShieldCheck className="w-3 h-3" /> Sanitized Data Masking Enabled
                </span>
              )}
            </div>
            <p className="text-xs text-slate-400">
              Automated folder hierarchy creation, report versioning, and evidence package sync
            </p>
          </div>
        </div>

        {/* STATUS BADGE */}
        <div className="flex items-center gap-2">
          {syncStatus === "NOT_SYNCED" && (
            <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold bg-slate-800 text-slate-300 border border-slate-700">
              <Clock className="w-3.5 h-3.5 text-slate-400" /> Not Synced
            </span>
          )}
          {syncStatus === "SYNCING" && (
            <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold bg-blue-500/20 text-blue-300 border border-blue-500/30 animate-pulse">
              <RefreshCw className="w-3.5 h-3.5 text-blue-400 animate-spin" /> Syncing to Drive...
            </span>
          )}
          {syncStatus === "SUCCESS" && (
            <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold bg-emerald-500/20 text-emerald-300 border border-emerald-500/30">
              <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" /> Synced
            </span>
          )}
          {syncStatus === "FAILED" && (
            <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold bg-rose-500/20 text-rose-300 border border-rose-500/30">
              <XCircle className="w-3.5 h-3.5 text-rose-400" /> Sync Failed
            </span>
          )}
          {syncStatus === "PENDING" && (
            <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold bg-amber-500/20 text-amber-300 border border-amber-500/30">
              <AlertTriangle className="w-3.5 h-3.5 text-amber-400" /> Sync Pending
            </span>
          )}

          <button
            onClick={() => setShowConfigModal(true)}
            title="Configure Folder Naming & Rules"
            className="p-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 hover:text-white transition-colors border border-slate-700"
          >
            <Settings className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* AUTH STATUS & ACTION BAR */}
      <div className="bg-slate-950/60 rounded-lg p-4 border border-slate-800/80 flex flex-col md:flex-row items-start md:items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          {currentUser ? (
            <div className="flex items-center gap-2">
              <div className="w-8 h-8 rounded-full bg-blue-600/30 border border-blue-500/40 flex items-center justify-center text-xs font-bold text-blue-200">
                {currentUser.email ? currentUser.email.charAt(0).toUpperCase() : "U"}
              </div>
              <div className="text-xs">
                <div className="font-medium text-slate-200 flex items-center gap-1.5">
                  <UserCheck className="w-3.5 h-3.5 text-emerald-400" />
                  {currentUser.email || currentUser.displayName}
                </div>
                <div className="text-slate-400">Google Drive Connected</div>
              </div>
              <button
                onClick={handleGoogleSignOut}
                className="ml-2 text-xs text-slate-400 hover:text-rose-400 underline flex items-center gap-1"
                title="Disconnect Google Account"
              >
                <LogOut className="w-3 h-3" /> Disconnect
              </button>
            </div>
          ) : (
            <div className="flex items-center gap-2">
              <div className="text-xs text-slate-400">Google Drive Account:</div>
              <button
                onClick={handleGoogleSignIn}
                disabled={isSigningIn}
                className="gsi-material-button inline-flex items-center gap-2 px-3 py-1.5 rounded-lg bg-white hover:bg-slate-100 text-slate-900 font-medium text-xs transition-all shadow-sm border border-slate-300"
              >
                <svg className="w-4 h-4" viewBox="0 0 48 48">
                  <path fill="#EA4335" d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z"></path>
                  <path fill="#4285F4" d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z"></path>
                  <path fill="#FBBC05" d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z"></path>
                  <path fill="#34A853" d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z"></path>
                </svg>
                {isSigningIn ? "Connecting..." : "Sign in with Google"}
              </button>
            </div>
          )}
        </div>

        {/* PRIMARY TRIGGER BUTTONS */}
        <div className="flex items-center gap-2 flex-wrap">
          {syncStatus === "NOT_SYNCED" && (
            <button
              onClick={handleTriggerSync}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white font-medium text-xs transition-colors shadow-lg shadow-blue-900/30"
            >
              <CloudUpload className="w-4 h-4" /> Send to Google Drive
            </button>
          )}

          {(syncStatus === "FAILED" || syncStatus === "PENDING") && (
            <button
              onClick={handleTriggerSync}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-amber-600 hover:bg-amber-500 text-white font-medium text-xs transition-colors shadow-lg shadow-amber-900/30"
            >
              <RefreshCw className="w-4 h-4" /> Retry Sync
            </button>
          )}

          {syncStatus === "SUCCESS" && (
            <>
              <button
                onClick={handleTriggerSync}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 font-medium text-xs border border-slate-700 transition-colors"
              >
                <RefreshCw className="w-3.5 h-3.5" /> Re-sync / New Version
              </button>

              {driveMeta?.folderUrl && (
                <a
                  href={driveMeta.folderUrl}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-medium text-xs transition-colors shadow-lg shadow-emerald-900/30"
                >
                  <Folder className="w-4 h-4" /> Open Case Folder <ExternalLink className="w-3 h-3" />
                </a>
              )}

              {driveMeta?.reportFileUrl && (
                <a
                  href={driveMeta.reportFileUrl}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-blue-300 font-medium text-xs border border-slate-700 transition-colors"
                >
                  <FileText className="w-3.5 h-3.5 text-blue-400" /> View Uploaded Report <ExternalLink className="w-3 h-3" />
                </a>
              )}
            </>
          )}

          <button
            onClick={() => setShowAuditModal(true)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 font-medium text-xs border border-slate-700 transition-colors"
          >
            <History className="w-3.5 h-3.5" /> Audit Log
          </button>
        </div>
      </div>

      {/* ERROR MESSAGE DISPLAY */}
      {errorMessage && (
        <div className="bg-rose-500/10 border border-rose-500/30 rounded-lg p-3 text-xs text-rose-300 flex items-start gap-2">
          <XCircle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
          <div>
            <div className="font-semibold text-rose-200">Google Drive Sync Failed</div>
            <div>{errorMessage}</div>
          </div>
        </div>
      )}

      {/* SUCCESS CONFIRMATION & TARGET FOLDER STRUCTURE */}
      {syncStatus === "SUCCESS" && (
        <div className="bg-emerald-500/10 border border-emerald-500/30 rounded-lg p-4 text-xs text-emerald-200 space-y-3">
          <div className="flex items-center gap-2 font-semibold text-emerald-300 text-sm">
            <CheckCircle2 className="w-5 h-5 text-emerald-400" /> Case report & artifacts uploaded successfully
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-2 text-slate-300 border-t border-emerald-500/20">
            <div>
              <span className="text-slate-400">Drive Folder:</span>{" "}
              <span className="font-mono text-emerald-300">{driveMeta?.folderName}</span>
            </div>
            <div>
              <span className="text-slate-400">Last Synchronized:</span>{" "}
              <span>{driveMeta?.lastSyncTime ? new Date(driveMeta.lastSyncTime).toLocaleString() : "Just now"}</span>
            </div>
            <div>
              <span className="text-slate-400">Report Status:</span>{" "}
              <span className="text-emerald-400 font-semibold">SUCCESS (v{driveMeta?.version || 1})</span>
            </div>
            <div>
              <span className="text-slate-400">Artifacts Uploaded:</span>{" "}
              <span>{driveMeta?.uploadedArtifactsCount || 0} files verified</span>
            </div>
          </div>
        </div>
      )}

      {/* REQUIREMENT #16: FINAL STATE VERIFICATION CHECKLIST */}
      <div className="bg-slate-950/80 rounded-lg p-4 border border-slate-800 space-y-3">
        <div className="text-xs font-semibold text-slate-300 uppercase tracking-wider flex items-center justify-between">
          <span>Synchronization Verification Protocol</span>
          <span className="text-[10px] text-slate-500 font-mono">IDEMPOTENT DRIVE SYNC</span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2 text-xs">
          <div className={`flex items-center gap-2 p-2 rounded border ${reportContent.markdown || reportContent.htmlText ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-300" : "bg-slate-900 border-slate-800 text-slate-500"}`}>
            <Check className={`w-3.5 h-3.5 ${reportContent.markdown || reportContent.htmlText ? "text-emerald-400" : "text-slate-600"}`} />
            <span>CASE REPORT GENERATED</span>
          </div>

          <div className={`flex items-center gap-2 p-2 rounded border ${activeAuditRecord?.checkpoints.folderCreatedOrFound ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-300" : "bg-slate-900 border-slate-800 text-slate-500"}`}>
            <Check className={`w-3.5 h-3.5 ${activeAuditRecord?.checkpoints.folderCreatedOrFound ? "text-emerald-400" : "text-slate-600"}`} />
            <span>DRIVE FOLDER CREATED/FOUND</span>
          </div>

          <div className={`flex items-center gap-2 p-2 rounded border ${activeAuditRecord?.checkpoints.reportUploaded ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-300" : "bg-slate-900 border-slate-800 text-slate-500"}`}>
            <Check className={`w-3.5 h-3.5 ${activeAuditRecord?.checkpoints.reportUploaded ? "text-emerald-400" : "text-slate-600"}`} />
            <span>REPORT UPLOADED</span>
          </div>

          <div className={`flex items-center gap-2 p-2 rounded border ${activeAuditRecord?.checkpoints.artifactsUploaded ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-300" : "bg-slate-900 border-slate-800 text-slate-500"}`}>
            <Check className={`w-3.5 h-3.5 ${activeAuditRecord?.checkpoints.artifactsUploaded ? "text-emerald-400" : "text-slate-600"}`} />
            <span>ARTIFACTS UPLOADED</span>
          </div>

          <div className={`flex items-center gap-2 p-2 rounded border ${activeAuditRecord?.checkpoints.uploadVerified ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-300" : "bg-slate-900 border-slate-800 text-slate-500"}`}>
            <Check className={`w-3.5 h-3.5 ${activeAuditRecord?.checkpoints.uploadVerified ? "text-emerald-400" : "text-slate-600"}`} />
            <span>UPLOAD VERIFIED</span>
          </div>

          <div className={`flex items-center gap-2 p-2 rounded border ${syncStatus === "SUCCESS" ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-300" : "bg-slate-900 border-slate-800 text-slate-500"}`}>
            <Check className={`w-3.5 h-3.5 ${syncStatus === "SUCCESS" ? "text-emerald-400" : "text-slate-600"}`} />
            <span>CASE SYNCHRONIZED</span>
          </div>
        </div>
      </div>

      {/* TARGET SUBFOLDER HIERARCHY PREVIEW */}
      <div className="bg-slate-950/40 rounded-lg p-3 border border-slate-800/80 text-xs space-y-2">
        <div className="text-slate-400 font-medium flex items-center justify-between">
          <span>Target Google Drive Folder Hierarchy:</span>
          <span className="font-mono text-slate-500">Root: {namingConfig.rootFolderName}</span>
        </div>

        <div className="font-mono text-slate-300 pl-2 space-y-1 bg-slate-900/80 p-2.5 rounded border border-slate-800">
          <div className="text-blue-400 font-semibold flex items-center gap-1.5">
            <Folder className="w-3.5 h-3.5" /> {previewFolderName}
          </div>
          <div className="pl-4 text-slate-400 flex items-center gap-1.5">
            <Folder className="w-3 h-3 text-amber-400" /> Case Report/ <span className="text-[10px] text-slate-500">({caseData.caseId}_Final_Report.md)</span>
          </div>
          <div className="pl-4 text-slate-400 flex items-center gap-1.5">
            <Folder className="w-3 h-3 text-amber-400" /> Evidence/ <span className="text-[10px] text-slate-500">(EVTX, forensic packages)</span>
          </div>
          <div className="pl-4 text-slate-400 flex items-center gap-1.5">
            <Folder className="w-3 h-3 text-amber-400" /> Investigation/ <span className="text-[10px] text-slate-500">(Notes, timeline JSON, query logs)</span>
          </div>
          <div className="pl-4 text-slate-400 flex items-center gap-1.5">
            <Folder className="w-3 h-3 text-amber-400" /> Indicators/ <span className="text-[10px] text-slate-500">(IOC CSVs, hashes, domain lists)</span>
          </div>
          <div className="pl-4 text-slate-400 flex items-center gap-1.5">
            <Folder className="w-3 h-3 text-amber-400" /> Attachments/ <span className="text-[10px] text-slate-500">(Supporting reports, raw attachments)</span>
          </div>
        </div>
      </div>

      {/* CONFIGURATION MODAL */}
      {showConfigModal && (
        <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-700 rounded-xl max-w-lg w-full p-6 text-slate-100 shadow-2xl space-y-5">
            <div className="flex items-center justify-between pb-3 border-b border-slate-800">
              <div className="flex items-center gap-2 font-semibold text-white">
                <Settings className="w-5 h-5 text-blue-400" /> Folder Naming Configuration
              </div>
              <button
                onClick={() => setShowConfigModal(false)}
                className="text-slate-400 hover:text-white text-lg font-bold"
              >
                ×
              </button>
            </div>

            <div className="space-y-4 text-xs">
              <div>
                <label className="block text-slate-300 font-medium mb-1">Root Folder Name</label>
                <input
                  type="text"
                  value={namingConfig.rootFolderName}
                  onChange={(e) => setNamingConfig({ ...namingConfig, rootFolderName: e.target.value })}
                  className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded text-slate-200 focus:outline-none focus:border-blue-500"
                  placeholder="Security Cases"
                />
              </div>

              <div>
                <label className="block text-slate-300 font-medium mb-1">
                  Folder Name Template
                </label>
                <input
                  type="text"
                  value={namingConfig.folderTemplate}
                  onChange={(e) => setNamingConfig({ ...namingConfig, folderTemplate: e.target.value })}
                  className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded text-slate-200 focus:outline-none focus:border-blue-500 font-mono"
                  placeholder="{CASE_ID} - {CASE_TITLE}"
                />
                <p className="text-[11px] text-slate-400 mt-1">
                  Available Variables: <code className="text-blue-400">{`{CASE_ID}`}</code>, <code className="text-blue-400">{`{CASE_TITLE}`}</code>, <code className="text-blue-400">{`{SEVERITY}`}</code>, <code className="text-blue-400">{`{STATUS}`}</code>, <code className="text-blue-400">{`{CASE_TYPE}`}</code>, <code className="text-blue-400">{`{INVESTIGATION_DATE}`}</code>, <code className="text-blue-400">{`{CUSTOMER_ID}`}</code>
                </p>
              </div>

              <div className="bg-slate-950 p-3 rounded border border-slate-800 space-y-1">
                <div className="text-slate-400 font-medium">Live Template Preview:</div>
                <div className="font-mono text-emerald-400 font-semibold">
                  {namingConfig.rootFolderName} / {previewFolderName}
                </div>
              </div>
            </div>

            <div className="flex justify-end gap-2 pt-2 border-t border-slate-800">
              <button
                onClick={() => setShowConfigModal(false)}
                className="px-4 py-2 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-medium"
              >
                Cancel
              </button>
              <button
                onClick={handleSaveConfig}
                className="px-4 py-2 rounded bg-blue-600 hover:bg-blue-500 text-white text-xs font-medium"
              >
                Save Settings
              </button>
            </div>
          </div>
        </div>
      )}

      {/* AUDIT LOG MODAL */}
      {showAuditModal && (
        <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-700 rounded-xl max-w-2xl w-full p-6 text-slate-100 shadow-2xl space-y-4 max-h-[85vh] flex flex-col">
            <div className="flex items-center justify-between pb-3 border-b border-slate-800">
              <div className="flex items-center gap-2 font-semibold text-white">
                <History className="w-5 h-5 text-blue-400" /> Google Drive Sync Audit Trail
              </div>
              <button
                onClick={() => setShowAuditModal(false)}
                className="text-slate-400 hover:text-white text-lg font-bold"
              >
                ×
              </button>
            </div>

            <div className="overflow-y-auto space-y-3 flex-1 pr-1 text-xs">
              {auditHistory.length === 0 ? (
                <div className="text-center py-8 text-slate-500">No synchronization audit logs found yet.</div>
              ) : (
                auditHistory.map((rec) => (
                  <div key={rec.id} className="bg-slate-950 p-3.5 rounded-lg border border-slate-800 space-y-2">
                    <div className="flex items-center justify-between">
                      <div className="font-semibold text-slate-200 flex items-center gap-2">
                        <span className="font-mono text-blue-400">{rec.caseId}</span> - {rec.caseTitle}
                      </div>
                      <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${rec.status === "SUCCESS" ? "bg-emerald-500/20 text-emerald-300" : "bg-rose-500/20 text-rose-300"}`}>
                        {rec.status}
                      </span>
                    </div>

                    <div className="grid grid-cols-2 gap-2 text-slate-400 text-[11px]">
                      <div>User: {rec.userEmail}</div>
                      <div>Timestamp: {new Date(rec.timestamp).toLocaleString()}</div>
                      <div>Folder: {rec.folderName}</div>
                      <div>Folder ID: <span className="font-mono text-slate-300">{rec.folderId}</span></div>
                    </div>

                    {rec.uploadedFiles.length > 0 && (
                      <div className="pt-2 border-t border-slate-900 space-y-1">
                        <div className="text-slate-400 font-medium">Uploaded Files ({rec.uploadedFiles.length}):</div>
                        <div className="space-y-1 max-h-28 overflow-y-auto pl-2 border-l border-slate-800">
                          {rec.uploadedFiles.map((f) => (
                            <div key={f.fileId} className="flex items-center justify-between font-mono text-[11px] text-slate-300">
                              <span className="truncate max-w-[280px]">[{f.category}] {f.name} ({f.version})</span>
                              {f.url && (
                                <a href={f.url} target="_blank" rel="noreferrer" className="text-blue-400 hover:underline flex items-center gap-1">
                                  View <ExternalLink className="w-2.5 h-2.5" />
                                </a>
                              )}
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                ))
              )}
            </div>

            <div className="pt-3 border-t border-slate-800 flex justify-end">
              <button
                onClick={() => setShowAuditModal(false)}
                className="px-4 py-2 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-medium"
              >
                Close Audit Log
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
