import React, { useState, useEffect } from "react";
import { CloudUpload, CheckCircle2, XCircle, AlertTriangle, HardDrive, History, ArrowRight, RefreshCcw, Database, Shield, X, Check } from "lucide-react";
import { getSyncManifest, connectGoogleDrive, performFullSync, SyncManifest } from "../utils/googleDriveSync";

export const GoogleDriveSyncModal = ({ onClose }: { onClose: () => void }) => {
  const [manifest, setManifest] = useState<SyncManifest>(getSyncManifest());
  const [isSyncing, setIsSyncing] = useState(false);
  const [logs, setLogs] = useState<string[]>([]);
  const [activeTab, setActiveTab] = useState<"STATUS" | "HISTORY">("STATUS");

  useEffect(() => {
    const handleUpdate = () => setManifest(getSyncManifest());
    window.addEventListener('sync-manifest-updated', handleUpdate);
    return () => window.removeEventListener('sync-manifest-updated', handleUpdate);
  }, []);

  const handleConnect = () => {
    connectGoogleDrive();
  };

  const handleSync = async () => {
    if (!manifest.google_drive_connected) return;
    setIsSyncing(true);
    setLogs([]);
    setActiveTab("STATUS");
    
    await performFullSync((msg) => {
      setLogs(prev => [...prev, msg]);
    });
    
    setIsSyncing(false);
  };

  return (
    <div className="fixed inset-0 z-[100] flex items-center justify-center bg-slate-950/80 backdrop-blur-sm p-4 animate-in fade-in duration-200">
      <div className="bg-slate-900 border border-slate-700 rounded-xl shadow-2xl w-full max-w-2xl flex flex-col overflow-hidden max-h-[85vh]">
        <div className="flex items-center justify-between p-5 bg-slate-900/80 border-b border-slate-800">
          <div className="flex items-center gap-3">
            <div className={`p-2 rounded-lg ${manifest.google_drive_connected ? 'bg-indigo-500/20 text-indigo-400' : 'bg-slate-800 text-slate-400'}`}>
              <HardDrive size={20} />
            </div>
            <div>
              <h2 className="text-lg font-bold text-white flex items-center gap-2">
                Google Drive Synchronization
              </h2>
              <p className="text-sm text-slate-400">Save and sync application repository and YARA-L rules</p>
            </div>
          </div>
          <button onClick={onClose} className="p-2 text-slate-400 hover:text-white bg-slate-800 hover:bg-slate-700 rounded-lg transition-colors">
            <X size={16} />
          </button>
        </div>

        <div className="flex border-b border-slate-800">
          <button 
            onClick={() => setActiveTab("STATUS")} 
            className={`flex-1 py-3 text-sm font-bold border-b-2 transition-colors ${activeTab === "STATUS" ? 'border-indigo-500 text-indigo-400 bg-indigo-500/5' : 'border-transparent text-slate-400 hover:bg-slate-800'}`}
          >
            Sync Dashboard
          </button>
          <button 
            onClick={() => setActiveTab("HISTORY")} 
            className={`flex-1 py-3 text-sm font-bold border-b-2 transition-colors ${activeTab === "HISTORY" ? 'border-indigo-500 text-indigo-400 bg-indigo-500/5' : 'border-transparent text-slate-400 hover:bg-slate-800'}`}
          >
            Sync History
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-6">
          {activeTab === "STATUS" && (
            <div className="space-y-6">
              {!manifest.google_drive_connected ? (
                <div className="flex flex-col items-center justify-center p-8 bg-slate-800/50 border border-slate-700 rounded-xl text-center">
                  <div className="p-4 bg-slate-800 rounded-full mb-4 border border-slate-700">
                    <HardDrive size={32} className="text-slate-400" />
                  </div>
                  <h3 className="text-lg font-bold text-white mb-2">Google Drive is not connected.</h3>
                  <p className="text-slate-400 text-sm max-w-sm mb-6">Connect Google Drive to save and synchronize your application repository and YARA-L rules for offline-first protection.</p>
                  <button onClick={handleConnect} className="px-6 py-2.5 bg-white hover:bg-slate-200 text-slate-900 font-bold rounded-lg transition-colors shadow-sm flex items-center gap-2">
                    Connect Google Drive
                  </button>
                </div>
              ) : (
                <>
                  <div className="grid grid-cols-2 gap-4">
                    <div className="bg-slate-800/50 border border-slate-700 rounded-xl p-5 flex flex-col items-center justify-center text-center gap-2">
                      <Database size={24} className={manifest.sync_status === 'SYNCED' ? 'text-emerald-400' : manifest.sync_status === 'CHANGES_PENDING' ? 'text-amber-400' : 'text-indigo-400'} />
                      <h4 className="text-sm font-bold text-slate-300">Local Repository</h4>
                      <div className="flex items-center gap-1.5 text-xs font-mono font-bold bg-slate-900 px-2 py-1 rounded border border-slate-800">
                        <Check size={12} className="text-emerald-500" /> Saved
                      </div>
                      <p className="text-[10px] text-slate-500 mt-2 uppercase tracking-wide">YARA-L Rules: {manifest.yara_l_rule_count}</p>
                    </div>
                    
                    <div className="bg-slate-800/50 border border-slate-700 rounded-xl p-5 flex flex-col items-center justify-center text-center gap-2">
                      <HardDrive size={24} className="text-indigo-400" />
                      <h4 className="text-sm font-bold text-slate-300">Google Drive</h4>
                      {manifest.sync_status === 'SYNCED' && (
                        <div className="flex items-center gap-1.5 text-xs font-mono font-bold bg-emerald-500/10 text-emerald-400 px-2 py-1 rounded border border-emerald-500/20">
                          <CheckCircle2 size={12} /> Synced
                        </div>
                      )}
                      {manifest.sync_status === 'CHANGES_PENDING' && (
                        <div className="flex items-center gap-1.5 text-xs font-mono font-bold bg-amber-500/10 text-amber-400 px-2 py-1 rounded border border-amber-500/20">
                          <AlertTriangle size={12} /> Pending Sync
                        </div>
                      )}
                      {manifest.sync_status === 'SYNCING' && (
                        <div className="flex items-center gap-1.5 text-xs font-mono font-bold bg-sky-500/10 text-sky-400 px-2 py-1 rounded border border-sky-500/20">
                          <RefreshCcw size={12} className="animate-spin" /> Syncing...
                        </div>
                      )}
                      <p className="text-[10px] text-slate-500 mt-2 uppercase tracking-wide">
                        {manifest.last_sync_timestamp ? `Last Sync: ${new Date(manifest.last_sync_timestamp).toLocaleString()}` : 'Never synced'}
                      </p>
                    </div>
                  </div>
                  
                  {manifest.pending_changes > 0 && !isSyncing && (
                    <div className="p-4 bg-amber-500/10 border border-amber-500/20 rounded-xl flex items-start gap-3">
                      <AlertTriangle size={18} className="text-amber-400 mt-0.5" />
                      <div>
                        <h4 className="text-sm font-bold text-amber-400">Pending Changes Detected</h4>
                        <p className="text-xs text-amber-200 mt-1 opacity-80">You have {manifest.pending_changes} local repository changes that have not been saved to Google Drive.</p>
                      </div>
                    </div>
                  )}

                  <div className="space-y-3">
                    <button 
                      onClick={handleSync}
                      disabled={isSyncing}
                      className="w-full py-3 px-4 bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white font-bold rounded-xl transition-all shadow-sm flex items-center justify-center gap-2"
                    >
                      {isSyncing ? <RefreshCcw size={18} className="animate-spin" /> : <CloudUpload size={18} />}
                      {isSyncing ? "Saving and Synchronizing..." : "Save & Sync Everything"}
                    </button>
                    
                    {!isSyncing && (
                      <div className="grid grid-cols-2 gap-3">
                        <button className="py-2.5 px-4 bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-bold rounded-lg border border-slate-700 transition-colors">
                          Sync Application Repository
                        </button>
                        <button className="py-2.5 px-4 bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-bold rounded-lg border border-slate-700 transition-colors">
                          Sync YARA-L Rules
                        </button>
                      </div>
                    )}
                  </div>

                  {(logs.length > 0 || isSyncing) && (
                    <div className="bg-[#0d1117] border border-slate-800 rounded-xl p-4 font-mono text-[11px] leading-relaxed overflow-hidden">
                      <div className="text-slate-500 mb-2 font-bold uppercase tracking-widest text-[9px]">Sync Output Log</div>
                      <div className="space-y-1">
                        {logs.map((msg, i) => (
                          <div key={i} className="flex gap-2">
                            <span className="text-slate-600">[{new Date().toLocaleTimeString()}]</span>
                            <span className={msg.includes('success') ? 'text-emerald-400' : 'text-slate-300'}>{msg}</span>
                          </div>
                        ))}
                        {isSyncing && (
                          <div className="flex gap-2 text-indigo-400 animate-pulse">
                            <span className="opacity-50">[{new Date().toLocaleTimeString()}]</span>
                            <span>Waiting for response...</span>
                          </div>
                        )}
                      </div>
                    </div>
                  )}
                </>
              )}
            </div>
          )}

          {activeTab === "HISTORY" && (
            <div className="space-y-4">
              <h3 className="text-xs font-bold text-slate-500 uppercase tracking-wider mb-2">Sync History Log</h3>
              {manifest.sync_history.length === 0 ? (
                <div className="p-8 text-center text-slate-500 text-sm bg-slate-800/30 border border-slate-700 rounded-xl">
                  No synchronization history available.
                </div>
              ) : (
                <div className="space-y-3">
                  {manifest.sync_history.map(record => (
                    <div key={record.id} className="bg-slate-800/50 border border-slate-700 rounded-lg p-4">
                      <div className="flex items-center justify-between mb-3">
                        <div className="flex items-center gap-2">
                          {record.result === "SUCCESS" ? <CheckCircle2 size={16} className="text-emerald-400" /> : <AlertTriangle size={16} className="text-rose-400" />}
                          <span className="font-bold text-slate-200 text-sm">{record.action}</span>
                        </div>
                        <span className="text-xs text-slate-500 font-mono">{new Date(record.timestamp).toLocaleString()}</span>
                      </div>
                      <div className="grid grid-cols-2 gap-4 text-xs mt-2 bg-slate-900/50 p-3 rounded border border-slate-800/50">
                        <div>
                          <span className="text-slate-500 block mb-0.5">Records Changed</span>
                          <span className="text-slate-300 font-mono font-bold">{record.records_changed}</span>
                        </div>
                        <div>
                          <span className="text-slate-500 block mb-0.5">YARA-L Rules Changed</span>
                          <span className="text-slate-300 font-mono font-bold">{record.yara_l_rules_changed}</span>
                        </div>
                        <div>
                          <span className="text-slate-500 block mb-0.5">User</span>
                          <span className="text-slate-300">{record.user}</span>
                        </div>
                        <div>
                          <span className="text-slate-500 block mb-0.5">Conflicts Resolved</span>
                          <span className="text-slate-300 font-mono font-bold">{record.conflicts}</span>
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
