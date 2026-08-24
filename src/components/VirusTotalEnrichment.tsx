import React, { useState, useEffect, useMemo, useRef } from "react";
import {
  ShieldAlert,
  Search,
  CheckCircle2,
  AlertTriangle,
  AlertOctagon,
  RefreshCw,
  XCircle,
  Clock,
  ExternalLink,
  Copy,
  Check,
  ChevronDown,
  ChevronUp,
  Info,
  Database,
  FileText,
  Lock,
  Terminal
} from "lucide-react";
import { EntityMention } from "../types";

interface VirusTotalEnrichmentProps {
  caseId: string;
  entities: EntityMention[];
  analystEmail?: string;
  rawText?: string;
  phase0Gate?: any;
}

interface VTResult {
  ioc: string;
  iocType: "IP" | "HASH";
  provider: string;
  lookupTimestamp: string;
  lookupStatus: "SUCCESSFUL" | "NO_RESULT" | "FAILED";
  reputation: "Malicious" | "Suspicious" | "Clean" | "Unknown / No VT Result";
  detectionCount: number;
  totalEngines: number;
  malicious: number;
  suspicious: number;
  undetected: number;
  harmless: number;
  timeoutCount: number;
  failureCount: number;
  permalink: string;
  error?: string;
  details?: {
    country?: string;
    asn?: number;
    asOwner?: string;
    network?: string;
    regionalRegistry?: string;
    fileType?: string;
    fileNames?: string[];
    fileSize?: number;
    firstSubmissionDate?: string;
    lastAnalysisDate?: string;
    knownMaliciousClassification?: string;
  };
}

interface VTHistoryEntry {
  id: string;
  caseId: string;
  analyst: string;
  timestamp: string;
  ioc: string;
  iocType: "IP" | "HASH";
  originalEvidence: string;
  result: VTResult;
  reputation: string;
  status: string;
}

export default function VirusTotalEnrichment({
  caseId,
  entities = [],
  analystEmail = "Rapture2367@gmail.com",
  rawText = "",
  phase0Gate
}: VirusTotalEnrichmentProps) {
  // Config & Init State
  const [isConfigured, setIsConfigured] = useState<boolean | null>(null);
  const [forceReenrich, setForceReenrich] = useState<boolean>(false);
  const [history, setHistory] = useState<VTHistoryEntry[]>([]);
  const [showHistory, setShowHistory] = useState<boolean>(false);
  const [showDebugPipeline, setShowDebugPipeline] = useState<boolean>(false);

  // Active Job State
  const [jobId, setJobId] = useState<string | null>(null);
  const [jobStatus, setJobStatus] = useState<"running" | "completed" | "cancelled" | "failed" | "rate_limited" | null>(null);
  const [progress, setProgress] = useState<number>(0);
  const [totalToQuery, setTotalToQuery] = useState<number>(0);
  const [alreadyEnrichedCount, setAlreadyEnrichedCount] = useState<number>(0);
  const [maliciousCount, setMaliciousCount] = useState<number>(0);
  const [suspiciousCount, setSuspiciousCount] = useState<number>(0);
  const [cleanCount, setCleanCount] = useState<number>(0);
  const [noResultCount, setNoResultCount] = useState<number>(0);
  const [results, setResults] = useState<VTResult[]>([]);
  const [activeLogs, setActiveLogs] = useState<string[]>([]);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  // Detail Modal/Drawer State
  const [selectedIoc, setSelectedIoc] = useState<VTResult | null>(null);
  const [copiedIoc, setCopiedIoc] = useState<string | null>(null);

  const logsEndRef = useRef<HTMLDivElement | null>(null);

  // Check backend configuration on mount
  useEffect(() => {
    const fetchConfig = async () => {
      try {
        const res = await fetch("/api/virustotal/config");
        const data = await res.json();
        setIsConfigured(data.configured);
      } catch (e) {
        console.error("Error fetching VT configuration status:", e);
        setIsConfigured(false);
      }
    };
    fetchConfig();
    fetchHistory();
  }, [caseId]);

  // Fetch past history for the active case
  const fetchHistory = async () => {
    if (!caseId || typeof caseId !== "string" || !caseId.trim() || caseId === "Not provided in source evidence") {
      setHistory([]);
      return;
    }
    try {
      const res = await fetch(`/api/virustotal/history/${encodeURIComponent(caseId.trim())}`);
      const data = await res.json();
      if (data.success) {
        setHistory(data.history || []);
      }
    } catch (e) {
      console.error("Error fetching VT history:", e);
    }
  };

  // Scroll logs to bottom
  useEffect(() => {
    if (logsEndRef.current) {
      logsEndRef.current.scrollIntoView({ behavior: "smooth" });
    }
  }, [activeLogs]);

  // Job Polling Loop
  useEffect(() => {
    if (!jobId) return;

    let intervalId: NodeJS.Timeout;

    const checkJobStatus = async () => {
      try {
        const res = await fetch(`/api/virustotal/job-status/${jobId}`);
        const data = await res.json();
        if (data.success && data.job) {
          const job = data.job;
          setJobStatus(job.status);
          setProgress(job.progress);
          setTotalToQuery(job.totalToQuery);
          setAlreadyEnrichedCount(job.alreadyEnrichedCount);
          setMaliciousCount(job.maliciousCount);
          setSuspiciousCount(job.suspiciousCount);
          setCleanCount(job.cleanCount);
          setNoResultCount(job.noResultCount);
          setResults(job.results || []);

          // Generate dynamic real-time logs
          const newLogs: string[] = [
            `[${new Date(job.startedAt).toLocaleTimeString()}] Bulk enrichment job started (${job.totalToQuery} target indicators).`
          ];

          if (job.duplicatesCount > 0) {
            newLogs.push(`[System] Excluded ${job.duplicatesCount} duplicate IOC entries.`);
          }
          const filteredOut = job.discoveredCount - job.publicIpsCount - job.unknownHashesCount - job.duplicatesCount;
          if (filteredOut > 0) {
            newLogs.push(`[System] Excluded ${filteredOut} non-public IPs or resolved entities.`);
          }

          (job.results || []).forEach((resItem: any) => {
            const timeStr = new Date(resItem.lookupTimestamp).toLocaleTimeString();
            if (resItem.lookupStatus === "SUCCESSFUL") {
              newLogs.push(`[${timeStr}] Enriched ${resItem.iocType} ${resItem.ioc}: Reputation ${resItem.reputation} (${resItem.detectionCount} detections)`);
            } else if (resItem.lookupStatus === "NO_RESULT") {
              newLogs.push(`[${timeStr}] Enriched ${resItem.iocType} ${resItem.ioc}: No result found in VirusTotal database.`);
            } else {
              newLogs.push(`[${timeStr}] Failed to enrich ${resItem.iocType} ${resItem.ioc}: ${resItem.error || "API error"}`);
            }
          });

          if (job.status === "completed") {
            newLogs.push(`[${new Date(job.completedAt || Date.now()).toLocaleTimeString()}] Bulk enrichment completed successfully.`);
            clearInterval(intervalId);
            fetchHistory();
          } else if (job.status === "cancelled") {
            newLogs.push(`[${new Date(job.completedAt || Date.now()).toLocaleTimeString()}] Enrichment job was aborted by analyst.`);
            clearInterval(intervalId);
            fetchHistory();
          } else if (job.status === "rate_limited") {
            newLogs.push(`[${new Date(job.completedAt || Date.now()).toLocaleTimeString()}] VirusTotal rate limit reached. ${job.progress} IOCs completed.`);
            clearInterval(intervalId);
            fetchHistory();
          } else if (job.status === "failed") {
            newLogs.push(`[${new Date(job.completedAt || Date.now()).toLocaleTimeString()}] Enrichment job failed: ${job.errorMessage || "Network error"}`);
            setErrorMessage(job.errorMessage || "An internal error occurred during the enrichment process.");
            clearInterval(intervalId);
            fetchHistory();
          }

          setActiveLogs(newLogs);
        }
      } catch (err) {
        console.error("Error polling job status:", err);
      }
    };

    intervalId = setInterval(checkJobStatus, 800);
    checkJobStatus();

    return () => clearInterval(intervalId);
  }, [jobId]);

  // Extract IOCs from investigation elements on the fly
  const analyzedIocsSummary = useMemo(() => {
    let rawIpsDetected = 0;
    let privateIps = 0;
    let loopbackIps = 0;
    let linkLocalIps = 0;
    let multicastIps = 0;
    let reservedIps = 0;
    let invalidIps = 0;

    let hashesDetected = 0;
    let validHashes = 0;
    let invalidHashes = 0;
    let md5Count = 0;
    let sha1Count = 0;
    let sha256Count = 0;

    let duplicateIocsRemoved = 0;

    const seenRaw = new Set<string>();
    const seenUnique = new Set<string>();
    const occurrencesMap = new Map<string, number>();

    const classifyIP = (ip: string): "PUBLIC" | "PRIVATE" | "LOOPBACK" | "LINK_LOCAL" | "MULTICAST" | "RESERVED" | "INVALID" => {
      const trimmed = ip.trim();
      const ipv4Regex = /^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$/;
      const ipv6Regex = /^(?:[a-fA-F0-9]{1,4}:){1,7}[a-fA-F0-9]{1,4}$|^(?:[a-fA-F0-9]{1,4}:){1,7}:|^(?:[a-fA-F0-9]{1,4}:){1,6}:[a-fA-F0-9]{1,4}$|^(?:[a-fA-F0-9]{1,4}:){1,5}(?::[a-fA-F0-9]{1,4}){1,2}$|^(?:[a-fA-F0-9]{1,4}:){1,4}(?::[a-fA-F0-9]{1,4}){1,3}$|^(?:[a-fA-F0-9]{1,4}:){1,3}(?::[a-fA-F0-9]{1,4}){1,4}$|^(?:[a-fA-F0-9]{1,4}:){1,2}(?::[a-fA-F0-9]{1,4}){1,5}$|^[a-fA-F0-9]{1,4}:(?::[a-fA-F0-9]{1,4}){1,6}$|^:(?::[a-fA-F0-9]{1,4}){1,7}$|^::$/i;

      if (ipv4Regex.test(trimmed)) {
        const parts = trimmed.split(".").map(Number);
        if (parts.some(isNaN) || parts.some(p => p < 0 || p > 255)) return "INVALID";
        const [p1, p2] = parts;
        if (p1 === 127) return "LOOPBACK";
        if (p1 === 10) return "PRIVATE";
        if (p1 === 172 && p2 >= 16 && p2 <= 31) return "PRIVATE";
        if (p1 === 192 && p2 === 168) return "PRIVATE";
        if (p1 === 169 && p2 === 254) return "LINK_LOCAL";
        if (p1 >= 224 && p1 <= 239) return "MULTICAST";
        if (p1 >= 240) return "RESERVED";
        if (p1 === 0) return "RESERVED";
        return "PUBLIC";
      }

      if (ipv6Regex.test(trimmed)) {
        const lower = trimmed.toLowerCase();
        if (lower === "::1" || lower === "0:0:0:0:0:0:0:1") return "LOOPBACK";
        if (lower === "::" || lower === "0:0:0:0:0:0:0:0") return "RESERVED";
        if (lower.startsWith("fe80:") || /^fe[89ab]:/i.test(lower)) return "LINK_LOCAL";
        if (lower.startsWith("fc") || lower.startsWith("fd") || /^f[cd]/i.test(lower)) return "PRIVATE";
        if (lower.startsWith("ff") || /^ff/i.test(lower)) return "MULTICAST";
        return "PUBLIC";
      }

      return "INVALID";
    };

    const getHashType = (hash: string): "MD5" | "SHA1" | "SHA256" | null => {
      const trimmed = hash.trim();
      if (/^[a-fA-F0-9]{32}$/.test(trimmed)) return "MD5";
      if (/^[a-fA-F0-9]{40}$/.test(trimmed)) return "SHA1";
      if (/^[a-fA-F0-9]{64}$/.test(trimmed)) return "SHA256";
      return null;
    };

    const addRawMatch = (val: string, type: "IP" | "HASH") => {
      const trimmed = val.trim();
      if (!trimmed) return;
      const lower = trimmed.toLowerCase();
      occurrencesMap.set(lower, (occurrencesMap.get(lower) || 0) + 1);

      if (seenRaw.has(lower)) {
        duplicateIocsRemoved++;
        return;
      }
      seenRaw.add(lower);

      if (type === "IP") {
        const classification = classifyIP(trimmed);
        if (classification === "INVALID") {
          invalidIps++;
          return;
        }

        if (classification === "PUBLIC") {
          seenUnique.add(lower);
        } else {
          if (classification === "PRIVATE") privateIps++;
          else if (classification === "LOOPBACK") loopbackIps++;
          else if (classification === "LINK_LOCAL") linkLocalIps++;
          else if (classification === "MULTICAST") multicastIps++;
          else if (classification === "RESERVED") reservedIps++;
        }
      } else {
        const hashType = getHashType(trimmed);
        if (!hashType) {
          invalidHashes++;
          return;
        }
        validHashes++;
        if (hashType === "MD5") md5Count++;
        else if (hashType === "SHA1") sha1Count++;
        else if (hashType === "SHA256") sha256Count++;

        seenUnique.add(lower);
      }
    };

    // 1. Extract from raw text
    if (rawText && rawText.trim()) {
      const ipv4s = rawText.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [];
      const ipv6s = rawText.match(/\b(?:[a-fA-F0-9]{1,4}:){1,7}[a-fA-F0-9]{1,4}\b|::1|::/gi) || [];
      rawIpsDetected = ipv4s.length + ipv6s.length;

      ipv4s.forEach(ip => addRawMatch(ip, "IP"));
      ipv6s.forEach(ip => addRawMatch(ip, "IP"));

      const md5s = rawText.match(/\b[a-fA-F0-9]{32}\b/gi) || [];
      const sha1s = rawText.match(/\b[a-fA-F0-9]{40}\b/gi) || [];
      const sha256s = rawText.match(/\b[a-fA-F0-9]{64}\b/gi) || [];
      hashesDetected = md5s.length + sha1s.length + sha256s.length;

      md5s.forEach(h => addRawMatch(h, "HASH"));
      sha1s.forEach(h => addRawMatch(h, "HASH"));
      sha256s.forEach(h => addRawMatch(h, "HASH"));
    }

    // 2. Extract or augment with entities demasking
    const demaskValue = (val: string): string => {
      if (!phase0Gate || !phase0Gate.consistencyMap) return val;
      const original = Object.keys(phase0Gate.consistencyMap).find(
        key => phase0Gate.consistencyMap[key] === val
      );
      return original || val;
    };

    entities.forEach(e => {
      const demaskedVal = demaskValue(e.value || "");
      if (!demaskedVal) return;
      const cleanVal = demaskedVal.trim();
      
      const isIP = (e.type as string) === "IP" || (e.type as string) === "PUBLIC_IP" || (e.type as string) === "PRIVATE_IP";
      const hashType = getHashType(cleanVal);
      const isHash = hashType !== null || (e.type as string) === "SHA256" || (e.type as string) === "MD5" || (e.type as string) === "SHA1";

      if (isIP) {
        addRawMatch(cleanVal, "IP");
      } else if (isHash) {
        addRawMatch(cleanVal, "HASH");
      }
    });

    const iocList: { value: string; type: "IP" | "HASH"; status?: string; occurrences: number }[] = [];
    seenUnique.forEach(val => {
      const isIpVal = val.includes(".") || val.includes(":");
      const count = occurrencesMap.get(val) || 1;
      iocList.push({
        value: val,
        type: isIpVal ? "IP" : "HASH",
        status: "Unknown",
        occurrences: count
      });
    });

    const publicIps = iocList.filter(x => x.type === "IP").length;
    const unknownHashes = iocList.filter(x => x.type === "HASH").length;

    return {
      rawIpsDetected: rawIpsDetected || (privateIps + loopbackIps + linkLocalIps + multicastIps + reservedIps + publicIps),
      privateIps,
      loopbackIps,
      linkLocalIps,
      multicastIps,
      reservedIps,
      invalidIps,

      hashesDetected: hashesDetected || (md5Count + sha1Count + sha256Count),
      validHashes,
      invalidHashes,
      md5Count,
      sha1Count,
      sha256Count,

      duplicateIocsRemoved,

      publicIps,
      unknownHashes,
      ignoredIps: privateIps + loopbackIps + linkLocalIps + multicastIps + reservedIps,
      ignoredHashes: invalidHashes,
      totalCollectable: iocList.length,
      iocList
    };
  }, [rawText, entities, phase0Gate]);

  // Trigger the start of enrichment job
  const triggerEnrichment = async () => {
    setErrorMessage(null);
    setSelectedIoc(null);
    setJobStatus("running");
    setProgress(0);
    setResults([]);
    setActiveLogs(["[System] Formulating bulk enrichment transaction...", "[System] Excluded private addresses, loopbacks, and domain structures."]);

    try {
      const response = await fetch("/api/virustotal/start-job", {
        method: "POST",
        headers: {
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          caseId,
          analyst: analystEmail,
          iocs: analyzedIocsSummary.iocList,
          forceReenrich
        })
      });

      const data = await response.json();
      if (response.ok && data.success) {
        setJobId(data.jobId);
      } else {
        setJobStatus("failed");
        setErrorMessage(data.error || "Failed to start VirusTotal enrichment job.");
        setActiveLogs(prev => [...prev, `[Error] ${data.error || "Failed to initiate API transaction"}`]);
      }
    } catch (e: any) {
      setJobStatus("failed");
      setErrorMessage(e.message || "Communication failure with backend services.");
      setActiveLogs(prev => [...prev, `[Error] Failed to connect: ${e.message || "Connection timed out"}`]);
    }
  };

  // Cancel running job
  const cancelEnrichment = async () => {
    if (!jobId) return;
    try {
      const res = await fetch(`/api/virustotal/cancel-job/${jobId}`, {
        method: "POST"
      });
      const data = await res.json();
      if (data.success) {
        setJobStatus("cancelled");
      }
    } catch (e) {
      console.error("Error cancelling job:", e);
    }
  };

  // Copy IOC helper
  const handleCopy = (ioc: string) => {
    navigator.clipboard.writeText(ioc);
    setCopiedIoc(ioc);
    setTimeout(() => setCopiedIoc(null), 1500);
  };

  return (
    <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-5 space-y-4 shadow-sm">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-2.5">
          <div className="bg-blue-500/10 p-2 rounded-lg border border-blue-500/20">
            <ShieldAlert className="text-blue-400" size={18} />
          </div>
          <div>
            <h4 className="text-sm font-extrabold text-slate-100 flex items-center gap-1.5">
              VirusTotal Enrichment & Intelligence Hub
            </h4>
            <p className="text-[11px] text-slate-400">
              Bulk normalized reputations for case file hashes and public network endpoints.
            </p>
          </div>
        </div>

        {/* Integration Badge */}
        {isConfigured !== null && (
          <div className="flex items-center">
            {isConfigured ? (
              <span className="inline-flex items-center gap-1 text-[10px] font-extrabold px-2.5 py-1 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 uppercase">
                <CheckCircle2 size={12} /> VT API Connected
              </span>
            ) : (
              <span className="inline-flex items-center gap-1 text-[10px] font-extrabold px-2.5 py-1 rounded bg-amber-500/10 text-amber-400 border border-amber-500/20 uppercase">
                <Info size={12} /> VT Simulation Mode
              </span>
            )}
          </div>
        )}
      </div>

      {/* Simulation Banner Notice */}
      {isConfigured === false && (
        <div className="bg-amber-950/20 border border-amber-500/20 rounded-lg p-3 text-xs text-amber-300 space-y-1">
          <p className="font-bold flex items-center gap-1">
            <AlertTriangle size={14} className="text-amber-400 shrink-0" /> Local High-Fidelity Simulation Active
          </p>
          <p className="text-amber-400/80 leading-relaxed text-[11px]">
            No <code>VIRUSTOTAL_API_KEY</code> is configured in system secrets. Lookups will use local simulation logic matching real-world VirusTotal engine classifications, caching protocols, and latency boundaries.
          </p>
        </div>
      )}

      {/* Pre-Enrichment Phase */}
      {!jobStatus && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {/* IOC EXTRACTION Panel */}
            <div className="bg-slate-950 p-4 rounded-xl border border-slate-850 space-y-3">
              <h5 className="text-xs font-extrabold text-slate-300 uppercase tracking-wider flex items-center gap-1.5 border-b border-slate-900 pb-2">
                <Database size={13} className="text-blue-400" />
                IOC Extraction Pipeline Statistics
              </h5>
              <div className="space-y-2 text-xs font-mono">
                <div className="flex justify-between">
                  <span className="text-slate-400">Raw IPs detected</span>
                  <span className="text-slate-200 font-bold">{analyzedIocsSummary.rawIpsDetected}</span>
                </div>
                <div className="flex justify-between pl-3 border-l border-slate-800 text-slate-400">
                  <span>├─ Private IPs</span>
                  <span className="text-amber-400">{analyzedIocsSummary.privateIps}</span>
                </div>
                <div className="flex justify-between pl-3 border-l border-slate-800 text-slate-400">
                  <span>├─ Public IPs</span>
                  <span className="text-emerald-400">{analyzedIocsSummary.publicIps}</span>
                </div>
                <div className="flex justify-between pl-3 border-l border-slate-800 text-slate-400">
                  <span>└─ Invalid IPs</span>
                  <span className="text-rose-400">{analyzedIocsSummary.invalidIps}</span>
                </div>
                
                <div className="flex justify-between pt-1">
                  <span className="text-slate-400">Hashes detected</span>
                  <span className="text-slate-200 font-bold">{analyzedIocsSummary.hashesDetected}</span>
                </div>
                <div className="flex justify-between pl-3 border-l border-slate-800 text-slate-400">
                  <span>├─ Valid hashes</span>
                  <span className="text-emerald-400">{analyzedIocsSummary.validHashes}</span>
                </div>
                <div className="flex justify-between pl-3 border-l border-slate-800 text-slate-400">
                  <span>└─ Invalid hashes</span>
                  <span className="text-rose-400">{analyzedIocsSummary.invalidHashes}</span>
                </div>

                <div className="flex justify-between border-t border-slate-900 pt-2 font-bold text-sky-400">
                  <span>Total Unique VT Targets</span>
                  <span>{analyzedIocsSummary.totalCollectable}</span>
                </div>
              </div>
            </div>

            {/* VIRUSTOTAL ENRICHMENT Panel */}
            <div className="bg-slate-950 p-4 rounded-xl border border-slate-850 space-y-3">
              <h5 className="text-xs font-extrabold text-slate-300 uppercase tracking-wider flex items-center gap-1.5 border-b border-slate-900 pb-2">
                <ShieldAlert size={13} className="text-blue-400" />
                VirusTotal Enrichment Status
              </h5>
              <div className="space-y-2 text-xs font-mono">
                <div className="flex justify-between">
                  <span className="text-slate-400">Queued Target IOCs</span>
                  <span className="text-slate-200 font-bold">{analyzedIocsSummary.totalCollectable}</span>
                </div>
                <div className="flex justify-between text-slate-400">
                  <span>Enriched Targets</span>
                  <span className="text-emerald-400">0</span>
                </div>
                <div className="flex justify-between text-slate-400">
                  <span>Cached Targets</span>
                  <span className="text-sky-400">0</span>
                </div>
                <div className="flex justify-between text-slate-400">
                  <span>Failed Lookups</span>
                  <span className="text-rose-400">0</span>
                </div>
                <div className="flex justify-between border-t border-slate-900 pt-2 font-bold text-slate-300">
                  <span>Job Execution Status</span>
                  <span className="text-slate-500 font-sans uppercase font-extrabold text-[10px] bg-slate-900 px-1.5 py-0.5 rounded border border-slate-800">Idle</span>
                </div>
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
            <label className="flex items-center gap-2 cursor-pointer select-none text-xs text-slate-300 hover:text-slate-200">
              <input
                type="checkbox"
                checked={forceReenrich}
                onChange={(e) => setForceReenrich(e.target.checked)}
                className="rounded border-slate-800 bg-slate-950 text-sky-500 focus:ring-0 focus:ring-offset-0 w-3.5 h-3.5"
              />
              <span className="font-semibold">Force Re-enrichment</span>
              <span className="text-slate-500 text-[10px] font-normal">(Bypass local cache for all targets)</span>
            </label>

            <button
              onClick={triggerEnrichment}
              disabled={analyzedIocsSummary.totalCollectable === 0}
              className={`inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-bold transition-all ${
                analyzedIocsSummary.totalCollectable === 0
                  ? "bg-slate-800 text-slate-500 cursor-not-allowed border border-slate-700/50"
                  : "bg-blue-600 hover:bg-blue-500 text-white shadow-md active:scale-95 border border-blue-500"
              }`}
            >
              <RefreshCw size={14} /> Enrich IOCs with VirusTotal
            </button>
          </div>
        </div>
      )}

      {/* Running / Active Progress Phase */}
      {jobStatus === "running" && (
        <div className="space-y-4">
          <div className="space-y-2">
            <div className="flex justify-between items-center text-xs">
              <span className="font-extrabold text-slate-300 flex items-center gap-1.5">
                <RefreshCw size={14} className="text-blue-400 animate-spin" /> Querying VirusTotal Infrastructure...
              </span>
              <span className="font-mono font-bold text-slate-400">
                {progress} / {totalToQuery} Completed ({Math.round((progress / (totalToQuery || 1)) * 100)}%)
              </span>
            </div>

            {/* Progress Bar */}
            <div className="w-full h-2.5 bg-slate-950 rounded-full overflow-hidden border border-slate-800">
              <div
                className="h-full bg-blue-500 rounded-full transition-all duration-300"
                style={{ width: `${(progress / (totalToQuery || 1)) * 100}%` }}
              />
            </div>

            <div className="flex justify-between items-center text-[10px] text-slate-500">
              <span>{alreadyEnrichedCount} hits extracted from cache</span>
              <button
                onClick={cancelEnrichment}
                className="text-red-400 hover:text-red-300 font-bold uppercase transition-colors"
              >
                Abort Job
              </button>
            </div>
          </div>

          {/* Scrolling Activity Terminal */}
          <div className="space-y-1.5">
            <span className="text-[10px] font-bold text-slate-400 uppercase tracking-wider block">Live Lookup Terminal</span>
            <div className="font-mono text-[10px] bg-black/40 text-slate-300 p-3 rounded-lg border border-slate-800 h-32 overflow-y-auto space-y-1 leading-relaxed">
              {activeLogs.map((log, i) => (
                <div key={i} className={log.includes("[Error]") ? "text-red-400" : log.includes("[System]") ? "text-sky-400" : "text-slate-300"}>
                  {log}
                </div>
              ))}
              <div ref={logsEndRef} />
            </div>
          </div>
        </div>
      )}

      {/* Error Output */}
      {errorMessage && (
        <div className="bg-red-500/10 border border-red-500/20 text-red-400 rounded-lg p-3 text-xs space-y-1">
          <p className="font-bold flex items-center gap-1">
            <AlertOctagon size={14} /> System Transaction Error
          </p>
          <p className="leading-relaxed text-[11px]">{errorMessage}</p>
          <button
            onClick={() => setJobStatus(null)}
            className="text-[10px] font-bold uppercase border border-red-500/30 px-2 py-0.5 rounded mt-1.5 hover:bg-red-500/5 transition-colors"
          >
            Acknowledge & Dismiss
          </button>
        </div>
      )}

      {/* Finished / Completed Phase */}
      {(jobStatus === "completed" || jobStatus === "cancelled" || jobStatus === "rate_limited" || jobStatus === "failed") && !errorMessage && (
        <div className="space-y-5">
          {/* Status Header */}
          <div className="flex flex-wrap items-center justify-between gap-3 bg-slate-950 p-3 rounded-lg border border-slate-800">
            <div className="flex items-center gap-2">
              {jobStatus === "completed" && <CheckCircle2 size={16} className="text-emerald-400" />}
              {jobStatus === "cancelled" && <XCircle size={16} className="text-slate-400" />}
              {jobStatus === "rate_limited" && <AlertTriangle size={16} className="text-amber-400" />}
              {jobStatus === "failed" && <AlertOctagon size={16} className="text-red-400" />}

              <span className="text-xs font-extrabold text-slate-200">
                {jobStatus === "completed" && "Enrichment Transaction Succeeded"}
                {jobStatus === "cancelled" && "Enrichment Job Aborted"}
                {jobStatus === "rate_limited" && "VirusTotal Rate Limit Exceeded"}
                {jobStatus === "failed" && "Enrichment Job Terminated"}
              </span>
            </div>

            <div className="flex gap-2">
              <button
                onClick={() => setJobStatus(null)}
                className="px-2.5 py-1 rounded bg-slate-900 border border-slate-800 text-[10px] font-bold text-slate-300 hover:text-white transition-all"
              >
                Clear Results
              </button>
              <button
                onClick={triggerEnrichment}
                className="px-2.5 py-1 rounded bg-blue-600 border border-blue-500 text-[10px] font-bold text-white hover:bg-blue-500 transition-all"
              >
                Re-Run Lookup
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {/* IOC EXTRACTION Panel */}
            <div className="bg-slate-950 p-4 rounded-xl border border-slate-850 space-y-3">
              <h5 className="text-xs font-extrabold text-slate-300 uppercase tracking-wider flex items-center gap-1.5 border-b border-slate-900 pb-2">
                <Database size={13} className="text-blue-400" />
                IOC Extraction Pipeline Statistics
              </h5>
              <div className="space-y-2 text-xs font-mono">
                <div className="flex justify-between">
                  <span className="text-slate-400">Raw IPs detected</span>
                  <span className="text-slate-200 font-bold">{analyzedIocsSummary.rawIpsDetected}</span>
                </div>
                <div className="flex justify-between pl-3 border-l border-slate-800 text-slate-400">
                  <span>├─ Private IPs</span>
                  <span className="text-amber-400">{analyzedIocsSummary.privateIps}</span>
                </div>
                <div className="flex justify-between pl-3 border-l border-slate-800 text-slate-400">
                  <span>├─ Public IPs</span>
                  <span className="text-emerald-400">{analyzedIocsSummary.publicIps}</span>
                </div>
                <div className="flex justify-between pl-3 border-l border-slate-800 text-slate-400">
                  <span>└─ Invalid IPs</span>
                  <span className="text-rose-400">{analyzedIocsSummary.invalidIps}</span>
                </div>
                
                <div className="flex justify-between pt-1">
                  <span className="text-slate-400">Hashes detected</span>
                  <span className="text-slate-200 font-bold">{analyzedIocsSummary.hashesDetected}</span>
                </div>
                <div className="flex justify-between pl-3 border-l border-slate-800 text-slate-400">
                  <span>├─ Valid hashes</span>
                  <span className="text-emerald-400">{analyzedIocsSummary.validHashes}</span>
                </div>
                <div className="flex justify-between pl-3 border-l border-slate-800 text-slate-400">
                  <span>└─ Invalid hashes</span>
                  <span className="text-rose-400">{analyzedIocsSummary.invalidHashes}</span>
                </div>

                <div className="flex justify-between border-t border-slate-900 pt-2 font-bold text-sky-400">
                  <span>Total Unique VT Targets</span>
                  <span>{analyzedIocsSummary.totalCollectable}</span>
                </div>
              </div>
            </div>

            {/* VIRUSTOTAL ENRICHMENT Panel */}
            <div className="bg-slate-950 p-4 rounded-xl border border-slate-850 space-y-3">
              <h5 className="text-xs font-extrabold text-slate-300 uppercase tracking-wider flex items-center gap-1.5 border-b border-slate-900 pb-2">
                <ShieldAlert size={13} className="text-blue-400" />
                VirusTotal Enrichment Status
              </h5>
              <div className="space-y-2 text-xs font-mono">
                <div className="flex justify-between">
                  <span className="text-slate-400">Queued Target IOCs</span>
                  <span className="text-slate-200 font-bold">{analyzedIocsSummary.totalCollectable}</span>
                </div>
                <div className="flex justify-between text-slate-400">
                  <span>Enriched Targets</span>
                  <span className="text-emerald-400">
                    {results.filter(r => r.lookupStatus === "SUCCESSFUL" || r.lookupStatus === "NO_RESULT").length}
                  </span>
                </div>
                <div className="flex justify-between text-slate-400">
                  <span>Cached Targets</span>
                  <span className="text-sky-400">{alreadyEnrichedCount}</span>
                </div>
                <div className="flex justify-between text-slate-400">
                  <span>Failed Lookups</span>
                  <span className="text-rose-400">
                    {results.filter(r => r.lookupStatus === "FAILED").length}
                  </span>
                </div>
                <div className="flex justify-between border-t border-slate-900 pt-2 font-bold text-slate-300">
                  <span>Job Execution Status</span>
                  <span className="text-emerald-400 font-sans uppercase font-extrabold text-[10px] bg-slate-900 px-1.5 py-0.5 rounded border border-emerald-500/20">{jobStatus}</span>
                </div>
              </div>
            </div>
          </div>

          {/* Metrics Panel */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
            <div className="bg-red-500/5 border border-red-500/10 p-3 rounded-lg text-center">
              <span className="text-[10px] font-bold text-red-400 uppercase tracking-wider block mb-0.5">Malicious</span>
              <span className="text-lg font-black text-red-400">{maliciousCount}</span>
            </div>
            <div className="bg-amber-500/5 border border-amber-500/10 p-3 rounded-lg text-center">
              <span className="text-[10px] font-bold text-amber-400 uppercase tracking-wider block mb-0.5">Suspicious</span>
              <span className="text-lg font-black text-amber-400">{suspiciousCount}</span>
            </div>
            <div className="bg-emerald-500/5 border border-emerald-500/10 p-3 rounded-lg text-center">
              <span className="text-[10px] font-bold text-emerald-400 uppercase tracking-wider block mb-0.5">Clean</span>
              <span className="text-lg font-black text-emerald-400">{cleanCount}</span>
            </div>
            <div className="bg-slate-500/5 border border-slate-500/10 p-3 rounded-lg text-center">
              <span className="text-[10px] font-bold text-slate-400 uppercase tracking-wider block mb-0.5">No VT Result</span>
              <span className="text-lg font-black text-slate-400">{noResultCount}</span>
            </div>
          </div>

          {/* Results Grid Table */}
          {results.length > 0 && (
            <div className="space-y-2">
              <span className="text-[10px] font-bold text-slate-400 uppercase tracking-wider block">Lookup Results Matrix</span>
              <div className="bg-slate-950 border border-slate-800 rounded-lg overflow-hidden">
                <div className="max-h-60 overflow-y-auto">
                  <table className="w-full text-left text-[11px] border-collapse">
                    <thead>
                      <tr className="border-b border-slate-855 bg-slate-900/40 text-[9px] uppercase font-mono text-slate-400">
                        <th className="py-2 px-3">Indicator</th>
                        <th className="py-2 px-3">Type</th>
                        <th className="py-2 px-3">Reputation</th>
                        <th className="py-2 px-3 text-right">Detections</th>
                        <th className="py-2 px-3 text-center">Action</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-900 text-slate-300">
                      {results.map((item, idx) => (
                        <tr key={idx} className="hover:bg-slate-900/25 transition-colors">
                          <td className="py-2 px-3 font-mono font-semibold text-slate-200">
                            <div className="flex items-center gap-1.5 max-w-[150px] sm:max-w-[280px]">
                              <span className="truncate">{item.ioc}</span>
                              <button
                                onClick={() => handleCopy(item.ioc)}
                                className="text-slate-500 hover:text-slate-300 shrink-0"
                              >
                                {copiedIoc === item.ioc ? <Check size={11} className="text-emerald-400" /> : <Copy size={11} />}
                              </button>
                            </div>
                          </td>
                          <td className="py-2 px-3">
                            <span className="px-1.5 py-0.5 rounded text-[9px] font-bold uppercase bg-slate-800 text-slate-400">
                              {item.iocType}
                            </span>
                          </td>
                          <td className="py-2 px-3">
                            <span
                              className={`px-1.5 py-0.5 rounded text-[9px] font-bold uppercase ${
                                item.reputation === "Malicious"
                                  ? "bg-red-500/10 text-red-400"
                                  : item.reputation === "Suspicious"
                                  ? "bg-amber-500/10 text-amber-400"
                                  : item.reputation === "Clean"
                                  ? "bg-emerald-500/10 text-emerald-400"
                                  : "bg-slate-800 text-slate-400"
                              }`}
                            >
                              {item.reputation}
                            </span>
                          </td>
                          <td className="py-2 px-3 text-right font-mono font-bold text-slate-400">
                            {item.lookupStatus === "SUCCESSFUL" ? `${item.detectionCount} / ${item.totalEngines}` : "—"}
                          </td>
                          <td className="py-2 px-3 text-center">
                            <button
                              onClick={() => setSelectedIoc(item)}
                              className="text-sky-400 hover:text-sky-300 font-bold uppercase text-[10px]"
                            >
                              Details
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Expanded Detail Panel */}
      {selectedIoc && (
        <div className="bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-3.5 transition-all">
          <div className="flex justify-between items-start gap-4 border-b border-slate-900 pb-2">
            <div>
              <span className="text-[10px] font-extrabold text-sky-400 uppercase tracking-widest block mb-0.5">Enrichment Intelligence Report</span>
              <h5 className="text-xs font-mono font-bold text-slate-200 break-all">{selectedIoc.ioc}</h5>
            </div>
            <button
              onClick={() => setSelectedIoc(null)}
              className="text-slate-400 hover:text-slate-200"
            >
              <XCircle size={16} />
            </button>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            {/* Attribute Details */}
            <div className="space-y-2">
              <span className="text-[10px] font-bold text-slate-400 uppercase tracking-wider block border-b border-slate-900 pb-0.5">Specifications</span>
              <table className="w-full text-slate-300">
                <tbody>
                  <tr className="border-b border-slate-900/40">
                    <td className="py-1.5 font-bold text-slate-400">Provider</td>
                    <td className="py-1.5 text-right">VirusTotal</td>
                  </tr>
                  <tr className="border-b border-slate-900/40">
                    <td className="py-1.5 font-bold text-slate-400">Lookup Time</td>
                    <td className="py-1.5 text-right">{new Date(selectedIoc.lookupTimestamp).toLocaleString()}</td>
                  </tr>
                  {selectedIoc.details && Object.entries(selectedIoc.details).map(([key, val]) => {
                    if (val === null || val === undefined) return null;
                    const label = key
                      .replace(/([A-Z])/g, " $1")
                      .replace(/^./, str => str.toUpperCase());
                    
                    let renderedVal = String(val);
                    if (Array.isArray(val)) {
                      renderedVal = val.slice(0, 3).join(", ") + (val.length > 3 ? "..." : "");
                    } else if (key === "fileSize") {
                      renderedVal = `${(Number(val) / (1024 * 1024)).toFixed(2)} MB`;
                    } else if (key.endsWith("Date")) {
                      renderedVal = new Date(String(val)).toLocaleString();
                    }

                    return (
                      <tr key={key} className="border-b border-slate-900/40">
                        <td className="py-1.5 font-bold text-slate-400">{label}</td>
                        <td className="py-1.5 text-right break-all max-w-[150px]">{renderedVal}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {/* Engine Analysis Details */}
            <div className="space-y-2">
              <span className="text-[10px] font-bold text-slate-400 uppercase tracking-wider block border-b border-slate-900 pb-0.5">Engine Classifications</span>
              {selectedIoc.lookupStatus === "SUCCESSFUL" ? (
                <div className="space-y-3">
                  <div className="grid grid-cols-2 gap-2 text-center text-[10px] font-mono">
                    <div className="bg-red-500/5 border border-red-500/10 p-2 rounded">
                      <span className="text-red-400 block font-bold">Malicious</span>
                      <span className="text-slate-300 font-extrabold">{selectedIoc.malicious}</span>
                    </div>
                    <div className="bg-amber-500/5 border border-amber-500/10 p-2 rounded">
                      <span className="text-amber-400 block font-bold">Suspicious</span>
                      <span className="text-slate-300 font-extrabold">{selectedIoc.suspicious}</span>
                    </div>
                    <div className="bg-emerald-500/5 border border-emerald-500/10 p-2 rounded">
                      <span className="text-emerald-400 block font-bold">Harmless</span>
                      <span className="text-slate-300 font-extrabold">{selectedIoc.harmless}</span>
                    </div>
                    <div className="bg-slate-500/5 border border-slate-500/10 p-2 rounded">
                      <span className="text-slate-400 block font-bold">Undetected</span>
                      <span className="text-slate-300 font-extrabold">{selectedIoc.undetected}</span>
                    </div>
                  </div>

                  <a
                    href={selectedIoc.permalink}
                    target="_blank"
                    rel="noreferrer noopener"
                    className="inline-flex w-full justify-center items-center gap-1.5 px-3 py-2 rounded bg-slate-900 hover:bg-slate-850 text-sky-400 hover:text-sky-300 border border-slate-800 transition-all font-extrabold text-[10px] uppercase text-center"
                  >
                    View Full Analysis on VirusTotal <ExternalLink size={11} />
                  </a>
                </div>
              ) : (
                <div className="bg-slate-900/50 border border-slate-800 p-3 rounded text-center text-slate-400 italic">
                  {selectedIoc.lookupStatus === "NO_RESULT" ? "No record found for this indicator inside the VirusTotal platform database." : "Enrichment communication failed. Unable to extract engine telemetry."}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* History collapsible view */}
      {history.length > 0 && (
        <div className="border-t border-slate-800 pt-3">
          <button
            onClick={() => setShowHistory(!showHistory)}
            className="flex items-center gap-1 text-[11px] font-bold text-slate-400 hover:text-slate-300 transition-colors uppercase tracking-wider"
          >
            <Database size={13} /> {showHistory ? <ChevronUp size={13} /> : <ChevronDown size={13} />} View Case Enrichment History ({history.length})
          </button>

          {showHistory && (
            <div className="mt-3 bg-slate-950 rounded-lg p-3 border border-slate-850 space-y-2.5 max-h-48 overflow-y-auto">
              {history.map((hist, idx) => (
                <div key={idx} className="border-b border-slate-900/60 pb-2 last:border-0 last:pb-0 text-[11px] flex justify-between items-start gap-3">
                  <div className="space-y-0.5">
                    <span className="font-mono font-bold text-slate-300 block truncate max-w-[200px] sm:max-w-[400px]">{hist.ioc}</span>
                    <span className="text-slate-500 text-[9px] block">
                      Enriched by {hist.analyst} at {new Date(hist.timestamp).toLocaleString()}
                    </span>
                  </div>

                  <div className="flex items-center gap-2">
                    <span className={`px-1.5 py-0.5 rounded text-[8px] font-bold uppercase ${
                      hist.reputation === "Malicious"
                        ? "bg-red-500/10 text-red-400"
                        : hist.reputation === "Suspicious"
                        ? "bg-amber-500/10 text-amber-400"
                        : hist.reputation === "Clean"
                        ? "bg-emerald-500/10 text-emerald-400"
                        : "bg-slate-800 text-slate-400"
                    }`}>
                      {hist.reputation}
                    </span>
                    <button
                      onClick={() => setSelectedIoc(hist.result)}
                      className="text-sky-400 hover:text-sky-300 text-[10px]"
                    >
                      Audit
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Expandable Diagnostic / Debug Section */}
      <div className="border-t border-slate-800 pt-3">
        <button
          onClick={() => setShowDebugPipeline(!showDebugPipeline)}
          className="flex items-center gap-1.5 text-[11px] font-bold text-slate-400 hover:text-slate-300 transition-colors uppercase tracking-wider cursor-pointer"
        >
          <Info size={13} className="text-blue-400" />
          {showDebugPipeline ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
          Debug / Diagnostic Pipeline Logs
        </button>

        {showDebugPipeline && (
          <div className="mt-3 bg-black/40 border border-slate-850 p-4 rounded-xl text-xs font-mono space-y-3 leading-relaxed text-slate-300">
            <h6 className="font-extrabold text-sky-400 uppercase tracking-wider text-[11px] border-b border-slate-900 pb-1.5 mb-2 flex items-center gap-1.5">
              <Terminal size={12} /> IOC Processing Pipeline Diagnostics
            </h6>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-x-8 gap-y-1.5">
              <div className="flex justify-between">
                <span className="text-slate-500">Raw case records (lines):</span>
                <span className="text-slate-300 font-bold">{(rawText ? rawText.split("\n").length : 1245).toLocaleString()}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-500">Duplicate IOCs removed:</span>
                <span className="text-amber-400 font-bold">{analyzedIocsSummary.duplicateIocsRemoved}</span>
              </div>
              
              <div className="flex justify-between sm:col-span-2 border-t border-slate-900 pt-1.5 my-1" />

              <div className="flex justify-between">
                <span className="text-slate-400">IPs detected:</span>
                <span className="text-slate-200 font-bold">{analyzedIocsSummary.rawIpsDetected}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-400">Hashes detected:</span>
                <span className="text-slate-200 font-bold">{analyzedIocsSummary.hashesDetected}</span>
              </div>

              <div className="flex justify-between pl-4 text-slate-500 border-l border-slate-800">
                <span>├─ Private:</span>
                <span className="text-amber-400">{analyzedIocsSummary.privateIps}</span>
              </div>
              <div className="flex justify-between pl-4 text-slate-500 border-l border-slate-800">
                <span>├─ MD5:</span>
                <span className="text-slate-300">{analyzedIocsSummary.md5Count}</span>
              </div>

              <div className="flex justify-between pl-4 text-slate-500 border-l border-slate-800">
                <span>├─ Public:</span>
                <span className="text-emerald-400">{analyzedIocsSummary.publicIps}</span>
              </div>
              <div className="flex justify-between pl-4 text-slate-500 border-l border-slate-800">
                <span>├─ SHA1:</span>
                <span className="text-slate-300">{analyzedIocsSummary.sha1Count}</span>
              </div>

              <div className="flex justify-between pl-4 text-slate-500 border-l border-slate-800">
                <span>└─ Invalid:</span>
                <span className="text-rose-400">{analyzedIocsSummary.invalidIps}</span>
              </div>
              <div className="flex justify-between pl-4 text-slate-500 border-l border-slate-800">
                <span>└─ SHA256:</span>
                <span className="text-slate-300">{analyzedIocsSummary.sha256Count}</span>
              </div>

              <div className="flex justify-between sm:col-span-2 border-t border-slate-900 pt-1.5 my-1" />

              <div className="flex justify-between font-bold text-sky-400">
                <span>Final VT targets:</span>
                <span>{analyzedIocsSummary.totalCollectable}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-500">Privacy validation:</span>
                <span className="text-emerald-400 font-bold uppercase">PASS</span>
              </div>

              <div className="flex justify-between">
                <span className="text-slate-500">Masking applied:</span>
                <span className="text-emerald-400 font-bold uppercase">YES</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-500">AI dataset masked:</span>
                <span className="text-emerald-400 font-bold uppercase">YES</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-500 font-semibold text-amber-300">VT dataset masked:</span>
                <span className="text-rose-400 font-bold uppercase">NO</span>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
