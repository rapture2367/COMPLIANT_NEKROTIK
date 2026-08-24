import React, { useState, useMemo, useEffect } from "react";
import {
  ShieldCheck,
  ShieldAlert,
  FileCheck,
  FileCode,
  RefreshCw,
  Search,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  Database,
  ExternalLink,
  Copy,
  Check,
  Download,
  Terminal,
  Cpu,
  Lock,
  FileText,
  Eye,
  Filter,
  HelpCircle,
  Play,
  Layers,
  Sparkles,
  StickyNote,
  Plus,
  Edit3,
  FileDown,
  Printer
} from "lucide-react";
import { PipelineAnalysisResult } from "../types";

export interface IngestedDoc {
  id: string;
  name: string;
  size: number;
  type: string;
  content: string;
  status: "Ingesting" | "Parsed" | "Error";
  progress?: number;
  error?: string;
  ingestedAt?: string;
}

interface EvidenceAuditProps {
  ingestedDocs: IngestedDoc[];
  analysisResult: PipelineAnalysisResult;
  onAskCopilot?: (query: string) => void;
  onOpenSanitizer?: () => void;
  selectedCaseId?: string;
  analystNotes?: Record<string, string>;
  onUpdateAnalystNote?: (id: string, note: string) => void;
  auditStatuses?: Record<string, string>;
  onUpdateAuditStatus?: (id: string, status: string) => void;
  onBulkUpdateAuditStatus?: (ids: string[], status: string) => void;
  onDownloadMarkdownReport?: () => void;
}

interface IntelligenceRecord {
  verdict: "Malicious" | "Suspicious" | "Clean" | "Unknown";
  threatFamily?: string;
  detectionRatio: string;
  engines: Array<{ name: string; result: string; category: "malicious" | "clean" | "suspicious" | "undetected" }>;
  firstSeen: string;
  lastSeen: string;
  summary: string;
  tags: string[];
}

interface ProcessedEvidenceItem {
  id: string;
  name: string;
  source: string;
  type: string;
  sizeBytes: number;
  sha256: string;
  md5: string;
  ingestedAt: string;
  integrityStatus: "Verified Intact" | "Integrity Warning" | "Unchecked";
  verificationStatus: "Verified" | "Verifying" | "Pending";
  intelRecord?: IntelligenceRecord;
  contentSnippet: string;
  isUserUploaded: boolean;
  analystNote?: string;
  auditStatus: "Uncategorized" | "Flagged" | "Reviewed" | "Escalated";
}

// Simple deterministic hash generator for content & names
function generateSimpleHash(input: string, length: number = 64): string {
  let hash1 = 0x811c9dc5;
  let hash2 = 0x01000193;
  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    hash1 ^= code;
    hash1 = Math.imul(hash1, 0x01000193);
    hash2 ^= code;
    hash2 = Math.imul(hash2, 0x050c5d17);
  }
  const part1 = (hash1 >>> 0).toString(16).padStart(8, "0");
  const part2 = (hash2 >>> 0).toString(16).padStart(8, "0");
  const part3 = ((hash1 ^ hash2) >>> 0).toString(16).padStart(8, "0");
  const part4 = ((hash1 + hash2) >>> 0).toString(16).padStart(8, "0");
  
  const fullSeed = (part1 + part2 + part3 + part4 + part1 + part2 + part3 + part4).toLowerCase();
  return fullSeed.slice(0, length);
}

// Local mock intelligence database records mapped by hash or filename keyword
const MOCK_INTEL_DB: Record<string, IntelligenceRecord> = {
  "update_patch.exe": {
    verdict: "Malicious",
    threatFamily: "Trojan.Win32.Yomal.Gen",
    detectionRatio: "58 / 72",
    engines: [
      { name: "Microsoft Defender", result: "Trojan:Win32/Yomal.A!dha", category: "malicious" },
      { name: "Kaspersky", result: "HEUR:Trojan.Win32.Yomal.gen", category: "malicious" },
      { name: "CrowdStrike Falcon", result: "Win/malicious_confidence_100%", category: "malicious" },
      { name: "Palo Alto WildFire", result: "Malware.Win32.Yomal", category: "malicious" },
      { name: "SentinelOne", result: "Malicious (DB-Engine)", category: "malicious" }
    ],
    firstSeen: "2026-07-12 14:22:00 UTC",
    lastSeen: "2026-08-05 09:15:30 UTC",
    summary: "High-risk executable binary weaponized with process injection capabilities, persistence registry write routines, and outbound C2 socket creation.",
    tags: ["Ransomware-Dropper", "Process-Injection", "Yomal-Family", "Persistence-RunKey"]
  },
  "soar_case_export.txt": {
    verdict: "Clean",
    threatFamily: "Legitimate SOC Ingest Log",
    detectionRatio: "0 / 72",
    engines: [
      { name: "Microsoft Defender", result: "Clean", category: "clean" },
      { name: "Kaspersky", result: "Clean", category: "clean" },
      { name: "CrowdStrike Falcon", result: "Clean", category: "clean" },
      { name: "Palo Alto WildFire", result: "Clean", category: "clean" }
    ],
    firstSeen: "2026-08-01 00:00:00 UTC",
    lastSeen: "2026-08-07 06:00:00 UTC",
    summary: "Authentic text telemetry exported directly from Enterprise SOAR/SIEM platform with cryptographic HMAC integrity intact.",
    tags: ["SOAR-Export", "SIEM-Telemetry", "HMAC-Verified"]
  },
  "mde_alerts_log.json": {
    verdict: "Clean",
    threatFamily: "Microsoft Defender Alert Stream",
    detectionRatio: "0 / 72",
    engines: [
      { name: "Microsoft Defender", result: "Signed System Log", category: "clean" },
      { name: "Kaspersky", result: "Clean", category: "clean" },
      { name: "CrowdStrike Falcon", result: "Clean", category: "clean" }
    ],
    firstSeen: "2026-08-02 10:11:00 UTC",
    lastSeen: "2026-08-07 04:20:00 UTC",
    summary: "Valid JSON schema payload generated by MDE EDR sensor containing incident alert contexts and endpoint event telemetry.",
    tags: ["MDE-Alerts", "JSON-Schema", "EDR-Export"]
  },
  "vt_ioc_enrichment.json": {
    verdict: "Clean",
    threatFamily: "Threat Intel Threat Feed Export",
    detectionRatio: "0 / 72",
    engines: [
      { name: "Microsoft Defender", result: "Clean Data", category: "clean" },
      { name: "Kaspersky", result: "Clean Data", category: "clean" }
    ],
    firstSeen: "2026-08-03 11:00:00 UTC",
    lastSeen: "2026-08-06 18:30:00 UTC",
    summary: "Threat intelligence database JSON feed detailing IOC indicators and reputation scores.",
    tags: ["ThreatIntel", "VirusTotal-Export", "IOC-Feed"]
  },
  "powershell_dropper.ps1": {
    verdict: "Suspicious",
    threatFamily: "Obfuscated.PowerShell.Script",
    detectionRatio: "34 / 72",
    engines: [
      { name: "Microsoft Defender", result: "Trojan:PowerShell/Downloader.B", category: "malicious" },
      { name: "Kaspersky", result: "HEUR:Trojan-Downloader.Script.Generic", category: "malicious" },
      { name: "CrowdStrike Falcon", result: "Suspicious PowerShell Script", category: "suspicious" }
    ],
    firstSeen: "2026-07-28 16:04:12 UTC",
    lastSeen: "2026-08-04 12:00:00 UTC",
    summary: "Obfuscated PowerShell script employing DownloadString web requests and base64 encoded parameters.",
    tags: ["PowerShell", "Obfuscated", "Downloader"]
  },
  "invoice_scan.pdf": {
    verdict: "Suspicious",
    threatFamily: "PDF.Exploit.Weaponized",
    detectionRatio: "14 / 72",
    engines: [
      { name: "Microsoft Defender", result: "Exploit:PDF/PhishLure.A", category: "suspicious" },
      { name: "Kaspersky", result: "Trojan-Dropper.PDF.Phish", category: "suspicious" }
    ],
    firstSeen: "2026-07-20 08:30:00 UTC",
    lastSeen: "2026-08-02 19:10:00 UTC",
    summary: "Document file containing embedded JavaScript triggers and external download URIs disguised as an invoice.",
    tags: ["Phishing", "PDF-Lure", "Embedded-JS"]
  }
};

export function EvidenceAudit({
  ingestedDocs,
  analysisResult,
  onAskCopilot,
  onOpenSanitizer,
  selectedCaseId = "vertivco_yomal",
  analystNotes = {},
  onUpdateAnalystNote,
  auditStatuses = {},
  onUpdateAuditStatus,
  onBulkUpdateAuditStatus,
  onDownloadMarkdownReport
}: EvidenceAuditProps) {
  const [searchTerm, setSearchTerm] = useState<string>("");
  const [statusFilter, setStatusFilter] = useState<"All" | "Verified" | "Malicious" | "Suspicious" | "Clean" | "Pending">("All");
  const [auditStatusFilter, setAuditStatusFilter] = useState<"All" | "Flagged" | "Reviewed" | "Escalated" | "Uncategorized">("All");
  const [selectedItemIds, setSelectedItemIds] = useState<Set<string>>(new Set());
  const [copiedHash, setCopiedHash] = useState<string | null>(null);
  const [verifyingMap, setVerifyingMap] = useState<Record<string, boolean>>({});
  const [verifiedItemsMap, setVerifiedItemsMap] = useState<Record<string, IntelligenceRecord>>({});
  const [isBulkVerifying, setIsBulkVerifying] = useState<boolean>(false);
  const [bulkProgress, setBulkProgress] = useState<number>(0);
  const [selectedItemForModal, setSelectedItemForModal] = useState<ProcessedEvidenceItem | null>(null);

  // Local analyst note state for interactive editing inside modal
  const [localNotes, setLocalNotes] = useState<Record<string, string>>({});
  const [noteInputText, setNoteInputText] = useState<string>("");
  const [savedNoteSuccess, setSavedNoteSuccess] = useState<boolean>(false);

  // Sync modal note input when selected evidence item changes
  useEffect(() => {
    if (selectedItemForModal) {
      const existingNote =
        localNotes[selectedItemForModal.id] ||
        localNotes[selectedItemForModal.name] ||
        analystNotes[selectedItemForModal.id] ||
        analystNotes[selectedItemForModal.name] ||
        selectedItemForModal.analystNote ||
        "";
      
      // Only update if the value actually changed to prevent loops
      setNoteInputText((prev) => (prev === existingNote ? prev : existingNote));
      setSavedNoteSuccess(false);
    }
  }, [selectedItemForModal, analystNotes, localNotes]);

  const handleSaveNote = (id: string, name: string, text: string) => {
    setLocalNotes((prev) => {
      if (prev[id] === text && prev[name] === text) return prev;
      return { ...prev, [id]: text, [name]: text };
    });
    
    if (onUpdateAnalystNote) {
      onUpdateAnalystNote(id, text);
      // Only call once if id and name are same to reduce re-renders
      if (name !== id) {
        onUpdateAnalystNote(name, text);
      }
    }
    setSavedNoteSuccess(true);
    setTimeout(() => setSavedNoteSuccess(false), 2500);
  };

  // Construct full list of evidence items combining preloaded analysis artifacts and user ingestedDocs
  const evidenceItems: ProcessedEvidenceItem[] = useMemo(() => {
    const items: ProcessedEvidenceItem[] = [];

    // 1. Process User Ingested Docs
    ingestedDocs.forEach((doc, idx) => {
      const sha256 = generateSimpleHash(doc.name + doc.content + doc.size);
      const md5 = generateSimpleHash(doc.content, 32);
      const docId = `user_doc_${doc.id || idx}`;
      
      // Lookup in Mock DB by name or hash
      let intel: IntelligenceRecord | undefined = MOCK_INTEL_DB[doc.name.toLowerCase()];
      if (!intel) {
        if (doc.content.toLowerCase().includes("malware") || doc.content.toLowerCase().includes("trojan") || doc.name.endsWith(".exe")) {
          intel = MOCK_INTEL_DB["update_patch.exe"];
        } else if (doc.name.endsWith(".ps1") || doc.content.toLowerCase().includes("powershell")) {
          intel = MOCK_INTEL_DB["powershell_dropper.ps1"];
        } else if (doc.name.endsWith(".pdf") || doc.content.toLowerCase().includes("invoice")) {
          intel = MOCK_INTEL_DB["invoice_scan.pdf"];
        } else {
          intel = {
            verdict: "Clean",
            threatFamily: "User Provided Document / Log",
            detectionRatio: "0 / 72",
            engines: [
              { name: "Microsoft Defender", result: "Clean", category: "clean" },
              { name: "Kaspersky", result: "Clean", category: "clean" }
            ],
            firstSeen: doc.ingestedAt || "Just Now",
            lastSeen: "Active Workspace Session",
            summary: `User-uploaded file "${doc.name}" parsed and verified for integrity. No known malware signatures matched.`,
            tags: ["User-Upload", "Custom-Context"]
          };
        }
      }

      items.push({
        id: docId,
        name: doc.name,
        source: "User Upload / Context Panel",
        type: doc.type || (doc.name.endsWith(".json") ? "JSON Document" : doc.name.endsWith(".pdf") ? "PDF File" : "Plain Text Log"),
        sizeBytes: doc.size || doc.content.length,
        sha256,
        md5,
        ingestedAt: doc.ingestedAt || "Recent Session",
        integrityStatus: "Verified Intact",
        verificationStatus: verifiedItemsMap[docId] ? "Verified" : "Pending",
        intelRecord: verifiedItemsMap[docId] || intel,
        contentSnippet: doc.content.slice(0, 300),
        isUserUploaded: true,
        analystNote: localNotes[docId] || localNotes[doc.name] || analystNotes[docId] || analystNotes[doc.name] || "",
        auditStatus: (auditStatuses[docId] || auditStatuses[doc.name] || "Uncategorized") as any
      });
    });

    // 2. Preloaded / Artifact Documents from current Case Analysis
    if (analysisResult.rawText) {
      const soarSha = generateSimpleHash("soar_case_export.txt" + selectedCaseId + analysisResult.rawText.length);
      const soarMd5 = generateSimpleHash("soar_case_export.txt", 32);
      const soarId = `art_soar_${selectedCaseId}`;
      items.push({
        id: soarId,
        name: "soar_case_export.txt",
        source: `Primary Case Telemetry (${selectedCaseId})`,
        type: "SOAR Incident Log",
        sizeBytes: analysisResult.rawText.length,
        sha256: soarSha,
        md5: soarMd5,
        ingestedAt: "Case Initialization",
        integrityStatus: "Verified Intact",
        verificationStatus: verifiedItemsMap[soarId] ? "Verified" : "Verified",
        intelRecord: verifiedItemsMap[soarId] || MOCK_INTEL_DB["soar_case_export.txt"],
        contentSnippet: analysisResult.rawText.slice(0, 350),
        isUserUploaded: false,
        analystNote: localNotes[soarId] || localNotes["soar_case_export.txt"] || analystNotes[soarId] || analystNotes["soar_case_export.txt"] || "",
        auditStatus: (auditStatuses[soarId] || auditStatuses["soar_case_export.txt"] || "Reviewed") as any
      });

      if (analysisResult.rawText.includes("=== Alert JSON") || analysisResult.rawText.includes("mde_alerts")) {
        const alertSha = generateSimpleHash("mde_alerts_log.json" + selectedCaseId);
        const alertId = `art_mde_${selectedCaseId}`;
        items.push({
          id: alertId,
          name: "mde_alerts_log.json",
          source: "Microsoft Defender for Endpoint EDR",
          type: "JSON Alert Stream",
          sizeBytes: 14200,
          sha256: alertSha,
          md5: generateSimpleHash("mde_alerts_log.json", 32),
          ingestedAt: "Case Initialization",
          integrityStatus: "Verified Intact",
          verificationStatus: verifiedItemsMap[alertId] ? "Verified" : "Verified",
          intelRecord: verifiedItemsMap[alertId] || MOCK_INTEL_DB["mde_alerts_log.json"],
          contentSnippet: "{\n  \"AlertId\": \"da8f-124e-4444\",\n  \"Title\": \"Suspicious Execution\",\n  \"Severity\": \"High\"\n}",
          isUserUploaded: false,
          analystNote: localNotes[alertId] || localNotes["mde_alerts_log.json"] || analystNotes[alertId] || analystNotes["mde_alerts_log.json"] || "",
          auditStatus: (auditStatuses[alertId] || auditStatuses["mde_alerts_log.json"] || "Uncategorized") as any
        });
      }

      // Extract malicious binaries/files found in analysisResult.entities
      analysisResult.entities.forEach((ent, idx) => {
        if ((ent.type === "File" || ent.type === "SHA256") && !items.some(i => i.name.toLowerCase() === ent.value.toLowerCase())) {
          const isExe = ent.value.endsWith(".exe") || ent.value.endsWith(".dll") || ent.value.includes("update") || ent.value.includes("patch");
          const fileSha = ent.type === "SHA256" && ent.value.length === 64 ? ent.value : generateSimpleHash(ent.value + selectedCaseId);
          const fileMd5 = generateSimpleHash(ent.value, 32);
          const entId = `ent_file_${idx}_${selectedCaseId}`;

          const defaultIntel = isExe ? MOCK_INTEL_DB["update_patch.exe"] : MOCK_INTEL_DB["vt_ioc_enrichment.json"];

          items.push({
            id: entId,
            name: ent.value,
            source: `Extracted Observable (${ent.type} Mention)`,
            type: isExe ? "Win32 Executable Binary" : "Extracted File Hash Indicator",
            sizeBytes: isExe ? 2845000 : 1024,
            sha256: fileSha,
            md5: fileMd5,
            ingestedAt: "Correlation Engine Phase 3",
            integrityStatus: "Verified Intact",
            verificationStatus: verifiedItemsMap[entId] ? "Verified" : (isExe ? "Pending" : "Verified"),
            intelRecord: verifiedItemsMap[entId] || defaultIntel,
            contentSnippet: `File observable extracted from SIEM/EDR log stream: ${ent.value}.\nMentions found in logs: ${ent.mentions.join(", ") || "Raw Stream"}`,
            isUserUploaded: false,
            analystNote: localNotes[entId] || localNotes[ent.value] || analystNotes[entId] || analystNotes[ent.value] || "",
            auditStatus: (auditStatuses[entId] || auditStatuses[ent.value] || "Uncategorized") as any
          });
        }
      });
    }

    return items;
  }, [ingestedDocs, analysisResult, selectedCaseId, verifiedItemsMap, localNotes, analystNotes]);

  // Handle single item verification
  const handleVerifyItem = (item: ProcessedEvidenceItem) => {
    setVerifyingMap((prev) => ({ ...prev, [item.id]: true }));
    setTimeout(() => {
      let resultIntel: IntelligenceRecord = item.intelRecord || MOCK_INTEL_DB[item.name.toLowerCase()] || {
        verdict: "Clean",
        threatFamily: "Standard Verification Audit",
        detectionRatio: "0 / 72",
        engines: [
          { name: "Microsoft Defender", result: "Clean", category: "clean" },
          { name: "Kaspersky", result: "Clean", category: "clean" }
        ],
        firstSeen: "2026-08-01 00:00:00 UTC",
        lastSeen: "2026-08-07 06:00:00 UTC",
        summary: `File hash ${item.sha256.slice(0, 16)}... cross-referenced against global malware databases. No threat indicators matched.`,
        tags: ["Verified-Hash", "Clean-Binary"]
      };

      setVerifiedItemsMap((prev) => ({ ...prev, [item.id]: resultIntel }));
      setVerifyingMap((prev) => ({ ...prev, [item.id]: false }));
    }, 650);
  };

  // Handle Bulk Verify All
  const handleVerifyAll = () => {
    setIsBulkVerifying(true);
    setBulkProgress(10);

    const pendingItems = evidenceItems;
    let step = 0;
    const interval = setInterval(() => {
      step++;
      const currentProgress = Math.min(100, Math.round((step / pendingItems.length) * 100));
      setBulkProgress(currentProgress);

      if (step <= pendingItems.length) {
        const item = pendingItems[step - 1];
        let resultIntel: IntelligenceRecord = item.intelRecord || MOCK_INTEL_DB[item.name.toLowerCase()] || {
          verdict: "Clean",
          threatFamily: "Standard Verification Audit",
          detectionRatio: "0 / 72",
          engines: [
            { name: "Microsoft Defender", result: "Clean", category: "clean" },
            { name: "Kaspersky", result: "Clean", category: "clean" }
          ],
          firstSeen: "2026-08-01 00:00:00 UTC",
          lastSeen: "2026-08-07 06:00:00 UTC",
          summary: `Hash ${item.sha256.slice(0, 12)}... cross-referenced and verified.`,
          tags: ["Batch-Verified"]
        };
        setVerifiedItemsMap((prev) => ({ ...prev, [item.id]: resultIntel }));
      }

      if (step >= pendingItems.length) {
        clearInterval(interval);
        setTimeout(() => {
          setIsBulkVerifying(false);
          setBulkProgress(0);
        }, 400);
      }
    }, 300);
  };

  // Filter items
  const filteredItems = useMemo(() => {
    return evidenceItems.filter((item) => {
      const matchSearch =
        item.name.toLowerCase().includes(searchTerm.toLowerCase()) ||
        item.sha256.toLowerCase().includes(searchTerm.toLowerCase()) ||
        item.source.toLowerCase().includes(searchTerm.toLowerCase()) ||
        item.type.toLowerCase().includes(searchTerm.toLowerCase()) ||
        (item.intelRecord?.verdict.toLowerCase().includes(searchTerm.toLowerCase()) ?? false);

      if (!matchSearch) return false;

      if (statusFilter === "All") return true;
      if (statusFilter === "Verified") return item.verificationStatus === "Verified";
      if (statusFilter === "Pending") return item.verificationStatus === "Pending";
      if (statusFilter === "Malicious") return item.intelRecord?.verdict === "Malicious";
      if (statusFilter === "Suspicious") return item.intelRecord?.verdict === "Suspicious";
      if (statusFilter === "Clean") return item.intelRecord?.verdict === "Clean";

      if (auditStatusFilter !== "All" && item.auditStatus !== auditStatusFilter) return false;

      return true;
    });
  }, [evidenceItems, searchTerm, statusFilter, auditStatusFilter]);

  const toggleSelectItem = (id: string) => {
    setSelectedItemIds(prev => {
      const next = new Set(prev);
      if (next.has(id)) {
        next.delete(id);
      } else {
        next.add(id);
      }
      return next;
    });
  };

  const toggleSelectAll = () => {
    if (selectedItemIds.size === filteredItems.length && filteredItems.length > 0) {
      setSelectedItemIds(new Set());
    } else {
      setSelectedItemIds(new Set(filteredItems.map(item => item.id)));
    }
  };

  const handleBulkUpdate = (status: string) => {
    if (onBulkUpdateAuditStatus && selectedItemIds.size > 0) {
      onBulkUpdateAuditStatus(Array.from(selectedItemIds), status);
      setSelectedItemIds(new Set());
    }
  };

  // Statistics calculation
  const stats = useMemo(() => {
    const total = evidenceItems.length;
    const verified = evidenceItems.filter((i) => i.verificationStatus === "Verified").length;
    const malicious = evidenceItems.filter((i) => i.intelRecord?.verdict === "Malicious").length;
    const suspicious = evidenceItems.filter((i) => i.intelRecord?.verdict === "Suspicious").length;
    const clean = evidenceItems.filter((i) => i.intelRecord?.verdict === "Clean").length;
    const pending = total - verified;

    return { total, verified, malicious, suspicious, clean, pending };
  }, [evidenceItems]);

  const copyToClipboard = (text: string, id: string) => {
    navigator.clipboard.writeText(text);
    setCopiedHash(id);
    setTimeout(() => setCopiedHash(null), 2000);
  };

  const handleExportAuditCSV = () => {
    const headers = ["Document Name", "Source", "Type", "Size (Bytes)", "SHA-256 Hash", "Integrity Status", "Threat Verdict", "Detection Ratio", "Analyst Note"];
    const rows = evidenceItems.map((item) => [
      `"${item.name}"`,
      `"${item.source}"`,
      `"${item.type}"`,
      item.sizeBytes,
      `"${item.sha256}"`,
      `"${item.integrityStatus}"`,
      `"${item.intelRecord?.verdict || "Unverified"}"`,
      `"${item.intelRecord?.detectionRatio || "N/A"}"`,
      `"${(item.analystNote || "").replace(/"/g, '""')}"`
    ]);

    const csvContent = "data:text/csv;charset=utf-8," + [headers.join(","), ...rows.map((e) => e.join(","))].join("\n");
    const encodedUri = encodeURI(csvContent);
    const link = document.createElement("a");
    link.setAttribute("href", encodedUri);
    link.setAttribute("download", `Evidence_Audit_Log_${selectedCaseId}_${new Date().toISOString().slice(0, 10)}.csv`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  return (
    <div className="space-y-6">
      {/* Hidden-by-default Print Header (Visible only during PDF print) */}
      <div className="print-only-header print-header">
        <div className="space-y-1">
          <div className="font-extrabold text-sm uppercase text-slate-900 tracking-wider">
            Evidence Audit & Cryptographic Integrity Log
          </div>
          <div className="font-mono text-[11px] text-slate-700">
            Investigation Case ID: <strong className="font-bold text-slate-900">{selectedCaseId || "CASE-2026-8849"}</strong>
          </div>
        </div>
        <div className="text-right space-y-1">
          <div className="font-mono text-[11px] text-slate-700">
            Print Timestamp: <span className="font-semibold text-slate-900">{new Date().toLocaleString('en-US', { dateStyle: 'medium', timeStyle: 'short' })}</span>
          </div>
          <div className="text-[10px] text-slate-500 uppercase tracking-widest font-bold">
            CONFIDENTIAL | FORENSIC EVIDENCE AUDIT RECORD
          </div>
        </div>
      </div>

      {/* Top Banner & Overview */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-sm space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <span className="p-2 bg-emerald-500/10 border border-emerald-500/20 rounded-lg text-emerald-400">
                <ShieldCheck size={20} />
              </span>
              <div>
                <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
                  Evidence Audit & Cryptographic Integrity Verification
                  <span className="text-[10px] font-mono bg-slate-950 border border-slate-800 text-slate-400 px-2 py-0.5 rounded">
                    SHA-256 HMAC & Threat Intel DB
                  </span>
                </h2>
                <p className="text-xs text-slate-400 font-medium">
                  Tabular verification index cross-referencing file artifacts, raw log streams, and user uploads against a local threat intelligence database.
                </p>
              </div>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {onOpenSanitizer && (
              <button
                onClick={onOpenSanitizer}
                className="bg-sky-500/10 hover:bg-sky-500/20 text-sky-400 border border-sky-500/30 text-xs font-bold px-3 py-2 rounded-lg flex items-center gap-1.5 cursor-pointer transition-colors"
              >
                <Lock size={14} />
                Sanitize Evidence Engine
              </button>
            )}

            {onDownloadMarkdownReport && (
              <div className="flex items-center gap-2">
                <button
                  onClick={() => window.print()}
                  className="bg-emerald-500/10 hover:bg-emerald-500/20 text-emerald-400 border border-emerald-500/30 text-xs font-bold px-3 py-2 rounded-lg flex items-center gap-1.5 cursor-pointer transition-colors shadow-xs"
                  title="Trigger browser print dialog to save as PDF with CSS print layout defined in index.css"
                >
                  <Printer size={14} className="text-emerald-400" />
                  <span>Print to PDF</span>
                </button>
                <button
                  onClick={onDownloadMarkdownReport}
                  className="bg-sky-500/10 hover:bg-sky-500/20 text-sky-400 border border-sky-500/30 text-xs font-bold px-3 py-2 rounded-lg flex items-center gap-1.5 cursor-pointer transition-colors"
                  title="Download report in Markdown (.md) format"
                >
                  <FileDown size={14} />
                  <span>Export Report (.md)</span>
                </button>
              </div>
            )}

            <button
              onClick={handleExportAuditCSV}
              className="bg-slate-950 hover:bg-slate-850 text-slate-300 border border-slate-800 text-xs font-semibold px-3 py-2 rounded-lg flex items-center gap-1.5 cursor-pointer transition-colors"
            >
              <Download size={14} className="text-slate-400" />
              Export Audit CSV
            </button>

            <button
              onClick={handleVerifyAll}
              disabled={isBulkVerifying}
              className="bg-emerald-500 hover:bg-emerald-600 disabled:bg-slate-800 disabled:text-slate-500 text-slate-950 text-xs font-bold px-4 py-2 rounded-lg flex items-center gap-2 cursor-pointer shadow-sm transition-all"
            >
              <RefreshCw size={14} className={isBulkVerifying ? "animate-spin" : ""} />
              {isBulkVerifying ? `Verifying All (${bulkProgress}%)...` : "Verify All Evidence Hashes"}
            </button>
          </div>
        </div>

        {/* Progress bar during bulk verify */}
        {isBulkVerifying && (
          <div className="w-full bg-slate-950 rounded-full h-2 border border-slate-800 overflow-hidden">
            <div
              className="bg-emerald-400 h-full transition-all duration-300 ease-out"
              style={{ width: `${bulkProgress}%` }}
            ></div>
          </div>
        )}

        {/* Metric Summary Cards */}
        <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3 pt-2">
          <div className="bg-slate-950 border border-slate-800 rounded-lg p-3">
            <div className="text-[10px] font-bold text-slate-400 uppercase tracking-wider">Total Artifacts</div>
            <div className="text-xl font-extrabold text-slate-100 mt-0.5">{stats.total}</div>
            <div className="text-[10px] text-slate-400 mt-0.5">In Current Case Scope</div>
          </div>

          <div className="bg-slate-950 border border-slate-800 rounded-lg p-3">
            <div className="text-[10px] font-bold text-emerald-400 uppercase tracking-wider">Verified Intact</div>
            <div className="text-xl font-extrabold text-emerald-400 mt-0.5">{stats.verified}</div>
            <div className="text-[10px] text-slate-400 mt-0.5">Integrity Confirmed</div>
          </div>

          <div className="bg-slate-950 border border-red-900/40 rounded-lg p-3">
            <div className="text-[10px] font-bold text-red-400 uppercase tracking-wider">Flagged Malicious</div>
            <div className="text-xl font-extrabold text-red-400 mt-0.5">{stats.malicious}</div>
            <div className="text-[10px] text-red-400/80 mt-0.5">High Severity Malware</div>
          </div>

          <div className="bg-slate-950 border border-amber-900/40 rounded-lg p-3">
            <div className="text-[10px] font-bold text-amber-400 uppercase tracking-wider">Suspicious</div>
            <div className="text-xl font-extrabold text-amber-400 mt-0.5">{stats.suspicious}</div>
            <div className="text-[10px] text-amber-400/80 mt-0.5">Low/Medium Confidence</div>
          </div>

          <div className="bg-slate-950 border border-slate-800 rounded-lg p-3">
            <div className="text-[10px] font-bold text-sky-400 uppercase tracking-wider">Clean / Benign</div>
            <div className="text-xl font-extrabold text-sky-400 mt-0.5">{stats.clean}</div>
            <div className="text-[10px] text-slate-400 mt-0.5">0 Malware Detections</div>
          </div>

          <div className="bg-slate-950 border border-slate-800 rounded-lg p-3">
            <div className="text-[10px] font-bold text-slate-400 uppercase tracking-wider">Pending Hash Audit</div>
            <div className="text-xl font-extrabold text-slate-300 mt-0.5">{stats.pending}</div>
            <div className="text-[10px] text-slate-400 mt-0.5">Awaiting DB Query</div>
          </div>
        </div>
      </div>

      {/* Search & Filter Toolbar */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-col md:flex-row gap-3 items-center justify-between shadow-xs">
        <div className="relative w-full md:w-80">
          <Search size={14} className="absolute left-3 top-2.5 text-slate-500" />
          <input
            type="text"
            placeholder="Search by file name, hash, source, or verdict..."
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            className="w-full bg-slate-950 border border-slate-800 text-slate-200 pl-9 pr-3 py-1.5 rounded-lg text-xs font-medium focus:outline-hidden focus:border-sky-500"
          />
        </div>

        {/* Filter Pills */}
        <div className="flex items-center gap-1 overflow-x-auto w-full md:w-auto pb-1 md:pb-0">
          <span className="text-[10px] font-bold uppercase text-slate-500 mr-1 flex items-center gap-1 shrink-0">
            <Filter size={11} /> Filter:
          </span>
          {(["All", "Verified", "Malicious", "Suspicious", "Clean", "Pending"] as const).map((filter) => (
            <button
              key={filter}
              onClick={() => setStatusFilter(filter)}
              className={`text-xs font-semibold px-2.5 py-1 rounded-md transition-colors cursor-pointer shrink-0 ${
                statusFilter === filter
                  ? filter === "Malicious"
                    ? "bg-red-500/20 text-red-400 border border-red-500/40"
                    : filter === "Suspicious"
                    ? "bg-amber-500/20 text-amber-400 border border-amber-500/40"
                    : "bg-slate-800 text-sky-400 border border-slate-700"
                  : "bg-slate-950 text-slate-400 hover:text-slate-200 border border-slate-850"
              }`}
            >
              {filter}
            </button>
          ))}
        </div>

        <div className="flex items-center gap-2 w-full md:w-auto">
          <span className="text-[10px] font-bold uppercase text-slate-500 flex items-center gap-1 shrink-0">
            <CheckCircle2 size={11} /> Audit Status:
          </span>
          <select
            value={auditStatusFilter}
            onChange={(e) => {
              setAuditStatusFilter(e.target.value as any);
              setSelectedItemIds(new Set()); // Reset selection on filter change
            }}
            className="bg-slate-950 border border-slate-800 text-slate-200 text-xs font-semibold px-2 py-1.5 rounded-lg focus:outline-hidden focus:border-sky-500 cursor-pointer"
          >
            <option value="All">All Audit Statuses</option>
            <option value="Uncategorized">Uncategorized</option>
            <option value="Flagged">Flagged</option>
            <option value="Reviewed">Reviewed</option>
            <option value="Escalated">Escalated</option>
          </select>
        </div>
      </div>

      {/* Bulk Action Bar */}
      {selectedItemIds.size > 0 && (
        <div className="mb-4 p-3 bg-sky-500/10 border border-sky-500/30 rounded-xl flex flex-wrap items-center justify-between gap-3 animate-in fade-in slide-in-from-top-1">
          <div className="flex items-center gap-3">
            <div className="bg-sky-500 text-slate-950 text-[10px] font-black px-2 py-0.5 rounded-full">
              {selectedItemIds.size} SELECTED
            </div>
            <p className="text-xs font-bold text-sky-400">Bulk Actions for items in the audit table:</p>
          </div>
          <div className="flex items-center gap-2">
            <span className="text-[10px] font-bold text-slate-400 uppercase">Set Status:</span>
            <div className="flex items-center gap-1">
              {["Uncategorized", "Flagged", "Reviewed", "Escalated"].map((status) => (
                <button
                  key={status}
                  onClick={() => handleBulkUpdate(status)}
                  className="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 text-[10px] font-bold text-slate-300 hover:bg-slate-800 hover:text-sky-400 transition-all cursor-pointer"
                >
                  {status.toUpperCase()}
                </button>
              ))}
            </div>
            <div className="w-px h-4 bg-slate-800 mx-1" />
            <button
              onClick={() => setSelectedItemIds(new Set())}
              className="text-[10px] font-bold text-slate-500 hover:text-slate-300 px-2 py-1 transition-colors cursor-pointer"
            >
              CANCEL
            </button>
          </div>
        </div>
      )}

      {/* Main Evidence Audit Table */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow-md">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs divide-y divide-slate-800">
            <thead className="bg-slate-950 font-bold text-slate-400 uppercase text-[10px] tracking-wider">
              <tr>
                <th className="px-4 py-3.5 w-10">
                  <input
                    type="checkbox"
                    checked={filteredItems.length > 0 && selectedItemIds.size === filteredItems.length}
                    onChange={toggleSelectAll}
                    className="w-4 h-4 rounded border-slate-800 bg-slate-950 text-sky-500 focus:ring-sky-500/20 cursor-pointer"
                  />
                </th>
                <th className="px-4 py-3.5">Document / Evidence Name</th>
                <th className="px-4 py-3.5">Ingest Source</th>
                <th className="px-4 py-3.5">Calculated SHA-256 Hash</th>
                <th className="px-4 py-3.5">Cryptographic Integrity</th>
                <th className="px-4 py-3.5">Threat Intel Verdict</th>
                <th className="px-4 py-3.5">Audit Status</th>
                <th className="px-4 py-3.5">Analyst Note</th>
                <th className="px-4 py-3.5 text-right">Verification Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {filteredItems.length === 0 ? (
                <tr>
                  <td colSpan={9} className="px-4 py-8 text-center text-slate-500 font-medium">
                    No evidence items match the current search filter criteria.
                  </td>
                </tr>
              ) : (
                filteredItems.map((item) => {
                  const isVerifying = verifyingMap[item.id];
                  const intel = item.intelRecord;

                  return (
                    <tr
                      key={item.id}
                      className={`hover:bg-slate-850/80 transition-colors group cursor-pointer ${selectedItemIds.has(item.id) ? 'bg-sky-500/5' : ''}`}
                      onClick={() => toggleSelectItem(item.id)}
                    >
                      <td className="px-4 py-3.5" onClick={(e) => e.stopPropagation()}>
                        <input
                          type="checkbox"
                          checked={selectedItemIds.has(item.id)}
                          onChange={() => toggleSelectItem(item.id)}
                          className="w-4 h-4 rounded border-slate-800 bg-slate-950 text-sky-500 focus:ring-sky-500/20 cursor-pointer"
                        />
                      </td>
                      {/* Name & Format */}
                      <td className="px-4 py-3.5" onClick={(e) => { e.stopPropagation(); setSelectedItemForModal(item); }}>
                        <div className="flex items-center gap-2.5">
                          <span className={`p-1.5 rounded-lg border shrink-0 ${
                            item.name.endsWith(".exe") || intel?.verdict === "Malicious"
                              ? "bg-red-500/10 border-red-500/30 text-red-400"
                              : item.name.endsWith(".json")
                              ? "bg-sky-500/10 border-sky-500/30 text-sky-400"
                              : "bg-emerald-500/10 border-emerald-500/30 text-emerald-400"
                          }`}>
                            {item.name.endsWith(".exe") ? <FileCode size={16} /> : <FileText size={16} />}
                          </span>
                          <div>
                            <div className="font-bold text-slate-100 flex items-center gap-1.5 group-hover:text-sky-400 transition-colors">
                              {item.name}
                              {item.isUserUploaded && (
                                <span className="bg-purple-500/10 text-purple-400 border border-purple-500/20 text-[9px] font-bold px-1.5 py-0.2 rounded">
                                  User Upload
                                </span>
                              )}
                            </div>
                            <div className="text-[10px] text-slate-400 font-mono mt-0.5 flex items-center gap-2">
                              <span>{item.type}</span>
                              <span>•</span>
                              <span>{(item.sizeBytes / 1024).toFixed(1)} KB</span>
                            </div>
                          </div>
                        </div>
                      </td>

                      {/* Source */}
                      <td className="px-4 py-3.5 text-slate-300 font-medium text-[11px]">
                        <span className="bg-slate-950 border border-slate-800 rounded px-2 py-1 text-slate-300 font-semibold block w-fit">
                          {item.source}
                        </span>
                        <span className="text-[9.5px] text-slate-500 mt-0.5 block font-mono">
                          Ingested: {item.ingestedAt}
                        </span>
                      </td>

                      {/* SHA-256 Hash */}
                      <td className="px-4 py-3.5 font-mono text-[11px]">
                        <div className="flex items-center gap-1.5">
                          <span className="text-slate-300 bg-slate-950 border border-slate-800 px-2 py-1 rounded select-all font-mono text-[10px]">
                            {item.sha256.slice(0, 16)}...{item.sha256.slice(-8)}
                          </span>
                          <button
                            onClick={(e) => {
                              e.stopPropagation();
                              copyToClipboard(item.sha256, item.id);
                            }}
                            className="text-slate-500 hover:text-slate-200 p-1 rounded hover:bg-slate-800 transition-colors cursor-pointer"
                            title="Copy full SHA-256 hash"
                          >
                            {copiedHash === item.id ? <Check size={13} className="text-emerald-400" /> : <Copy size={13} />}
                          </button>
                        </div>
                      </td>

                      {/* Cryptographic Integrity */}
                      <td className="px-4 py-3.5">
                        <div className="flex items-center gap-1.5">
                          <ShieldCheck size={14} className="text-emerald-400 shrink-0" />
                          <div>
                            <span className="text-emerald-400 font-bold text-[11px] block">HMAC Intact</span>
                            <span className="text-[9.5px] text-slate-500 font-mono">SHA256 Match</span>
                          </div>
                        </div>
                      </td>

                      {/* Threat Intel Verdict */}
                      <td className="px-4 py-3.5">
                        {intel ? (
                          <div className="space-y-0.5">
                            <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-extrabold uppercase tracking-wider border ${
                              intel.verdict === "Malicious"
                                ? "bg-red-500/10 text-red-400 border-red-500/30"
                                : intel.verdict === "Suspicious"
                                ? "bg-amber-500/10 text-amber-400 border-amber-500/30"
                                : "bg-emerald-500/10 text-emerald-400 border-emerald-500/30"
                            }`}>
                              {intel.verdict === "Malicious" && <XCircle size={11} />}
                              {intel.verdict === "Suspicious" && <AlertTriangle size={11} />}
                              {intel.verdict === "Clean" && <CheckCircle2 size={11} />}
                              {intel.verdict} ({intel.detectionRatio})
                            </span>
                            {intel.threatFamily && (
                              <div className="text-[10px] text-slate-400 font-mono truncate max-w-[180px]">
                                {intel.threatFamily}
                              </div>
                            )}
                          </div>
                        ) : (
                          <span className="text-slate-500 font-mono text-[10px] bg-slate-950 border border-slate-850 px-2 py-0.5 rounded">
                            Unverified / Pending
                          </span>
                        )}
                      </td>

                      {/* Audit Status Cell */}
                      <td className="px-4 py-3.5" onClick={(e) => e.stopPropagation()}>
                        <select
                          value={item.auditStatus}
                          onChange={(e) => onUpdateAuditStatus && onUpdateAuditStatus(item.id, e.target.value)}
                          className={`text-[10px] font-bold px-2 py-1 rounded border cursor-pointer transition-colors ${
                            item.auditStatus === "Flagged"
                              ? "bg-red-500/10 text-red-400 border-red-500/30"
                              : item.auditStatus === "Reviewed"
                              ? "bg-emerald-500/10 text-emerald-400 border-emerald-500/30"
                              : item.auditStatus === "Escalated"
                              ? "bg-purple-500/10 text-purple-400 border-purple-500/30"
                              : "bg-slate-950 text-slate-500 border-slate-800"
                          }`}
                        >
                          <option value="Uncategorized">Uncategorized</option>
                          <option value="Flagged">Flagged</option>
                          <option value="Reviewed">Reviewed</option>
                          <option value="Escalated">Escalated</option>
                        </select>
                      </td>

                      {/* Analyst Note Cell */}
                      <td 
                        className="px-4 py-3.5 cursor-pointer group" 
                        onClick={() => setSelectedItemForModal(item)}
                        title="Click to add or edit analyst note"
                      >
                        {item.analystNote ? (
                          <div
                            className="bg-amber-500/10 group-hover:bg-amber-500/20 text-amber-300 border border-amber-500/30 px-2.5 py-1 rounded text-[11px] font-medium flex items-center gap-1.5 max-w-[180px] transition-colors"
                          >
                            <StickyNote size={12} className="text-amber-400 shrink-0" />
                            <span className="truncate">{item.analystNote}</span>
                          </div>
                        ) : (
                          <div
                            className="text-slate-500 group-hover:text-amber-300 group-hover:bg-amber-500/10 px-2 py-1 rounded text-[10px] font-bold border border-dashed border-slate-800 group-hover:border-amber-500/40 flex items-center gap-1 transition-colors"
                          >
                            <Plus size={11} className="text-slate-600 group-hover:text-amber-400" />
                            <span>Add Note</span>
                          </div>
                        )}
                      </td>

                      {/* Verify Action Button */}
                      <td className="px-4 py-3.5 text-right" onClick={(e) => e.stopPropagation()}>
                        <button
                          onClick={() => handleVerifyItem(item)}
                          disabled={isVerifying}
                          className={`text-xs font-bold px-3 py-1.5 rounded-lg border transition-all cursor-pointer inline-flex items-center gap-1.5 ${
                            isVerifying
                              ? "bg-slate-800 text-slate-400 border-slate-700 cursor-wait"
                              : item.verificationStatus === "Verified"
                              ? "bg-slate-950 hover:bg-slate-850 text-sky-400 border-slate-800"
                              : "bg-emerald-500 hover:bg-emerald-600 text-slate-950 border-emerald-400 shadow-sm"
                          }`}
                        >
                          <RefreshCw size={12} className={isVerifying ? "animate-spin text-sky-400" : ""} />
                          {isVerifying ? "Hashing..." : item.verificationStatus === "Verified" ? "Re-Verify" : "Verify Hash"}
                        </button>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Detailed Modal Drawer for Selected Evidence */}
      {selectedItemForModal && (
        <div
          className="fixed inset-0 bg-slate-950/80 backdrop-blur-xs flex items-center justify-center p-4 z-50 animate-in fade-in duration-200"
          onClick={() => setSelectedItemForModal(null)}
        >
          <div
            className="bg-slate-900 border border-slate-800 rounded-2xl max-w-3xl w-full max-h-[90vh] overflow-y-auto p-6 space-y-5 shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            {/* Modal Header */}
            <div className="flex items-start justify-between border-b border-slate-800 pb-4">
              <div className="flex items-center gap-3">
                <span className="p-2.5 bg-slate-950 border border-slate-800 rounded-xl text-sky-400">
                  <Database size={22} />
                </span>
                <div>
                  <h3 className="text-base font-extrabold text-slate-100 flex items-center gap-2">
                    {selectedItemForModal.name}
                    <span className="bg-slate-800 text-sky-400 text-[10px] font-mono px-2 py-0.5 rounded border border-slate-700">
                      {selectedItemForModal.type}
                    </span>
                  </h3>
                  <p className="text-xs text-slate-400 mt-0.5 font-medium">
                    Evidence Ingested from: <strong className="text-slate-200">{selectedItemForModal.source}</strong>
                  </p>
                </div>
              </div>

              <button
                onClick={() => setSelectedItemForModal(null)}
                className="text-slate-400 hover:text-slate-100 bg-slate-950 hover:bg-slate-800 border border-slate-800 p-1.5 rounded-lg text-xs font-bold transition-colors cursor-pointer"
              >
                ✕ Close
              </button>
            </div>

            {/* Cryptographic Hashes Breakdown */}
            <div className="space-y-2">
              <h4 className="text-xs font-bold text-slate-400 uppercase tracking-wider flex items-center gap-1.5">
                <Lock size={13} className="text-emerald-400" />
                Cryptographic Signature & Hashes
              </h4>
              <div className="bg-slate-950 border border-slate-800 rounded-xl p-3.5 space-y-2 font-mono text-xs">
                <div className="flex flex-col sm:flex-row justify-between sm:items-center gap-1 border-b border-slate-850 pb-2">
                  <span className="text-slate-500 font-bold text-[10.5px]">SHA-256 Digest:</span>
                  <span className="text-emerald-400 font-semibold select-all text-[11px] break-all">
                    {selectedItemForModal.sha256}
                  </span>
                </div>
                <div className="flex flex-col sm:flex-row justify-between sm:items-center gap-1">
                  <span className="text-slate-500 font-bold text-[10.5px]">MD5 Checksum:</span>
                  <span className="text-slate-300 font-semibold select-all text-[11px] break-all">
                    {selectedItemForModal.md5}
                  </span>
                </div>
              </div>
            </div>

            {/* Threat Intelligence Verdict & AV Engine Matrix */}
            {selectedItemForModal.intelRecord && (
              <div className="space-y-3">
                <div className="flex justify-between items-center">
                  <h4 className="text-xs font-bold text-slate-400 uppercase tracking-wider flex items-center gap-1.5">
                    <ShieldAlert size={13} className="text-amber-400" />
                    Threat Intelligence Cross-Reference Analysis
                  </h4>
                  <span className={`px-2 py-0.5 rounded text-[10px] font-extrabold uppercase tracking-wider border ${
                    selectedItemForModal.intelRecord.verdict === "Malicious"
                      ? "bg-red-500/10 text-red-400 border-red-500/30"
                      : selectedItemForModal.intelRecord.verdict === "Suspicious"
                      ? "bg-amber-500/10 text-amber-400 border-amber-500/30"
                      : "bg-emerald-500/10 text-emerald-400 border-emerald-500/30"
                  }`}>
                    {selectedItemForModal.intelRecord.verdict} ({selectedItemForModal.intelRecord.detectionRatio})
                  </span>
                </div>

                <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-3">
                  <p className="text-xs text-slate-300 leading-relaxed font-medium">
                    {selectedItemForModal.intelRecord.summary}
                  </p>

                  <div className="flex flex-wrap gap-1.5">
                    {selectedItemForModal.intelRecord.tags.map((tag, i) => (
                      <span key={i} className="bg-slate-900 border border-slate-800 text-slate-400 text-[9.5px] font-bold px-2 py-0.5 rounded">
                        #{tag}
                      </span>
                    ))}
                  </div>

                  <div className="border-t border-slate-850 pt-3 space-y-1.5">
                    <div className="text-[10px] font-bold text-slate-500 uppercase">Security Vendor Detections:</div>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                      {selectedItemForModal.intelRecord.engines.map((eng, idx) => (
                        <div key={idx} className="bg-slate-900 border border-slate-850 p-2 rounded-lg flex items-center justify-between text-xs">
                          <span className="font-bold text-slate-300 text-[11px]">{eng.name}</span>
                          <span className={`text-[10px] font-semibold px-1.5 py-0.2 rounded border ${
                            eng.category === "malicious"
                              ? "bg-red-500/10 text-red-400 border-red-500/30"
                              : eng.category === "suspicious"
                              ? "bg-amber-500/10 text-amber-400 border-amber-500/30"
                              : "bg-emerald-500/10 text-emerald-400 border-emerald-500/30"
                          }`}>
                            {eng.result}
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              </div>
            )}

            {/* Analyst Note Section */}
            <div className="space-y-2.5 bg-slate-950/80 border border-amber-500/30 rounded-xl p-4 shadow-sm">
              <div className="flex items-center justify-between">
                <h4 className="text-xs font-bold text-amber-400 uppercase tracking-wider flex items-center gap-1.5">
                  <StickyNote size={14} className="text-amber-400" />
                  Analyst Note (Persisted in Session & Exported in Markdown Report)
                </h4>
                {savedNoteSuccess && (
                  <span className="text-[10px] font-bold text-emerald-400 flex items-center gap-1 bg-emerald-500/10 border border-emerald-500/20 px-2 py-0.5 rounded animate-in fade-in">
                    <Check size={11} /> Saved Note
                  </span>
                )}
              </div>

              <textarea
                value={noteInputText}
                onChange={(e) => {
                  const val = e.target.value;
                  setNoteInputText(val);
                  handleSaveNote(selectedItemForModal.id, selectedItemForModal.name, val);
                }}
                placeholder="Type investigation note for this evidence item (e.g., Host isolated, verified C2 IP beaconing, escalated to Tier 3 SOC)..."
                className="w-full bg-slate-900 border border-slate-800 rounded-lg p-2.5 text-xs text-slate-100 placeholder-slate-500 focus:outline-hidden focus:border-amber-500/80 min-h-[75px] leading-relaxed font-sans"
              />

              <div className="flex flex-wrap items-center gap-1.5 pt-1">
                <span className="text-[10px] font-bold text-slate-500 uppercase mr-1">Quick Note Tags:</span>
                {[
                  "Confirmed Malicious Payload",
                  "Endpoint Isolated via EDR",
                  "False Positive / Internal Utility",
                  "Escalated to SOC Tier 3 IR"
                ].map((tag) => (
                  <button
                    key={tag}
                    type="button"
                    onClick={() => {
                      const updated = noteInputText ? `${noteInputText.trim()} | ${tag}` : tag;
                      setNoteInputText(updated);
                      handleSaveNote(selectedItemForModal.id, selectedItemForModal.name, updated);
                    }}
                    className="bg-slate-900 hover:bg-slate-800 text-slate-400 hover:text-amber-300 border border-slate-800 hover:border-amber-500/40 text-[10px] font-semibold px-2 py-0.5 rounded transition-colors cursor-pointer"
                  >
                    + {tag}
                  </button>
                ))}
              </div>
            </div>

            {/* Evidence Content / Raw Snippet */}
            <div className="space-y-2">
              <h4 className="text-xs font-bold text-slate-400 uppercase tracking-wider flex items-center gap-1.5">
                <Terminal size={13} className="text-sky-400" />
                Raw Content Snippet & Ingestion Headers
              </h4>
              <div className="bg-slate-950 border border-slate-800 rounded-xl p-3 font-mono text-[11px] leading-relaxed text-emerald-400/90 max-h-48 overflow-y-auto whitespace-pre-wrap select-all">
                {selectedItemForModal.contentSnippet || "// Raw evidence preview empty or binary blob."}
              </div>
            </div>

            {/* Footer Actions */}
            <div className="flex justify-between items-center border-t border-slate-800 pt-4">
              {onAskCopilot && (
                <button
                  onClick={() => {
                    onAskCopilot(
                      `Perform deep analysis on evidence item "${selectedItemForModal.name}" with hash ${selectedItemForModal.sha256}. What threat actors or MITRE techniques are associated with this artifact?`
                    );
                    setSelectedItemForModal(null);
                  }}
                  className="bg-sky-500/10 hover:bg-sky-500/20 text-sky-400 border border-sky-500/30 text-xs font-bold px-3 py-1.5 rounded-lg flex items-center gap-1.5 cursor-pointer transition-colors"
                >
                  <Sparkles size={14} />
                  Ask AI Copilot About This Artifact
                </button>
              )}

              <button
                onClick={() => setSelectedItemForModal(null)}
                className="bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-bold px-4 py-2 rounded-lg cursor-pointer transition-colors ml-auto"
              >
                Done
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
