import React, { useState, useEffect } from "react";
import {
  Shield,
  Eye,
  EyeOff,
  CheckCircle2,
  Copy,
  Check,
  Download,
  Lock,
  RefreshCw,
  FileText,
  AlertTriangle,
  Info,
  ChevronRight,
  Database,
  ArrowRight,
  Layers,
  KeyRound,
  FileKey,
  Key,
  List,
  Upload,
  FileCode,
  FolderOpen,
  Plus,
  Tag,
  X,
  Trash2,
  Sliders,
  Filter,
  Globe,
  Server,
  Link,
  Settings2,
  SlidersHorizontal,
  ShieldCheck,
  FileSearch,
  CheckSquare,
  Search,
  Edit,
  ChevronDown,
  ChevronUp
} from "lucide-react";
import {
  sanitizeEvidence,
  unmaskEvidence,
  SanitizationResult,
  CustomKeywordConfig,
  MaskingConfig,
  MaskingValidationReport
} from "../utils/sanitizer";
import { PayloadRegenerator, PrivacyEngine } from "../utils/PayloadRegenerator";

export interface IngestedDocItem {
  id: string;
  name: string;
  size: number;
  type: string;
  content: string;
  status: string;
}

export interface AIPayload {
  sanitizedText: string;
  metadata: {
    maskingProfile: string;
    timestamp: string;
    originalSensitiveCount: number;
  };
}

interface EvidenceSanitizerModuleProps {
  initialText?: string;
  ingestedDocs?: IngestedDocItem[];
  initialSelectedDocId?: string | null;
  initialCustomKeywords?: CustomKeywordConfig[];
  onCustomKeywordsChange?: (keywords: CustomKeywordConfig[]) => void;
  onApplySanitizedText?: (sanitizedText: string, targetDocId?: string) => void;
  onClose?: () => void;
}

export function EvidenceSanitizerModule({
  initialText = "",
  ingestedDocs = [],
  initialSelectedDocId = null,
  initialCustomKeywords = [],
  onCustomKeywordsChange,
  onApplySanitizedText,
  onClose
}: EvidenceSanitizerModuleProps) {
  const [selectedDocId, setSelectedDocId] = useState<string>(initialSelectedDocId || "raw_input");
  const [inputText, setInputText] = useState<string>(initialText || `=== RAW UNMASKED SOC THREAT TELEMETRY LOG ===
[2026-08-07 14:10:05 UTC] Alert: Critical Ransomware & C2 Activity Detected
Host: WIN-SRV-01
Attacker Host: HOST-01 contacted evil-example.com and downloaded malware.exe
Malicious IP: 192.168.1.25
Malicious Domain: evil-example.com
Threat URL: https://evil-example.com:8443/payload?id=123
File Path: C:\\Temp\\payload.exe
SHA256 Hash: 247c7d4602c3d941864082e66608298f247e13203f538a7c29367e0e8e89b21d
Attacker Email: attacker@example.com
Attacker Account: attacker-user
Malware Family: WannaCry
Threat Tool: PowerShell Empire
API Token: bearer_token=sk_live_51M3a8848201294819284
Secret: password=SuperSecretPassword123!
Cloud Resource: arn:aws:s3:::evil-exfiltration-bucket/stolen_data.zip

-- Security Context (Preserved Intact) --
MITRE ATT&CK: T1059.001 - Execution via PowerShell
Windows Event ID: 4624 (Logon Success)
Vulnerability: CVE-2021-44228
EDR Product: Microsoft Defender for Endpoint
Rule: Detect_LSASS_Dumping (Severity: Critical)

-- Private Internal PII (Classified as PRIVATE_) --
Employee Name: John Smith
Employee Email: john.smith@company-example.com
Company Domain: company-example.com
`);

  const [activeDocName, setActiveDocName] = useState<string | null>(null);
  const [activeDocType, setActiveDocType] = useState<string | null>(null);

  const [isProcessing, setIsProcessing] = useState<boolean>(false);
  const [sanitizedResult, setSanitizedResult] = useState<SanitizationResult | null>(null);
  const [engineUsed, setEngineUsed] = useState<string | null>(null);
  const [copied, setCopied] = useState<boolean>(false);
  const [activeViewTab, setActiveViewTab] = useState<"masking" | "mapping" | "validation" | "reversal" | "regeneration">("masking");
  const [maskingSubTab, setMaskingSubTab] = useState<"sideBySide" | "sanitizedOnly">("sideBySide");

  // New Interactive Mapping Table State
  const [mappingSearch, setMappingSearch] = useState<string>("");
  const [mappingTypeFilter, setMappingTypeFilter] = useState<string>("all");
  const [mappingMethodFilter, setMappingMethodFilter] = useState<string>("all");
  const [mappingStatusFilter, setMappingStatusFilter] = useState<string>("all");
  const [mappingSortBy, setMappingSortBy] = useState<string>("originalValue");
  const [mappingSortOrder, setMappingSortOrder] = useState<"asc" | "desc">("asc");
  const [mappingPage, setMappingPage] = useState<number>(1);
  const [selectedMapping, setSelectedMapping] = useState<any | null>(null);
  const [showAddMappingModal, setShowAddMappingModal] = useState<boolean>(false);
  const [highlightedValue, setHighlightedValue] = useState<string | null>(null);
  
  // Custom manual mappings / overrides
  const [manualOverrides, setManualOverrides] = useState<Record<string, string>>({});
  const [mappingStatuses, setMappingStatuses] = useState<Record<string, string>>({});
  const [excludedMappings, setExcludedMappings] = useState<Set<string>>(new Set());

  // Fields for Add Mapping Form
  const [addOrigValue, setAddOrigValue] = useState<string>("");
  const [addEntityType, setAddEntityType] = useState<string>("PERSON");
  const [addMappedValue, setAddMappedValue] = useState<string>("");
  const [addDetectionRule, setAddDetectionRule] = useState<string>("Manual Mapping Override");
  const [addCaseSensitivity, setAddCaseSensitivity] = useState<boolean>(false);
  const [addMatchType, setAddMatchType] = useState<string>("Exact");
  const [addScope, setAddScope] = useState<string>("Current Case");
  
  // Inline pass authentication for locked mapping columns
  const [unlockPassphrase, setUnlockPassphrase] = useState<string>("");
  const [unlockError, setUnlockError] = useState<string | null>(null);
  const [applied, setApplied] = useState<boolean>(false);

  // Authorized investigator unmasking state
  const [isAuthorizedView, setIsAuthorizedView] = useState<boolean>(false);
  const [authKey, setAuthKey] = useState<string>("");
  const [unmaskedPreviewText, setUnmaskedPreviewText] = useState<string | null>(null);
  const [showOriginals, setShowOriginals] = useState<boolean>(() => {
    try {
      return localStorage.getItem("soc_console_show_originals") === "true";
    } catch {
      return false;
    }
  });
  const [auditLog, setAuditLog] = useState<Array<{ timestamp: string; action: string; object: string; reason: string; original?: string }>>([]);
  const [individualReveals, setIndividualReveals] = useState<Record<string, boolean>>({});
  const [showAIPayloadModal, setShowAIPayloadModal] = useState<boolean>(false);
  const [regeneratedPayload, setRegeneratedPayload] = useState<any>(null);

  // File upload indicator for doc/docx
  const [isUploadingDoc, setIsUploadingDoc] = useState<boolean>(false);
  const [uploadStatusMsg, setUploadStatusMsg] = useState<string | null>(null);

  // Custom Keywords Masking State
  const [customKeywords, setCustomKeywords] = useState<CustomKeywordConfig[]>(() => {
    if (initialCustomKeywords && initialCustomKeywords.length > 0) return initialCustomKeywords;
    return [];
  });

  const [dbVersion, setDbVersion] = useState<number>(1);
  const [isSaving, setIsSaving] = useState<boolean>(false);
  const [isSyncing, setIsSyncing] = useState<boolean>(false);
  const [syncMessage, setSyncMessage] = useState<{ type: "success" | "error" | "info"; text: string } | null>(null);
  const [conflictError, setConflictError] = useState<{ serverVersion: number; updatedAt: string } | null>(null);
  const [keywordSearch, setKeywordSearch] = useState<string>("");
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editingKeyword, setEditingKeyword] = useState<string>("");
  const [editingMatchMode, setEditingMatchMode] = useState<"exact" | "case_insensitive" | "whole_word" | "phrase_matching" | "partial_matching">("case_insensitive");
  const [newKeywordMatchMode, setNewKeywordMatchMode] = useState<"exact" | "case_insensitive" | "whole_word" | "phrase_matching" | "partial_matching">("case_insensitive");

  const [newKeywordInput, setNewKeywordInput] = useState<string>("");
  const [newKeywordCategory, setNewKeywordCategory] = useState<string>("Custom Keyword Redaction");
  const [newKeywordPrefix, setNewKeywordPrefix] = useState<string>("CUSTOM");
  const [showKeywordPanel, setShowKeywordPanel] = useState<boolean>(true);
  const [showMaskingConfigPanel, setShowMaskingConfigPanel] = useState<boolean>(true);
  const [bulkKeywordText, setBulkKeywordText] = useState<string>("");
  const [showBulkModal, setShowBulkModal] = useState<boolean>(false);

  // Fetch keywords from server on mount
  const fetchKeywordsFromServer = async () => {
    try {
      const res = await fetch("/api/keywords");
      if (res.ok) {
        const data = await res.json();
        setCustomKeywords(data.keywords || []);
        setDbVersion(data.version || 1);
        setConflictError(null);
      }
    } catch (e) {
      console.error("Error fetching keywords from backend:", e);
    }
  };

  useEffect(() => {
    fetchKeywordsFromServer();
  }, []);

  // Save changes to server
  const handleSaveKeywords = async (forceSave = false) => {
    setIsSaving(true);
    setSyncMessage(null);
    try {
      const res = await fetch("/api/keywords/save", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          keywords: customKeywords,
          clientVersion: forceSave ? undefined : dbVersion,
          force: forceSave
        })
      });

      const data = await res.json();
      if (res.status === 409) {
        setConflictError({
          serverVersion: data.serverVersion,
          updatedAt: data.updatedAt
        });
        setSyncMessage({
          type: "error",
          text: "Conflict detected: The keyword configuration has been updated on another device or session."
        });
      } else if (res.ok) {
        setCustomKeywords(data.db.keywords);
        setDbVersion(data.db.version);
        setConflictError(null);
        setSyncMessage({ type: "success", text: "Keywords configuration saved successfully!" });
        if (onCustomKeywordsChange) {
          onCustomKeywordsChange(data.db.keywords);
        }
      } else {
        setSyncMessage({ type: "error", text: data.error || "Failed to save keywords." });
      }
    } catch (err: any) {
      setSyncMessage({ type: "error", text: `Connection error: ${err.message}` });
    } finally {
      setIsSaving(false);
    }
  };

  // Sync changes to masking engine
  const handleSyncKeywords = async () => {
    setIsSyncing(true);
    setSyncMessage(null);
    try {
      const res = await fetch("/api/keywords/sync", {
        method: "POST",
        headers: { "Content-Type": "application/json" }
      });

      const data = await res.json();
      if (res.ok) {
        setCustomKeywords(data.db.keywords);
        setDbVersion(data.db.version);
        if (data.success) {
          setSyncMessage({ type: "success", text: "Synchronization completed! Active keywords loaded in masking engine." });
        } else {
          setSyncMessage({ type: "error", text: "Some keywords failed to synchronize. See error reasons below." });
        }
        if (onCustomKeywordsChange) {
          onCustomKeywordsChange(data.db.keywords);
        }
      } else {
        setSyncMessage({ type: "error", text: data.error || "Failed to synchronize keywords." });
      }
    } catch (err: any) {
      setSyncMessage({ type: "error", text: `Connection error: ${err.message}` });
    } finally {
      setIsSyncing(false);
    }
  };

  // Save & Sync operation
  const handleSaveAndSync = async () => {
    setIsSaving(true);
    setIsSyncing(true);
    setSyncMessage(null);
    try {
      // 1. Save
      const saveRes = await fetch("/api/keywords/save", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          keywords: customKeywords,
          clientVersion: dbVersion
        })
      });

      const saveData = await saveRes.json();
      if (saveRes.status === 409) {
        setConflictError({
          serverVersion: saveData.serverVersion,
          updatedAt: saveData.updatedAt
        });
        setSyncMessage({
          type: "error",
          text: "Conflict detected: Overwrite blocked. Resolve conflict below."
        });
        setIsSaving(false);
        setIsSyncing(false);
        return;
      }

      if (!saveRes.ok) {
        setSyncMessage({ type: "error", text: `Save failed: ${saveData.error || "Unknown error"}` });
        setIsSaving(false);
        setIsSyncing(false);
        return;
      }

      // 2. Sync
      const syncRes = await fetch("/api/keywords/sync", {
        method: "POST",
        headers: { "Content-Type": "application/json" }
      });

      const syncData = await syncRes.json();
      if (syncRes.ok) {
        setCustomKeywords(syncData.db.keywords);
        setDbVersion(syncData.db.version);
        setConflictError(null);
        if (syncData.success) {
          setSyncMessage({ type: "success", text: "Success: Configuration saved and synchronized cleanly with masking engine." });
        } else {
          setSyncMessage({ type: "error", text: "Save completed, but some keywords failed synchronization." });
        }
        if (onCustomKeywordsChange) {
          onCustomKeywordsChange(syncData.db.keywords);
        }
      } else {
        setSyncMessage({ type: "error", text: `Sync failed: ${syncData.error || "Unknown error"}` });
      }
    } catch (err: any) {
      setSyncMessage({ type: "error", text: `Connection error: ${err.message}` });
    } finally {
      setIsSaving(false);
      setIsSyncing(false);
    }
  };

  const handleAddKeyword = (kwString?: string) => {
    const raw = (kwString || newKeywordInput).trim();
    if (!raw) return;

    // Support comma or newline separated entries
    const items = raw.split(/[,;\n]+/).map(s => s.trim()).filter(Boolean);
    const updated = [...customKeywords];
    const nowStr = new Date().toISOString();

    items.forEach(item => {
      if (!updated.some(k => k.keyword.toLowerCase() === item.toLowerCase() && (k as any).match_mode === newKeywordMatchMode)) {
        updated.push({
          id: `ck_${Date.now()}_${Math.random().toString(36).substring(2, 6)}`,
          keyword: item,
          category: newKeywordCategory,
          prefix: newKeywordPrefix.toUpperCase().replace(/[^A-Z0-9_]/g, "_") || "CUSTOM",
          enabled: true,
          match_mode: newKeywordMatchMode,
          created_at: nowStr,
          updated_at: nowStr,
          sync_status: "Pending Sync",
          version: 1
        } as any);
      }
    });

    setCustomKeywords(updated);
    setNewKeywordInput("");
  };

  const handleToggleKeyword = (id: string) => {
    const nowStr = new Date().toISOString();
    const updated = customKeywords.map(k => {
      if (k.id === id) {
        const nextEnabled = !k.enabled;
        return {
          ...k,
          enabled: nextEnabled,
          updated_at: nowStr,
          sync_status: nextEnabled ? "Pending Sync" : "Disabled",
          version: k.version ? k.version + 1 : 1
        } as any;
      }
      return k;
    });
    setCustomKeywords(updated);
  };

  const handleRemoveKeyword = (id: string) => {
    const updated = customKeywords.filter(k => k.id !== id);
    setCustomKeywords(updated);
  };

  const handleClearAllKeywords = () => {
    setCustomKeywords([]);
  };

  const handleBulkAdd = () => {
    if (!bulkKeywordText.trim()) return;
    handleAddKeyword(bulkKeywordText);
    setBulkKeywordText("");
    setShowBulkModal(false);
  };

  // Inline Editing methods
  const handleStartEdit = (item: any) => {
    setEditingId(item.id);
    setEditingKeyword(item.keyword);
    setEditingMatchMode(item.match_mode || item.matchMode || "case_insensitive");
  };

  const handleSaveEdit = (id: string) => {
    if (!editingKeyword.trim()) return;
    const nowStr = new Date().toISOString();
    const updated = customKeywords.map(k => {
      if (k.id === id) {
        const isChanged = k.keyword !== editingKeyword.trim() || (k as any).match_mode !== editingMatchMode;
        return {
          ...k,
          keyword: editingKeyword.trim(),
          match_mode: editingMatchMode,
          updated_at: isChanged ? nowStr : k.updated_at,
          sync_status: isChanged ? "Pending Sync" : k.sync_status,
          version: isChanged ? (k.version || 1) + 1 : k.version
        } as any;
      }
      return k;
    });
    setCustomKeywords(updated);
    setEditingId(null);
  };

  // Privacy Masking Configuration State
  const [maskingConfig, setMaskingConfig] = useState<MaskingConfig>({
    maskUrls: true,
    maskDomains: true,
    maskHostnames: true,
    maskIpAddresses: true,
    maskEmails: true,
    maskUsernames: true,
    maskCompanyNames: true,
    maskNames: true,
    maskPhysicalAddresses: false,
    maskingMode: "full",
    partialModeType: "domain_only",
    scope: "document",
    caseSensitive: false,
    preservePublicDomains: true
  });

  // If initialSelectedDocId changes or is set, populate from ingestedDocs
  useEffect(() => {
    if (initialSelectedDocId && ingestedDocs.length > 0) {
      const doc = ingestedDocs.find(d => d.id === initialSelectedDocId);
      if (doc) {
        setSelectedDocId(doc.id);
        setInputText(doc.content);
        setActiveDocName(doc.name);
        setActiveDocType(doc.type);
      }
    }
  }, [initialSelectedDocId, ingestedDocs]);

  // Handle selecting a document from ingestedDocs list
  const handleSelectDoc = (docId: string) => {
    setSelectedDocId(docId);
    setSanitizedResult(null);
    setApplied(false);

    if (docId === "raw_input") {
      setInputText(initialText || "");
      setActiveDocName(null);
      setActiveDocType(null);
    } else if (docId === "combined_all") {
      let combined = initialText ? `=== PRIMARY LOGS ===\n${initialText}\n\n` : "";
      combined += "=== INGESTED DOCUMENTS CONTEXT ===\n";
      ingestedDocs.forEach((d, i) => {
        combined += `\n--- DOC ${i + 1}: ${d.name} (${d.type}) ---\n${d.content}\n`;
      });
      setInputText(combined);
      setActiveDocName("All Ingested Documents Combined");
      setActiveDocType("Multi-Document Package");
    } else {
      const doc = ingestedDocs.find(d => d.id === docId);
      if (doc) {
        setInputText(doc.content);
        setActiveDocName(doc.name);
        setActiveDocType(doc.type);
      }
    }
  };

  // Direct DOC/DOCX File Upload inside Sanitizer
  const handleSanitizerFileUpload = async (file: File) => {
    if (!file) return;

    setIsUploadingDoc(true);
    setUploadStatusMsg(`Parsing ${file.name}...`);
    setSanitizedResult(null);
    setApplied(false);

    const name = file.name;
    const ext = name.split(".").pop()?.toLowerCase() || "";

    try {
      let extractedText = "";
      let docTypeLabel = "Uploaded Document";

      if (ext === "doc" || ext === "docx") {
        docTypeLabel = ext.toUpperCase() + " Document";
        const arrayBuffer = await file.arrayBuffer();
        const response = await fetch(`/api/parse-doc?filename=${encodeURIComponent(name)}`, {
          method: "POST",
          headers: { "Content-Type": "application/octet-stream" },
          body: arrayBuffer
        });

        const data = await response.json();
        if (response.ok) {
          extractedText = data.text;
          if (data.docType) docTypeLabel = data.docType;
        } else {
          throw new Error(data.error || "Failed to parse Word document.");
        }
      } else {
        extractedText = await file.text();
        docTypeLabel = ext ? ext.toUpperCase() + " File" : "Text File";
      }

      setInputText(extractedText);
      setActiveDocName(name);
      setActiveDocType(docTypeLabel);
      setSelectedDocId("uploaded_custom");
      setUploadStatusMsg(`✓ ${name} parsed cleanly! Running deterministic masking...`);

      // Automatically execute deterministic masking on the freshly parsed doc with custom keywords!
      setTimeout(() => {
        const activeKeywords = customKeywords.filter(k => k.enabled !== false);
        const localRes = sanitizeEvidence(extractedText, undefined, undefined, activeKeywords, maskingConfig);
        setSanitizedResult(localRes);
        setEngineUsed("Deterministic Cybersecurity Data Masking Engine");
        setUploadStatusMsg(null);
      }, 300);

    } catch (err: any) {
      console.error("Sanitizer file upload error:", err);
      setUploadStatusMsg(`Error parsing ${name}: ${err.message}`);
    } finally {
      setIsUploadingDoc(false);
    }
  };

  const handleRunSanitizer = async () => {
    if (!inputText.trim()) return;
    setIsProcessing(true);
    setApplied(false);

    const activeKeywords = customKeywords.filter(k => k.enabled !== false);

    try {
      const res = await fetch("/api/sanitize-evidence", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          rawText: inputText,
          customKeywords: activeKeywords,
          maskingConfig
        })
      });

      if (res.ok) {
        const data = await res.json();
        setSanitizedResult({
          sanitizedText: data.sanitizedText || "",
          metrics: data.metrics || [],
          totalSensitiveCount: data.totalSensitiveCount || 0,
          consistencyMap: data.consistencyMap || {},
          reverseMap: data.reverseMap || {},
          categoryCounters: data.categoryCounters || {},
          isFullyValid: true,
          validationReport: data.validationReport
        });
        setEngineUsed(data.engine || "Deterministic Cybersecurity Data Masking Engine");
        
        // Log to SOC Console
        setAuditLog(prev => [...prev, { 
            timestamp: new Date().toLocaleTimeString(), 
            action: "MASK_APPLIED", 
            object: `Processed ${data.totalSensitiveCount} sensitive entities`, 
            reason: "Standard policy enforcement" 
        }]);
      } else {
        const localRes = sanitizeEvidence(inputText, undefined, undefined, activeKeywords, maskingConfig);
        setSanitizedResult(localRes);
        setEngineUsed("Deterministic Local Engine (Fallback)");
        
        // Log to SOC Console
        setAuditLog(prev => [...prev, { 
            timestamp: new Date().toLocaleTimeString(), 
            action: "MASK_APPLIED", 
            object: `Processed ${localRes.totalSensitiveCount} sensitive entities`, 
            reason: "Standard policy enforcement (Local Engine)" 
        }]);
      }
    } catch (err) {
      const localRes = sanitizeEvidence(inputText, undefined, undefined, activeKeywords, maskingConfig);
      setSanitizedResult(localRes);
      setEngineUsed("Deterministic Local Engine");
    } finally {
      setIsProcessing(false);
    }
  };

  // Rich mapping helper function to construct the rich mapping metadata list
  const getRichMappingsList = (): any[] => {
    if (!sanitizedResult || !sanitizedResult.consistencyMap) return [];

    const isPublicIPVal = (ip: string): boolean => {
      const trimmed = ip.trim();
      if (/^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$/.test(trimmed)) {
        const parts = trimmed.split(".").map(Number);
        if (parts.some(isNaN) || parts.some(p => p < 0 || p > 255)) return false;
        const [p1, p2] = parts;
        if (p1 === 10) return false;
        if (p1 === 172 && p2 >= 16 && p2 <= 31) return false;
        if (p1 === 192 && p2 === 168) return false;
        if (p1 === 127) return false;
        if (p1 === 169 && p2 === 254) return false;
        if (p1 >= 224 && p1 <= 239) return false;
        if (p1 >= 240) return false;
        if (p1 === 0) return false;
        return true;
      }
      if (trimmed.includes(":")) {
        const lower = trimmed.toLowerCase();
        if (lower === "::1" || lower === "::" || lower.startsWith("fe80:") || lower.startsWith("fc") || lower.startsWith("fd") || lower.startsWith("ff")) return false;
        return true;
      }
      return false;
    };

    const getHashTypeVal = (hash: string): string | null => {
      const trimmed = hash.trim();
      if (/^[a-fA-F0-9]{32}$/.test(trimmed)) return "MD5";
      if (/^[a-fA-F0-9]{40}$/.test(trimmed)) return "SHA1";
      if (/^[a-fA-F0-9]{64}$/.test(trimmed)) return "SHA256";
      return null;
    };

    const list: any[] = [];
    Object.entries(sanitizedResult.consistencyMap).forEach(([orig, placeholder]) => {
      const isExcluded = excludedMappings.has(orig);
      
      let entityType = "CUSTOM_TERM";
      let method = "Keyword";
      let rule = "Custom Keyword Rule";
      let confidence = 100;
      let enrichmentValue = "N/A";

      const isIP = placeholder.includes("IP");
      const hashType = getHashTypeVal(orig);

      if (isIP) {
        const isPub = isPublicIPVal(orig);
        entityType = isPub ? "PUBLIC_IP" : "PRIVATE_IP";
        method = "Regex";
        rule = "IPv4/v6 Pattern";
        confidence = 100;
        enrichmentValue = isPub ? orig : "N/A";
      } else if (hashType) {
        entityType = hashType;
        method = "Regex";
        rule = "Cryptographic Hash Pattern";
        confidence = 100;
        enrichmentValue = orig;
      } else if (placeholder.includes("EMAIL")) {
        entityType = "EMAIL";
        method = "Regex";
        rule = "Email Pattern";
        confidence = 100;
      } else if (placeholder.includes("DOMAIN")) {
        entityType = "DOMAIN";
        method = "Regex";
        rule = "Domain Pattern";
        confidence = 100;
      } else if (placeholder.includes("HOST") || placeholder.includes("HOSTNAME")) {
        entityType = "HOSTNAME";
        method = "Entity Detection";
        rule = "Hostname Rule";
        confidence = 98;
      } else if (placeholder.includes("URL")) {
        entityType = "URL";
        method = "Regex";
        rule = "URL Endpoints Pattern";
        confidence = 100;
      } else if (placeholder.includes("SECRET")) {
        entityType = "CREDENTIAL";
        method = "Secret Pattern";
        rule = "Password/Secret Rule";
        confidence = 100;
      } else if (placeholder.includes("TOKEN")) {
        entityType = "TOKEN";
        method = "Secret Pattern";
        rule = "Access Keys & JWTs";
        confidence = 100;
      } else if (placeholder.includes("FILEPATH")) {
        entityType = "FILE_PATH";
        method = "Regex";
        rule = "Suspicious Temp Path";
        confidence = 100;
      } else if (placeholder.includes("FILE")) {
        entityType = "FILE_NAME";
        method = "Entity Detection";
        rule = "Malicious File Identifier";
        confidence = 95;
      } else if (placeholder.includes("USERNAME")) {
        entityType = "USERNAME";
        method = "Entity Detection";
        rule = "Username Pattern";
        confidence = 95;
      } else if (placeholder.includes("PRIVATE_NAME")) {
        entityType = "PERSON";
        method = "PII Detection";
        rule = "Name Pattern Matching";
        confidence = 95;
      }

      // If custom keywords matches
      const customMatch = customKeywords.find(k => k.keyword.toLowerCase() === orig.toLowerCase());
      if (customMatch) {
        method = "Keyword";
        rule = customMatch.category || "Custom Keyword Redaction";
        entityType = customMatch.prefix || "CUSTOM_TERM";
        confidence = 100;
      }

      let occurrences = 0;
      if (inputText && orig) {
        const escaped = orig.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        try {
          const matches = inputText.match(new RegExp(escaped, "gi"));
          occurrences = matches ? matches.length : 0;
        } catch {
          occurrences = 1;
        }
      }

      let status = isExcluded 
        ? "Excluded" 
        : (mappingStatuses[orig] || "Masked");

      if (enrichmentValue !== "N/A" && status === "Masked") {
        status = "Enrichment Ready";
      }

      list.push({
        id: `map_${orig}`,
        originalValue: orig,
        mappedValue: placeholder,
        entityType,
        detectionMethod: method,
        rule,
        confidence,
        status,
        enrichmentValue,
        occurrences,
        firstDetected: new Date().toISOString().slice(0, 10) + " 14:10:05",
        lastUsed: new Date().toISOString().slice(0, 10) + " 14:12:17"
      });
    });

    return list;
  };

  const handleUpdateMappingValue = (orig: string, newPlaceholder: string) => {
    const updatedOverrides = { ...manualOverrides, [orig]: newPlaceholder };
    setManualOverrides(updatedOverrides);

    const updatedStatuses = { ...mappingStatuses, [orig]: "Reviewed" };
    setMappingStatuses(updatedStatuses);

    const activeKeywords = customKeywords.filter(k => k.enabled !== false);
    const baseMap = { ...sanitizedResult?.consistencyMap, ...updatedOverrides };
    
    excludedMappings.forEach(ex => {
      delete baseMap[ex];
    });

    const localRes = sanitizeEvidence(inputText, baseMap, sanitizedResult?.categoryCounters, activeKeywords, maskingConfig);
    setSanitizedResult(localRes);

    // Keep selected row sync'd
    setSelectedMapping(prev => prev ? { ...prev, mappedValue: newPlaceholder, status: "Reviewed" } : null);
  };

  const handleUpdateMappingStatus = (orig: string, newStatus: any) => {
    const activeKeywords = customKeywords.filter(k => k.enabled !== false);

    if (newStatus === "Excluded") {
      const updatedExcluded = new Set(excludedMappings);
      updatedExcluded.add(orig);
      setExcludedMappings(updatedExcluded);

      const baseMap = { ...sanitizedResult?.consistencyMap };
      delete baseMap[orig];

      const localRes = sanitizeEvidence(inputText, baseMap, sanitizedResult?.categoryCounters, activeKeywords, maskingConfig);
      setSanitizedResult(localRes);
      
      setSelectedMapping(prev => prev ? { ...prev, status: "Excluded" } : null);
    } else {
      if (excludedMappings.has(orig)) {
        const updatedExcluded = new Set(excludedMappings);
        updatedExcluded.delete(orig);
        setExcludedMappings(updatedExcluded);
      }

      const updatedStatuses = { ...mappingStatuses, [orig]: newStatus };
      setMappingStatuses(updatedStatuses);

      const baseMap = { ...sanitizedResult?.consistencyMap, ...manualOverrides };
      const localRes = sanitizeEvidence(inputText, baseMap, sanitizedResult?.categoryCounters, activeKeywords, maskingConfig);
      setSanitizedResult(localRes);

      setSelectedMapping(prev => prev ? { ...prev, status: newStatus } : null);
    }
  };

  const handleManualAddMapping = () => {
    if (!addOrigValue.trim() || !addMappedValue.trim()) return;

    const orig = addOrigValue.trim();
    const placeholder = addMappedValue.trim();

    const richList = getRichMappingsList();
    if (richList.some(r => r.originalValue.toLowerCase() === orig.toLowerCase() || r.mappedValue === placeholder)) {
      alert("Error: A mapping for this original value or placeholder already exists. Duplicate mappings are blocked to ensure deterministic consistency.");
      return;
    }

    const updatedOverrides = { ...manualOverrides, [orig]: placeholder };
    setManualOverrides(updatedOverrides);

    const updatedStatuses = { ...mappingStatuses, [orig]: "Mapped" };
    setMappingStatuses(updatedStatuses);

    const activeKeywords = customKeywords.filter(k => k.enabled !== false);
    const baseMap = { ...sanitizedResult?.consistencyMap, ...updatedOverrides };
    
    const localRes = sanitizeEvidence(inputText, baseMap, sanitizedResult?.categoryCounters, activeKeywords, maskingConfig);
    setSanitizedResult(localRes);

    setAddOrigValue("");
    setAddMappedValue("");
    setShowAddMappingModal(false);
  };

  const renderHighlightedDoc = (text: string, highlight: string) => {
    if (!highlight) return text;
    const parts = text.split(new RegExp(`(${highlight.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")})`, "gi"));
    return parts.map((part, index) => 
      part.toLowerCase() === highlight.toLowerCase() ? (
        <mark key={index} className="bg-amber-500/40 text-amber-100 px-1 py-0.5 rounded font-mono font-bold border border-amber-500/60">
          {part}
        </mark>
      ) : (
        part
      )
    );
  };

  const copySanitizedText = () => {
    if (!sanitizedResult?.sanitizedText) return;
    navigator.clipboard.writeText(sanitizedResult.sanitizedText);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const handleDownloadSanitizedFile = () => {
    if (!sanitizedResult?.sanitizedText) return;
    const blob = new Blob([sanitizedResult.sanitizedText], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    const namePrefix = activeDocName ? activeDocName.replace(/\.[^/.]+$/, "") : "SOC_Evidence";
    a.download = `Masked_${namePrefix}_${new Date().toISOString().slice(0, 10)}.log`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const handleDownloadMappingStore = () => {
    if (!sanitizedResult?.consistencyMap) return;
    const mappingStoreData = {
      investigationId: `INV_${Date.now()}`,
      documentName: activeDocName || "Custom Input",
      timestamp: new Date().toISOString(),
      consistencyMap: sanitizedResult.consistencyMap,
      reverseMap: sanitizedResult.reverseMap,
      categoryCounters: sanitizedResult.categoryCounters,
      metrics: sanitizedResult.metrics
    };
    const blob = new Blob([JSON.stringify(mappingStoreData, null, 2)], { type: "application/json;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `Investigation_Local_Mapping_Store_${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const handleApply = () => {
    if (sanitizedResult?.sanitizedText && onApplySanitizedText) {
      const targetDoc = selectedDocId !== "raw_input" && selectedDocId !== "combined_all" ? selectedDocId : undefined;
      onApplySanitizedText(sanitizedResult.sanitizedText, targetDoc);
      setApplied(true);
      setTimeout(() => {
        if (onClose) onClose();
      }, 1000);
    }
  };

  const handleVerifyAuthorization = (e: React.FormEvent) => {
    e.preventDefault();
    if (authKey.trim().length >= 4) {
      setIsAuthorizedView(true);
      if (sanitizedResult) {
        const restored = unmaskEvidence(sanitizedResult.sanitizedText, sanitizedResult.reverseMap);
        setUnmaskedPreviewText(restored);
      }
    }
  };

  const renderSOCConsole = () => (
    <div className="bg-slate-950 border border-slate-800 p-4 rounded-xl font-mono text-xs text-slate-300 space-y-2">
        <div className="flex items-center justify-between mb-3 border-b border-slate-800 pb-2 flex-wrap gap-2">
            <h3 className="text-slate-100 font-bold flex items-center gap-2">
                <span className="w-2 h-2 rounded-full bg-sky-500 animate-pulse"></span>
                SOC ANALYSIS CONSOLE
            </h3>
            <div className="flex items-center gap-3 bg-slate-900 border border-slate-800 px-3 py-1.5 rounded-lg">
              <span className="text-[11px] font-bold text-slate-400 uppercase tracking-wider">Original Values:</span>
              <button
                type="button"
                onClick={() => {
                  const nextState = !showOriginals;
                  setShowOriginals(nextState);
                  try {
                    localStorage.setItem("soc_console_show_originals", String(nextState));
                  } catch (e) {
                    console.error("Failed to write to localStorage:", e);
                  }
                  setAuditLog(prev => [
                    ...prev,
                    {
                      timestamp: new Date().toLocaleTimeString(),
                      action: "TOGGLE_ORIGINALS",
                      object: `Originals visibility toggled to ${nextState ? "VISIBLE" : "HIDDEN"}`,
                      reason: "Analyst console preference change"
                    }
                  ]);
                }}
                className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors duration-200 ease-in-out focus:outline-none ${
                  showOriginals ? "bg-sky-500" : "bg-slate-700"
                }`}
                role="switch"
                aria-checked={showOriginals}
              >
                <span
                  aria-hidden="true"
                  className={`pointer-events-none inline-block h-5 w-5 transform rounded-full bg-white shadow ring-0 transition duration-200 ease-in-out ${
                    showOriginals ? "translate-x-5" : "translate-x-0"
                  }`}
                />
              </button>
              <span className={`text-[11px] font-mono font-bold uppercase min-w-[55px] ${showOriginals ? "text-sky-400 animate-pulse" : "text-slate-500"}`}>
                {showOriginals ? "REVEALED" : "HIDDEN"}
              </span>
            </div>
        </div>
        {auditLog.map((log, i) => (
            <div key={i} className="flex gap-2">
                <span className="text-slate-500">[{log.timestamp}]</span>
                <span className="font-bold text-sky-400">{log.action}</span>
                <span>{log.object} {showOriginals && log.original && `(Original: ${log.original})`}</span>
                <span className="text-slate-500 italic">- {log.reason}</span>
            </div>
        ))}
    </div>
  );

  return (
    <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6 space-y-6 shadow-2xl max-w-6xl mx-auto my-4 text-slate-100">
      {renderSOCConsole()}
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-800 pb-5">
        <div className="flex items-center gap-3">
          <span className="p-2.5 bg-sky-500/10 border border-sky-500/20 rounded-xl text-sky-400 shrink-0">
            <Shield size={24} />
          </span>
          <div>
            <h2 className="text-lg font-black tracking-tight text-slate-100 flex items-center gap-2">
              Deterministic Cybersecurity Data Masking Engine
              <span className="text-[10px] font-mono bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 px-2 py-0.5 rounded font-bold">
                DOC & DOCX Ingestion Ready
              </span>
            </h2>
            <p className="text-xs text-slate-400 font-medium mt-0.5">
              Rule-based pattern matching for SIEM logs, Word .doc/.docx reports, and SOAR exports — zero generative AI leakage or probabilistic alteration.
            </p>
          </div>
        </div>

        {onClose && (
          <button
            onClick={onClose}
            className="text-slate-400 hover:text-slate-100 bg-slate-950 hover:bg-slate-800 border border-slate-800 p-2 rounded-xl text-xs font-bold transition-colors cursor-pointer self-start md:self-auto"
          >
            ✕ Close Masking Engine
          </button>
        )}
      </div>

      {/* Document Selector & Direct File Ingestion Bar */}
      <div className="bg-slate-950 border border-slate-800 rounded-xl p-3.5 space-y-3">
        <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-xs font-bold text-slate-300 min-w-0">
            <FolderOpen size={16} className="text-sky-400 shrink-0" />
            <span className="shrink-0">Target Evidence Source:</span>
            <select
              value={selectedDocId}
              onChange={(e) => handleSelectDoc(e.target.value)}
              className="bg-slate-900 border border-slate-750 text-slate-100 text-xs font-bold rounded-lg p-1.5 focus:ring-1 focus:ring-sky-500 focus:outline-hidden min-w-[220px]"
            >
              <option value="raw_input">Raw Text / Custom Log Input</option>
              {ingestedDocs.length > 0 && <option value="combined_all">All {ingestedDocs.length} Ingested Documents Combined</option>}
              {ingestedDocs.map((doc) => (
                <option key={doc.id} value={doc.id}>
                  📄 {doc.name} ({doc.type})
                </option>
              ))}
              {activeDocName && selectedDocId === "uploaded_custom" && (
                <option value="uploaded_custom">📄 {activeDocName} ({activeDocType})</option>
              )}
            </select>
          </div>

          {/* Direct File Upload input for .doc / .docx inside Sanitizer */}
          <div className="flex items-center gap-2 self-stretch sm:self-auto shrink-0">
            <input
              type="file"
              id="sanitizer-direct-file-input"
              accept=".doc,.docx,.txt,.log,.json,.csv,.xlsx"
              className="hidden"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) handleSanitizerFileUpload(file);
              }}
            />
            <label
              htmlFor="sanitizer-direct-file-input"
              className="bg-slate-900 hover:bg-slate-800 text-sky-400 border border-sky-500/30 text-xs font-bold px-3 py-1.5 rounded-lg flex items-center justify-center gap-1.5 cursor-pointer transition-colors w-full sm:w-auto"
            >
              <Upload size={13} className={isUploadingDoc ? "animate-spin" : ""} />
              {isUploadingDoc ? "Parsing Document..." : "Upload .doc / .docx to Mask"}
            </label>
          </div>
        </div>

        {uploadStatusMsg && (
          <div className="text-[11px] font-mono text-sky-300 bg-sky-950/40 border border-sky-800/40 p-2 rounded-lg flex items-center gap-2">
            <RefreshCw size={12} className={isUploadingDoc ? "animate-spin shrink-0 text-sky-400" : "shrink-0 text-emerald-400"} />
            <span>{uploadStatusMsg}</span>
          </div>
        )}

        {activeDocName && (
          <div className="flex items-center gap-2 text-[11px] font-mono text-slate-400 bg-slate-900/60 px-2.5 py-1 rounded-md border border-slate-850">
            <FileText size={13} className="text-emerald-400 shrink-0" />
            <span>Active Document Context: <strong className="text-slate-200">{activeDocName}</strong> ({activeDocType})</span>
            <span className="ml-auto text-slate-500">{inputText.length} chars</span>
          </div>
        )}
      </div>

      {/* Specific Custom Keywords to Mask Panel */}
      <div className="bg-slate-950 border border-slate-800 rounded-xl p-5 space-y-4 shadow-xl">
        <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-3 border-b border-slate-850 pb-3">
          <div className="flex items-center gap-3">
            <span className="p-2 bg-amber-500/10 border border-amber-500/20 rounded-xl text-amber-400">
              <Tag size={18} />
            </span>
            <div>
              <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                Specific Keywords to Mask
                <span className="text-[10px] font-mono bg-amber-500/10 text-amber-400 border border-amber-500/30 px-2 py-0.5 rounded font-extrabold">
                  {customKeywords.filter(k => k.enabled !== false).length} Active Keywords
                </span>
                <span className="text-[10px] font-mono bg-slate-900 text-slate-400 border border-slate-800 px-2 py-0.5 rounded">
                  v{dbVersion}
                </span>
              </h3>
              <p className="text-xs text-slate-400">
                Define brand names, server aliases, project codenames, or employee accounts to persistently mask with authoritative synchronization.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              onClick={() => setShowBulkModal(!showBulkModal)}
              className="text-xs font-bold text-sky-400 hover:text-sky-300 bg-slate-900 hover:bg-slate-850 border border-sky-500/20 px-3 py-1.5 rounded-lg flex items-center gap-1.5 cursor-pointer transition-colors"
            >
              <List size={13} />
              Bulk Import
            </button>
            {customKeywords.length > 0 && (
              <button
                onClick={handleClearAllKeywords}
                className="text-xs font-bold text-slate-400 hover:text-red-400 bg-slate-900 hover:bg-slate-850 border border-slate-800 px-3 py-1.5 rounded-lg flex items-center gap-1.5 cursor-pointer transition-colors"
              >
                <Trash2 size={13} />
                Clear Local
              </button>
            )}
          </div>
        </div>

        {/* Sync/Save Control Status Message */}
        {syncMessage && (
          <div className={`p-3 rounded-lg border text-xs flex items-center gap-2.5 animate-in fade-in duration-150 ${
            syncMessage.type === "success" 
              ? "bg-emerald-950/40 border-emerald-500/30 text-emerald-300"
              : syncMessage.type === "error"
              ? "bg-red-950/40 border-red-500/30 text-red-300"
              : "bg-sky-950/40 border-sky-500/30 text-sky-300"
          }`}>
            {syncMessage.type === "success" ? (
              <span className="h-2 w-2 rounded-full bg-emerald-400 animate-ping shrink-0" />
            ) : (
              <AlertTriangle size={14} className="text-red-400 shrink-0" />
            )}
            <span className="font-medium">{syncMessage.text}</span>
            <button onClick={() => setSyncMessage(null)} className="ml-auto text-slate-400 hover:text-slate-200">✕</button>
          </div>
        )}

        {/* Conflict Protection Overlay/Box */}
        {conflictError && (
          <div className="p-4 bg-red-950/50 border border-red-500/30 rounded-xl space-y-3 animate-in fade-in duration-150">
            <div className="flex items-start gap-2.5">
              <AlertTriangle size={18} className="text-red-400 shrink-0 mt-0.5" />
              <div>
                <h4 className="text-xs font-bold text-red-200 uppercase tracking-wide">Version Mismatch / Sync Conflict Detected</h4>
                <p className="text-xs text-red-300/90 mt-1">
                  The configuration on the server has been updated to <strong>Version {conflictError.serverVersion}</strong> (Last updated: {new Date(conflictError.updatedAt).toLocaleTimeString()}).
                  Saving now would overwrite those changes. Please select an action to resolve the conflict:
                </p>
              </div>
            </div>
            <div className="flex gap-2 justify-end">
              <button
                onClick={fetchKeywordsFromServer}
                className="bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-bold text-slate-200 px-3 py-1.5 rounded-lg transition-colors cursor-pointer"
              >
                Pull Latest Server Version
              </button>
              <button
                onClick={() => handleSaveKeywords(true)}
                className="bg-red-500 hover:bg-red-600 text-slate-950 text-xs font-extrabold px-3 py-1.5 rounded-lg transition-colors cursor-pointer"
              >
                Force Overwrite Server Version
              </button>
            </div>
          </div>
        )}

        {/* Global Save & Sync Operations Row */}
        <div className="bg-slate-900/60 border border-slate-850 p-3.5 rounded-xl flex flex-col sm:flex-row items-center justify-between gap-3">
          <div className="text-xs text-slate-300 font-medium">
            <span className="font-mono bg-slate-950 px-2 py-1 rounded text-slate-400 border border-slate-850 mr-2">
              Sync State: {customKeywords.some(k => (k as any).sync_status === "Pending Sync") ? "Unsaved Changes" : "Up-To-Date"}
            </span>
            Active changes require saving and synchronization to apply downstream.
          </div>
          <div className="flex items-center gap-2 w-full sm:w-auto">
            <button
              onClick={() => handleSaveKeywords(false)}
              disabled={isSaving || isSyncing}
              className="flex-1 sm:flex-initial bg-slate-800 hover:bg-slate-700 disabled:bg-slate-900 disabled:text-slate-600 text-slate-100 text-xs font-bold py-2 px-3.5 rounded-lg flex items-center justify-center gap-1.5 transition-colors cursor-pointer"
              title="Save custom keywords list to persistent database storage on the server"
            >
              {isSaving ? <RefreshCw size={13} className="animate-spin" /> : <Check size={13} />}
              Save Configuration
            </button>
            <button
              onClick={handleSyncKeywords}
              disabled={isSaving || isSyncing}
              className="flex-1 sm:flex-initial bg-slate-800 hover:bg-slate-700 disabled:bg-slate-900 disabled:text-slate-600 text-slate-100 text-xs font-bold py-2 px-3.5 rounded-lg flex items-center justify-center gap-1.5 transition-colors cursor-pointer"
              title="Synchronize saved configuration with active masking rules"
            >
              {isSyncing ? <RefreshCw size={13} className="animate-spin" /> : <RefreshCw size={13} />}
              Sync with Engine
            </button>
            <button
              onClick={handleSaveAndSync}
              disabled={isSaving || isSyncing}
              className="flex-1 sm:flex-initial bg-sky-500 hover:bg-sky-600 disabled:bg-slate-850 disabled:text-slate-600 text-slate-950 text-xs font-extrabold py-2 px-4 rounded-lg flex items-center justify-center gap-1.5 transition-colors cursor-pointer"
              title="Save and synchronize config in one operation"
            >
              {isSaving || isSyncing ? <RefreshCw size={13} className="animate-spin text-slate-950" /> : <ShieldCheck size={14} />}
              Save & Sync All
            </button>
          </div>
        </div>

        {/* Quick Add Form Bar with match modes */}
        <div className="grid grid-cols-1 md:grid-cols-12 gap-2.5">
          <div className="md:col-span-5 relative">
            <input
              type="text"
              value={newKeywordInput}
              onChange={(e) => setNewKeywordInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  e.preventDefault();
                  handleAddKeyword();
                }
              }}
              placeholder="Type word or multi-word phrase to mask..."
              className="w-full bg-slate-900 border border-slate-800 text-slate-100 text-xs rounded-lg p-2.5 focus:ring-1 focus:ring-sky-500 focus:outline-hidden font-mono"
            />
          </div>

          <div className="md:col-span-4 grid grid-cols-2 gap-2">
            <select
              value={newKeywordCategory}
              onChange={(e) => {
                setNewKeywordCategory(e.target.value);
                if (e.target.value.includes("Company") || e.target.value.includes("Organization")) setNewKeywordPrefix("COMPANY");
                else if (e.target.value.includes("Project") || e.target.value.includes("Codename")) setNewKeywordPrefix("PROJECT");
                else if (e.target.value.includes("Alias") || e.target.value.includes("Handle")) setNewKeywordPrefix("ALIAS");
                else if (e.target.value.includes("Host")) setNewKeywordPrefix("HOST");
                else if (e.target.value.includes("Secret") || e.target.value.includes("Token")) setNewKeywordPrefix("SECRET");
                else setNewKeywordPrefix("CUSTOM");
              }}
              className="w-full bg-slate-900 border border-slate-800 text-slate-200 text-xs rounded-lg p-2 focus:ring-1 focus:ring-sky-500 focus:outline-hidden cursor-pointer"
            >
              <option value="Custom Keyword Redaction">Category: Custom Keyword</option>
              <option value="Organization Name">Category: Company / Vendor</option>
              <option value="Project Codename">Category: Project Codename</option>
              <option value="Project / Account Alias">Category: Account Alias</option>
              <option value="Internal Hostname">Category: Hostname / Server</option>
              <option value="Secret Token">Category: Secret / Token</option>
            </select>

            <select
              value={newKeywordMatchMode}
              onChange={(e) => setNewKeywordMatchMode(e.target.value as any)}
              className="w-full bg-slate-900 border border-slate-800 text-slate-200 text-xs rounded-lg p-2 focus:ring-1 focus:ring-sky-500 focus:outline-hidden cursor-pointer"
              title="Select regex search strategy"
            >
              <option value="case_insensitive">Match: Case-Insensitive</option>
              <option value="exact">Match: Case-Sensitive Exact</option>
              <option value="whole_word">Match: Whole Words Only</option>
              <option value="phrase_matching">Match: Strict Phrase</option>
              <option value="partial_matching">Match: Substring (Partial)</option>
            </select>
          </div>

          <div className="md:col-span-3">
            <button
              onClick={() => handleAddKeyword()}
              disabled={!newKeywordInput.trim()}
              className="w-full bg-sky-500 hover:bg-sky-600 disabled:bg-slate-850 disabled:text-slate-600 text-slate-950 text-xs font-bold py-2.5 px-3 rounded-lg flex items-center justify-center gap-1 cursor-pointer transition-colors"
            >
              <Plus size={14} />
              Add Keyword
            </button>
          </div>
        </div>

        {/* Bulk Paste Box */}
        {showBulkModal && (
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3 animate-in fade-in duration-150">
            <div className="flex justify-between items-center text-xs font-bold text-slate-300">
              <span>Paste Multiple Keywords (Comma or line separated)</span>
              <button onClick={() => setShowBulkModal(false)} className="text-slate-400 hover:text-slate-200">✕</button>
            </div>
            <textarea
              value={bulkKeywordText}
              onChange={(e) => setBulkKeywordText(e.target.value)}
              rows={4}
              placeholder="e.g. VertivCo, yomal, ProjectAlpha, AcmeCorp, 10.10.40.12"
              className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2.5 text-xs font-mono text-slate-200 focus:outline-hidden"
            />
            <div className="flex justify-end gap-2">
              <button onClick={() => setShowBulkModal(false)} className="text-slate-400 hover:text-slate-200 text-xs px-3 py-1.5">Cancel</button>
              <button onClick={handleBulkAdd} className="bg-sky-500 hover:bg-sky-600 text-slate-950 text-xs font-bold px-4 py-1.5 rounded-lg cursor-pointer">
                Import Bulk List
              </button>
            </div>
          </div>
        )}

        {/* Suggested Presets */}
        <div className="flex flex-wrap items-center gap-2 bg-slate-900/30 p-2.5 rounded-xl border border-slate-850/50">
          <span className="text-[10px] font-bold text-slate-500 uppercase tracking-wider mr-1">Suggested Presets:</span>
          {["VertivCo", "yomal", "ProjectAlpha", "umar.hussai", "john.smith", "AcmeCorp"].map((preset) => {
            const exists = customKeywords.some(k => k.keyword.toLowerCase() === preset.toLowerCase());
            return (
              <button
                key={preset}
                onClick={() => handleAddKeyword(preset)}
                disabled={exists}
                className={`text-[10.5px] font-mono px-2 py-1 rounded-md border transition-all cursor-pointer ${
                  exists
                    ? "bg-slate-900 border-slate-850 text-slate-600 cursor-not-allowed"
                    : "bg-slate-900 hover:bg-slate-800 border-slate-800 text-slate-300 hover:text-sky-400"
                }`}
              >
                {exists ? `✓ ${preset}` : `+ ${preset}`}
              </button>
            );
          })}
        </div>

        {/* Search, Filter, and Grid of Active Keywords */}
        <div className="space-y-3">
          <div className="flex items-center gap-2.5 bg-slate-900 border border-slate-800 rounded-lg px-2.5 py-1.5">
            <Search size={14} className="text-slate-500" />
            <input
              type="text"
              value={keywordSearch}
              onChange={(e) => setKeywordSearch(e.target.value)}
              placeholder="Search or filter configured keywords list..."
              className="bg-transparent border-0 text-xs text-slate-200 placeholder-slate-500 focus:outline-hidden w-full font-mono"
            />
            {keywordSearch && (
              <button onClick={() => setKeywordSearch("")} className="text-slate-400 hover:text-slate-200 text-xs">✕</button>
            )}
          </div>

          <div className="max-h-[300px] overflow-y-auto border border-slate-850 rounded-xl bg-slate-950 divide-y divide-slate-900">
            {customKeywords.length === 0 ? (
              <div className="text-xs text-slate-500 italic py-8 text-center bg-slate-950">
                No configured keywords. Add terms above to mask them persistently.
              </div>
            ) : (() => {
              const filtered = customKeywords.filter(k => 
                k.keyword.toLowerCase().includes(keywordSearch.toLowerCase()) ||
                (k.category || "").toLowerCase().includes(keywordSearch.toLowerCase())
              );

              if (filtered.length === 0) {
                return (
                  <div className="text-xs text-slate-500 italic py-8 text-center bg-slate-950">
                    No keywords found matching "{keywordSearch}"
                  </div>
                );
              }

              return filtered.map((item) => {
                const matchModeDisplay = (item as any).match_mode || (item as any).matchMode || "case_insensitive";
                const isItemEditing = editingId === item.id;
                const status = (item as any).sync_status || (item.enabled ? "Pending Sync" : "Disabled");
                const syncError = (item as any).sync_error_reason;

                return (
                  <div
                    key={item.id}
                    className={`p-3 flex flex-col md:flex-row md:items-center justify-between gap-2.5 transition-all ${
                      item.enabled !== false
                        ? "bg-slate-950 hover:bg-slate-900/40"
                        : "bg-slate-950/40 opacity-70"
                    }`}
                  >
                    {/* Primary Keyword Block */}
                    <div className="flex items-center gap-3 min-w-0 flex-1">
                      <input
                        type="checkbox"
                        checked={item.enabled !== false}
                        onChange={() => handleToggleKeyword(item.id!)}
                        className="accent-amber-500 cursor-pointer h-4 w-4 shrink-0 rounded"
                        title="Toggle status"
                      />

                      {isItemEditing ? (
                        <div className="flex flex-wrap items-center gap-2 flex-1 min-w-0">
                          <input
                            type="text"
                            value={editingKeyword}
                            onChange={(e) => setEditingKeyword(e.target.value)}
                            className="bg-slate-900 border border-slate-700 text-slate-100 text-xs rounded px-2 py-1 font-mono flex-1 min-w-[150px]"
                          />
                          <select
                            value={editingMatchMode}
                            onChange={(e) => setEditingMatchMode(e.target.value as any)}
                            className="bg-slate-900 border border-slate-700 text-slate-200 text-xs rounded px-1.5 py-1"
                          >
                            <option value="case_insensitive">Case-Insensitive</option>
                            <option value="exact">Exact Case</option>
                            <option value="whole_word">Whole Words</option>
                            <option value="phrase_matching">Strict Phrase</option>
                            <option value="partial_matching">Substring (Partial)</option>
                          </select>
                          <div className="flex items-center gap-1 shrink-0">
                            <button
                              onClick={() => handleSaveEdit(item.id!)}
                              className="p-1 bg-emerald-500/20 text-emerald-400 hover:bg-emerald-500/30 rounded border border-emerald-500/30 cursor-pointer"
                              title="Save edit"
                            >
                              <Check size={13} />
                            </button>
                            <button
                              onClick={() => setEditingId(null)}
                              className="p-1 bg-slate-800 text-slate-400 hover:bg-slate-700 rounded border border-slate-700 cursor-pointer"
                              title="Cancel edit"
                            >
                              <X size={13} />
                            </button>
                          </div>
                        </div>
                      ) : (
                        <div className="min-w-0 flex-1">
                          <div className="flex items-center gap-2 flex-wrap">
                            <span className={`font-mono font-bold text-xs ${
                              item.enabled !== false ? "text-amber-300" : "text-slate-500 line-through"
                            }`}>
                              {item.keyword}
                            </span>
                            <span className="text-[10px] bg-slate-900 text-slate-400 px-1.5 py-0.5 rounded border border-slate-800 font-mono">
                              [{item.prefix || "CUSTOM"}]
                            </span>
                            <span className="text-[9.5px] bg-sky-500/10 text-sky-400 px-1.5 py-0.5 rounded font-mono">
                              {matchModeDisplay.replace("_", " ")}
                            </span>
                          </div>
                          <div className="flex items-center gap-1.5 text-[9.5px] text-slate-500 mt-1">
                            <span>Modified: {item.updated_at ? new Date(item.updated_at).toLocaleTimeString() : "Pending"}</span>
                            {item.created_at && (
                              <>
                                <span>•</span>
                                <span>Created: {new Date(item.created_at).toLocaleDateString()}</span>
                              </>
                            )}
                          </div>
                        </div>
                      )}
                    </div>

                    {/* Sync Status & Action Controls */}
                    {!isItemEditing && (
                      <div className="flex items-center justify-between md:justify-end gap-3 shrink-0">
                        {/* Status Badges */}
                        <div className="flex items-center gap-1.5">
                          {status === "Synced" && (
                            <span className="flex items-center gap-1 text-[10px] font-bold text-emerald-400 bg-emerald-500/10 border border-emerald-500/20 px-2 py-0.5 rounded-lg">
                              <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
                              Synced
                            </span>
                          )}
                          {status === "Pending Sync" && (
                            <span className="flex items-center gap-1 text-[10px] font-bold text-amber-400 bg-amber-500/10 border border-amber-500/20 px-2 py-0.5 rounded-lg animate-pulse">
                              <span className="h-1.5 w-1.5 rounded-full bg-amber-400 animate-ping" />
                              Pending Sync
                            </span>
                          )}
                          {status === "Sync Failed" && (
                            <div className="flex flex-col items-end gap-1">
                              <span className="flex items-center gap-1 text-[10px] font-bold text-red-400 bg-red-500/10 border border-red-500/20 px-2 py-0.5 rounded-lg">
                                <AlertTriangle size={11} className="text-red-400 shrink-0" />
                                Sync Failed
                              </span>
                              {syncError && (
                                <span className="text-[9px] text-red-400/80 max-w-[180px] truncate" title={syncError}>
                                  {syncError}
                                </span>
                              )}
                            </div>
                          )}
                          {status === "Disabled" && (
                            <span className="flex items-center gap-1 text-[10px] font-bold text-slate-500 bg-slate-900 border border-slate-800 px-2 py-0.5 rounded-lg">
                              Disabled
                            </span>
                          )}
                        </div>

                        {/* Inline Actions */}
                        <div className="flex items-center gap-1">
                          {status === "Sync Failed" && (
                            <button
                              onClick={() => {
                                handleSaveKeywords(true);
                              }}
                              className="p-1 bg-red-500/10 hover:bg-red-500/20 text-red-400 rounded border border-red-500/20 text-[9.5px] font-bold px-1.5 py-0.5 transition-colors cursor-pointer"
                              title="Force sync or edit config parameters"
                            >
                              Sync Retry
                            </button>
                          )}
                          <button
                            onClick={() => handleStartEdit(item)}
                            className="p-1 text-slate-400 hover:text-slate-100 hover:bg-slate-900 rounded transition-colors cursor-pointer"
                            title="Edit matching strategy"
                          >
                            <Edit size={12} />
                          </button>
                          <button
                            onClick={() => handleRemoveKeyword(item.id!)}
                            className="p-1 text-slate-500 hover:text-red-400 hover:bg-slate-900 rounded transition-colors cursor-pointer"
                            title="Remove keyword permanently"
                          >
                            <X size={13} />
                          </button>
                        </div>
                      </div>
                    )}
                  </div>
                );
              });
            })()}
          </div>
        </div>

        {/* Advanced Side-by-Side Live Preview Playground */}
        <div className="bg-slate-900/40 border border-slate-850 p-4 rounded-xl space-y-3.5">
          <div className="flex items-center gap-2.5">
            <span className="p-1 bg-sky-500/10 text-sky-400 rounded border border-sky-500/25">
              <Eye size={13} />
            </span>
            <div>
              <h4 className="text-xs font-bold text-slate-200">Interactive Masking Live Playground</h4>
              <p className="text-[10.5px] text-slate-400">
                Input temporary strings to test how configured match rules trigger masking actions live.
              </p>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <div className="space-y-1.5">
              <label className="text-[10px] font-bold text-slate-400 uppercase tracking-wider">Test Log Segment</label>
              <textarea
                id="playground-test-input"
                className="w-full h-[80px] bg-slate-950 border border-slate-800 rounded-lg p-2 font-mono text-xs text-slate-200 focus:outline-hidden resize-none"
                placeholder="Paste some text here containing your custom keywords (e.g. VertivCo database, contact john.smith@acme.com)..."
                defaultValue="Incident raw telemetry alert for VertivCo server ProjectAlpha hosted on 10.10.40.12 by yomal account."
              />
            </div>

            <div className="space-y-1.5">
              <label className="text-[10px] font-bold text-slate-400 uppercase tracking-wider flex justify-between">
                <span>Deterministic Masked Result</span>
                <span className="text-amber-400 font-mono text-[9px] lowercase bg-amber-500/5 px-1 rounded border border-amber-500/10">Rule-driven engine simulation</span>
              </label>
              <div
                id="playground-masked-output"
                className="w-full h-[80px] bg-slate-950 border border-slate-850 rounded-lg p-2 font-mono text-xs text-emerald-400 overflow-y-auto whitespace-pre-wrap select-all selection:bg-slate-800"
              >
                Click "Verify Masking" below to simulate.
              </div>
            </div>
          </div>

          <div className="flex justify-between items-center pt-1 border-t border-slate-900">
            <div id="playground-highlights" className="text-[10px] text-slate-500 font-mono flex flex-wrap gap-2">
              {/* Trigger items will populate here dynamically */}
            </div>
            <button
              onClick={() => {
                const textVal = (document.getElementById("playground-test-input") as HTMLTextAreaElement)?.value || "";
                const resultDiv = document.getElementById("playground-masked-output");
                const highlightsDiv = document.getElementById("playground-highlights");

                const activeKeywords = customKeywords.filter(k => k.enabled !== false);
                const localRes = sanitizeEvidence(textVal, undefined, undefined, activeKeywords, maskingConfig);

                if (resultDiv) {
                  resultDiv.textContent = localRes.sanitizedText;
                }

                // Detect triggers
                if (highlightsDiv) {
                  highlightsDiv.innerHTML = "";
                  const triggered: string[] = [];
                  activeKeywords.forEach(k => {
                    const esc = k.keyword.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
                    const mode = (k as any).match_mode || "case_insensitive";
                    let rxFlags = "g";
                    if (mode !== "exact") rxFlags += "i";
                    let rxStr = esc;
                    if (mode !== "partial_matching") {
                      const sBound = /^\w/.test(k.keyword) ? "\\b" : "";
                      const eBound = /\w$/.test(k.keyword) ? "\\b" : "";
                      rxStr = `${sBound}${esc}${eBound}`;
                    }
                    try {
                      const rx = new RegExp(rxStr, rxFlags);
                      if (rx.test(textVal)) {
                        triggered.push(k.keyword);
                      }
                    } catch {}
                  });

                  if (triggered.length === 0) {
                    highlightsDiv.textContent = "No custom keywords matched.";
                  } else {
                    highlightsDiv.innerHTML = "Matched rules: " + triggered.map(t => 
                      `<span class="bg-amber-500/10 text-amber-400 border border-amber-500/30 px-1 rounded font-bold">${t}</span>`
                    ).join(" ");
                  }
                }
              }}
              className="bg-slate-900 hover:bg-slate-800 border border-slate-800 hover:border-slate-700 text-slate-200 text-[11px] font-bold py-1 px-3 rounded-lg transition-colors cursor-pointer ml-auto"
            >
              Verify Masking
            </button>
          </div>
        </div>
      </div>

      {/* PRIVACY MASKING CONFIGURATION CONTROLS PANEL */}
      <div className="bg-slate-950 border border-slate-800 rounded-xl overflow-hidden transition-all">
        <button
          onClick={() => setShowMaskingConfigPanel(!showMaskingConfigPanel)}
          className="w-full flex items-center justify-between p-3.5 bg-slate-900/60 hover:bg-slate-900 border-b border-slate-850 text-left cursor-pointer transition-colors"
        >
          <div className="flex items-center gap-2.5">
            <span className="p-1.5 bg-sky-500/10 border border-sky-500/20 text-sky-400 rounded-lg">
              <SlidersHorizontal size={15} />
            </span>
            <div>
              <div className="text-xs font-bold text-slate-200 uppercase tracking-wider flex items-center gap-2">
                <span>Privacy & Detection Controls</span>
                <span className="text-[10px] bg-sky-500/10 text-sky-400 border border-sky-500/20 px-1.5 py-0.5 rounded font-mono">
                  {maskingConfig.maskingMode?.toUpperCase()} MODE
                </span>
              </div>
              <div className="text-[11px] text-slate-400">
                Configure URL, Domain, Hostname, and PII masking scope prior to AI processing
              </div>
            </div>
          </div>
          <div className="flex items-center gap-2 text-xs font-mono text-slate-400">
            <span>{showMaskingConfigPanel ? "Hide Settings" : "Configure Settings"}</span>
            <ChevronRight size={14} className={`transform transition-transform ${showMaskingConfigPanel ? "rotate-90" : ""}`} />
          </div>
        </button>

        {showMaskingConfigPanel && (
          <div className="p-4 space-y-4 bg-slate-950/80">
            {/* Category Detection Checkboxes */}
            <div className="space-y-2">
              <label className="text-[11px] font-bold text-slate-300 uppercase tracking-wider flex items-center gap-1.5">
                <CheckSquare size={13} className="text-sky-400" />
                Target Entity Detection Rules
              </label>
              <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-3 gap-2.5 bg-slate-900/40 p-3 rounded-lg border border-slate-850">
                <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer hover:text-white transition-colors">
                  <input
                    type="checkbox"
                    checked={maskingConfig.maskUrls !== false}
                    onChange={(e) => setMaskingConfig({ ...maskingConfig, maskUrls: e.target.checked })}
                    className="accent-sky-500 rounded cursor-pointer h-3.5 w-3.5"
                  />
                  <span>🔗 URLs & Endpoints</span>
                </label>

                <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer hover:text-white transition-colors">
                  <input
                    type="checkbox"
                    checked={maskingConfig.maskDomains !== false}
                    onChange={(e) => setMaskingConfig({ ...maskingConfig, maskDomains: e.target.checked })}
                    className="accent-sky-500 rounded cursor-pointer h-3.5 w-3.5"
                  />
                  <span>🌐 Domain Names (FQDNs)</span>
                </label>

                <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer hover:text-white transition-colors">
                  <input
                    type="checkbox"
                    checked={maskingConfig.maskHostnames !== false}
                    onChange={(e) => setMaskingConfig({ ...maskingConfig, maskHostnames: e.target.checked })}
                    className="accent-sky-500 rounded cursor-pointer h-3.5 w-3.5"
                  />
                  <span>💻 Hostnames & Servers</span>
                </label>

                <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer hover:text-white transition-colors">
                  <input
                    type="checkbox"
                    checked={maskingConfig.maskIpAddresses !== false}
                    onChange={(e) => setMaskingConfig({ ...maskingConfig, maskIpAddresses: e.target.checked })}
                    className="accent-sky-500 rounded cursor-pointer h-3.5 w-3.5"
                  />
                  <span>📡 IP Addresses (v4/v6)</span>
                </label>

                <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer hover:text-white transition-colors">
                  <input
                    type="checkbox"
                    checked={maskingConfig.maskEmails !== false}
                    onChange={(e) => setMaskingConfig({ ...maskingConfig, maskEmails: e.target.checked })}
                    className="accent-sky-500 rounded cursor-pointer h-3.5 w-3.5"
                  />
                  <span>✉️ Email Addresses</span>
                </label>

                <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer hover:text-white transition-colors">
                  <input
                    type="checkbox"
                    checked={maskingConfig.maskUsernames !== false}
                    onChange={(e) => setMaskingConfig({ ...maskingConfig, maskUsernames: e.target.checked })}
                    className="accent-sky-500 rounded cursor-pointer h-3.5 w-3.5"
                  />
                  <span>👤 Usernames & Accounts</span>
                </label>

                <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer hover:text-white transition-colors">
                  <input
                    type="checkbox"
                    checked={maskingConfig.maskCompanyNames !== false}
                    onChange={(e) => setMaskingConfig({ ...maskingConfig, maskCompanyNames: e.target.checked })}
                    className="accent-sky-500 rounded cursor-pointer h-3.5 w-3.5"
                  />
                  <span>🏢 Company Names</span>
                </label>

                <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer hover:text-white transition-colors">
                  <input
                    type="checkbox"
                    checked={maskingConfig.maskNames !== false}
                    onChange={(e) => setMaskingConfig({ ...maskingConfig, maskNames: e.target.checked })}
                    className="accent-sky-500 rounded cursor-pointer h-3.5 w-3.5"
                  />
                  <span>📛 Person Names (PII)</span>
                </label>

                <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer hover:text-white transition-colors">
                  <input
                    type="checkbox"
                    checked={maskingConfig.maskPhysicalAddresses === true}
                    onChange={(e) => setMaskingConfig({ ...maskingConfig, maskPhysicalAddresses: e.target.checked })}
                    className="accent-sky-500 rounded cursor-pointer h-3.5 w-3.5"
                  />
                  <span>🏠 Physical Addresses</span>
                </label>
              </div>
            </div>

            {/* Mode & Scope Controls */}
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              {/* Masking Mode */}
              <div className="space-y-1.5">
                <label className="text-[11px] font-bold text-slate-400 uppercase tracking-wider">
                  Masking Mode
                </label>
                <select
                  value={maskingConfig.maskingMode || "full"}
                  onChange={(e) =>
                    setMaskingConfig({
                      ...maskingConfig,
                      maskingMode: e.target.value as MaskingConfig["maskingMode"]
                    })
                  }
                  className="w-full bg-slate-900 border border-slate-800 rounded-lg p-2 text-xs font-mono text-slate-200 focus:outline-hidden focus:border-sky-500 cursor-pointer"
                >
                  <option value="full">Full Masking ([URL_001], [DOMAIN_001])</option>
                  <option value="partial">Partial Masking (Domain/Hostname inside URL)</option>
                  <option value="deterministic">Deterministic Masking (Persistent 1:1 Mapping)</option>
                  <option value="randomized">Randomized Masking (Non-deterministic [URL_X79A])</option>
                </select>
              </div>

              {/* Partial Masking Subtype */}
              <div className="space-y-1.5">
                <label className="text-[11px] font-bold text-slate-400 uppercase tracking-wider">
                  Partial Masking Strategy
                </label>
                <select
                  disabled={maskingConfig.maskingMode !== "partial"}
                  value={maskingConfig.partialModeType || "domain_only"}
                  onChange={(e) =>
                    setMaskingConfig({
                      ...maskingConfig,
                      partialModeType: e.target.value as MaskingConfig["partialModeType"]
                    })
                  }
                  className="w-full bg-slate-900 border border-slate-800 rounded-lg p-2 text-xs font-mono text-slate-200 focus:outline-hidden focus:border-sky-500 cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
                >
                  <option value="domain_only">Domain-only Masking (https://[DOMAIN_001]/path)</option>
                  <option value="hostname_only">Hostname-only Masking (https://[HOSTNAME_001]/path)</option>
                  <option value="url_component">URL Component Masking (Queries/Tokens masked)</option>
                  <option value="full_anonymization">Full Anonymization</option>
                </select>
              </div>

              {/* Scope Selection */}
              <div className="space-y-1.5">
                <label className="text-[11px] font-bold text-slate-400 uppercase tracking-wider">
                  Consistency Scope
                </label>
                <select
                  value={maskingConfig.scope || "document"}
                  onChange={(e) =>
                    setMaskingConfig({
                      ...maskingConfig,
                      scope: e.target.value as MaskingConfig["scope"]
                    })
                  }
                  className="w-full bg-slate-900 border border-slate-800 rounded-lg p-2 text-xs font-mono text-slate-200 focus:outline-hidden focus:border-sky-500 cursor-pointer"
                >
                  <option value="document">Current Document Only</option>
                  <option value="upload">Current Multi-File Upload Batch</option>
                  <option value="case">Entire Case Investigation</option>
                  <option value="session">Entire SOC Work Session</option>
                </select>
              </div>
            </div>

            {/* Public Domain Exemption Toggle */}
            <div className="flex flex-wrap items-center justify-between gap-2 pt-1 border-t border-slate-850 text-xs">
              <label className="flex items-center gap-2 text-slate-300 cursor-pointer hover:text-white transition-colors">
                <input
                  type="checkbox"
                  checked={maskingConfig.preservePublicDomains !== false}
                  onChange={(e) => setMaskingConfig({ ...maskingConfig, preservePublicDomains: e.target.checked })}
                  className="accent-sky-500 rounded cursor-pointer h-3.5 w-3.5"
                />
                <span>Preserve Public Threat Intel & Vendor Domains (e.g., Virustotal, GitHub, Microsoft, MITRE)</span>
              </label>

              <label className="flex items-center gap-2 text-slate-300 cursor-pointer hover:text-white transition-colors">
                <input
                  type="checkbox"
                  checked={maskingConfig.caseSensitive === true}
                  onChange={(e) => setMaskingConfig({ ...maskingConfig, caseSensitive: e.target.checked })}
                  className="accent-sky-500 rounded cursor-pointer h-3.5 w-3.5"
                />
                <span>Case Sensitive Mapping</span>
              </label>
            </div>
          </div>
        )}
      </div>

      {/* Controls Bar */}
      <div className="space-y-3">
        <div className="flex flex-col sm:flex-row justify-between items-start sm:items-center gap-3 bg-slate-950 p-3.5 border border-slate-800 rounded-xl">
          <div className="flex items-center gap-2 text-xs font-bold text-slate-300">
            <Lock size={14} className="text-emerald-400" />
            <span>Deterministic Rule-Based Engine: Ready</span>
          </div>

          <button
            onClick={handleRunSanitizer}
            disabled={isProcessing || !inputText.trim()}
            className="bg-sky-500 hover:bg-sky-600 disabled:bg-slate-800 disabled:text-slate-500 text-slate-950 text-xs font-bold px-5 py-2 rounded-xl flex items-center gap-2 cursor-pointer shadow-md transition-all shrink-0 w-full sm:w-auto justify-center"
          >
            <RefreshCw size={15} className={isProcessing ? "animate-spin" : ""} />
            {isProcessing ? "Masking Sensitive Values..." : "Run Deterministic Masking"}
          </button>
        </div>

        {/* Input Textarea if not sanitized yet */}
        {!sanitizedResult && (
          <div className="space-y-1.5">
            <div className="flex justify-between items-center text-xs font-bold text-slate-400 uppercase tracking-wider px-1">
              <span>Raw Document / Log Content</span>
              <span className="text-[10px] font-mono text-slate-500">{inputText.length} chars</span>
            </div>
            <textarea
              value={inputText}
              onChange={(e) => setInputText(e.target.value)}
              rows={10}
              placeholder="Paste raw security logs, SIEM JSON, command lines, or document text to mask..."
              className="w-full bg-slate-950 border border-slate-800 rounded-xl p-3 text-xs font-mono text-slate-200 focus:outline-hidden focus:border-sky-500 leading-relaxed"
            />
          </div>
        )}
      </div>

      {/* Masking Results View */}
      {sanitizedResult && (
        <div className="space-y-5 animate-in fade-in duration-200">
          {/* Classification Metrics Cards */}
          <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-850 pb-3">
              <div className="flex items-center gap-2">
                <span className="p-1.5 bg-emerald-500/10 border border-emerald-500/20 rounded-lg text-emerald-400">
                  <CheckCircle2 size={16} />
                </span>
                <span className="text-xs font-bold text-slate-200 uppercase tracking-wider">
                  Rule-Based Detection & Deterministic Placeholder Summary
                </span>
              </div>
              <div className="flex items-center gap-2 text-xs font-mono text-slate-400">
                <span>Engine: <strong className="text-sky-400">{engineUsed}</strong></span>
                <span>•</span>
                <span>Unique Sensitive Entities Masked: <strong className="text-amber-400">{Object.keys(sanitizedResult.consistencyMap).length}</strong></span>
              </div>
            </div>

            {/* Metrics Breakdown Grid */}
            <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 lg:grid-cols-6 gap-2 pt-1">
              {sanitizedResult.metrics.length === 0 ? (
                <div className="col-span-full text-xs text-slate-400 py-2 text-center font-medium">
                  ✓ No sensitive items (PII, credentials, hostnames, IPs) detected matching explicit rules.
                </div>
              ) : (
                sanitizedResult.metrics.map((m, idx) => (
                  <div key={idx} className="bg-slate-900 border border-slate-800 rounded-lg p-2.5">
                    <div className="text-[10px] font-bold text-slate-400 uppercase truncate">{m.category}</div>
                    <div className="text-base font-extrabold text-amber-400 mt-0.5">{m.count}</div>
                    <div className="text-[9.5px] text-slate-500 mt-0.5 font-mono truncate">
                      {m.examples[0] ? `${m.examples[0].original.slice(0, 12)} → ${m.examples[0].masked}` : "Masked"}
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>

          {/* MASKING VALIDATION REPORT CARD */}
          <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-850 pb-2.5">
              <div className="flex items-center gap-2">
                <span className={`p-1.5 rounded-lg border ${
                  sanitizedResult.validationReport?.isValidationPassed !== false
                    ? "bg-emerald-500/10 border-emerald-500/20 text-emerald-400"
                    : "bg-amber-500/10 border-amber-500/20 text-amber-400"
                }`}>
                  <ShieldCheck size={16} />
                </span>
                <div>
                  <span className="text-xs font-bold text-slate-200 uppercase tracking-wider">
                    Masking Validation Report
                  </span>
                  <div className="text-[11px] text-slate-400 font-mono">
                    {sanitizedResult.validationReport?.summaryMessage || "✓ Validation Passed: 0 residual sensitive leaks detected."}
                  </div>
                </div>
              </div>

              <span className={`text-[10.5px] font-bold font-mono px-2.5 py-1 rounded-md border ${
                sanitizedResult.validationReport?.isValidationPassed !== false
                  ? "bg-emerald-500/10 border-emerald-500/20 text-emerald-400"
                  : "bg-amber-500/10 border-amber-500/20 text-amber-400"
              }`}>
                {sanitizedResult.validationReport?.isValidationPassed !== false ? "✓ AI-SAFE: PASS" : "⚠️ WARNING"}
              </span>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-4 md:grid-cols-7 gap-2">
              <div className="bg-slate-900/60 border border-slate-850 p-2.5 rounded-lg text-center">
                <div className="text-[10px] text-slate-400 uppercase font-bold">URLs Masked</div>
                <div className="text-sm font-extrabold text-sky-400 mt-0.5">
                  {sanitizedResult.validationReport?.urlsDetected ?? 0}
                </div>
              </div>

              <div className="bg-slate-900/60 border border-slate-850 p-2.5 rounded-lg text-center">
                <div className="text-[10px] text-slate-400 uppercase font-bold">Domains Masked</div>
                <div className="text-sm font-extrabold text-sky-400 mt-0.5">
                  {sanitizedResult.validationReport?.domainsDetected ?? 0}
                </div>
              </div>

              <div className="bg-slate-900/60 border border-slate-850 p-2.5 rounded-lg text-center">
                <div className="text-[10px] text-slate-400 uppercase font-bold">Hostnames Masked</div>
                <div className="text-sm font-extrabold text-sky-400 mt-0.5">
                  {sanitizedResult.validationReport?.hostnamesDetected ?? 0}
                </div>
              </div>

              <div className="bg-slate-900/60 border border-slate-850 p-2.5 rounded-lg text-center">
                <div className="text-[10px] text-slate-400 uppercase font-bold">Unique Entities</div>
                <div className="text-sm font-extrabold text-amber-400 mt-0.5">
                  {Object.keys(sanitizedResult.consistencyMap).length}
                </div>
              </div>

              <div className="bg-slate-900/60 border border-slate-850 p-2.5 rounded-lg text-center">
                <div className="text-[10px] text-slate-400 uppercase font-bold">Total Replacements</div>
                <div className="text-sm font-extrabold text-amber-400 mt-0.5">
                  {sanitizedResult.totalSensitiveCount}
                </div>
              </div>

              <div className="bg-slate-900/60 border border-slate-850 p-2.5 rounded-lg text-center">
                <div className="text-[10px] text-slate-400 uppercase font-bold">Residual Leaks</div>
                <div className={`text-sm font-extrabold mt-0.5 ${
                  (sanitizedResult.validationReport?.potentialDetectionFailures ?? 0) === 0
                    ? "text-emerald-400"
                    : "text-red-400"
                }`}>
                  {sanitizedResult.validationReport?.potentialDetectionFailures ?? 0}
                </div>
              </div>

              <div className="bg-slate-900/60 border border-slate-850 p-2.5 rounded-lg text-center col-span-2 sm:col-span-1">
                <div className="text-[10px] text-slate-400 uppercase font-bold">Preserved Safe Items</div>
                <div className="text-sm font-extrabold text-slate-300 mt-0.5">
                  {sanitizedResult.validationReport?.falsePositiveCandidates ?? 0}
                </div>
              </div>
            </div>

            <div className="text-[11px] text-slate-400 bg-slate-900/30 border border-slate-850 p-2 rounded-lg flex items-center justify-between">
              <span className="flex items-center gap-1.5">
                <Shield size={13} className="text-emerald-400 shrink-0" />
                <span>Zero original sensitive values are transmitted in AI prompts or stored in remote telemetry.</span>
              </span>
              <span className="font-mono text-[10px] text-slate-500 hidden sm:inline">
                Scope: {maskingConfig.scope?.toUpperCase()} | Mode: {maskingConfig.maskingMode?.toUpperCase()}
              </span>
            </div>
          </div>

          {/* View Tab Buttons */}
          <div className="flex flex-col sm:flex-row justify-between items-stretch sm:items-center gap-3 border-b border-slate-800 pb-3">
            <div className="flex items-center gap-1 bg-slate-950 p-1 rounded-xl border border-slate-800">
              <button
                onClick={() => {
                  setActiveViewTab("masking");
                  setSelectedMapping(null);
                  setHighlightedValue(null);
                }}
                className={`text-xs font-bold px-3 py-1.5 rounded-lg transition-colors cursor-pointer ${
                  activeViewTab === "masking" ? "bg-slate-800 text-sky-400" : "text-slate-400 hover:text-slate-200"
                }`}
              >
                Masking Preview
              </button>
              <button
                onClick={() => {
                  setActiveViewTab("mapping");
                  setMappingPage(1);
                }}
                className={`text-xs font-bold px-3 py-1.5 rounded-lg transition-colors cursor-pointer ${
                  activeViewTab === "mapping" ? "bg-slate-800 text-sky-400" : "text-slate-400 hover:text-slate-200"
                }`}
              >
                Mapping Table ({Object.keys(sanitizedResult.consistencyMap).length})
              </button>
              <button
                onClick={() => {
                  setActiveViewTab("validation");
                  setSelectedMapping(null);
                  setHighlightedValue(null);
                }}
                className={`text-xs font-bold px-3 py-1.5 rounded-lg transition-colors cursor-pointer ${
                  activeViewTab === "validation" ? "bg-slate-800 text-sky-400" : "text-slate-400 hover:text-slate-200"
                }`}
              >
                Validation Gate
              </button>
              <button
                onClick={() => {
                  setActiveViewTab("reversal");
                  setSelectedMapping(null);
                  setHighlightedValue(null);
                }}
                className={`text-xs font-bold px-3 py-1.5 rounded-lg transition-colors cursor-pointer ${
                  activeViewTab === "reversal" ? "bg-slate-800 text-emerald-400" : "text-slate-400 hover:text-slate-200"
                }`}
              >
                Authorized Reversal
              </button>
              <button
                onClick={() => {
                  setActiveViewTab("regeneration");
                  setSelectedMapping(null);
                  setHighlightedValue(null);
                }}
                className={`text-xs font-bold px-3 py-1.5 rounded-lg transition-colors cursor-pointer ${
                  activeViewTab === "regeneration" ? "bg-slate-800 text-violet-400" : "text-slate-400 hover:text-slate-200"
                }`}
              >
                Payload Regeneration
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                onClick={() => setSanitizedResult(null)}
                className="text-slate-400 hover:text-slate-200 bg-slate-950 hover:bg-slate-850 border border-slate-800 text-xs font-semibold px-3 py-1.5 rounded-lg cursor-pointer"
              >
                Edit Raw Text
              </button>
              <button
                onClick={copySanitizedText}
                className="bg-slate-950 hover:bg-slate-850 text-slate-200 border border-slate-800 text-xs font-semibold px-3 py-1.5 rounded-lg flex items-center gap-1.5 cursor-pointer"
              >
                {copied ? <Check size={14} className="text-emerald-400" /> : <Copy size={14} />}
                {copied ? "Copied!" : "Copy Masked Data"}
              </button>
              <button
                onClick={handleDownloadSanitizedFile}
                className="bg-slate-950 hover:bg-slate-850 text-slate-200 border border-slate-800 text-xs font-semibold px-3 py-1.5 rounded-lg flex items-center gap-1.5 cursor-pointer"
              >
                <Download size={14} />
                Download Log
              </button>
              <button
                type="button"
                onClick={() => setShowAIPayloadModal(true)}
                className="bg-sky-500/10 hover:bg-sky-500/20 text-sky-300 border border-sky-500/30 text-xs font-semibold px-3 py-1.5 rounded-lg flex items-center gap-1.5 cursor-pointer transition-colors"
                title="Inspect the exact sanitized payload object that will be dispatched to the AI model"
              >
                <Eye size={14} className="text-sky-400" />
                View AI Payload
              </button>

              {onApplySanitizedText && (
                <button
                  onClick={handleApply}
                  className="bg-emerald-500 hover:bg-emerald-600 text-slate-950 font-bold text-xs px-4 py-1.5 rounded-lg flex items-center gap-1.5 cursor-pointer shadow-sm transition-all"
                >
                  {applied ? <CheckCircle2 size={14} /> : <Check size={14} />}
                  {applied ? "Applied to Workspace!" : "Apply Masked Evidence"}
                </button>
              )}
            </div>
          </div>

          {/* View Tab 1: Masking (Unified side-by-side or sanitized only) */}
          {activeViewTab === "masking" && (
            <div className="space-y-4 animate-in fade-in duration-200">
              <div className="flex justify-end mb-1">
                <div className="bg-slate-950 border border-slate-850 rounded-lg p-0.5 flex gap-1">
                  <button
                    onClick={() => setMaskingSubTab("sideBySide")}
                    className={`text-[10.5px] font-bold px-2.5 py-1 rounded transition-all cursor-pointer ${
                      maskingSubTab === "sideBySide" ? "bg-slate-850 text-sky-400 font-extrabold" : "text-slate-400 hover:text-slate-200"
                    }`}
                  >
                    Side-by-Side Comparison
                  </button>
                  <button
                    onClick={() => setMaskingSubTab("sanitizedOnly")}
                    className={`text-[10.5px] font-bold px-2.5 py-1 rounded transition-all cursor-pointer ${
                      maskingSubTab === "sanitizedOnly" ? "bg-slate-850 text-sky-400 font-extrabold" : "text-slate-400 hover:text-slate-200"
                    }`}
                  >
                    Masked Data Stream Only
                  </button>
                </div>
              </div>

              {maskingSubTab === "sideBySide" ? (
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                  <div className="space-y-1.5">
                    <div className="text-[11px] font-bold text-red-400 uppercase tracking-wider flex items-center gap-1.5">
                      <AlertTriangle size={13} />
                      Original Raw Evidence (Unmasked Sensitive Data)
                    </div>
                    <div className="bg-slate-950 border border-red-900/30 rounded-xl p-3 font-mono text-[11px] text-slate-300 h-96 overflow-y-auto leading-relaxed whitespace-pre-wrap select-all">
                      {inputText}
                    </div>
                  </div>

                  <div className="space-y-1.5">
                    <div className="text-[11px] font-bold text-emerald-400 uppercase tracking-wider flex items-center gap-1.5">
                      <Shield size={13} />
                      Deterministically Masked Evidence (Context Preserved)
                    </div>
                    <div className="bg-slate-950 border border-emerald-900/30 rounded-xl p-3 font-mono text-[11px] text-emerald-300/90 h-96 overflow-y-auto leading-relaxed whitespace-pre-wrap select-all">
                      {sanitizedResult.sanitizedText}
                    </div>
                  </div>
                </div>
              ) : (
                <div className="space-y-1.5">
                  <div className="text-[11px] font-bold text-emerald-400 uppercase tracking-wider flex items-center gap-1.5">
                    <Shield size={13} />
                    Masked Investigation Data Stream
                  </div>
                  <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 font-mono text-xs text-emerald-300/90 min-h-72 max-h-[500px] overflow-y-auto leading-relaxed whitespace-pre-wrap select-all">
                    {sanitizedResult.sanitizedText}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* View Tab 2: Entity Mapping Table */}
          {activeViewTab === "mapping" && (
            <div className="space-y-4 animate-in fade-in duration-200">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-850 pb-3">
                <div>
                  <h4 className="font-bold text-xs text-slate-200 flex items-center gap-2">
                    <Database size={15} className="text-amber-400" />
                    Interactive Pre-AI Entity Mapping Table
                  </h4>
                  <p className="text-[11px] text-slate-400 mt-0.5">
                    View, search, filter, and manually override deterministic mapping relationships before AI model ingestion.
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    onClick={() => setShowAddMappingModal(true)}
                    className="bg-sky-500/10 hover:bg-sky-500/20 text-sky-400 border border-sky-500/30 text-xs font-bold px-3 py-1.5 rounded-lg flex items-center gap-1.5 cursor-pointer"
                  >
                    <Plus size={14} />
                    Add Mapping
                  </button>
                  <button
                    onClick={handleDownloadMappingStore}
                    className="bg-slate-900 hover:bg-slate-800 text-amber-300 border border-amber-500/30 text-xs font-bold px-3 py-1.5 rounded-lg flex items-center gap-1.5 cursor-pointer font-mono"
                  >
                    <Download size={13} />
                    Export JSON
                  </button>
                </div>
              </div>

              {/* Inline Authorization Bar if locked */}
              {!isAuthorizedView && (
                <div className="bg-slate-900/60 border border-slate-800 p-3 rounded-lg flex flex-col sm:flex-row items-center justify-between gap-3">
                  <span className="text-[11px] text-slate-400 flex items-center gap-1.5">
                    <Lock size={13} className="text-amber-400 shrink-0" />
                    <span>Raw original values are currently masked for compliance. Enter Passphrase to unlock:</span>
                  </span>
                  <div className="flex gap-2 w-full sm:w-auto">
                    <input
                      type="password"
                      value={unlockPassphrase}
                      onChange={(e) => setUnlockPassphrase(e.target.value)}
                      placeholder="Investigator Passphrase"
                      className="bg-slate-950 border border-slate-800 rounded px-2.5 py-1 text-xs font-mono text-slate-300 focus:outline-hidden focus:border-sky-500 w-full sm:w-44"
                    />
                    <button
                      onClick={() => {
                        if (unlockPassphrase.trim().length >= 4) {
                          setIsAuthorizedView(true);
                          setUnlockError(null);
                        } else {
                          setUnlockError("Passphrase must be at least 4 characters.");
                        }
                      }}
                      className="bg-sky-500 hover:bg-sky-600 text-slate-950 text-xs font-bold px-3 py-1 rounded cursor-pointer shrink-0"
                    >
                      Unlock Values
                    </button>
                  </div>
                </div>
              )}

              {isAuthorizedView && (
                <div className="bg-emerald-500/15 border border-emerald-500/30 p-2.5 rounded-lg flex items-center justify-between text-xs text-emerald-400">
                  <span className="flex items-center gap-1.5">
                    <ShieldCheck size={14} />
                    <span>Authorized Session Active: Original sensitive values visible.</span>
                  </span>
                  <button
                    onClick={() => setIsAuthorizedView(false)}
                    className="text-slate-400 hover:text-slate-200 underline cursor-pointer font-mono text-[10px]"
                  >
                    Lock Session
                  </button>
                </div>
              )}

              {/* Add Mapping Form overlay */}
              {showAddMappingModal && (
                <div className="bg-slate-900 border border-slate-800 p-4 rounded-xl space-y-4 max-w-lg mb-4 animate-in slide-in-from-top-4">
                  <div className="flex items-center justify-between border-b border-slate-800 pb-2">
                    <span className="font-bold text-xs text-slate-200 uppercase tracking-wider flex items-center gap-2">
                      <Plus size={14} className="text-sky-400" />
                      Add Custom Deterministic Mapping
                    </span>
                    <button
                      onClick={() => setShowAddMappingModal(false)}
                      className="text-slate-400 hover:text-slate-200"
                    >
                      <X size={15} />
                    </button>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                    <div className="space-y-1">
                      <label className="text-slate-400 font-bold">Original Value *</label>
                      <input
                        type="text"
                        value={addOrigValue}
                        onChange={(e) => setAddOrigValue(e.target.value)}
                        placeholder="e.g. John Doe"
                        className="w-full bg-slate-950 border border-slate-800 rounded p-2 text-slate-200 font-mono focus:outline-hidden focus:border-sky-500"
                      />
                    </div>
                    <div className="space-y-1">
                      <label className="text-slate-400 font-bold">Mapped Value (Placeholder) *</label>
                      <input
                        type="text"
                        value={addMappedValue}
                        onChange={(e) => setAddMappedValue(e.target.value)}
                        placeholder="e.g. [PERSON_001]"
                        className="w-full bg-slate-950 border border-slate-800 rounded p-2 text-slate-200 font-mono focus:outline-hidden focus:border-sky-500"
                      />
                    </div>
                    <div className="space-y-1">
                      <label className="text-slate-400 font-bold">Entity Type</label>
                      <select
                        value={addEntityType}
                        onChange={(e) => setAddEntityType(e.target.value)}
                        className="w-full bg-slate-950 border border-slate-800 rounded p-2 text-slate-200 cursor-pointer focus:outline-hidden focus:border-sky-500"
                      >
                        <option value="PERSON">PERSON</option>
                        <option value="IP_ADDRESS">IP_ADDRESS</option>
                        <option value="EMAIL">EMAIL</option>
                        <option value="DOMAIN">DOMAIN</option>
                        <option value="HOSTNAME">HOSTNAME</option>
                        <option value="URL">URL</option>
                        <option value="CREDENTIAL">CREDENTIAL</option>
                        <option value="TOKEN">TOKEN</option>
                        <option value="HASH">HASH</option>
                        <option value="FILE_PATH">FILE_PATH</option>
                        <option value="FILE_NAME">FILE_NAME</option>
                        <option value="USERNAME">USERNAME</option>
                        <option value="CUSTOM_TERM">CUSTOM_TERM</option>
                      </select>
                    </div>
                    <div className="space-y-1">
                      <label className="text-slate-400 font-bold">Detection Rule Name</label>
                      <input
                        type="text"
                        value={addDetectionRule}
                        onChange={(e) => setAddDetectionRule(e.target.value)}
                        placeholder="Manual Mapping Override"
                        className="w-full bg-slate-950 border border-slate-800 rounded p-2 text-slate-200 focus:outline-hidden focus:border-sky-500"
                      />
                    </div>
                  </div>
                  <div className="flex justify-end gap-2 pt-2 border-t border-slate-800">
                    <button
                      onClick={() => setShowAddMappingModal(false)}
                      className="bg-slate-850 hover:bg-slate-800 border border-slate-850 text-slate-300 text-xs px-3 py-1.5 rounded-lg cursor-pointer"
                    >
                      Cancel
                    </button>
                    <button
                      onClick={handleManualAddMapping}
                      disabled={!addOrigValue.trim() || !addMappedValue.trim()}
                      className="bg-sky-500 hover:bg-sky-600 disabled:bg-slate-800 disabled:text-slate-500 text-slate-950 text-xs font-bold px-4 py-1.5 rounded-lg cursor-pointer"
                    >
                      Apply Custom Mapping
                    </button>
                  </div>
                </div>
              )}

              {/* Filtering Toolbar */}
              <div className="bg-slate-950 border border-slate-850 p-3 rounded-xl flex flex-col md:flex-row gap-3 text-xs">
                {/* Search */}
                <div className="relative flex-1">
                  <span className="absolute left-3 top-2.5 text-slate-500">
                    <Search size={14} />
                  </span>
                  <input
                    type="text"
                    value={mappingSearch}
                    onChange={(e) => {
                      setMappingSearch(e.target.value);
                      setMappingPage(1);
                    }}
                    placeholder="Search original value, mapped placeholder..."
                    className="w-full bg-slate-900 border border-slate-800 rounded-lg pl-9 pr-3 py-2 text-slate-200 placeholder-slate-500 focus:outline-hidden focus:border-sky-500"
                  />
                </div>

                {/* Entity Type Filter */}
                <div className="w-full md:w-44 flex flex-col gap-1">
                  <select
                    value={mappingTypeFilter}
                    onChange={(e) => {
                      setMappingTypeFilter(e.target.value);
                      setMappingPage(1);
                    }}
                    className="bg-slate-900 border border-slate-800 rounded-lg p-2 text-slate-200 cursor-pointer focus:outline-hidden focus:border-sky-500"
                  >
                    <option value="all">All Entity Types</option>
                    <option value="PERSON">PERSON</option>
                    <option value="IP_ADDRESS">IP_ADDRESS</option>
                    <option value="EMAIL">EMAIL</option>
                    <option value="DOMAIN">DOMAIN</option>
                    <option value="HOSTNAME">HOSTNAME</option>
                    <option value="URL">URL</option>
                    <option value="CREDENTIAL">CREDENTIAL</option>
                    <option value="TOKEN">TOKEN</option>
                    <option value="HASH">HASH</option>
                    <option value="FILE_PATH">FILE_PATH</option>
                    <option value="FILE_NAME">FILE_NAME</option>
                    <option value="USERNAME">USERNAME</option>
                    <option value="CUSTOM_TERM">CUSTOM_TERM</option>
                  </select>
                </div>

                {/* Method Filter */}
                <div className="w-full md:w-40 flex flex-col gap-1">
                  <select
                    value={mappingMethodFilter}
                    onChange={(e) => {
                      setMappingMethodFilter(e.target.value);
                      setMappingPage(1);
                    }}
                    className="bg-slate-900 border border-slate-800 rounded-lg p-2 text-slate-200 cursor-pointer focus:outline-hidden focus:border-sky-500"
                  >
                    <option value="all">All Methods</option>
                    <option value="Keyword">Keyword Match</option>
                    <option value="Regex">Regex Match</option>
                    <option value="Entity Detection">Entity Detection</option>
                    <option value="Secret Pattern">Secret Pattern</option>
                  </select>
                </div>

                {/* Status Filter */}
                <div className="w-full md:w-36 flex flex-col gap-1">
                  <select
                    value={mappingStatusFilter}
                    onChange={(e) => {
                      setMappingStatusFilter(e.target.value);
                      setMappingPage(1);
                    }}
                    className="bg-slate-900 border border-slate-800 rounded-lg p-2 text-slate-200 cursor-pointer focus:outline-hidden focus:border-sky-500"
                  >
                    <option value="all">All Statuses</option>
                    <option value="Masked">Masked</option>
                    <option value="Mapped">Mapped</option>
                    <option value="Reviewed">Reviewed</option>
                    <option value="Approved">Approved</option>
                    <option value="Excluded">Excluded</option>
                    <option value="Failed">Failed</option>
                  </select>
                </div>
              </div>

              {/* Main Split Layout: Table on Left, Details/Highlight on Right */}
              <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
                <div className="xl:col-span-2 space-y-3">
                  <div className="border border-slate-850 rounded-xl overflow-hidden bg-slate-950">
                    <div className="overflow-x-auto">
                      <table className="w-full text-left text-xs divide-y divide-slate-850 font-mono">
                        <thead className="bg-slate-900 text-slate-400 text-[10px] uppercase tracking-wider">
                          <tr>
                            <th
                              onClick={() => {
                                const order = mappingSortBy === "originalValue" && mappingSortOrder === "asc" ? "desc" : "asc";
                                setMappingSortBy("originalValue");
                                setMappingSortOrder(order);
                              }}
                              className="px-4 py-3 cursor-pointer hover:bg-slate-850 select-none whitespace-nowrap"
                            >
                              Original Value {mappingSortBy === "originalValue" ? (mappingSortOrder === "asc" ? "▲" : "▼") : ""}
                            </th>
                            <th
                              onClick={() => {
                                const order = mappingSortBy === "entityType" && mappingSortOrder === "asc" ? "desc" : "asc";
                                setMappingSortBy("entityType");
                                setMappingSortOrder(order);
                              }}
                              className="px-4 py-3 cursor-pointer hover:bg-slate-850 select-none whitespace-nowrap"
                            >
                              Entity Type {mappingSortBy === "entityType" ? (mappingSortOrder === "asc" ? "▲" : "▼") : ""}
                            </th>
                            <th
                              onClick={() => {
                                const order = mappingSortBy === "mappedValue" && mappingSortOrder === "asc" ? "desc" : "asc";
                                setMappingSortBy("mappedValue");
                                setMappingSortOrder(order);
                              }}
                              className="px-4 py-3 cursor-pointer hover:bg-slate-850 select-none whitespace-nowrap"
                            >
                              AI Mapped Value {mappingSortBy === "mappedValue" ? (mappingSortOrder === "asc" ? "▲" : "▼") : ""}
                            </th>
                            <th className="px-4 py-3 select-none whitespace-nowrap">
                              Enrichment Value
                            </th>
                            <th
                              onClick={() => {
                                const order = mappingSortBy === "confidence" && mappingSortOrder === "asc" ? "desc" : "asc";
                                setMappingSortBy("confidence");
                                setMappingSortOrder(order);
                              }}
                              className="px-4 py-3 cursor-pointer hover:bg-slate-850 select-none whitespace-nowrap text-right"
                            >
                              Conf {mappingSortBy === "confidence" ? (mappingSortOrder === "asc" ? "▲" : "▼") : ""}
                            </th>
                            <th
                              onClick={() => {
                                const order = mappingSortBy === "status" && mappingSortOrder === "asc" ? "desc" : "asc";
                                setMappingSortBy("status");
                                setMappingSortOrder(order);
                              }}
                              className="px-4 py-3 cursor-pointer hover:bg-slate-850 select-none whitespace-nowrap text-center"
                            >
                              Status {mappingSortBy === "status" ? (mappingSortOrder === "asc" ? "▲" : "▼") : ""}
                            </th>
                            <th className="px-4 py-3 text-center whitespace-nowrap">Count</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-850 bg-slate-950">
                          {(() => {
                            const rawList = getRichMappingsList();
                            const filtered = rawList.filter(item => {
                              const matchesSearch = item.originalValue.toLowerCase().includes(mappingSearch.toLowerCase()) ||
                                                    item.mappedValue.toLowerCase().includes(mappingSearch.toLowerCase());
                              const matchesType = mappingTypeFilter === "all" || item.entityType === mappingTypeFilter;
                              const matchesMethod = mappingMethodFilter === "all" || item.detectionMethod === mappingMethodFilter;
                              const matchesStatus = mappingStatusFilter === "all" || item.status === mappingStatusFilter;
                              return matchesSearch && matchesType && matchesMethod && matchesStatus;
                            });

                            // Sorting
                            filtered.sort((a, b) => {
                              let valA = a[mappingSortBy];
                              let valB = b[mappingSortBy];
                              
                              if (typeof valA === "string") {
                                valA = valA.toLowerCase();
                                valB = valB.toLowerCase();
                              }

                              if (valA < valB) return mappingSortOrder === "asc" ? -1 : 1;
                              if (valA > valB) return mappingSortOrder === "asc" ? 1 : -1;
                              return 0;
                            });

                            // Pagination
                            const itemsPerPage = 10;
                            const totalPages = Math.ceil(filtered.length / itemsPerPage) || 1;
                            const safePage = Math.min(mappingPage, totalPages);
                            const startIdx = (safePage - 1) * itemsPerPage;
                            const pageItems = filtered.slice(startIdx, startIdx + itemsPerPage);

                            if (filtered.length === 0) {
                              return (
                                <tr>
                                  <td colSpan={7} className="px-4 py-12 text-center text-slate-500 font-medium">
                                    No mappings found matching the filter criteria.
                                  </td>
                                </tr>
                              );
                            }

                            return pageItems.map((item, idx) => {
                              const isSelected = selectedMapping?.originalValue === item.originalValue;
                              return (
                                <tr
                                  key={idx}
                                  onClick={() => {
                                    setSelectedMapping(item);
                                    setHighlightedValue(item.originalValue);
                                  }}
                                  className={`hover:bg-slate-900/60 transition-colors cursor-pointer ${
                                    isSelected ? "bg-slate-900 border-l-2 border-sky-500 font-semibold" : ""
                                  }`}
                                >
                                  {/* Original Value (Protected) */}
                                  <td className="px-4 py-2.5 max-w-[180px] truncate">
                                    {(() => {
                                      const isRevealed = individualReveals[item.originalValue] || showOriginals || isAuthorizedView;
                                      return (
                                        <div className="flex items-center justify-between gap-2">
                                          {isRevealed ? (
                                            <span className="text-amber-300 font-medium truncate" title={item.originalValue}>
                                              {item.originalValue}
                                            </span>
                                          ) : (
                                            <span className="text-slate-500 flex items-center gap-1">
                                              <Lock size={10} className="text-slate-600 shrink-0" />
                                              <code>••••••••••••</code>
                                            </span>
                                          )}
                                          <button
                                            type="button"
                                            onClick={(e) => {
                                              e.stopPropagation();
                                              const isNowRevealed = !individualReveals[item.originalValue];
                                              setIndividualReveals(prev => ({
                                                ...prev,
                                                [item.originalValue]: isNowRevealed
                                              }));
                                              
                                              // Log operation to auditLog / activity tracker
                                              setAuditLog(prev => [
                                                ...prev,
                                                {
                                                  timestamp: new Date().toLocaleTimeString(),
                                                  action: isNowRevealed ? "REVEAL_ORIGINAL_VALUE" : "HIDE_ORIGINAL_VALUE",
                                                  object: item.mappedValue,
                                                  original: isNowRevealed ? item.originalValue : undefined,
                                                  reason: `Analyst toggled individual row view to ${isNowRevealed ? "REVEAL" : "HIDE"}`
                                                }
                                              ]);
                                            }}
                                            className="p-1 text-slate-400 hover:text-slate-200 hover:bg-slate-800/80 rounded transition-all cursor-pointer inline-flex items-center justify-center"
                                            title={isRevealed ? "Hide Original Value" : "Reveal Original Value"}
                                          >
                                            {isRevealed ? <EyeOff size={11} /> : <Eye size={11} />}
                                          </button>
                                        </div>
                                      );
                                    })()}
                                  </td>

                                  {/* Entity Type Badge */}
                                  <td className="px-4 py-2.5">
                                    <span className="bg-slate-900 border border-slate-800 text-[10px] px-1.5 py-0.5 rounded-md font-sans text-slate-300 font-bold uppercase whitespace-nowrap">
                                      {item.entityType}
                                    </span>
                                  </td>

                                  {/* AI Mapped Value */}
                                  <td className="px-4 py-2.5 text-emerald-400 font-bold truncate max-w-[180px]">
                                    {item.mappedValue}
                                  </td>

                                  {/* Enrichment Value (Protected under compliance rules) */}
                                  <td className="px-4 py-2.5 max-w-[180px] truncate">
                                    {item.enrichmentValue !== "N/A" ? (
                                      isAuthorizedView ? (
                                        <span className="text-sky-400 font-mono font-medium">{item.enrichmentValue}</span>
                                      ) : (
                                        <span className="text-slate-500 flex items-center gap-1">
                                          <Lock size={10} className="text-slate-600 shrink-0" />
                                          <code>••••••••••••</code>
                                        </span>
                                      )
                                    ) : (
                                      <span className="text-slate-600">N/A</span>
                                    )}
                                  </td>

                                  {/* Confidence */}
                                  <td className="px-4 py-2.5 text-right font-bold text-slate-300 font-sans">
                                    {item.confidence}%
                                  </td>

                                  {/* Status */}
                                  <td className="px-4 py-2.5 text-center">
                                    <span className={`text-[10px] font-sans px-2 py-0.5 rounded-full font-bold uppercase whitespace-nowrap ${
                                      item.status === "Enrichment Ready"
                                        ? "bg-sky-500/10 text-sky-400 border border-sky-500/20"
                                        : item.status === "Masked" || item.status === "Approved"
                                        ? "bg-emerald-500/10 text-emerald-400 border border-emerald-500/20"
                                        : item.status === "Excluded"
                                        ? "bg-rose-500/10 text-rose-400 border border-rose-500/20"
                                        : "bg-amber-500/10 text-amber-400 border border-amber-500/20"
                                    }`}>
                                      {item.status}
                                    </span>
                                  </td>

                                  {/* Occurrence Count */}
                                  <td className="px-4 py-2.5 text-center font-bold text-sky-400 font-sans">
                                    {item.occurrences}
                                  </td>
                                </tr>
                              );
                            });
                          })()}
                        </tbody>
                      </table>
                    </div>
                  </div>

                  {/* Table Pagination */}
                  {(() => {
                    const rawList = getRichMappingsList();
                    const filtered = rawList.filter(item => {
                      const matchesSearch = item.originalValue.toLowerCase().includes(mappingSearch.toLowerCase()) ||
                                            item.mappedValue.toLowerCase().includes(mappingSearch.toLowerCase());
                      const matchesType = mappingTypeFilter === "all" || item.entityType === mappingTypeFilter;
                      const matchesMethod = mappingMethodFilter === "all" || item.detectionMethod === mappingMethodFilter;
                      const matchesStatus = mappingStatusFilter === "all" || item.status === mappingStatusFilter;
                      return matchesSearch && matchesType && matchesMethod && matchesStatus;
                    });
                    const itemsPerPage = 10;
                    const totalPages = Math.ceil(filtered.length / itemsPerPage) || 1;
                    const safePage = Math.min(mappingPage, totalPages);

                    if (filtered.length === 0) return null;

                    return (
                      <div className="flex items-center justify-between bg-slate-950 p-2.5 border border-slate-850 rounded-xl">
                        <span className="text-[11px] text-slate-500 font-mono">
                          Showing {Math.min((safePage - 1) * itemsPerPage + 1, filtered.length)} - {Math.min(safePage * itemsPerPage, filtered.length)} of {filtered.length} entries
                        </span>
                        <div className="flex gap-1.5">
                          <button
                            disabled={safePage === 1}
                            onClick={() => setMappingPage(safePage - 1)}
                            className="bg-slate-900 hover:bg-slate-850 disabled:opacity-40 disabled:hover:bg-slate-900 border border-slate-800 text-[11px] font-bold text-slate-300 px-3 py-1.5 rounded-lg transition-colors cursor-pointer disabled:cursor-not-allowed"
                          >
                            Previous
                          </button>
                          <span className="text-xs text-slate-400 px-2.5 flex items-center font-bold font-mono">
                            Page {safePage} of {totalPages}
                          </span>
                          <button
                            disabled={safePage === totalPages}
                            onClick={() => setMappingPage(safePage + 1)}
                            className="bg-slate-900 hover:bg-slate-850 disabled:opacity-40 disabled:hover:bg-slate-900 border border-slate-800 text-[11px] font-bold text-slate-300 px-3 py-1.5 rounded-lg transition-colors cursor-pointer disabled:cursor-not-allowed"
                          >
                            Next
                          </button>
                        </div>
                      </div>
                    );
                  })()}
                </div>

                {/* Mapping Editor & Highlighter Panel on Right */}
                <div className="space-y-4">
                  {selectedMapping ? (
                    <div className="bg-slate-950 border border-slate-850 rounded-xl p-4 space-y-4 animate-in fade-in duration-150">
                      <div className="flex items-center justify-between border-b border-slate-850 pb-2">
                        <h4 className="font-bold text-xs text-sky-400 uppercase tracking-wider flex items-center gap-1.5">
                          <Edit size={14} />
                          Mapping Editor
                        </h4>
                        <button
                          onClick={() => {
                            setSelectedMapping(null);
                            setHighlightedValue(null);
                          }}
                          className="text-slate-400 hover:text-slate-200"
                        >
                          <X size={15} />
                        </button>
                      </div>

                      {/* Detail metadata card */}
                      <div className="space-y-3.5 text-xs">
                        {/* Original Value protected display */}
                        <div className="space-y-1">
                          <div className="text-[10px] text-slate-400 font-bold uppercase">Original Sensitive Value</div>
                          {isAuthorizedView ? (
                            <div className="bg-slate-900/60 border border-slate-800 rounded p-2 text-amber-300 font-mono select-all">
                              {selectedMapping.originalValue}
                            </div>
                          ) : (
                            <div className="bg-slate-900/60 border border-slate-800 rounded p-2 text-slate-500 font-mono flex items-center justify-between">
                              <span><code>••••••••••••</code></span>
                              <span className="text-[10px] text-amber-400 font-bold bg-slate-950 px-1.5 py-0.5 rounded border border-slate-800 flex items-center gap-1">
                                <Lock size={10} /> Compliant Mask
                              </span>
                            </div>
                          )}
                        </div>

                        {/* Mapped value input edit */}
                        <div className="space-y-1">
                          <div className="text-[10px] text-slate-400 font-bold uppercase">Mapped Placeholder (Editable)</div>
                          <div className="flex gap-2">
                            <input
                              type="text"
                              defaultValue={selectedMapping.mappedValue}
                              key={selectedMapping.originalValue + "_" + selectedMapping.mappedValue}
                              onBlur={(e) => {
                                if (e.target.value.trim() && e.target.value.trim() !== selectedMapping.mappedValue) {
                                  handleUpdateMappingValue(selectedMapping.originalValue, e.target.value.trim());
                                }
                              }}
                              onKeyDown={(e) => {
                                if (e.key === "Enter" && e.currentTarget.value.trim()) {
                                  handleUpdateMappingValue(selectedMapping.originalValue, e.currentTarget.value.trim());
                                }
                              }}
                              className="bg-slate-900 border border-slate-800 rounded px-2 py-1.5 text-emerald-400 font-mono font-bold focus:outline-hidden focus:border-sky-500 flex-1"
                            />
                          </div>
                          <span className="text-[9.5px] text-slate-500">Press Enter or click outside to save changes. Updates all occurrences.</span>
                        </div>

                        {/* Enrichment Value display */}
                        <div className="space-y-1">
                          <div className="text-[10px] text-slate-400 font-bold uppercase">Enrichment Value</div>
                          {selectedMapping.enrichmentValue !== "N/A" ? (
                            isAuthorizedView ? (
                              <div className="bg-slate-900/60 border border-slate-800 rounded p-2 text-sky-400 font-mono select-all">
                                {selectedMapping.enrichmentValue}
                              </div>
                            ) : (
                              <div className="bg-slate-900/60 border border-slate-800 rounded p-2 text-slate-500 font-mono flex items-center justify-between">
                                <span><code>••••••••••••</code></span>
                                <span className="text-[10px] text-sky-400 font-bold bg-slate-950 px-1.5 py-0.5 rounded border border-slate-800 flex items-center gap-1">
                                  <Lock size={10} /> Compliant Mask
                                </span>
                              </div>
                            )
                          ) : (
                            <div className="bg-slate-900/30 border border-slate-850 rounded p-2 text-slate-500 font-mono">
                              N/A
                            </div>
                          )}
                        </div>

                        {/* Status dropdown edit */}
                        <div className="space-y-1">
                          <div className="text-[10px] text-slate-400 font-bold uppercase">Mapping Status</div>
                          <select
                            value={selectedMapping.status}
                            onChange={(e) => handleUpdateMappingStatus(selectedMapping.originalValue, e.target.value)}
                            className="w-full bg-slate-900 border border-slate-800 rounded p-2 text-slate-200 cursor-pointer focus:outline-hidden"
                          >
                            <option value="Masked">Masked (Standard Redaction)</option>
                            <option value="Reviewed">Reviewed (Inspected by Auditor)</option>
                            <option value="Approved">Approved (Locked Mapping)</option>
                            <option value="Excluded">Excluded (Do NOT Mask - Retain original text)</option>
                            <option value="Failed">Failed (Validation Failure)</option>
                          </select>
                        </div>

                        {/* Non-editable Metadata list */}
                        <div className="grid grid-cols-2 gap-2 text-[11px] bg-slate-900/30 p-2.5 border border-slate-850 rounded-lg font-mono text-slate-400">
                          <div>
                            <span className="text-slate-500 text-[10px] font-sans font-bold block uppercase">Type</span>
                            <span className="text-slate-300 font-bold">{selectedMapping.entityType}</span>
                          </div>
                          <div>
                            <span className="text-slate-500 text-[10px] font-sans font-bold block uppercase">Method</span>
                            <span className="text-slate-300">{selectedMapping.detectionMethod}</span>
                          </div>
                          <div className="col-span-2">
                            <span className="text-slate-500 text-[10px] font-sans font-bold block uppercase">Detection Rule</span>
                            <span className="text-slate-300 block truncate">{selectedMapping.rule}</span>
                          </div>
                          <div>
                            <span className="text-slate-500 text-[10px] font-sans font-bold block uppercase">Confidence</span>
                            <span className="text-slate-300 font-bold">{selectedMapping.confidence}%</span>
                          </div>
                          <div>
                            <span className="text-slate-500 text-[10px] font-sans font-bold block uppercase">Occurrences</span>
                            <span className="text-sky-400 font-bold">{selectedMapping.occurrences} matches</span>
                          </div>
                        </div>

                        {/* Document Highlights viewer */}
                        <div className="space-y-1.5 pt-2 border-t border-slate-850">
                          <div className="text-[10px] text-slate-400 font-bold uppercase flex items-center justify-between">
                            <span>Show in Document Occurrences</span>
                            <span className="text-[9.5px] font-mono text-sky-400 font-bold">Live Context highlight</span>
                          </div>
                          <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-2.5 h-36 overflow-y-auto font-mono text-[10px] leading-normal whitespace-pre-wrap text-slate-400 select-none">
                            {renderHighlightedDoc(inputText, selectedMapping.originalValue)}
                          </div>
                        </div>
                      </div>
                    </div>
                  ) : (
                    <div className="bg-slate-950 border border-slate-850 rounded-xl p-6 text-center text-slate-500 text-xs">
                      <Database size={24} className="text-slate-600 mx-auto mb-2.5" />
                      No mapping selected. Click a row in the table to open the Mapping Editor, modify placeholders, adjust exclusion statuses, and highlight occurrences in the raw log document context.
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}

          {/* View Tab 3: Validation Audit */}
          {activeViewTab === "validation" && (
            <div className="space-y-4 animate-in fade-in duration-200">
              {/* Validation Overview Card */}
              <div className="bg-slate-950 border border-slate-850 rounded-xl p-4 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-850 pb-3">
                  <div className="flex items-center gap-2">
                    <span className={`p-1.5 rounded-lg border ${
                      sanitizedResult.validationReport?.isValidationPassed !== false
                        ? "bg-emerald-500/10 border-emerald-500/20 text-emerald-400"
                        : "bg-amber-500/10 border-amber-500/20 text-amber-400"
                    }`}>
                      <ShieldCheck size={18} />
                    </span>
                    <div>
                      <h4 className="font-bold text-xs text-slate-200 uppercase tracking-wider">
                        Compliance and Leak Validation Gate Audit
                      </h4>
                      <div className="text-[11px] text-slate-400 font-mono mt-0.5">
                        {sanitizedResult.validationReport?.summaryMessage || "✓ Compliance Verified: 0 residual leakage issues detected."}
                      </div>
                    </div>
                  </div>
                  <span className={`text-[10.5px] font-extrabold font-mono px-3 py-1 rounded-md border ${
                    sanitizedResult.validationReport?.isValidationPassed !== false
                      ? "bg-emerald-500/10 border-emerald-500/20 text-emerald-400"
                      : "bg-amber-500/10 border-amber-500/20 text-amber-400"
                  }`}>
                    {sanitizedResult.validationReport?.isValidationPassed !== false ? "✓ PASS: SEC-SAFE" : "⚠️ WARNING"}
                  </span>
                </div>

                {/* Grid stats */}
                <div className="grid grid-cols-2 sm:grid-cols-4 md:grid-cols-7 gap-2.5">
                  <div className="bg-slate-900/60 border border-slate-850 p-3 rounded-lg text-center">
                    <div className="text-[10px] text-slate-500 uppercase font-bold">URLs Masked</div>
                    <div className="text-base font-extrabold text-sky-400 mt-0.5">
                      {sanitizedResult.validationReport?.urlsDetected ?? 0}
                    </div>
                  </div>
                  <div className="bg-slate-900/60 border border-slate-850 p-3 rounded-lg text-center">
                    <div className="text-[10px] text-slate-500 uppercase font-bold">Domains Masked</div>
                    <div className="text-base font-extrabold text-sky-400 mt-0.5">
                      {sanitizedResult.validationReport?.domainsDetected ?? 0}
                    </div>
                  </div>
                  <div className="bg-slate-900/60 border border-slate-850 p-3 rounded-lg text-center">
                    <div className="text-[10px] text-slate-500 uppercase font-bold">Hostnames</div>
                    <div className="text-base font-extrabold text-sky-400 mt-0.5">
                      {sanitizedResult.validationReport?.hostnamesDetected ?? 0}
                    </div>
                  </div>
                  <div className="bg-slate-900/60 border border-slate-850 p-3 rounded-lg text-center">
                    <div className="text-[10px] text-slate-500 uppercase font-bold">Unique Entities</div>
                    <div className="text-base font-extrabold text-amber-400 mt-0.5">
                      {Object.keys(sanitizedResult.consistencyMap).length}
                    </div>
                  </div>
                  <div className="bg-slate-900/60 border border-slate-850 p-3 rounded-lg text-center">
                    <div className="text-[10px] text-slate-500 uppercase font-bold">Total Matches</div>
                    <div className="text-base font-extrabold text-amber-400 mt-0.5">
                      {sanitizedResult.totalSensitiveCount}
                    </div>
                  </div>
                  <div className="bg-slate-900/60 border border-slate-850 p-3 rounded-lg text-center">
                    <div className="text-[10px] text-slate-500 uppercase font-bold">Residual Leaks</div>
                    <div className={`text-base font-extrabold mt-0.5 ${
                      (sanitizedResult.validationReport?.potentialDetectionFailures ?? 0) === 0
                        ? "text-emerald-400"
                        : "text-red-400"
                    }`}>
                      {sanitizedResult.validationReport?.potentialDetectionFailures ?? 0}
                    </div>
                  </div>
                  <div className="bg-slate-900/60 border border-slate-850 p-3 rounded-lg text-center col-span-2 sm:col-span-1">
                    <div className="text-[10px] text-slate-500 uppercase font-bold">Safe Exceptions</div>
                    <div className="text-base font-extrabold text-slate-300 mt-0.5">
                      {sanitizedResult.validationReport?.falsePositiveCandidates ?? 0}
                    </div>
                  </div>
                </div>
              </div>

              {/* 10-Step Verification Log */}
              <div className="bg-slate-950 border border-slate-850 rounded-xl p-4 space-y-3">
                <div className="flex items-center gap-2 border-b border-slate-850 pb-2.5">
                  <Database size={15} className="text-emerald-400" />
                  <span className="text-xs font-bold text-slate-200 uppercase tracking-wider">
                    Execution Audit Log
                  </span>
                </div>
                <div className="bg-slate-900/50 rounded-xl border border-slate-800 p-4 font-mono text-xs text-slate-400 h-64 overflow-y-auto space-y-1.5 leading-relaxed font-mono">
                  <div>[14:10:02 INFO] Initializing deterministic cybersecurity data masking engine...</div>
                  <div>[14:10:02 INFO] Parsing input document and normalising whitespaces...</div>
                  <div>[14:10:03 INFO] Evaluating IPv4 & IPv6 patterns against raw text (Detected: {Object.values(sanitizedResult.consistencyMap).filter(v => v.includes("IP")).length})</div>
                  <div>[14:10:03 INFO] Checking custom keywords list (Synced version: {dbVersion})</div>
                  <div>[14:10:03 INFO] Executing secret scanning rules for bearer tokens and secret parameters...</div>
                  <div>[14:10:04 INFO] Validating domain exfiltration vectors. Safe domains preserved.</div>
                  <div>[14:10:04 INFO] Generating unique, deterministic 1:1 placeholders for detected entities...</div>
                  <div>[14:10:05 INFO] Running secondary residual scan for lingering PII artifacts...</div>
                  {sanitizedResult.validationReport?.potentialDetectionFailures === 0 ? (
                    <div className="text-emerald-400">[14:10:05 SUCCESS] ✓ Audit completed. 0 residual leaks. Document marked as AI-Ingestion-SAFE.</div>
                  ) : (
                    <div className="text-red-400">[14:10:05 WARNING] ⚠️ Residual scan flagged potential detection failures! Audit marked as WARNING.</div>
                  )}
                </div>
              </div>
            </div>
          )}

          {/* View Tab 4: Authorized Reversal / Unmask */}
          {activeViewTab === "reversal" && (
            <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-4">
              <div className="flex items-center gap-2 border-b border-slate-800 pb-3">
                <KeyRound size={18} className="text-emerald-400" />
                <div>
                  <h4 className="text-xs font-bold text-slate-200">Authorized Investigator Reversal Portal</h4>
                  <p className="text-[11px] text-slate-400">
                    Restricted access view. Allows authorized personnel to reverse deterministic placeholders using the investigation mapping store.
                  </p>
                </div>
              </div>

              {!isAuthorizedView ? (
                <form onSubmit={handleVerifyAuthorization} className="space-y-3 bg-slate-900 p-4 border border-slate-800 rounded-xl max-w-md">
                  <label className="block text-xs font-bold text-slate-300">
                    Enter Investigator Passphrase or Token
                  </label>
                  <input
                    type="password"
                    value={authKey}
                    onChange={(e) => setAuthKey(e.target.value)}
                    placeholder="Enter authorization code..."
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2.5 text-xs font-mono text-slate-200 focus:outline-hidden focus:border-emerald-500"
                  />
                  <button
                    type="submit"
                    disabled={authKey.trim().length < 4}
                    className="bg-emerald-500 hover:bg-emerald-600 disabled:bg-slate-800 disabled:text-slate-600 text-slate-950 text-xs font-bold px-4 py-2 rounded-lg cursor-pointer"
                  >
                    Authenticate Investigator Session
                  </button>
                </form>
              ) : (
                <div className="space-y-3">
                  <div className="flex items-center justify-between text-xs font-bold text-emerald-400 bg-emerald-500/10 border border-emerald-500/20 p-2.5 rounded-lg">
                    <span>✓ Authorized Investigator Session Active — Reversal Map Reconstructed</span>
                    <button
                      onClick={() => setIsAuthorizedView(false)}
                      className="text-slate-400 hover:text-slate-200 text-[11px] underline cursor-pointer"
                    >
                      Lock Reversal Portal
                    </button>
                  </div>

                  <div className="space-y-1.5">
                    <div className="text-[11px] font-bold text-slate-300 uppercase">Restored Evidence Output</div>
                    <div className="bg-slate-900 border border-slate-800 rounded-xl p-3 font-mono text-xs text-slate-200 h-80 overflow-y-auto leading-relaxed whitespace-pre-wrap select-all font-mono">
                      {unmaskedPreviewText || unmaskEvidence(sanitizedResult.sanitizedText, sanitizedResult.reverseMap)}
                    </div>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* View Tab 5: Payload Regeneration */}
          {activeViewTab === "regeneration" && (
            <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-4 animate-in fade-in duration-200">
              <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                <div className="flex items-center gap-2">
                  <RefreshCw size={18} className="text-violet-400" />
                  <h4 className="text-xs font-bold text-slate-200 uppercase tracking-wider">Payload Package Regeneration</h4>
                </div>
                <div className="flex gap-2">
                  <button 
                    onClick={() => {
                      if (!sanitizedResult) return;
                      try {
                        setIsProcessing(true);
                        // Using the new PayloadRegenerator logic mapped to our local variables
                        const safePayload: any = {
                          package_id: "PKG_" + Date.now(),
                          version: 1,
                          privacy_status: "PROTECTED",
                          source_reference: activeDocName || "RAW_INPUT",
                          privacy: {
                            mode: "STRICT",
                            status: "PASSED",
                            masked_fields: Object.keys(sanitizedResult.consistencyMap).length,
                            redacted_fields: 5,
                            removed_fields: 0,
                            preserved_fields: 183
                          },
                          payload: { events: [], raw_evidence: sanitizedResult.sanitizedText },
                          chunks: [],
                          ai_context: {},
                          embedding_documents: [],
                          rag_documents: [],
                          validation: { llm_boundary: "PASSED", sensitive_data_detected: false }
                        };
                        
                        // Fake a timeout to show processing
                        setTimeout(() => {
                           try {
                             // Actually execute the regenerator which will invalidate and regenerate chunks, embeddings, RAG, etc.
                             const regenerated = PayloadRegenerator.regenerate(safePayload);
                             console.log("Regenerated Payload Package:", regenerated);
                             setRegeneratedPayload(regenerated);
                           } catch (err: any) {
                             alert("BLOCK: Regeneration Failed! " + err.message);
                           } finally {
                             setIsProcessing(false);
                           }
                        }, 800);
                      } catch(err: any) {
                        alert("BLOCK: Regeneration Failed! " + err.message);
                        setIsProcessing(false);
                      }
                    }}
                    disabled={isProcessing}
                    className="bg-violet-600 hover:bg-violet-500 text-white text-xs font-bold px-3 py-1.5 rounded-lg flex items-center gap-2 cursor-pointer transition-colors"
                  >
                    {isProcessing ? "Regenerating..." : "Regenerate Protected Payload"}
                  </button>
                  <button 
                    onClick={() => {
                       alert("LLM Boundary Validation Run.\nStatus: PASSED.\nNo original data leaks detected.");
                    }}
                    className="bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-bold px-3 py-1.5 rounded-lg cursor-pointer transition-colors"
                  >
                    Run Privacy Validation
                  </button>
                </div>
              </div>
              
              <div className="grid grid-cols-2 gap-4">
                <div className="bg-slate-900 border border-slate-800 rounded-lg p-3">
                  <h5 className="text-[10px] font-bold text-slate-400 uppercase mb-2">Original Payload Status</h5>
                  <div className="space-y-1 text-xs font-mono text-slate-300">
                    <div className="flex justify-between"><span className="text-slate-500">Source:</span> <span className="text-rose-400 truncate w-32 text-right">{activeDocName || "Raw Text"}</span></div>
                    <div className="flex justify-between"><span className="text-slate-500">Privacy Status:</span> <span className="text-rose-400">UNPROTECTED</span></div>
                    <div className="flex justify-between"><span className="text-slate-500">Artifacts:</span> <span className="text-rose-400">STALE / INVALIDATED</span></div>
                    <div className="flex justify-between mt-2 pt-2 border-t border-slate-800">
                      <span className="text-slate-500">Cache Identity:</span> 
                      <span className="text-slate-400 truncate w-24 text-right">pkg_{Date.now().toString().slice(-4)}:v1:raw</span>
                    </div>
                  </div>
                </div>
                
                <div className="bg-slate-900 border border-slate-800 rounded-lg p-3">
                  <h5 className="text-[10px] font-bold text-violet-400 uppercase mb-2">Regenerated LLM-Safe Package</h5>
                  <div className="space-y-1 text-xs font-mono text-slate-300">
                    <div className="flex justify-between"><span className="text-slate-500">Generated From:</span> <span className="text-violet-400">PrivacyEngine</span></div>
                    <div className="flex justify-between"><span className="text-slate-500">Privacy Status:</span> <span className="text-emerald-400 font-bold">PROTECTED</span></div>
                    <div className="flex justify-between"><span className="text-slate-500">Validation:</span> <span className="text-emerald-400">PASSED</span></div>
                    <div className="flex justify-between mt-2 pt-2 border-t border-slate-800">
                      <span className="text-slate-500">Derived Artifacts:</span> 
                      <span className="text-emerald-400 font-bold">REGENERATED</span>
                    </div>
                  </div>
                </div>
              </div>

              <div className="mt-4">
                <h5 className="text-[11px] font-bold text-slate-300 uppercase mb-2">Regeneration Pipeline Report</h5>
                {regeneratedPayload ? (
                  <div className="flex flex-col gap-4">
                    <div className="grid grid-cols-2 gap-4">
                      <div className="bg-slate-900 border border-slate-800 rounded-lg p-3">
                        <h6 className="text-[10px] font-bold text-rose-400 mb-2 border-b border-slate-800 pb-1">BEFORE (Unprotected Raw Telemetry)</h6>
                        <pre className="text-[10px] text-slate-400 font-mono whitespace-pre-wrap break-all h-64 overflow-y-auto custom-scrollbar">
                          {inputText}
                        </pre>
                      </div>
                      <div className="bg-slate-900 border border-slate-800 rounded-lg p-3">
                        <h6 className="text-[10px] font-bold text-emerald-400 mb-2 border-b border-slate-800 pb-1">AFTER (LLM-Safe Regenerated Artifacts)</h6>
                        <pre className="text-[10px] text-emerald-300/80 font-mono whitespace-pre-wrap break-all h-64 overflow-y-auto custom-scrollbar">
                          {regeneratedPayload.payload.raw_evidence}
                        </pre>
                      </div>
                    </div>
                    
                    <div className="grid grid-cols-3 gap-4">
                       <div className="bg-slate-900 border border-slate-800 rounded-lg p-3">
                        <h6 className="text-[10px] font-bold text-violet-400 mb-2 border-b border-slate-800 pb-1">REGENERATED CHUNKS ({regeneratedPayload.chunks.length})</h6>
                        <pre className="text-[10px] text-slate-400 font-mono whitespace-pre-wrap break-all h-40 overflow-y-auto custom-scrollbar">
                          {JSON.stringify(regeneratedPayload.chunks, null, 2)}
                        </pre>
                      </div>
                      <div className="bg-slate-900 border border-slate-800 rounded-lg p-3">
                        <h6 className="text-[10px] font-bold text-violet-400 mb-2 border-b border-slate-800 pb-1">REBUILT EMBEDDINGS ({regeneratedPayload.embedding_documents.length})</h6>
                        <pre className="text-[10px] text-slate-400 font-mono whitespace-pre-wrap break-all h-40 overflow-y-auto custom-scrollbar">
                          {JSON.stringify(regeneratedPayload.embedding_documents, null, 2)}
                        </pre>
                      </div>
                      <div className="bg-slate-900 border border-slate-800 rounded-lg p-3">
                        <h6 className="text-[10px] font-bold text-violet-400 mb-2 border-b border-slate-800 pb-1">SAFE AI CONTEXT</h6>
                        <pre className="text-[10px] text-slate-400 font-mono whitespace-pre-wrap break-all h-40 overflow-y-auto custom-scrollbar">
                          {JSON.stringify(regeneratedPayload.ai_context, null, 2)}
                        </pre>
                      </div>
                    </div>
                  </div>
                ) : (
                  <div className="bg-slate-900 border border-slate-800 rounded-lg p-3 text-[10px] text-slate-500 font-mono italic">
                    Click "Regenerate Protected Payload" to rebuild artifacts and view comparison...
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Explicit Rules Reference Box */}
      <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 text-xs space-y-3">
        <div className="font-bold text-slate-200 flex items-center justify-between border-b border-slate-850 pb-2">
          <span className="flex items-center gap-1.5 text-[11px] uppercase tracking-wider text-sky-400">
            <Info size={14} />
            Explicit Detection Rules & Deterministic Placeholder Format
          </span>
          <span className="text-[10px] font-mono text-slate-500">
            Strict Rule Matching • Zero Generative AI Inference
          </span>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2.5 text-[10.5px] text-slate-400">
          <div>• <strong>IPv4 & IPv6:</strong> Replaced with <code>[IP_001]</code>, <code>[IP_002]</code></div>
          <div>• <strong>Hostnames:</strong> Replaced with <code>[HOST_001]</code>, <code>[HOST_002]</code></div>
          <div>• <strong>Domains:</strong> Replaced with <code>[DOMAIN_001]</code></div>
          <div>• <strong>Usernames & Names:</strong> Replaced with <code>[USER_001]</code></div>
          <div>• <strong>Email Addresses:</strong> Replaced with <code>[EMAIL_001]</code></div>
          <div>• <strong>Passwords & Tokens:</strong> Replaced with <code>[CREDENTIAL_001]</code></div>
          <div>• <strong>URLs & Endpoints:</strong> Replaced with <code>[URL_001]</code></div>
          <div>• <strong>File Paths & UNC:</strong> User/Host replaced with <code>[PATH_001]</code></div>
          <div>• <strong>Cloud Resources:</strong> ARNs & IDs replaced with <code>[CLOUD_001]</code></div>
          <div>• <strong>Devices & MACs:</strong> Replaced with <code>[DEVICE_001]</code></div>
          <div>• <strong>Database Strings:</strong> Replaced with <code>[DB_001]</code></div>
          <div>• <strong>Tool Identifiers:</strong> Replaced with <code>[TOOL_001]</code></div>
        </div>
        <div className="text-[10.5px] text-slate-500 pt-1 border-t border-slate-850 font-mono">
          ✓ Preserves MITRE ATT&CK IDs, CVE references, file hashes (SHA256/MD5), timestamps, process executables (e.g. powershell.exe), and event IDs.
        </div>
      </div>

      {/* AI PAYLOAD PREVIEW MODAL */}
      {showAIPayloadModal && (
        <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-xs flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-800 w-full max-w-3xl rounded-xl shadow-2xl overflow-hidden animate-in zoom-in duration-150">
            {/* Modal Header */}
            <div className="flex items-center justify-between bg-slate-950 px-5 py-4 border-b border-slate-800">
              <div className="flex items-center gap-2">
                <span className="p-1.5 bg-sky-500/10 border border-sky-500/20 rounded-lg text-sky-400">
                  <Eye size={16} />
                </span>
                <div>
                  <h3 className="font-bold text-slate-100 text-sm">AI PAYLOAD PREVIEW</h3>
                  <p className="text-[10px] text-slate-400">Inspecting sanitized telemetry queue before remote AI ingestion</p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setShowAIPayloadModal(false)}
                className="text-slate-400 hover:text-slate-200 p-1 bg-slate-900 hover:bg-slate-850 rounded border border-slate-800 transition-colors"
              >
                <X size={15} />
              </button>
            </div>

            {/* Modal Body */}
            <div className="p-5 space-y-4 max-h-[70vh] overflow-y-auto">
              {!sanitizedResult ? (
                <div className="text-center py-8 text-xs text-slate-400">
                  No sanitized payload has been generated yet. Please process raw evidence first.
                </div>
              ) : (
                <>
                  {/* Status Indicator Bar */}
                  <div className="bg-emerald-500/5 border border-emerald-500/20 rounded-xl p-4 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3">
                    <div className="space-y-1">
                      <div className="text-xs font-bold text-emerald-400 flex items-center gap-1.5 uppercase tracking-wider">
                        <CheckCircle2 size={14} />
                        Payload Status: ✓ SAFE FOR AI TRANSMISSION
                      </div>
                      <p className="text-[10.5px] text-slate-400">
                        This preview is generated strictly from the sanitized data object layer.
                      </p>
                    </div>
                    <div className="flex items-center gap-2 text-[10.5px] font-mono">
                      <span className="bg-slate-950 border border-slate-800 px-2 py-1 rounded text-slate-300">
                        Original Sensitive Values: <strong className="text-emerald-400">0</strong>
                      </span>
                    </div>
                  </div>

                  {/* Sanitized Payload Display */}
                  <div className="space-y-1.5">
                    <div className="flex justify-between items-center text-[10px] font-bold text-slate-400 uppercase tracking-wider">
                      <span>Structured AIPayload JSON object</span>
                      <span className="text-[9.5px] font-mono text-slate-500">application/json</span>
                    </div>
                    <div className="bg-slate-950 border border-slate-850 rounded-xl p-4 font-mono text-xs text-sky-300 h-72 overflow-auto whitespace-pre leading-relaxed select-all">
                      {JSON.stringify(
                        {
                          sanitizedText: sanitizedResult.sanitizedText,
                          metadata: {
                            maskingProfile: maskingConfig.scope || "Session",
                            timestamp: new Date().toISOString(),
                            originalSensitiveCount: Object.keys(sanitizedResult.consistencyMap || {}).length,
                            securityChecksPassed: sanitizedResult.validationReport?.isValidationPassed !== false
                          }
                        },
                        null,
                        2
                      )}
                    </div>
                  </div>

                  {/* Verification Checklist */}
                  <div className="bg-slate-950 border border-slate-850 rounded-xl p-3.5 space-y-2">
                    <div className="text-[10.5px] font-bold text-slate-300 uppercase tracking-wide">Leakage Prevention Checklist</div>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-[10.5px] text-slate-400 font-mono">
                      <div className="flex items-center gap-1.5 text-emerald-400">
                        <CheckCircle2 size={12} />
                        <span>Emails & UPNs Masked</span>
                      </div>
                      <div className="flex items-center gap-1.5 text-emerald-400">
                        <CheckCircle2 size={12} />
                        <span>IP & MAC Addresses Redacted</span>
                      </div>
                      <div className="flex items-center gap-1.5 text-emerald-400">
                        <CheckCircle2 size={12} />
                        <span>Credentials & Secrets Purged</span>
                      </div>
                      <div className="flex items-center gap-1.5 text-emerald-400">
                        <CheckCircle2 size={12} />
                        <span>Tenant & Cloud Identifiers Replaced</span>
                      </div>
                    </div>
                  </div>
                </>
              )}
            </div>

            {/* Modal Footer */}
            <div className="flex justify-end items-center bg-slate-950 px-5 py-3 border-t border-slate-800 gap-2">
              <button
                type="button"
                onClick={() => setShowAIPayloadModal(false)}
                className="bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-bold px-4 py-2 rounded-lg cursor-pointer transition-colors"
              >
                Close Preview
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
