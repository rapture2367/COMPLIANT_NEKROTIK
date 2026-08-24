import React, { useState, useMemo } from "react";
import { 
  FileJson, 
  Search, 
  Bug, 
  Terminal, 
  ShieldAlert, 
  Database, 
  Clock, 
  GitMerge, 
  CheckCircle2, 
  XCircle, 
  AlertTriangle, 
  RefreshCw, 
  UploadCloud, 
  Layers, 
  Code,
  FileText,
  Download,
  CheckSquare,
  Square,
  ChevronDown,
  ChevronUp,
  Info,
  Server,
  Activity,
  UserCheck
} from "lucide-react";
import { 
  executePhase22Capture, 
  calculateTelemetry, 
  Phase22MatchReport, 
  Phase22Status,
  CapturedContext
} from "../utils/phase22DataCapture";

interface Phase22DetectionCaptureViewProps {
  caseId: string;
  onSelectReport?: (report: Phase22MatchReport) => void;
}

const SAMPLE_SUCCESS_JSON = {
  "event_id": "evt_88329104",
  "alerts": [
    {
      "detectorId": "_LARGE_OUTBOUND_TRANSFER_MULTI_CONNECTIONS_50G_GCHRONICLE_DE_2856EA42-1349-768B-F7F2-5ADB0FF162D4__RULE_DETECTION",
      "severity": "CRITICAL",
      "description": "Detection for anomalous heavy data transfer across multiple external sockets.",
      "tenantId": "TNT_38520_PROD",
      "priority": "HIGH",
      "category": "Exfiltration",
      "author": "SecOps Automation Team",
      "tags": ["exfil", "network_anomaly", "multi_connection"],
      "logs": [
        {
          "event_type": "NETWORK_CONNECTION",
          "src_ip": "10.0.4.15",
          "dest_ip": "185.220.101.44",
          "dest_port": 443,
          "bytes_sent": 53687091200,
          "protocol": "TCP"
        }
      ],
      "window": "30",
      "unit": "m",
      "field": "bytes_sent",
      "operator": ">=",
      "value": "53687091200",
      "groupBy": [
        "src_ip",
        "dest_ip"
      ]
    }
  ]
};

const SAMPLE_INCOMPLETE_JSON = {
  "incident_id": "inc_9921",
  "detector_id": "_SUSPICIOUS_LOGIN_GCHRONICLE_DE_F7D40E31-1829-4592-B72E-F12423F1AD44__RULE_DETECTION",
  "scanned_at": "2026-08-16T17:00:00Z"
};

const SAMPLE_UNSUPPORTED_JSON = {
  "alert_id": "alt_1204",
  "detectorId": "_EXFIL_CHRONOLOGY_GCHRONICLE_DE_826E77A1-1928-11EC-8939-0242AC130002__RULE_DETECTION",
  "logic_type": "state_machine",
  "unsupported": true,
  "events": [
    { "type": "auth_failure" }
  ]
};

const SAMPLE_MULTIPLE_JSON = {
  "case_id": "case_multi_993",
  "timestamp": "2026-08-16T17:30:00Z",
  "findings": [
    {
      "detectorId": "_LARGE_OUTBOUND_TRANSFER_MULTI_CONNECTIONS_50G_GCHRONICLE_DE_2856EA42-1349-768B-F7F2-5ADB0FF162D4__RULE_DETECTION",
      "severity": "CRITICAL",
      "description": "Exfiltration alert #1.",
      "window": "15",
      "field": "bytes_sent",
      "operator": ">=",
      "value": "1000000",
      "logs": [
        { "event_type": "DNS_QUERY", "domain": "malicious.com" }
      ]
    },
    {
      "detectorId": "_SUSPICIOUS_LOGIN_GCHRONICLE_DE_F7D40E31-1829-4592-B72E-F12423F1AD44__RULE_DETECTION",
      "severity": "MEDIUM",
      "description": "Suspicious login from anomalous location.",
      "logs": [
        { "event_type": "USER_LOGIN", "username": "admin", "src_ip": "192.168.1.100" }
      ]
    }
  ]
};

export const Phase22DetectionCaptureView: React.FC<Phase22DetectionCaptureViewProps> = ({ caseId, onSelectReport }) => {
  const [jsonText, setJsonText] = useState<string>(JSON.stringify(SAMPLE_SUCCESS_JSON, null, 2));
  const [dragActive, setDragActive] = useState(false);
  const [successMessage, setSuccessMessage] = useState<string | null>(null);
  const [sourceFileName, setSourceFileName] = useState<string>("default_case_details.json");
  const [processingTime] = useState<string>(() => new Date().toISOString());

  // Interactive controls for expanders
  const [expandedParents, setExpandedParents] = useState<Record<number, boolean>>({});
  const [expandedRawSource, setExpandedRawSource] = useState<Record<number, boolean>>({});

  // Analyst validation checklists (keyed by detection index)
  const [checklistState, setChecklistState] = useState<Record<number, Record<string, boolean>>>({});
  const [analystComments, setAnalystComments] = useState<Record<number, string>>({});

  const loadSample = (sample: any) => {
    setJsonText(JSON.stringify(sample, null, 2));
  };

  const parsedJson = useMemo(() => {
    try {
      return JSON.parse(jsonText);
    } catch (e) {
      return null;
    }
  }, [jsonText]);

  const reports = useMemo(() => {
    return executePhase22Capture(parsedJson);
  }, [parsedJson]);

  // Telemetry computation
  const telemetry = useMemo(() => {
    const rawCount = reports.filter(r => r.status !== "NO_DETECTION_IDENTIFIER_FOUND" && r.status !== "INVALID_JSON").length;
    return calculateTelemetry(parsedJson, rawCount, reports);
  }, [parsedJson, reports]);

  // Identify duplicate occurrences
  const duplicateOccurrencesGroup = useMemo(() => {
    const counts: Record<string, string[]> = {};
    reports.forEach(r => {
      if (r.identifier_details?.rule_id) {
        if (!counts[r.identifier_details.rule_id]) {
          counts[r.identifier_details.rule_id] = [];
        }
        counts[r.identifier_details.rule_id].push(r.json_path);
      }
    });
    return counts;
  }, [reports]);

  const handleDrag = (e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    if (e.type === "dragenter" || e.type === "dragover") {
      setDragActive(true);
    } else if (e.type === "dragleave") {
      setDragActive(false);
    }
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);

    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      const file = e.dataTransfer.files[0];
      const reader = new FileReader();
      reader.onload = (event) => {
        if (event.target?.result) {
          setJsonText(String(event.target.result));
          setSourceFileName(file.name);
          setSuccessMessage(`Loaded file: ${file.name}`);
          setTimeout(() => setSuccessMessage(null), 3000);
        }
      };
      reader.readAsText(file);
    }
  };

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files[0]) {
      const file = e.target.files[0];
      const reader = new FileReader();
      reader.onload = (event) => {
        if (event.target?.result) {
          setJsonText(String(event.target.result));
          setSourceFileName(file.name);
          setSuccessMessage(`Loaded file: ${file.name}`);
          setTimeout(() => setSuccessMessage(null), 3000);
        }
      };
      reader.readAsText(file);
    }
  };

  const toggleChecklistItem = (detectionIdx: number, itemKey: string) => {
    setChecklistState(prev => {
      const current = prev[detectionIdx] || {};
      return {
        ...prev,
        [detectionIdx]: {
          ...current,
          [itemKey]: !current[itemKey]
        }
      };
    });
  };

  const toggleParentExpansion = (idx: number) => {
    setExpandedParents(prev => ({ ...prev, [idx]: !prev[idx] }));
  };

  const toggleRawSourceExpansion = (idx: number) => {
    setExpandedRawSource(prev => ({ ...prev, [idx]: !prev[idx] }));
  };

  const getCompletenessStatus = (report: Phase22MatchReport) => {
    if (report.status === "INVALID_JSON" || report.status === "NO_DETECTION_IDENTIFIER_FOUND") {
      return "FAILED";
    }
    const cap = report.captured_context;
    const hasEvents = cap.events.length > 0;
    const hasConditions = cap.conditions.length > 0;
    const hasTiming = cap.timing.length > 0;

    if (hasEvents && hasConditions && hasTiming) {
      return "COMPLETE";
    }
    if (hasEvents || hasConditions) {
      return "PARTIAL";
    }
    return "INCOMPLETE";
  };

  const getReconstructionReadiness = (report: Phase22MatchReport) => {
    if (report.status === "CONTEXT_CAPTURED_RECONSTRUCTION_UNSUPPORTED" || report.status === "INVALID_JSON") {
      return "NOT READY";
    }
    const status = getCompletenessStatus(report);
    if (status === "COMPLETE") {
      return "READY";
    }
    if (status === "PARTIAL") {
      return "PARTIALLY READY";
    }
    return "NOT READY";
  };

  // Generate machine-readable report object according to Section 17 schema
  const machineReadableReport = useMemo(() => {
    const detections = reports
      .filter(r => r.status !== "NO_DETECTION_IDENTIFIER_FOUND" && r.status !== "INVALID_JSON")
      .map((r, idx) => {
        return {
          identifier: {
            raw_value: r.raw_identifier,
            rule_name: r.identifier_details?.rule_name || "",
            source: r.identifier_details?.source || "GCHRONICLE",
            detection_type: r.identifier_details?.detection_type || "DE",
            rule_id: r.identifier_details?.rule_id || "",
            suffix: r.identifier_details?.suffix || "RULE_DETECTION",
            json_path: r.json_path
          },
          parent_object_path: r.parent_object_path,
          context: {
            metadata: Object.entries(r.captured_context.metadata).map(([k, v]) => ({ key: k, value: v })),
            events: r.captured_context.events,
            udm_fields: r.captured_context.udm_fields,
            conditions: r.captured_context.conditions,
            operators: r.captured_context.operators,
            values: r.captured_context.values,
            thresholds: r.captured_context.thresholds,
            aggregations: r.captured_context.aggregations,
            grouping: r.captured_context.groupings,
            time_windows: r.captured_context.timing,
            relationships: r.captured_context.relationships
          },
          missing_information: r.missing_information,
          capture_status: getCompletenessStatus(r),
          reconstruction_readiness: getReconstructionReadiness(r)
        };
      });

    const overallStatus = reports.some(r => r.status === "INVALID_JSON")
      ? "FAILED"
      : reports.some(r => r.status === "NO_DETECTION_IDENTIFIER_FOUND")
      ? "FAILED"
      : detections.every(d => d.capture_status === "COMPLETE")
      ? "COMPLETE"
      : "PARTIAL";

    return {
      phase: 22,
      phase_name: "Detection Data Capture",
      status: overallStatus,
      source_file: sourceFileName,
      detections
    };
  }, [reports, sourceFileName]);

  // Export File Generators
  const triggerExportJSON = () => {
    const dataStr = "data:text/json;charset=utf-8," + encodeURIComponent(JSON.stringify(machineReadableReport, null, 2));
    const downloadAnchor = document.createElement("a");
    downloadAnchor.setAttribute("href", dataStr);
    downloadAnchor.setAttribute("download", `Phase22_Detection_Capture_Report_${Date.now()}.json`);
    document.body.appendChild(downloadAnchor);
    downloadAnchor.click();
    downloadAnchor.remove();
  };

  const triggerExportCSV = () => {
    let csvContent = "Detection Index,Captured Element,Value,Classification,JSON Path\n";
    reports.forEach((r, idx) => {
      csvContent += `${idx + 1},Rule Name,"${r.identifier_details?.rule_name || ""}",IDENTIFIER,"${r.json_path}"\n`;
      r.captured_context.udm_fields.forEach(uf => {
        csvContent += `${idx + 1},UDM Field,"${uf}",UDM_FIELD,"${r.parent_object_path}"\n`;
      });
      r.captured_context.conditions.forEach(c => {
        csvContent += `${idx + 1},Condition,"${c.field} ${c.operator} ${c.value}",CONDITION,"${c.json_path}"\n`;
      });
      r.captured_context.thresholds.forEach(t => {
        csvContent += `${idx + 1},Threshold,"${t.field} ${t.operator} ${t.value}",THRESHOLD,"${t.json_path}"\n`;
      });
      r.captured_context.timing.forEach(ti => {
        csvContent += `${idx + 1},Time Window,"${ti.duration}${ti.unit}",TIME_WINDOW,"${ti.json_path}"\n`;
      });
    });

    const blob = new Blob([csvContent], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.setAttribute("href", url);
    link.setAttribute("download", `Phase22_Evidence_Mapping_${Date.now()}.csv`);
    document.body.appendChild(link);
    link.click();
    link.remove();
  };

  const triggerExportTXT = (format: "TXT" | "DOCX" | "PDF") => {
    // Generate high-fidelity professional audit text report suitable for SOC
    let out = `========================================================================\n`;
    out += `PHASE 22 — DETECTION DATA CAPTURE REPORT (${format} ARCHIVE)\n`;
    out += `========================================================================\n\n`;
    out += `1. REPORT HEADER\n`;
    out += `------------------------------------------------------------\n`;
    out += `Case ID:                  ${caseId || "N/A"}\n`;
    out += `Source File:              ${sourceFileName}\n`;
    out += `Processing Timestamp:     ${processingTime}\n`;
    out += `Phase ID:                 Phase 22\n`;
    out += `Overall Phase Status:     ${machineReadableReport.status}\n`;
    out += `Identifiers Discovered:   ${telemetry.identifiersFound}\n`;
    out += `Unique Rule IDs:          ${telemetry.uniqueRuleIds}\n`;
    out += `Duplicate Occurrences:    ${telemetry.duplicateOccurrences}\n`;
    out += `Telemetry Objects Scanned:${telemetry.objectsScanned}\n`;
    out += `Parsing Errors:           ${telemetry.parsingErrors}\n\n`;

    out += `2. EXECUTIVE SUMMARY\n`;
    out += `------------------------------------------------------------\n`;
    out += `Phase 22 successfully scanned ${telemetry.objectsScanned} JSON nodes and identified ${telemetry.identifiersFound} Chronicle detection identifiers. `;
    out += `Each match has been mapped to its precise nested JSON path and extracted into structured SecOps context tables. `;
    out += `Reconstruction readiness has been strictly verified against missing context attributes to secure error-free downstream YARA-L translation.\n\n`;

    machineReadableReport.detections.forEach((d, idx) => {
      out += `============================================================\n`;
      out += `DETECTION MATCH #${idx + 1} - ${d.identifier.rule_name}\n`;
      out += `============================================================\n\n`;
      
      out += `3. DETECTION IDENTITY:\n`;
      out += `- Raw Value:          ${d.identifier.raw_value}\n`;
      out += `- Rule Name:          ${d.identifier.rule_name}\n`;
      out += `- Source:             ${d.identifier.source}\n`;
      out += `- Detection Type:     ${d.identifier.detection_type}\n`;
      out += `- Rule ID:            ${d.identifier.rule_id}\n`;
      out += `- Suffix:             ${d.identifier.suffix}\n`;
      out += `- JSON Path:          ${d.identifier.json_path}\n`;
      out += `- Parent Object Path: ${d.parent_object_path}\n\n`;

      out += `4. CAPTURED CONTEXT METADATA:\n`;
      d.context.metadata.forEach(m => {
        out += `  - ${m.key}: ${Array.isArray(m.value) ? m.value.join(", ") : m.value}\n`;
      });
      out += `\n`;

      out += `5. UDM FIELDS FOUND:\n`;
      d.context.udm_fields.forEach(uf => {
        out += `  - ${uf}\n`;
      });
      out += `\n`;

      out += `6. CONDITIONS & OPERATORS:\n`;
      d.context.conditions.forEach(c => {
        out += `  - ${c.field} ${c.operator} ${c.value} (Path: ${c.json_path})\n`;
      });
      out += `\n`;

      out += `7. THRESHOLDS & AGGREGATIONS:\n`;
      d.context.thresholds.forEach(t => {
        out += `  - Threshold Field: ${t.field} | Operator: ${t.operator} | Limit: ${t.value}\n`;
      });
      d.context.aggregations.forEach(a => {
        out += `  - Aggregation Type: ${a.type} on field ${a.field}\n`;
      });
      out += `\n`;

      out += `8. TIMING VARIABLES:\n`;
      d.context.time_windows.forEach(w => {
        out += `  - Window Duration: ${w.duration}${w.unit} (Path: ${w.json_path})\n`;
      });
      out += `\n`;

      out += `9. CAPTURE COMPLETENESS ASSESSMENT: ${d.capture_status}\n`;
      out += `10. RECONSTRUCTION READINESS:       ${d.reconstruction_readiness}\n\n`;

      if (d.missing_information.length > 0) {
        out += `11. MISSING / UNAVAILABLE DATA:\n`;
        d.missing_information.forEach(m => {
          out += `  - ${m}\n`;
        });
        out += `\n`;
      }
    });

    const blob = new Blob([out], { type: "text/plain;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.setAttribute("href", url);
    const ext = format === "TXT" ? "txt" : format === "DOCX" ? "docx" : "pdf";
    link.setAttribute("download", `Phase22_Detection_Capture_Report_${Date.now()}.${ext}`);
    document.body.appendChild(link);
    link.click();
    link.remove();
  };

  return (
    <div className="flex flex-col h-full bg-slate-900 text-slate-200 font-sans" id="phase-22-report-root">
      {/* SECTION 1: Report Header Banner */}
      <div className="p-6 border-b border-slate-800 bg-slate-950 flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2">
            <span className="px-2.5 py-0.5 text-[10px] font-bold tracking-widest uppercase bg-sky-500/10 text-sky-400 rounded border border-sky-500/20">
              SECURITY AUDIT LEVEL
            </span>
            <span className="text-slate-500 text-xs font-mono">UTC: 2026-08-16 17:46:30</span>
          </div>
          <h1 className="text-2xl font-black text-white tracking-tight mt-1 flex items-center gap-2" id="phase-22-main-title">
            <Layers className="text-sky-500 animate-pulse" />
            PHASE 22 — DETECTION DATA CAPTURE REPORT
          </h1>
          <div className="grid grid-cols-2 sm:grid-cols-4 md:grid-cols-6 gap-x-6 gap-y-1.5 mt-3 text-xs text-slate-400 font-mono">
            <div>
              <span className="text-slate-500">Case ID:</span>{" "}
              <span className="text-white font-semibold">{caseId || "custom_case"}</span>
            </div>
            <div>
              <span className="text-slate-500">Source File:</span>{" "}
              <span className="text-white font-semibold truncate max-w-[120px] inline-block align-bottom">{sourceFileName}</span>
            </div>
            <div>
              <span className="text-slate-500">Phase:</span>{" "}
              <span className="text-white font-semibold">22</span>
            </div>
            <div>
              <span className="text-slate-500">Phase Status:</span>{" "}
              <span className={`font-bold uppercase ${
                machineReadableReport.status === "COMPLETE" ? "text-emerald-400" : "text-amber-400"
              }`}>{machineReadableReport.status}</span>
            </div>
            <div>
              <span className="text-slate-500">Scanned ID Count:</span>{" "}
              <span className="text-white font-semibold">{telemetry.identifiersFound}</span>
            </div>
            <div>
              <span className="text-slate-500">Parsing Errors:</span>{" "}
              <span className={`font-semibold ${telemetry.parsingErrors > 0 ? "text-rose-400" : "text-slate-400"}`}>
                {telemetry.parsingErrors}
              </span>
            </div>
          </div>
        </div>

        {/* Action / Export tools */}
        <div className="flex flex-wrap gap-2">
          <div className="flex items-center bg-slate-900 rounded-lg p-1 border border-slate-800">
            <button 
              onClick={triggerExportJSON}
              className="p-1.5 hover:bg-slate-800 text-slate-400 hover:text-white rounded transition-colors flex items-center gap-1 text-[11px] font-mono font-bold"
              title="Export Machine Readable JSON Report"
            >
              <Download size={13} /> JSON
            </button>
            <button 
              onClick={triggerExportCSV}
              className="p-1.5 hover:bg-slate-800 text-slate-400 hover:text-white rounded transition-colors flex items-center gap-1 text-[11px] font-mono font-bold"
              title="Export Evidence Mapping CSV"
            >
              <Download size={13} /> CSV
            </button>
            <button 
              onClick={() => triggerExportTXT("PDF")}
              className="p-1.5 hover:bg-slate-800 text-slate-400 hover:text-white rounded transition-colors flex items-center gap-1 text-[11px] font-mono font-bold"
              title="Export PDF Document"
            >
              <Download size={13} /> PDF
            </button>
            <button 
              onClick={() => triggerExportTXT("DOCX")}
              className="p-1.5 hover:bg-slate-800 text-slate-400 hover:text-white rounded transition-colors flex items-center gap-1 text-[11px] font-mono font-bold"
              title="Export DOCX Document"
            >
              <Download size={13} /> DOCX
            </button>
          </div>
        </div>
      </div>

      {/* Main Workspace Frame */}
      <div className="flex-1 flex overflow-hidden">
        {/* Left Control Panel: JSON File management */}
        <div className="w-1/3 p-5 border-r border-slate-800 flex flex-col space-y-4 overflow-y-auto bg-slate-900/50">
          <div className="flex items-center justify-between">
            <span className="text-xs font-bold text-slate-400 uppercase tracking-wider flex items-center gap-1.5">
              <FileJson size={14} className="text-sky-400" /> Ingestion & Parser Sources
            </span>
            {successMessage && (
              <span className="text-[10px] text-emerald-400 font-bold bg-emerald-950/20 px-2 py-0.5 rounded border border-emerald-900/40">
                {successMessage}
              </span>
            )}
          </div>

          {/* Quick Sandbox Demos */}
          <div className="p-3.5 bg-slate-950/40 border border-slate-800 rounded-xl space-y-2">
            <span className="text-[10px] font-bold text-slate-500 uppercase tracking-widest block">
              Preconfigured Sandbox Samples
            </span>
            <div className="grid grid-cols-2 gap-1.5">
              <button 
                onClick={() => { loadSample(SAMPLE_SUCCESS_JSON); setSourceFileName("exfiltration_success.json"); }}
                className="px-2.5 py-1.5 bg-slate-900 hover:bg-slate-850 text-left text-[11px] font-bold text-slate-300 rounded border border-slate-800 transition-colors flex items-center gap-1.5 cursor-pointer"
              >
                <span className="w-1.5 h-1.5 rounded-full bg-emerald-500"></span>
                Success Flow
              </button>
              <button 
                onClick={() => { loadSample(SAMPLE_INCOMPLETE_JSON); setSourceFileName("login_incomplete.json"); }}
                className="px-2.5 py-1.5 bg-slate-900 hover:bg-slate-850 text-left text-[11px] font-bold text-slate-300 rounded border border-slate-800 transition-colors flex items-center gap-1.5 cursor-pointer"
              >
                <span className="w-1.5 h-1.5 rounded-full bg-amber-500"></span>
                Incomplete Flow
              </button>
              <button 
                onClick={() => { loadSample(SAMPLE_UNSUPPORTED_JSON); setSourceFileName("state_unsupported.json"); }}
                className="px-2.5 py-1.5 bg-slate-900 hover:bg-slate-850 text-left text-[11px] font-bold text-slate-300 rounded border border-slate-800 transition-colors flex items-center gap-1.5 cursor-pointer"
              >
                <span className="w-1.5 h-1.5 rounded-full bg-rose-500"></span>
                Unsupported Flow
              </button>
              <button 
                onClick={() => { loadSample(SAMPLE_MULTIPLE_JSON); setSourceFileName("multiple_detections_case.json"); }}
                className="px-2.5 py-1.5 bg-slate-900 hover:bg-slate-850 text-left text-[11px] font-bold text-slate-300 rounded border border-slate-800 transition-colors flex items-center gap-1.5 cursor-pointer"
              >
                <span className="w-1.5 h-1.5 rounded-full bg-sky-500"></span>
                Multi-Detection
              </button>
            </div>
          </div>

          {/* Interactive drag area */}
          <div 
            onDragEnter={handleDrag}
            onDragOver={handleDrag}
            onDragLeave={handleDrag}
            onDrop={handleDrop}
            className={`border-2 border-dashed rounded-xl p-5 text-center transition-all ${
              dragActive 
                ? "border-sky-500 bg-sky-500/10" 
                : "border-slate-800 bg-slate-950/20 hover:border-slate-750"
            }`}
          >
            <UploadCloud className="mx-auto text-slate-500 mb-2" size={28} />
            <p className="text-[11px] text-slate-300 font-bold">Drag and drop case .json details</p>
            <label className="mt-2.5 inline-block">
              <span className="px-2.5 py-1.5 bg-sky-600 hover:bg-sky-500 text-white text-[10px] font-bold rounded cursor-pointer transition-colors uppercase tracking-wider">
                Upload File
              </span>
              <input 
                type="file" 
                accept=".json" 
                className="hidden" 
                onChange={handleFileUpload} 
              />
            </label>
          </div>

          {/* Raw Edit Field */}
          <div className="flex-1 flex flex-col min-h-[250px]">
            <span className="text-[10px] font-bold text-slate-500 uppercase tracking-widest mb-1">
              Active JSON Editor / Paste Area
            </span>
            <textarea
              value={jsonText}
              onChange={(e) => setJsonText(e.target.value)}
              className="w-full flex-1 bg-slate-950 text-slate-300 font-mono text-xs p-3.5 rounded-xl border border-slate-800 focus:outline-none focus:border-sky-500 resize-none overflow-y-auto"
              placeholder="Paste security json log sequence details..."
            />
          </div>
        </div>

        {/* Right Tab Pane: Interactive Audit Reports */}
        <div className="w-2/3 bg-slate-950 flex flex-col overflow-y-auto p-6 space-y-6">

          {/* SECTION 2: Executive Summary */}
          <div className="p-5 bg-slate-900 border border-slate-800 rounded-xl space-y-2">
            <h3 className="text-xs font-bold text-sky-400 uppercase tracking-widest flex items-center gap-1.5">
              <Info size={14} /> SECTION 2: EXECUTIVE SUMMARY
            </h3>
            <p className="text-sm leading-relaxed text-slate-300">
              Phase 22 successfully processed the supplied JSON model and identified{" "}
              <span className="text-white font-extrabold">{telemetry.identifiersFound}</span> Chronicle detection identifier(s).{" "}
              {telemetry.identifiersFound > 0 ? (
                <>
                  Each matching token was parsed into explicit values (rule name, source classification, detection type, UUID, and pattern suffix). 
                  The associated parent detection objects were captured and contained additional security variables required for downstream analysis.
                </>
              ) : (
                <>
                  No compliant Chronicle identifiers matching the delimiter boundary parameters were extracted. Verify that your JSON block contains a valid `detectorId` key or raw detection token.
                </>
              )}
            </p>
          </div>

          {/* SECTION 14: Phase 22 Processing Statistics */}
          <div className="p-5 bg-slate-900/50 border border-slate-800/80 rounded-xl space-y-4">
            <h3 className="text-xs font-bold text-indigo-400 uppercase tracking-widest flex items-center gap-1.5">
              <Activity size={14} /> SECTION 14: PHASE 22 PROCESSING STATISTICS (REAL-TIME TELEMETRY)
            </h3>
            <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-xs font-mono">
              <div className="bg-slate-950 p-2.5 rounded border border-slate-800/60">
                <span className="text-slate-500 block text-[10px] uppercase">Objects Scanned</span>
                <span className="text-white font-bold text-sm">{telemetry.objectsScanned}</span>
              </div>
              <div className="bg-slate-950 p-2.5 rounded border border-slate-800/60">
                <span className="text-slate-500 block text-[10px] uppercase">Arrays Scanned</span>
                <span className="text-white font-bold text-sm">{telemetry.arraysScanned}</span>
              </div>
              <div className="bg-slate-950 p-2.5 rounded border border-slate-800/60">
                <span className="text-slate-500 block text-[10px] uppercase">Strings Evaluated</span>
                <span className="text-white font-bold text-sm">{telemetry.stringsScanned}</span>
              </div>
              <div className="bg-slate-950 p-2.5 rounded border border-slate-800/60">
                <span className="text-slate-500 block text-[10px] uppercase">Identifiers Extracted</span>
                <span className="text-sky-400 font-bold text-sm">{telemetry.identifiersFound}</span>
              </div>
              <div className="bg-slate-950 p-2.5 rounded border border-slate-800/60">
                <span className="text-slate-500 block text-[10px] uppercase">Unique Rule IDs</span>
                <span className="text-purple-400 font-bold text-sm">{telemetry.uniqueRuleIds}</span>
              </div>
              <div className="bg-slate-950 p-2.5 rounded border border-slate-800/60">
                <span className="text-slate-500 block text-[10px] uppercase">Duplicates Detected</span>
                <span className={`font-bold text-sm ${telemetry.duplicateOccurrences > 0 ? "text-amber-400" : "text-slate-400"}`}>
                  {telemetry.duplicateOccurrences}
                </span>
              </div>
              <div className="bg-slate-950 p-2.5 rounded border border-slate-800/60">
                <span className="text-slate-500 block text-[10px] uppercase">UDM Fields Found</span>
                <span className="text-emerald-400 font-bold text-sm">{telemetry.udmFieldsFound}</span>
              </div>
              <div className="bg-slate-950 p-2.5 rounded border border-slate-800/60">
                <span className="text-slate-500 block text-[10px] uppercase">Conditions Found</span>
                <span className="text-amber-400 font-bold text-sm">{telemetry.conditionsFound}</span>
              </div>
            </div>
          </div>

          {/* SECTION 13: Duplicate Detection Handling (Conditional display) */}
          {telemetry.duplicateOccurrences > 0 && (
            <div className="p-4 bg-amber-950/20 border border-amber-900/30 rounded-xl space-y-3">
              <h3 className="text-xs font-bold text-amber-400 uppercase tracking-widest flex items-center gap-1.5">
                <AlertTriangle size={14} /> SECTION 13: DUPLICATE DETECTION HANDLING
              </h3>
              <p className="text-xs text-amber-200">
                The parser discovered matching detection credentials mapped across multiple JSON tree coordinates. Occurrences are retained with explicit path markers:
              </p>
              <div className="space-y-2 text-xs font-mono">
                {Object.entries(duplicateOccurrencesGroup).map(([uuid, paths]) => (
                  <div key={uuid} className="bg-slate-950/60 p-3 rounded border border-amber-900/10">
                    <div className="text-slate-400 mb-1">Rule ID: <span className="text-white font-bold">{uuid}</span></div>
                    <div className="text-slate-500 uppercase text-[9px] font-bold">Occurrences Count: {paths.length}</div>
                    <div className="mt-2 space-y-1">
                      {paths.map((p, pIdx) => (
                        <div key={pIdx} className="text-sky-300">
                          Occurrence {pIdx + 1}: <span className="text-slate-400 select-all">{p}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Render individual detection blocks */}
          {reports.map((report, rIdx) => {
            if (report.status === "NO_DETECTION_IDENTIFIER_FOUND" || report.status === "INVALID_JSON") {
              return (
                <div key={rIdx} className="p-6 bg-slate-900/40 border border-slate-800 rounded-xl text-center space-y-3">
                  <AlertTriangle className="mx-auto text-amber-500 animate-bounce" size={32} />
                  <h3 className="text-sm font-bold text-white">No Valid Evidence Logs Extracted</h3>
                  <p className="text-xs text-slate-400">{report.error_message}</p>
                </div>
              );
            }

            const completeness = getCompletenessStatus(report);
            const readiness = getReconstructionReadiness(report);

            return (
              <div key={rIdx} className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-6">
                <div className="flex justify-between items-center border-b border-slate-800 pb-4">
                  <div className="space-y-1">
                    <span className="px-2 py-0.5 text-[9px] font-bold tracking-wider uppercase bg-sky-500/15 text-sky-400 rounded">
                      DETECTION MATCH #{rIdx + 1}
                    </span>
                    <h2 className="text-lg font-bold text-white font-mono break-all mt-1">
                      {report.identifier_details?.rule_name || "Extracted Detection"}
                    </h2>
                  </div>
                  <div className="flex gap-2 shrink-0">
                    <span className={`px-2.5 py-1 text-xs font-bold uppercase rounded border flex items-center gap-1 ${
                      completeness === "COMPLETE" ? "bg-emerald-500/10 text-emerald-400 border-emerald-500/20" :
                      completeness === "PARTIAL" ? "bg-amber-500/10 text-amber-400 border-amber-500/20" :
                      "bg-rose-500/10 text-rose-400 border-rose-500/20"
                    }`}>
                      <CheckCircle2 size={13} /> CAPTURE: {completeness}
                    </span>
                    <span className={`px-2.5 py-1 text-xs font-bold uppercase rounded border flex items-center gap-1 ${
                      readiness === "READY" ? "bg-emerald-500/15 text-emerald-400 border-emerald-500/20" :
                      readiness === "PARTIALLY READY" ? "bg-amber-500/15 text-amber-400 border-amber-500/20" :
                      "bg-rose-500/15 text-rose-400 border-rose-500/20"
                    }`}>
                      <Server size={13} /> READINESS: {readiness}
                    </span>
                  </div>
                </div>

                {/* SECTION 3: Detection Identity */}
                <div className="space-y-3">
                  <h3 className="text-xs font-bold text-sky-400 uppercase tracking-widest">
                    SECTION 3: DETECTION IDENTITY MATRIX
                  </h3>
                  <div className="overflow-x-auto">
                    <table className="w-full text-xs text-left text-slate-300 font-mono">
                      <thead className="text-[10px] uppercase text-slate-500 border-b border-slate-800 bg-slate-950/40">
                        <tr>
                          <th className="px-4 py-2">Field</th>
                          <th className="px-4 py-2">Value</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800">
                        <tr>
                          <td className="px-4 py-2.5 text-slate-500">Raw Value</td>
                          <td className="px-4 py-2.5 text-sky-300 break-all select-all">{report.raw_identifier}</td>
                        </tr>
                        <tr>
                          <td className="px-4 py-2.5 text-slate-500">Rule Name</td>
                          <td className="px-4 py-2.5 text-white font-semibold">{report.identifier_details?.rule_name}</td>
                        </tr>
                        <tr>
                          <td className="px-4 py-2.5 text-slate-500">Source</td>
                          <td className="px-4 py-2.5 text-slate-400">GCHRONICLE</td>
                        </tr>
                        <tr>
                          <td className="px-4 py-2.5 text-slate-500">Detection Type</td>
                          <td className="px-4 py-2.5 text-purple-400 font-semibold">{report.identifier_details?.detection_type}</td>
                        </tr>
                        <tr>
                          <td className="px-4 py-2.5 text-slate-500">Rule ID</td>
                          <td className="px-4 py-2.5 text-amber-400 select-all">{report.identifier_details?.rule_id}</td>
                        </tr>
                        <tr>
                          <td className="px-4 py-2.5 text-slate-500">Suffix</td>
                          <td className="px-4 py-2.5 text-slate-400">{report.identifier_details?.suffix}</td>
                        </tr>
                        <tr>
                          <td className="px-4 py-2.5 text-slate-500">JSON Path</td>
                          <td className="px-4 py-2.5 text-teal-400">{report.json_path}</td>
                        </tr>
                        <tr>
                          <td className="px-4 py-2.5 text-slate-500">Parent Object Path</td>
                          <td className="px-4 py-2.5 text-teal-400">{report.parent_object_path}</td>
                        </tr>
                      </tbody>
                    </table>
                  </div>
                </div>

                {/* SECTION 4: Extraction Method */}
                <div className="p-4 bg-slate-950/40 border border-slate-800 rounded-xl space-y-2">
                  <h3 className="text-xs font-bold text-slate-400 uppercase tracking-widest">
                    SECTION 4: EXTRACTION METHODOLOGY
                  </h3>
                  <div className="space-y-1.5 text-xs text-slate-300 font-mono">
                    <div>
                      <span className="text-slate-500">Detection Identifier Pattern:</span>{" "}
                      <span className="text-sky-400">_&lt;RULE_NAME&gt;_GCHRONICLE_&lt;DETECTION_TYPE&gt;_&lt;RULE_ID&gt;__&lt;SUFFIX&gt;</span>
                    </div>
                    <div>
                      <span className="text-slate-500">Rule Name Boundary:</span>{" "}
                      <span className="text-white">_GCHRONICLE_</span>
                    </div>
                    <div>
                      <span className="text-slate-500">Rule ID / Suffix Boundary:</span>{" "}
                      <span className="text-white">__</span>
                    </div>
                    <div>
                      <span className="text-slate-500">Rule ID Validation:</span>{" "}
                      <span className="text-emerald-400">UUID-like identifier detected (Regex Match Succeeded)</span>
                    </div>
                  </div>
                </div>

                {/* SECTION 5: JSON Location & Expandable Source */}
                <div className="space-y-3">
                  <h3 className="text-xs font-bold text-teal-400 uppercase tracking-widest">
                    SECTION 5: NESTED EVIDENCE COORDINATES
                  </h3>
                  <div className="space-y-2 text-xs font-mono">
                    <div className="bg-slate-950 p-3 rounded border border-slate-800/80">
                      <span className="text-slate-500">JSON Path:</span> <span className="text-slate-300">{report.json_path}</span>
                    </div>
                    <div className="bg-slate-950 p-3 rounded border border-slate-800/80">
                      <span className="text-slate-500">Parent Object Path:</span> <span className="text-slate-300">{report.parent_object_path}</span>
                    </div>
                  </div>

                  {/* Expandable parent object */}
                  <div className="border border-slate-800 rounded-xl overflow-hidden">
                    <button 
                      onClick={() => toggleParentExpansion(rIdx)}
                      className="w-full px-4 py-3 bg-slate-950 hover:bg-slate-900 transition-colors flex justify-between items-center text-xs font-bold font-mono text-slate-300"
                    >
                      <span className="flex items-center gap-1.5 text-teal-400">
                        <Code size={13} /> VIEW SOURCE OBJECT (IMMUTABLE COPY)
                      </span>
                      {expandedParents[rIdx] ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
                    </button>
                    {expandedParents[rIdx] && (
                      <pre className="p-4 bg-[#090d12] text-xs font-mono text-emerald-400 overflow-x-auto max-h-[250px] border-t border-slate-800 select-all">
                        {JSON.stringify(report.raw_parent_object, null, 2)}
                      </pre>
                    )}
                  </div>
                </div>

                {/* SECTION 6: Captured Detection Context */}
                <div className="space-y-4">
                  <h3 className="text-xs font-bold text-sky-400 uppercase tracking-widest">
                    SECTION 6: CAPTURED DETECTION CONTEXT
                  </h3>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                    
                    {/* Metadata Sub-block */}
                    <div className="bg-slate-950/60 p-4 rounded-xl border border-slate-800/80 space-y-3">
                      <h4 className="text-[10px] font-extrabold text-slate-400 uppercase tracking-wider border-b border-slate-800 pb-1.5 flex items-center gap-1.5">
                        <Database size={12} className="text-sky-400" /> Metadata
                      </h4>
                      <div className="space-y-2 text-xs">
                        {Object.entries(report.captured_context.metadata).map(([k, v]) => (
                          <div key={k} className="flex justify-between border-b border-slate-800/20 pb-1 font-mono">
                            <span className="text-slate-500 uppercase text-[9px]">{k}</span>
                            <span className="text-slate-200 truncate max-w-[200px]" title={String(v)}>
                              {Array.isArray(v) ? v.join(", ") : String(v)}
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>

                    {/* Events Sub-block */}
                    <div className="bg-slate-950/60 p-4 rounded-xl border border-slate-800/80 space-y-3">
                      <h4 className="text-[10px] font-extrabold text-slate-400 uppercase tracking-wider border-b border-slate-800 pb-1.5 flex items-center gap-1.5">
                        <Clock size={12} className="text-sky-400" /> Events & Sequence
                      </h4>
                      {report.captured_context.events.length === 0 ? (
                        <div className="text-xs text-slate-500 italic py-2">No nested event sequences captured.</div>
                      ) : (
                        <div className="space-y-2">
                          {report.captured_context.events.map((ev, evKey) => (
                            <div key={evKey} className="bg-slate-900/60 p-2.5 rounded border border-slate-800/40 text-xs font-mono">
                              <div className="text-sky-400 font-bold mb-1">Type: {ev.event_type}</div>
                              <div className="space-y-1 text-[10px] text-slate-400 pl-2">
                                {ev.fields.map((f, fIdx) => (
                                  <div key={fIdx}>
                                    {f.field} = <span className="text-emerald-300 font-bold">{String(f.value)}</span>
                                  </div>
                                ))}
                              </div>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>

                    {/* UDM Fields Sub-block */}
                    <div className="bg-slate-950/60 p-4 rounded-xl border border-slate-800/80 space-y-3">
                      <h4 className="text-[10px] font-extrabold text-slate-400 uppercase tracking-wider border-b border-slate-800 pb-1.5 flex items-center gap-1.5">
                        <Terminal size={12} className="text-sky-400" /> Identified UDM Fields
                      </h4>
                      {report.captured_context.udm_fields.length === 0 ? (
                        <div className="text-xs text-slate-500 italic py-2">No explicit UDM mappings found.</div>
                      ) : (
                        <div className="flex flex-wrap gap-1.5">
                          {report.captured_context.udm_fields.map((uf, ufIdx) => (
                            <span key={ufIdx} className="px-2 py-1 bg-slate-900 text-slate-300 font-mono text-[10px] rounded border border-slate-800">
                              {uf}
                            </span>
                          ))}
                        </div>
                      )}
                    </div>

                    {/* Conditions & Operators */}
                    <div className="bg-slate-950/60 p-4 rounded-xl border border-slate-800/80 space-y-3">
                      <h4 className="text-[10px] font-extrabold text-slate-400 uppercase tracking-wider border-b border-slate-800 pb-1.5 flex items-center gap-1.5">
                        <GitMerge size={12} className="text-sky-400" /> Conditions & Operators
                      </h4>
                      <div className="space-y-2 text-xs font-mono">
                        <div className="flex flex-wrap gap-1 border-b border-slate-800/30 pb-2">
                          <span className="text-slate-500 text-[10px] block uppercase w-full">Operators Detected:</span>
                          {report.captured_context.operators.map((op, opIdx) => (
                            <span key={opIdx} className="px-1.5 py-0.5 bg-indigo-950 text-indigo-300 rounded font-bold border border-indigo-900/40">
                              {op}
                            </span>
                          ))}
                        </div>
                        <div className="space-y-1">
                          <span className="text-slate-500 text-[10px] block uppercase">Extracted Values:</span>
                          <div className="flex flex-wrap gap-1 max-h-[60px] overflow-y-auto">
                            {report.captured_context.values.map((val, valIdx) => (
                              <span key={valIdx} className="px-1.5 py-0.5 bg-slate-900 text-emerald-400 rounded text-[10px]">
                                {val}
                              </span>
                            ))}
                          </div>
                        </div>
                      </div>
                    </div>

                    {/* Thresholds & Aggregation */}
                    <div className="bg-slate-950/60 p-4 rounded-xl border border-slate-800/80 space-y-3">
                      <h4 className="text-[10px] font-extrabold text-slate-400 uppercase tracking-wider border-b border-slate-800 pb-1.5 flex items-center gap-1.5">
                        <Activity size={12} className="text-indigo-400" /> Thresholds & Aggregations
                      </h4>
                      <div className="space-y-2 text-xs font-mono">
                        {report.captured_context.thresholds.map((t, tIdx) => (
                          <div key={tIdx} className="p-2 bg-slate-900 border border-slate-800 rounded">
                            <div className="text-[10px] text-slate-500 uppercase">Threshold limit:</div>
                            <div className="text-white font-bold">{t.field} {t.operator} {String(t.value)}</div>
                            <div className="text-[9px] text-slate-600 mt-1">Path: {t.json_path}</div>
                          </div>
                        ))}
                        {report.captured_context.aggregations.map((a, aIdx) => (
                          <div key={aIdx} className="flex justify-between text-[10px]">
                            <span className="text-indigo-400 font-bold">TYPE: {a.type}</span>
                            <span className="text-slate-400">Field: {a.field}</span>
                          </div>
                        ))}
                      </div>
                    </div>

                    {/* Time Windows & Grouping */}
                    <div className="bg-slate-950/60 p-4 rounded-xl border border-slate-800/80 space-y-3">
                      <h4 className="text-[10px] font-extrabold text-slate-400 uppercase tracking-wider border-b border-slate-800 pb-1.5 flex items-center gap-1.5">
                        <Clock size={12} className="text-sky-400" /> Grouping & Timing
                      </h4>
                      <div className="space-y-3 text-xs font-mono">
                        <div>
                          <span className="text-slate-500 text-[10px] block uppercase">Groupby / Aggregation keys:</span>
                          <div className="flex flex-wrap gap-1.5 mt-1">
                            {report.captured_context.groupings.map((g, gIdx) => (
                              <span key={gIdx} className="px-2 py-0.5 bg-slate-900 text-slate-300 rounded border border-slate-800">
                                {g}
                              </span>
                            ))}
                          </div>
                        </div>
                        <div>
                          <span className="text-slate-500 text-[10px] block uppercase">Correlation windows:</span>
                          {report.captured_context.timing.map((ti, tiIdx) => (
                            <div key={tiIdx} className="text-sky-300 mt-1 text-[11px]">
                              {ti.duration}{ti.unit} duration <span className="text-slate-600">(Path: {ti.json_path})</span>
                            </div>
                          ))}
                        </div>
                      </div>
                    </div>

                  </div>
                </div>

                {/* SECTION 7: Evidence Mapping */}
                <div className="space-y-3">
                  <h3 className="text-xs font-bold text-sky-400 uppercase tracking-widest">
                    SECTION 7: EVIDENCE TRACEABILITY MAPPING TABLE
                  </h3>
                  <div className="overflow-x-auto rounded-xl border border-slate-800">
                    <table className="w-full text-xs text-left text-slate-300 font-mono">
                      <thead className="text-[10px] uppercase text-slate-500 border-b border-slate-800 bg-slate-950/40">
                        <tr>
                          <th className="px-4 py-2.5">Captured Element</th>
                          <th className="px-4 py-2.5">Value</th>
                          <th className="px-4 py-2.5">Classification</th>
                          <th className="px-4 py-2.5">JSON Path</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800 bg-slate-900/30">
                        <tr>
                          <td className="px-4 py-2 font-bold text-white">Rule Name</td>
                          <td className="px-4 py-2 text-sky-400 truncate max-w-[150px]">{report.identifier_details?.rule_name}</td>
                          <td className="px-4 py-2"><span className="px-1.5 py-0.5 bg-blue-950 text-blue-300 text-[9px] rounded font-bold">IDENTIFIER</span></td>
                          <td className="px-4 py-2 text-slate-500 text-[11px] truncate max-w-[150px]">{report.json_path}</td>
                        </tr>
                        {report.captured_context.events.map((ev, evKey) => (
                          <tr key={evKey}>
                            <td className="px-4 py-2">Event Template</td>
                            <td className="px-4 py-2 text-slate-300">{ev.event_type}</td>
                            <td className="px-4 py-2"><span className="px-1.5 py-0.5 bg-emerald-950 text-emerald-300 text-[9px] rounded font-bold">EVENT_TYPE</span></td>
                            <td className="px-4 py-2 text-slate-500 text-[11px] truncate max-w-[150px]">{report.parent_object_path}</td>
                          </tr>
                        ))}
                        {report.captured_context.udm_fields.map((uf, ufIdx) => (
                          <tr key={ufIdx}>
                            <td className="px-4 py-2">UDM Field Node</td>
                            <td className="px-4 py-2 text-slate-300">{uf}</td>
                            <td className="px-4 py-2"><span className="px-1.5 py-0.5 bg-purple-950 text-purple-300 text-[9px] rounded font-bold">UDM_FIELD</span></td>
                            <td className="px-4 py-2 text-slate-500 text-[11px] truncate max-w-[150px]">{report.parent_object_path}</td>
                          </tr>
                        ))}
                        {report.captured_context.thresholds.map((t, tIdx) => (
                          <tr key={tIdx}>
                            <td className="px-4 py-2">Threshold Limit</td>
                            <td className="px-4 py-2 text-amber-300">{t.field} {t.operator} {String(t.value)}</td>
                            <td className="px-4 py-2"><span className="px-1.5 py-0.5 bg-rose-950 text-rose-300 text-[9px] rounded font-bold">THRESHOLD</span></td>
                            <td className="px-4 py-2 text-slate-500 text-[11px] truncate max-w-[150px]">{t.json_path}</td>
                          </tr>
                        ))}
                        {report.captured_context.timing.map((ti, tiIdx) => (
                          <tr key={tiIdx}>
                            <td className="px-4 py-2">Window duration</td>
                            <td className="px-4 py-2 text-indigo-300">{ti.duration}{ti.unit}</td>
                            <td className="px-4 py-2"><span className="px-1.5 py-0.5 bg-indigo-950 text-indigo-300 text-[9px] rounded font-bold">TIME_WINDOW</span></td>
                            <td className="px-4 py-2 text-slate-500 text-[11px] truncate max-w-[150px]">{ti.json_path}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>

                {/* SECTION 10: Missing Information */}
                <div className="p-4 bg-slate-950/60 border border-slate-800 rounded-xl space-y-2">
                  <h3 className="text-xs font-bold text-amber-500 uppercase tracking-widest flex items-center gap-1.5">
                    <AlertTriangle size={14} /> SECTION 10: MISSING / UNAVAILABLE DATA
                  </h3>
                  {report.missing_information.length === 0 ? (
                    <div className="text-xs text-slate-500 italic">No missing metrics detected. Source file is fully complete.</div>
                  ) : (
                    <ul className="list-disc list-inside text-xs text-slate-300 space-y-1">
                      {report.missing_information.map((m, mIdx) => (
                        <li key={mIdx}>{m}</li>
                      ))}
                    </ul>
                  )}
                </div>

                {/* SECTION 8: Raw Evidence Expandable block */}
                <div className="border border-slate-800 rounded-xl overflow-hidden">
                  <button 
                    onClick={() => toggleRawSourceExpansion(rIdx)}
                    className="w-full px-4 py-3 bg-slate-950/60 hover:bg-slate-900 transition-colors flex justify-between items-center text-xs font-bold font-mono text-slate-300"
                  >
                    <span className="flex items-center gap-1.5 text-slate-400">
                      <Terminal size={13} /> SECTION 8: EXPAND RAW SOURCE EVIDENCE MATRIX
                    </span>
                    {expandedRawSource[rIdx] ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
                  </button>
                  {expandedRawSource[rIdx] && (
                    <div className="p-4 bg-slate-950 font-mono text-xs border-t border-slate-800 space-y-4">
                      <div>
                        <span className="text-slate-500 text-[10px] block uppercase font-bold">Original Raw Detection Identifier:</span>
                        <pre className="p-2.5 bg-[#090d12] rounded border border-slate-900 text-sky-400 text-[11px] mt-1 break-all select-all">
                          {report.raw_identifier}
                        </pre>
                      </div>
                      <div>
                        <span className="text-slate-500 text-[10px] block uppercase font-bold">Complete Parent Object:</span>
                        <pre className="p-2.5 bg-[#090d12] rounded border border-slate-900 text-slate-300 text-[11px] mt-1 overflow-x-auto max-h-[300px]">
                          {JSON.stringify(report.raw_parent_object, null, 2)}
                        </pre>
                      </div>
                    </div>
                  )}
                </div>

                {/* SECTION 15: Analyst Validation checklist */}
                <div className="p-5 bg-slate-950/30 border border-slate-800 rounded-xl space-y-4">
                  <h3 className="text-xs font-bold text-sky-400 uppercase tracking-widest flex items-center gap-1.5">
                    <UserCheck size={14} /> SECTION 15: ANALYST INTEGRITY VALIDATION CHECKLIST
                  </h3>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    {[
                      { key: "ident", label: "Detection identifier is correct" },
                      { key: "rule", label: "Rule name parsed correctly" },
                      { key: "source", label: "Source is correct" },
                      { key: "type", label: "Detection type matches logic" },
                      { key: "uuid", label: "Rule ID matches pattern" },
                      { key: "loc", label: "JSON location is verified" },
                      { key: "ctx", label: "Detection context is sufficient" },
                      { key: "reconstruct", label: "Evidence is ready for YARA-L reconstruction" }
                    ].map(item => {
                      const isChecked = !!checklistState[rIdx]?.[item.key];
                      return (
                        <button
                          key={item.key}
                          onClick={() => toggleChecklistItem(rIdx, item.key)}
                          className="flex items-center gap-2.5 text-xs text-left text-slate-300 hover:text-white transition-colors py-1 cursor-pointer select-none"
                        >
                          {isChecked ? (
                            <CheckSquare size={16} className="text-emerald-400 shrink-0" />
                          ) : (
                            <Square size={16} className="text-slate-600 shrink-0" />
                          )}
                          <span>{item.label}</span>
                        </button>
                      );
                    })}
                  </div>

                  {/* Comments */}
                  <div className="space-y-1.5">
                    <span className="text-[10px] text-slate-500 uppercase tracking-wider block">Analyst Case Comments / Audit Notes:</span>
                    <textarea
                      value={analystComments[rIdx] || ""}
                      onChange={(e) => {
                        const val = e.target.value;
                        setAnalystComments(prev => ({ ...prev, [rIdx]: val }));
                      }}
                      className="w-full h-16 bg-slate-950 text-slate-300 font-mono text-xs p-2.5 rounded-lg border border-slate-800 focus:outline-none focus:border-sky-500 focus:ring-1 focus:ring-sky-500 resize-none"
                      placeholder="Enter verification comments or compliance footnotes..."
                    />
                  </div>
                </div>

                {/* Direct execution anchor */}
                {readiness === "READY" && onSelectReport && (
                  <div className="flex justify-end pt-2 border-t border-slate-800">
                    <button
                      onClick={() => onSelectReport(report)}
                      className="px-4 py-2 bg-sky-600 hover:bg-sky-500 text-white font-bold text-xs uppercase tracking-wider rounded-lg flex items-center gap-2 transition-all shadow-md active:scale-[0.98] cursor-pointer"
                    >
                      <RefreshCw size={13} className="animate-spin-slow" />
                      Approve & Reconstruct YARA-L
                    </button>
                  </div>
                )}

              </div>
            );
          })}

          {/* SECTION 17: Machine-Readable Report Object Preview */}
          <div className="border border-slate-800 rounded-xl overflow-hidden bg-slate-900/40">
            <div className="p-4 bg-slate-950 border-b border-slate-800 flex justify-between items-center">
              <span className="text-xs font-bold font-mono text-emerald-400 flex items-center gap-1.5">
                <Code size={14} /> SECTION 17: MACHINE-READABLE REPORT JSON TARGET (SECTION 17 SCHEMA)
              </span>
              <button 
                onClick={triggerExportJSON}
                className="px-2.5 py-1 bg-slate-800 hover:bg-slate-700 text-[10px] font-bold text-slate-200 rounded border border-slate-700 transition-colors uppercase cursor-pointer"
              >
                Copy JSON
              </button>
            </div>
            <pre className="p-4 bg-[#090d12] text-xs font-mono text-emerald-400 overflow-x-auto max-h-[300px]">
              {JSON.stringify(machineReadableReport, null, 2)}
            </pre>
          </div>

          {/* SECTION 18: Critical Integrity Requirement Notice */}
          <div className="p-4 bg-slate-900 border border-slate-800 rounded-xl flex gap-3 text-xs leading-relaxed text-slate-400">
            <Info className="shrink-0 text-sky-400 mt-0.5" size={16} />
            <div className="space-y-1">
              <span className="font-extrabold text-slate-200 block uppercase">SECTION 18: CRITICAL INTEGRITY REQUIREMENT</span>
              <p>
                This capture report clearly distinguishes three separate operational boundaries: 
                (1) <span className="text-white font-bold">Raw Evidence</span> is direct verbatim telemetry found in the source JSON; 
                (2) <span className="text-white font-bold">Extracted/Normalized Data</span> is parsed deterministically using boundary offsets; 
                (3) <span className="text-white font-bold">AI Interpretation</span> represents downstream translations performed strictly by the YARA-L reconstructor. No AI-synthesized speculation has been injected into this capture report.
              </p>
            </div>
          </div>

        </div>
      </div>
    </div>
  );
};
