import React, { useState, useMemo } from "react";
import { Filter, X, Crosshair, AlignJustify, ListOrdered } from "lucide-react";

interface RawLogViewerProps {
  content: string;
  className?: string;
}

// Regex matching IPv4 addresses (e.g. 192.168.1.1, 10.0.0.45)
const IP_REGEX = /\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b/g;

export const RawLogViewer: React.FC<RawLogViewerProps> = ({ content, className }) => {
  const [hoveredIp, setHoveredIp] = useState<string | null>(null);
  const [selectedIp, setSelectedIp] = useState<string | null>(null);
  const [isCompact, setIsCompact] = useState<boolean>(false);
  const [showLineNumbers, setShowLineNumbers] = useState<boolean>(true);

  const activeIp = selectedIp || hoveredIp;

  // Extract all lines and unique IPs with occurrence counts
  const { lines, ipCounts, totalIps } = useMemo(() => {
    if (!content) {
      return { lines: [""], ipCounts: new Map<string, number>(), totalIps: 0 };
    }

    const logLines = content.split("\n");
    const counts = new Map<string, number>();
    let totalCount = 0;

    const matches = content.match(IP_REGEX);
    if (matches) {
      matches.forEach((ip) => {
        counts.set(ip, (counts.get(ip) || 0) + 1);
        totalCount++;
      });
    }

    return {
      lines: logLines,
      ipCounts: counts,
      totalIps: totalCount,
    };
  }, [content]);

  // Helper to parse a line into text fragments and IP tokens
  const parseLineTokens = (line: string) => {
    if (!line) return [""];
    const tokens: Array<{ text: string; isIp: boolean }> = [];
    let lastIndex = 0;
    
    // Reset regex index for safety
    const regex = new RegExp(IP_REGEX);
    let match: RegExpExecArray | null;

    while ((match = regex.exec(line)) !== null) {
      if (match.index > lastIndex) {
        tokens.push({ text: line.substring(lastIndex, match.index), isIp: false });
      }
      tokens.push({ text: match[0], isIp: true });
      lastIndex = regex.lastIndex;
    }

    if (lastIndex < line.length) {
      tokens.push({ text: line.substring(lastIndex), isIp: false });
    }

    return tokens;
  };

  const uniqueIpList = Array.from(ipCounts.entries()).sort((a, b) => b[1] - a[1]);

  return (
    <div className="flex flex-col h-full bg-slate-950 rounded-lg overflow-hidden border border-slate-800/80 shadow-inner">
      {/* Interactive Top Toolbar for IP Highlights & Stats */}
      <div className="bg-slate-900/90 border-b border-slate-800 px-3 py-1.5 flex flex-wrap items-center justify-between gap-2 text-[11px] select-none shrink-0">
        <div className="flex items-center gap-2 flex-wrap">
          <span className="text-slate-400 font-sans font-semibold flex items-center gap-1">
            <Filter size={12} className="text-sky-400" />
            Detected IPs ({uniqueIpList.length}):
          </span>

          {uniqueIpList.length === 0 ? (
            <span className="text-slate-500 italic text-[10px]">No IPv4 addresses found</span>
          ) : (
            <div className="flex items-center gap-1.5 flex-wrap">
              {uniqueIpList.map(([ip, count]) => {
                const isSelected = selectedIp === ip;
                const isHovered = hoveredIp === ip;
                const isActive = isSelected || isHovered;

                return (
                  <button
                    key={ip}
                    onClick={() => setSelectedIp(isSelected ? null : ip)}
                    onMouseEnter={() => setHoveredIp(ip)}
                    onMouseLeave={() => setHoveredIp(null)}
                    className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold border transition-all cursor-pointer flex items-center gap-1 ${
                      isActive
                        ? "bg-amber-400 text-slate-950 border-amber-300 shadow-sm scale-105"
                        : "bg-slate-800 hover:bg-slate-750 text-sky-300 border-slate-700/80 hover:border-sky-400/50"
                    }`}
                    title={`Click to toggle permanent highlight for ${ip} (${count} occurrences)`}
                  >
                    <span>{ip}</span>
                    <span
                      className={`text-[9px] px-1 rounded-full font-sans ${
                        isActive ? "bg-slate-950 text-amber-300" : "bg-slate-900 text-slate-400"
                      }`}
                    >
                      {count}
                    </span>
                  </button>
                );
              })}
            </div>
          )}
        </div>

        <div className="flex items-center gap-2 ml-auto">
          {activeIp && (
            <div className="flex items-center gap-1 bg-amber-500/10 border border-amber-500/30 text-amber-300 px-2 py-0.5 rounded text-[10px] font-mono">
              <Crosshair size={11} className="text-amber-400 animate-pulse" />
              <span>Highlighting {activeIp} ({ipCounts.get(activeIp) || 0} hits)</span>
              {selectedIp && (
                <button
                  onClick={() => setSelectedIp(null)}
                  className="ml-1 hover:text-white cursor-pointer"
                  title="Clear IP selection"
                >
                  <X size={11} />
                </button>
              )}
            </div>
          )}

          {/* Controls: Line Numbers Toggle & Density */}
          <div className="flex items-center gap-1 pl-2 border-l border-slate-800">
            <button
              onClick={() => setShowLineNumbers(!showLineNumbers)}
              className={`p-1 rounded text-[10px] border transition-colors cursor-pointer flex items-center gap-1 ${
                showLineNumbers
                  ? "bg-slate-800 text-sky-300 border-slate-700"
                  : "bg-slate-950 text-slate-500 border-slate-800 hover:text-slate-300"
              }`}
              title="Toggle Line Numbers"
            >
              <ListOrdered size={12} />
            </button>
            <button
              onClick={() => setIsCompact(!isCompact)}
              className={`p-1 rounded text-[10px] border transition-colors cursor-pointer flex items-center gap-1 ${
                isCompact
                  ? "bg-slate-800 text-sky-300 border-slate-700"
                  : "bg-slate-950 text-slate-500 border-slate-800 hover:text-slate-300"
              }`}
              title={isCompact ? "Switch to Comfortable Density" : "Switch to Compact Density"}
            >
              <AlignJustify size={12} />
            </button>
          </div>

          <span className="text-[10px] text-slate-400 font-sans">
            {lines.length} lines | {totalIps} IP matches
          </span>
        </div>
      </div>

      {/* Raw Log Viewer Container preserving requested CSS classes */}
      <div
        className={
          className ||
          "p-4 bg-slate-950 text-emerald-400 font-mono text-[11px] leading-relaxed h-[350px] overflow-y-auto whitespace-pre-wrap flex-1"
        }
      >
        <div className="space-y-0 min-w-max border-t border-b border-slate-900/60">
          {lines.map((line, lineIdx) => {
            const lineNum = lineIdx + 1;
            const lineHasActiveIp = activeIp ? line.includes(activeIp) : false;
            const tokens = parseLineTokens(line);
            const isEven = lineIdx % 2 === 0;

            return (
              <div
                key={lineIdx}
                className={`flex items-stretch group transition-colors border-b border-slate-900/40 ${
                  lineHasActiveIp
                    ? "bg-amber-500/20 border-l-4 border-l-amber-400 text-amber-200"
                    : isEven
                    ? "bg-slate-950 hover:bg-slate-900/70"
                    : "bg-slate-900/35 hover:bg-slate-900/80"
                }`}
              >
                {/* Line Number Gutter */}
                {showLineNumbers && (
                  <div
                    className={`select-none text-right pr-3 pl-2 font-mono text-[10px] w-12 shrink-0 border-r border-slate-800/60 mr-3 flex items-center justify-end transition-colors ${
                      lineHasActiveIp
                        ? "bg-amber-500/20 text-amber-300 font-bold border-r-amber-500/40"
                        : isEven
                        ? "bg-slate-900/50 text-slate-500 group-hover:text-slate-300"
                        : "bg-slate-900/80 text-slate-500 group-hover:text-slate-300"
                    } ${isCompact ? "py-0.5" : "py-1.5"}`}
                  >
                    {lineNum}
                  </div>
                )}

                {/* Line Text Content with IP highlights */}
                <div
                  className={`flex-1 break-all leading-relaxed font-mono ${
                    isCompact ? "py-0.5 px-1" : "py-1.5 px-2"
                  }`}
                >
                  {tokens.map((token, tokenIdx) => {
                    if (!token.isIp) {
                      return <span key={tokenIdx}>{token.text}</span>;
                    }

                    const ip = token.text;
                    const isTokenActive = activeIp === ip;

                    return (
                      <span
                        key={tokenIdx}
                        onClick={(e) => {
                          e.stopPropagation();
                          setSelectedIp(selectedIp === ip ? null : ip);
                        }}
                        onMouseEnter={() => setHoveredIp(ip)}
                        onMouseLeave={() => setHoveredIp(null)}
                        className={`inline-block font-mono transition-all cursor-pointer rounded px-1 my-0.5 ${
                          isTokenActive
                            ? "bg-amber-400 text-slate-950 font-extrabold shadow-md scale-105 border border-amber-300 ring-2 ring-amber-400/50"
                            : "text-sky-300 font-semibold underline decoration-sky-500/40 hover:bg-sky-500/20 hover:text-sky-100 hover:border-sky-400/60 border border-transparent"
                        }`}
                        title={`Click to toggle highlight for ${ip} (Occurrences: ${ipCounts.get(ip) || 1})`}
                      >
                        {ip}
                      </span>
                    );
                  })}
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
};

