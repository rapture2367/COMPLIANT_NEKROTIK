import { IncidentReport, ReliabilityRecord, GapRecord, ConflictRecord, PrioritizationResult, PrioritizationFactor } from "../types";

export function calculateAlertPriority(
  report: IncidentReport,
  reliability: ReliabilityRecord[] = [],
  gaps: GapRecord[] = [],
  conflicts: ConflictRecord[] = []
): PrioritizationResult {
  const factors: PrioritizationFactor[] = [];

  // 1. Base Severity Points
  let baseScore = 20; // Default Medium
  if (report?.severity === "Critical") baseScore = 40;
  else if (report?.severity === "High") baseScore = 30;
  else if (report?.severity === "Medium") baseScore = 20;
  else if (report?.severity === "Low") baseScore = 10;

  factors.push({
    label: `Initial Report Severity: ${report?.severity || "Medium"}`,
    impact: `+${baseScore} pts base weight`,
    type: report?.severity === "Critical" || report?.severity === "High" ? "positive" : "neutral"
  });

  // 2. Source Reliability Calculation
  let reliabilityScore = 50; // default 50%
  if (reliability && reliability.length > 0) {
    let totalWeight = 0;
    let count = 0;
    reliability.forEach((r) => {
      let w = 50;
      if (r.reliability === "Very High") w = 95;
      else if (r.reliability === "High") w = 80;
      else if (r.reliability === "Medium") w = 60;
      else if (r.reliability === "Low") w = 35;
      else if (r.reliability === "N/A") w = 20;

      // Rank weighting: rank 1 has double weight
      const rankWeight = Math.max(1, 4 - r.rank);
      totalWeight += w * rankWeight;
      count += rankWeight;
    });

    reliabilityScore = Math.round(totalWeight / (count || 1));
  }

  // Convert reliabilityScore into priority points (0 to 25 pts)
  const reliabilityBonus = Math.round((reliabilityScore / 100) * 25);
  factors.push({
    label: `Telemetry Reliability Index (${reliabilityScore}%)`,
    impact: `+${reliabilityBonus} pts (${reliability?.length || 0} source${(reliability?.length || 0) !== 1 ? "s" : ""} evaluated)`,
    type: reliabilityScore >= 75 ? "positive" : reliabilityScore >= 50 ? "neutral" : "warning"
  });

  // 3. Gap Impact Analysis (Scarcity elevates priority if threat is active, because unmonitored blindspots add risk)
  let gapImpactScore = 0;
  let gapPoints = 0;

  if (gaps && gaps.length > 0) {
    gaps.forEach((gap) => {
      const lowerImpact = (gap.impact || "").toLowerCase();
      const lowerMissing = (gap.missing || "").toLowerCase();

      if (lowerImpact.includes("critical") || lowerImpact.includes("high") || lowerMissing.includes("process") || lowerMissing.includes("delivery")) {
        gapPoints += 10;
        gapImpactScore += 35;
      } else {
        gapPoints += 5;
        gapImpactScore += 18;
      }
    });

    gapPoints = Math.min(25, gapPoints); // Cap gap contribution to 25 pts
    gapImpactScore = Math.min(100, gapImpactScore);

    factors.push({
      label: `Identified Context Scarcity Gaps (${gaps.length} gap${gaps.length > 1 ? "s" : ""})`,
      impact: `+${gapPoints} pts (Unresolved threat surface multiplier)`,
      type: "warning"
    });
  } else {
    factors.push({
      label: "Identified Context Scarcity Gaps (0 gaps)",
      impact: "+0 pts (Complete telemetry coverage)",
      type: "neutral"
    });
  }

  // 4. Verdict & Conflict Modifiers
  let verdictBonus = 0;
  if (report?.verdict === "True Positive") {
    verdictBonus = 15;
    factors.push({
      label: "Verdict Determination: True Positive",
      impact: "+15 pts (Confirmed Threat Execution)",
      type: "positive"
    });
  } else if (report?.verdict === "Suspicious") {
    verdictBonus = 10;
    factors.push({
      label: "Verdict Determination: Suspicious",
      impact: "+10 pts (Potential Security Compromise)",
      type: "warning"
    });
  } else if (report?.verdict === "False Positive") {
    verdictBonus = -20;
    factors.push({
      label: "Verdict Determination: False Positive",
      impact: "-20 pts (De-escalated Threat)",
      type: "negative"
    });
  }

  if (conflicts && conflicts.length > 0) {
    const conflictBonus = Math.min(10, conflicts.length * 5);
    factors.push({
      label: `Reconciled Tool Discrepancies (${conflicts.length})`,
      impact: `+${conflictBonus} pts (Discrepancies require analyst focus)`,
      type: "neutral"
    });
    verdictBonus += conflictBonus;
  }

  // Calculate Total Score (0 - 100)
  const totalScore = Math.min(100, Math.max(5, baseScore + reliabilityBonus + gapPoints + verdictBonus));

  // Priority Level Mapping
  let calculatedPriority: "Critical" | "High" | "Medium" | "Low" = "Low";
  let explanation = "";
  let recommendedAction = "";

  if (totalScore >= 75) {
    calculatedPriority = "Critical";
    explanation = "Critical priority assigned due to high-reliability source confirmation combined with high base severity and critical telemetry gaps.";
    recommendedAction = "Immediate Tier 3 analyst intervention required. Isolate affected host assets and revoke associated user AD tokens immediately.";
  } else if (totalScore >= 55) {
    calculatedPriority = "High";
    explanation = "High priority assigned based on verified incident telemetry and active threat indicators requiring urgent SOC mitigation.";
    recommendedAction = "Assign to Tier 2 SOC Analyst. Verify containment playbooks and execute suggested automated enrichment queries for identified gaps.";
  } else if (totalScore >= 35) {
    calculatedPriority = "Medium";
    explanation = "Medium priority assigned. Telemetry indicates suspicious activity with moderate reliability or partial evidence gaps.";
    recommendedAction = "Perform standard SOC investigation protocol. Query endpoint logs and verify user credential activity.";
  } else {
    calculatedPriority = "Low";
    explanation = "Low priority assigned due to low threat severity, non-malicious indicators, or de-escalated false positive determinations.";
    recommendedAction = "Close alert or archive in SIEM logs for informational record keeping.";
  }

  return {
    calculatedPriority,
    score: totalScore,
    reliabilityScore,
    gapImpactScore,
    baseSeverityScore: baseScore,
    factors,
    explanation,
    recommendedAction
  };
}
