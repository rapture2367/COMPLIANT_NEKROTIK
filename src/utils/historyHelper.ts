import { PipelineAnalysisResult } from "../types";
import { IngestedDoc, StateCheckpoint } from "../components/StateHistoryScrubber";

export function computeStateDiff(
  prevRes: PipelineAnalysisResult | null,
  newRes: PipelineAnalysisResult,
  prevDocs: IngestedDoc[] = [],
  newDocs: IngestedDoc[] = [],
  prevNotes: Record<string, string> = {},
  newNotes: Record<string, string> = {},
  prevAudit: Record<string, string> = {},
  newAudit: Record<string, string> = {}
) {
  const changedPhases: number[] = [];

  if (!prevRes) {
    if (newRes.phase0Gate) changedPhases.push(0);
    if (newRes.blocks?.length) changedPhases.push(1, 2);
    if (newRes.entities?.length) changedPhases.push(3);
    if (newRes.normalized?.length) changedPhases.push(4);
    if (newRes.attributions?.length) changedPhases.push(5);
    if (newRes.timeline?.length) changedPhases.push(6);
    if (newRes.nodes?.length) changedPhases.push(7);
    if (newRes.conflicts?.length) changedPhases.push(8);
    if (newRes.gaps?.length) changedPhases.push(9);
    if (newRes.reliability?.length) changedPhases.push(10);
    if (newRes.decisionTree?.length) changedPhases.push(11);
    if (newRes.mappings?.length) changedPhases.push(12);
    if (newRes.kbEnrichment?.length) changedPhases.push(13);
    if (newRes.validation?.length) changedPhases.push(14);
    if (newRes.threatValidation) changedPhases.push(15);
    if (newRes.persistentThreat) changedPhases.push(16);
  } else {
    if (JSON.stringify(prevRes.phase0Gate) !== JSON.stringify(newRes.phase0Gate)) changedPhases.push(0);
    if (JSON.stringify(prevRes.blocks) !== JSON.stringify(newRes.blocks)) changedPhases.push(1, 2);
    if (JSON.stringify(prevRes.entities) !== JSON.stringify(newRes.entities)) changedPhases.push(3);
    if (JSON.stringify(prevRes.normalized) !== JSON.stringify(newRes.normalized)) changedPhases.push(4);
    if (JSON.stringify(prevRes.attributions) !== JSON.stringify(newRes.attributions)) changedPhases.push(5);
    if (JSON.stringify(prevRes.timeline) !== JSON.stringify(newRes.timeline)) changedPhases.push(6);
    if (
      JSON.stringify(prevRes.nodes) !== JSON.stringify(newRes.nodes) ||
      JSON.stringify(prevRes.links) !== JSON.stringify(newRes.links)
    ) {
      changedPhases.push(7);
    }
    if (JSON.stringify(prevRes.conflicts) !== JSON.stringify(newRes.conflicts)) changedPhases.push(8);
    if (JSON.stringify(prevRes.gaps) !== JSON.stringify(newRes.gaps)) changedPhases.push(9);
    if (JSON.stringify(prevRes.reliability) !== JSON.stringify(newRes.reliability)) changedPhases.push(10);
    if (JSON.stringify(prevRes.decisionTree) !== JSON.stringify(newRes.decisionTree)) changedPhases.push(11);
    if (JSON.stringify(prevRes.mappings) !== JSON.stringify(newRes.mappings)) changedPhases.push(12);
    if (JSON.stringify(prevRes.kbEnrichment) !== JSON.stringify(newRes.kbEnrichment)) changedPhases.push(13);
    if (JSON.stringify(prevRes.validation) !== JSON.stringify(newRes.validation)) changedPhases.push(14);
    if (JSON.stringify(prevRes.threatValidation) !== JSON.stringify(newRes.threatValidation)) changedPhases.push(15);
    if (JSON.stringify(prevRes.persistentThreat) !== JSON.stringify(newRes.persistentThreat)) changedPhases.push(16);
  }

  const changedCategories: string[] = [];
  if (prevDocs.length !== newDocs.length) changedCategories.push("Documents");
  if (
    Object.keys(prevNotes).length !== Object.keys(newNotes).length ||
    JSON.stringify(prevNotes) !== JSON.stringify(newNotes)
  ) {
    changedCategories.push("Analyst Notes");
  }
  if (
    Object.keys(prevAudit).length !== Object.keys(newAudit).length ||
    JSON.stringify(prevAudit) !== JSON.stringify(newAudit)
  ) {
    changedCategories.push("Audit Statuses");
  }

  return {
    changedPhases: Array.from(new Set(changedPhases)),
    changedCategories,
    metricsDiff: {
      docsCount: newDocs.length,
      entitiesCount: newRes.entities?.length || 0,
      timelineCount: newRes.timeline?.length || 0,
      notesCount: Object.keys(newNotes).length,
      auditCount: Object.keys(newAudit).length,
      blocksCount: newRes.blocks?.length || 0
    }
  };
}
