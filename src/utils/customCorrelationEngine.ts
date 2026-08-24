import { GraphNode, GraphLink } from "../types";

export interface CustomCorrelationRule {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  severity: "Critical" | "High" | "Medium" | "Low";
  ruleLogic: "Connection" | "Sequence" | "MultiConnection" | "Conflict";
  sourceType?: string; // e.g. 'File'
  targetType?: string; // e.g. 'IP'
  minConnections?: number; // for MultiConnection
  sequenceTypes?: string[]; // array of entity types for sequence matching
  conflictType?: string; // e.g. 'Verdict' - find nodes connected to multiple different nodes of conflictType
}

export interface RuleMatchResult {
  ruleId: string;
  ruleName: string;
  severity: "Critical" | "High" | "Medium" | "Low";
  description: string;
  matchedNodes: string[]; // Node IDs
  matchedLinks: string[]; // Source->Target
}

export function evaluateCustomCorrelationRules(
  rules: CustomCorrelationRule[],
  nodes: GraphNode[],
  links: GraphLink[]
): RuleMatchResult[] {
  const matches: RuleMatchResult[] = [];

  for (const rule of rules) {
    if (!rule.enabled) continue;

    if (rule.ruleLogic === "Connection") {
      // Find links where source node type = sourceType and target node type = targetType (or vice versa)
      const matchedNodeIds = new Set<string>();
      const matchedLinkIds = new Set<string>();

      links.forEach(link => {
        const sourceNode = nodes.find(n => n.id === link.source);
        const targetNode = nodes.find(n => n.id === link.target);
        if (!sourceNode || !targetNode) return;

        const matchForward = sourceNode.type === rule.sourceType && targetNode.type === rule.targetType;
        const matchBackward = sourceNode.type === rule.targetType && targetNode.type === rule.sourceType;

        if (matchForward || matchBackward) {
          matchedNodeIds.add(sourceNode.id);
          matchedNodeIds.add(targetNode.id);
          matchedLinkIds.add(`${link.source}->${link.target}`);
        }
      });

      if (matchedNodeIds.size > 0) {
        matches.push({
          ruleId: rule.id,
          ruleName: rule.name,
          severity: rule.severity,
          description: `Found connection between ${rule.sourceType} and ${rule.targetType}`,
          matchedNodes: Array.from(matchedNodeIds),
          matchedLinks: Array.from(matchedLinkIds)
        });
      }
    } else if (rule.ruleLogic === "MultiConnection") {
      // Find a node of sourceType that has >= minConnections to targetType
      const minConn = rule.minConnections || 2;
      
      nodes.filter(n => n.type === rule.sourceType).forEach(sourceNode => {
        const connectedNodes = new Set<string>();
        const connectedLinks = new Set<string>();
        
        links.forEach(link => {
          if (link.source === sourceNode.id) {
            const targetNode = nodes.find(n => n.id === link.target);
            if (targetNode && targetNode.type === rule.targetType) {
              connectedNodes.add(targetNode.id);
              connectedLinks.add(`${link.source}->${link.target}`);
            }
          } else if (link.target === sourceNode.id) {
            const originNode = nodes.find(n => n.id === link.source);
            if (originNode && originNode.type === rule.targetType) {
              connectedNodes.add(originNode.id);
              connectedLinks.add(`${link.source}->${link.target}`);
            }
          }
        });

        if (connectedNodes.size >= minConn) {
          matches.push({
            ruleId: rule.id,
            ruleName: rule.name,
            severity: rule.severity,
            description: `Found ${rule.sourceType} connected to ${connectedNodes.size} ${rule.targetType}s`,
            matchedNodes: [sourceNode.id, ...Array.from(connectedNodes)],
            matchedLinks: Array.from(connectedLinks)
          });
        }
      });
    } else if (rule.ruleLogic === "Sequence" && rule.sequenceTypes && rule.sequenceTypes.length > 0) {
      // Find a chain of nodes that match the sequence types
      // For simplicity, we'll just check for a path of length sequenceTypes.length - 1
      const types = rule.sequenceTypes;
      
      // Basic implementation for a sequence of 3: A -> B -> C
      if (types.length === 3) {
        nodes.filter(n => n.type === types[0]).forEach(nodeA => {
          // Find B connected to A
          const bLinks = links.filter(l => l.source === nodeA.id || l.target === nodeA.id);
          bLinks.forEach(bLink => {
            const nodeBId = bLink.source === nodeA.id ? bLink.target : bLink.source;
            const nodeB = nodes.find(n => n.id === nodeBId);
            if (nodeB && nodeB.type === types[1]) {
              // Find C connected to B
              const cLinks = links.filter(l => l.source === nodeBId || l.target === nodeBId);
              cLinks.forEach(cLink => {
                const nodeCId = cLink.source === nodeBId ? cLink.target : cLink.source;
                const nodeC = nodes.find(n => n.id === nodeCId);
                // Ensure C is not A (no immediate loop)
                if (nodeC && nodeC.type === types[2] && nodeCId !== nodeA.id) {
                  matches.push({
                    ruleId: rule.id,
                    ruleName: rule.name,
                    severity: rule.severity,
                    description: `Sequence detected: ${types.join(" -> ")}`,
                    matchedNodes: [nodeA.id, nodeBId, nodeCId],
                    matchedLinks: [`${bLink.source}->${bLink.target}`, `${cLink.source}->${cLink.target}`]
                  });
                }
              });
            }
          });
        });
      }
    } else if (rule.ruleLogic === "Conflict" && rule.conflictType) {
      // Find a node that is connected to multiple different nodes of conflictType
      nodes.forEach(sourceNode => {
        if (rule.sourceType && sourceNode.type !== rule.sourceType) return;
        
        const conflictingNodes = new Set<string>();
        const connectedLinks = new Set<string>();
        
        links.forEach(link => {
          if (link.source === sourceNode.id) {
            const targetNode = nodes.find(n => n.id === link.target);
            if (targetNode && targetNode.type === rule.conflictType) {
              conflictingNodes.add(targetNode.id);
              connectedLinks.add(`${link.source}->${link.target}`);
            }
          } else if (link.target === sourceNode.id) {
            const originNode = nodes.find(n => n.id === link.source);
            if (originNode && originNode.type === rule.conflictType) {
              conflictingNodes.add(originNode.id);
              connectedLinks.add(`${link.source}->${link.target}`);
            }
          }
        });

        // If a single node is connected to 2 or more distinct nodes of conflictType
        if (conflictingNodes.size >= 2) {
          matches.push({
            ruleId: rule.id,
            ruleName: rule.name,
            severity: rule.severity,
            description: `Data Conflict: ${sourceNode.type} '${sourceNode.label}' connected to ${conflictingNodes.size} conflicting ${rule.conflictType} values`,
            matchedNodes: [sourceNode.id, ...Array.from(conflictingNodes)],
            matchedLinks: Array.from(connectedLinks)
          });
        }
      });
    }
  }

  // Deduplicate matches based on ruleId and matchedNodes to avoid exploding list
  const uniqueMatches: RuleMatchResult[] = [];
  const signatureSet = new Set<string>();
  for (const match of matches) {
    const sig = `${match.ruleId}-${match.matchedNodes.sort().join(",")}`;
    if (!signatureSet.has(sig)) {
      signatureSet.add(sig);
      uniqueMatches.push(match);
    }
  }

  return uniqueMatches;
}
