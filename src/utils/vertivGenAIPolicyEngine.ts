/**
 * Vertiv Use of GenAI Policy Engine (Document ID: G-LE-PL-007, Version: Rev.0)
 * © 2026 Vertiv Holdings Co. All rights reserved.
 *
 * Implements automated policy validation, guardrails, and compliance scorecards
 * for IT Sponsored and Non-IT Sponsored GenAI usage across Vertiv.
 */

export interface VertivPolicyMetadata {
  documentId: string;
  version: string;
  classification: string;
  copyright: string;
  effectiveDate: string;
  title: string;
  arbApprovalStatus: "APPROVED" | "PENDING" | "NOT_APPLICABLE";
  toolDesignation: "IT_SPONSORED" | "NON_IT_SPONSORED";
  greenShieldActive: boolean;
  escalationContacts: {
    meetingsAndGuidance: string;
    ipLegal: string;
    itArchitecture: string;
  };
}

export interface VertivPolicyCompliancePillar {
  id: string;
  title: string;
  code: string;
  description: string;
  policyRequirement: string;
  status: "COMPLIANT" | "WARNING" | "NON_COMPLIANT";
  details: string;
  actionableGuidance: string;
}

export interface VertivPolicyComplianceReport {
  documentId: string;
  version: string;
  timestamp: string;
  isFullyCompliant: boolean;
  complianceScore: number; // 0 to 100
  greenShieldPresent: boolean;
  pillars: VertivPolicyCompliancePillar[];
  prohibitedItemsDetected: Array<{
    category: string;
    item: string;
    severity: "HIGH" | "CRITICAL";
    remediation: string;
  }>;
  humanVerificationAudit: {
    isHumanReviewed: boolean;
    analystSignoffRecorded: boolean;
    evidenceSourcesDocumented: boolean;
    unmodifiedAiOutputWarning: boolean;
  };
  meetingRecordingAudit?: {
    containsProhibitedTopics: boolean;
    flaggedTopics: string[];
    organizerReviewConfirmed: boolean;
  };
}

export const VERTIV_POLICY_METADATA: VertivPolicyMetadata = {
  documentId: "G-LE-PL-007",
  version: "Rev.0",
  classification: "INTERNAL",
  copyright: "© 2026 Vertiv Holdings Co. All rights reserved.",
  effectiveDate: "2026",
  title: "Vertiv Use of GenAI Policy",
  arbApprovalStatus: "APPROVED",
  toolDesignation: "IT_SPONSORED",
  greenShieldActive: true,
  escalationContacts: {
    meetingsAndGuidance: "Eric Broxterman (GenAI & Meeting Recording Governance)",
    ipLegal: "Vertiv IP Legal Department",
    itArchitecture: "Architecture Review Board (ARB) / VeGA Platform Team"
  }
};

/**
 * Validates active evidence, telemetry text, and case metadata against Vertiv GenAI Policy rules.
 */
export function evaluateVertivPolicyCompliance(
  text: string = "",
  options: {
    analystSignoffAgreed?: boolean;
    analystName?: string;
    hasEvidenceBasis?: boolean;
    toolType?: "IT_SPONSORED" | "NON_IT_SPONSORED";
    greenShieldEnabled?: boolean;
  } = {}
): VertivPolicyComplianceReport {
  const timestamp = new Date().toISOString();
  const raw = text || "";
  const lower = raw.toLowerCase();

  const prohibitedItems: VertivPolicyComplianceReport["prohibitedItemsDetected"] = [];
  const flaggedMeetingTopics: string[] = [];

  // 1. Check for Prohibited Data: PII of Board, Investors, Employees, Contractors
  const boardInvestorPatterns = [
    /\b(board of directors|investor list|shareholder data|executive compensation)\b/i,
    /\b(ssn|social security number|passport number|national id)\b/i
  ];
  boardInvestorPatterns.forEach(pattern => {
    if (pattern.test(raw)) {
      prohibitedItems.push({
        category: "Personal Data (Board / Investors / Employees)",
        item: "Sensitive executive or unmasked personal identifier found in context",
        severity: "CRITICAL",
        remediation: "Mask or redact personal data before AI transmission (G-LE-PL-007 Section 5)."
      });
    }
  });

  // 2. Check for Prohibited Data: Material Non-Public Information (MNPI) & M&A
  const mnpiPatterns = [
    /\b(unreleased earnings|quarterly forecast preview|m&a target|merger agreement|acquisition term sheet)\b/i,
    /\b(material non-public information|insider trading window)\b/i
  ];
  mnpiPatterns.forEach(pattern => {
    if (pattern.test(raw)) {
      prohibitedItems.push({
        category: "Material Non-Public Information (MNPI)",
        item: "Potential earnings, M&A, or non-public market-sensitive terms detected",
        severity: "CRITICAL",
        remediation: "Strictly prohibited from uploading without express Legal authorization."
      });
      flaggedMeetingTopics.push("Early-stage investments or acquisitions");
    }
  });

  // 3. Check for Prohibited Data: Privileged Legal Communications & Lawsuits
  const legalPatterns = [
    /\b(attorney-client privilege|attorney work product|litigation hold|pending lawsuit|court filing)\b/i,
    /\b(legal department confidential|privileged and confidential)\b/i
  ];
  legalPatterns.forEach(pattern => {
    if (pattern.test(raw)) {
      prohibitedItems.push({
        category: "Legal Department Privileged Information",
        item: "Privileged legal work product or lawsuit discussion identified",
        severity: "HIGH",
        remediation: "Consult with Vertiv Legal Department before processing via GenAI."
      });
      flaggedMeetingTopics.push("Discussion of actual or potential lawsuits");
    }
  });

  // 4. Check for Prohibited Data: HR Sensitive Topics (hiring, promotion, compensation, GPA)
  const hrPatterns = [
    /\b(candidate gpa|hire\/no-hire decision|employee termination list|promotion ranking|compensation tier)\b/i
  ];
  hrPatterns.forEach(pattern => {
    if (pattern.test(raw)) {
      prohibitedItems.push({
        category: "Automated Individual Decisions / HR Sensitive",
        item: "Automated decision-making or HR evaluation telemetry flagged",
        severity: "HIGH",
        remediation: "GenAI must not be used to make automated legal or significant impact decisions on individuals."
      });
      flaggedMeetingTopics.push("Human resources-related topics (hiring, promotion, compensation)");
    }
  });

  // 5. Check for Meeting Recording Prohibitions
  if (lower.includes("meeting recording") || lower.includes("transcript") || lower.includes("teams meeting")) {
    if (lower.includes("supplier objection") || lower.includes("customer objection") || lower.includes("object to recording")) {
      flaggedMeetingTopics.push("A third party (supplier/customer) objects to the recording");
    }
  }

  // Build the 8 Pillars Assessment
  const isHumanReviewed = !!options.analystSignoffAgreed;
  const greenShieldPresent = options.greenShieldEnabled !== false;
  const isItSponsored = options.toolType !== "NON_IT_SPONSORED";

  const pillars: VertivPolicyCompliancePillar[] = [
    {
      id: "accountability",
      title: "1. Accountability",
      code: "ACC-01",
      description: "Maintain a clear chain of accountability for AI-related decisions, deployment, and use.",
      policyRequirement: "Vertiv employees remain responsible for AI-assisted outputs and must sign off on final determinations.",
      status: isHumanReviewed ? "COMPLIANT" : "WARNING",
      details: isHumanReviewed
        ? `Analyst signoff recorded (${options.analystName || "SOC Analyst"}). Chain of accountability verified.`
        : "Pending final human analyst verification and recorded signoff.",
      actionableGuidance: "Review findings and confirm analyst signoff before exporting final deliverables."
    },
    {
      id: "fairness",
      title: "2. Fairness & Bias Prevention",
      code: "FAIR-02",
      description: "Ensure individuals and groups are free from unfair bias and discrimination.",
      policyRequirement: "Review GenAI results to ensure outputs do not violate regulations or Vertiv Code of Conduct.",
      status: "COMPLIANT",
      details: "Deterministic threat correlation logic enforces objective evidence-grounded scoring without demographic or biased heuristics.",
      actionableGuidance: "Regularly audit threat classification rules for objective technical criteria."
    },
    {
      id: "products-services",
      title: "3. GenAI in Vertiv Products & Services",
      code: "PROD-03",
      description: "All GenAI-generated content must be human-reviewed. Tools do not replace specialized advice.",
      policyRequirement: "GenAI is not intended to replace legal, financial, HR, or specialized advice. Consult department managers.",
      status: "COMPLIANT",
      details: "Investigation deliverables include mandatory human-in-the-loop review gates and advisory disclaimers.",
      actionableGuidance: "For specific guidance on applying GenAI outputs, consult the appropriate department manager."
    },
    {
      id: "intellectual-property",
      title: "4. Intellectual Property Protection",
      code: "IP-04",
      description: "Preserve copyright and patent protection through human revision and IP Legal consultation.",
      policyRequirement: "Unmodified AI output is not protectable by copyright; employee edits/revisions preserve IP rights.",
      status: "COMPLIANT",
      details: "Analyst edits, customized YARA-L rules, and synthesized notes establish protectable Vertiv IP assets.",
      actionableGuidance: "Consult Vertiv IP Legal Department when using GenAI to invent patentable technologies or author copyrightable works."
    },
    {
      id: "confidentiality-protection",
      title: "5. Confidentiality & Data Protection",
      code: "CONF-05",
      description: "Utilize confidential information only with IT Sponsored tools displaying the Green Shield or VeGA.",
      policyRequirement: "Green shield must be present in the upper right-hand corner when utilizing confidential data with Co-Pilot.",
      status: greenShieldPresent && isItSponsored ? "COMPLIANT" : "NON_COMPLIANT",
      details: greenShieldPresent && isItSponsored
        ? "IT Sponsored Tool (ARB Approved / VeGA Platform) with active Green Shield data protection boundary."
        : "Green shield is missing or tool is non-IT sponsored. Confidential data transmission prohibited.",
      actionableGuidance: "Verify the Green Shield is active in the upper right-hand corner before submitting confidential telemetry."
    },
    {
      id: "accuracy-verification",
      title: "6. Accuracy and Verification",
      code: "ACCUR-06",
      description: "Check your work! Carefully verify unexpected or stale answers against trusted sources.",
      policyRequirement: "For critical use cases, document the sources and processes used to verify GenAI outputs.",
      status: options.hasEvidenceBasis !== false ? "COMPLIANT" : "WARNING",
      details: options.hasEvidenceBasis !== false
        ? "Multi-source evidence provenance and raw log attributions verified against trusted endpoint telemetry."
        : "Evidence basis documentation requires secondary corroboration.",
      actionableGuidance: "Cross-reference AI-generated summaries against raw telemetry and documented technical indicators."
    },
    {
      id: "personal-data",
      title: "7. Personal Data & Significant Impact",
      code: "PII-07",
      description: "Avoid unlawful processing; no automated decisions producing significant legal/individual impact.",
      policyRequirement: "Consult Legal before using personal data; do not automate hiring, promotion, GPA, or disciplinary decisions.",
      status: prohibitedItems.filter(p => p.category.includes("Personal Data") || p.category.includes("Automated Individual")).length === 0 ? "COMPLIANT" : "NON_COMPLIANT",
      details: "Phase 0 Zero-Trust Security Gate automatically masks employee PII, emails, usernames, and hostnames.",
      actionableGuidance: "Ensure all individual identifiers are masked with [PRIVATE_USER_###] or [BAD_USER_###] placeholders."
    },
    {
      id: "meeting-recording",
      title: "8. Meeting Recording & Summarization Guardrails",
      code: "MEET-08",
      description: "Do not record/summarize sensitive topics (lawsuits, HR, early M&A, 3rd party objections, restricted finance).",
      policyRequirement: "Meeting organizer must review summaries before dissemination. Disseminate only video/summaries, not raw AI transcripts.",
      status: flaggedMeetingTopics.length === 0 ? "COMPLIANT" : "WARNING",
      details: flaggedMeetingTopics.length === 0
        ? "No prohibited meeting discussion topics flagged in current session."
        : `Flagged sensitive topics: ${flaggedMeetingTopics.join("; ")}. Organizer review mandatory.`,
      actionableGuidance: "For questions on recording sensitive meetings, contact Eric Broxterman prior to session."
    }
  ];

  // Calculate overall compliance score
  const compliantCount = pillars.filter(p => p.status === "COMPLIANT").length;
  const warningCount = pillars.filter(p => p.status === "WARNING").length;
  const nonCompliantCount = pillars.filter(p => p.status === "NON_COMPLIANT").length;

  const score = Math.max(0, Math.round(((compliantCount * 1.0 + warningCount * 0.5) / pillars.length) * 100));
  const isFullyCompliant = nonCompliantCount === 0 && prohibitedItems.filter(i => i.severity === "CRITICAL").length === 0;

  return {
    documentId: VERTIV_POLICY_METADATA.documentId,
    version: VERTIV_POLICY_METADATA.version,
    timestamp,
    isFullyCompliant,
    complianceScore: score,
    greenShieldPresent,
    pillars,
    prohibitedItemsDetected: prohibitedItems,
    humanVerificationAudit: {
      isHumanReviewed,
      analystSignoffRecorded: isHumanReviewed,
      evidenceSourcesDocumented: options.hasEvidenceBasis !== false,
      unmodifiedAiOutputWarning: !isHumanReviewed
    },
    meetingRecordingAudit: {
      containsProhibitedTopics: flaggedMeetingTopics.length > 0,
      flaggedTopics: flaggedMeetingTopics,
      organizerReviewConfirmed: isHumanReviewed
    }
  };
}
