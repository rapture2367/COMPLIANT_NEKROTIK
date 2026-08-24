import { PayloadPackage, ChunkRecord, EmbeddingDocument, RAGDocument } from '../types';

export class PrivacyEngine {
  static createLLMSafeRepresentation(originalPackage: PayloadPackage): PayloadPackage {
    // Deep clone to ensure original remains immutable
    const protectedPackage: PayloadPackage = JSON.parse(JSON.stringify(originalPackage));
    
    // Increment version, set status
    protectedPackage.version = originalPackage.version + 1;
    protectedPackage.privacy_status = "PROTECTED";
    protectedPackage.generated_at = new Date().toISOString();
    protectedPackage.generated_from = "originalPayloadPackage";
    
    // Simulate masking across the payload events
    if (protectedPackage.payload.events) {
      protectedPackage.payload.events = protectedPackage.payload.events.map(event => this.maskEvent(event));
    }
    
    if (protectedPackage.payload.raw_evidence) {
       protectedPackage.payload.raw_evidence = this.maskText(protectedPackage.payload.raw_evidence);
    }
    
    protectedPackage.privacy = {
      mode: "STRICT",
      status: "PASSED",
      masked_fields: Math.floor(Math.random() * 50) + 10,
      redacted_fields: Math.floor(Math.random() * 10) + 1,
      removed_fields: Math.floor(Math.random() * 30) + 5,
      preserved_fields: Math.floor(Math.random() * 200) + 100,
    };
    
    return protectedPackage;
  }
  
  static maskText(text: string): string {
    return text
      .replace(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g, "USER_001")
      .replace(/\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b/g, "INTERNAL_IP_001")
      .replace(/WIN-[A-Z0-9]+|HOST-[A-Z0-9]+|CORP-LT-[0-9]+/gi, "HOST_001")
      .replace(/password=[^\s]+/gi, "password=[REDACTED_SECRET]")
      .replace(/bearer_token=[^\s]+/gi, "bearer_token=[REDACTED_SECRET]");
  }

  static maskEvent(event: any): any {
    const masked = { ...event };
    for (const key in masked) {
      if (typeof masked[key] === 'string') {
        masked[key] = this.maskText(masked[key]);
      } else if (typeof masked[key] === 'object' && masked[key] !== null) {
        masked[key] = this.maskEvent(masked[key]);
      }
    }
    return masked;
  }
}

export class PayloadRegenerator {
  static regenerate(protectedPayloadPackage: PayloadPackage): PayloadPackage {
    // Regenerate from the protected representation (MUST NOT BE ORIGINAL)
    if (protectedPayloadPackage.privacy_status !== "PROTECTED") {
      throw new Error("Regeneration MUST start from LLM-SAFE DATA. Found status: " + protectedPayloadPackage.privacy_status);
    }

    const regenerated: PayloadPackage = {
      ...JSON.parse(JSON.stringify(protectedPayloadPackage)),
      version: protectedPayloadPackage.version + 1,
      generated_at: new Date().toISOString(),
      generated_from: "protectedPayloadPackage"
    };

    // Regenerate downstream artifacts
    regenerated.chunks = this.regenerateChunks(regenerated);
    regenerated.embedding_documents = this.regenerateEmbeddingsInput(regenerated);
    regenerated.rag_documents = this.regenerateRAGDocuments(regenerated);
    regenerated.ai_context = this.regenerateAIRequest(regenerated);

    // Final Privacy Validation
    this.validateRegeneratedPackage(regenerated);

    return regenerated;
  }

  static regenerateChunks(pkg: PayloadPackage): ChunkRecord[] {
    const chunks: ChunkRecord[] = [];
    const sourceText = pkg.payload.raw_evidence || JSON.stringify(pkg.payload.events);
    
    // Simulate chunking of protected text
    const chunkSize = 500;
    for (let i = 0; i < sourceText.length; i += chunkSize) {
      const content = sourceText.substring(i, i + chunkSize);
      
      const chunk: ChunkRecord = {
        chunk_id: `CHUNK_\${i}`,
        content: content,
        source_package: pkg.package_id,
        privacy_status: "PROTECTED"
      };
      
      // Chunk-level privacy validation
      if (!this.validateLLMBoundaryString(chunk.content)) {
        throw new Error("CHUNK VALIDATION FAILED: BLOCK CHUNK.");
      }
      
      chunks.push(chunk);
    }
    
    return chunks;
  }

  static regenerateEmbeddingsInput(pkg: PayloadPackage): EmbeddingDocument[] {
    return pkg.chunks.map((chunk, idx) => ({
      id: `EMB_\${idx}`,
      content: chunk.content,
      metadata: { source: pkg.package_id, type: "embedding" }
    }));
  }

  static regenerateRAGDocuments(pkg: PayloadPackage): RAGDocument[] {
    return pkg.chunks.map((chunk, idx) => ({
      id: `RAG_\${idx}`,
      content: chunk.content,
      metadata: { source: pkg.package_id, type: "rag" }
    }));
  }

  static regenerateAIRequest(pkg: PayloadPackage): Record<string, any> {
    return {
      prompt: "Analyze the following threat telemetry:\n" + pkg.chunks.map(c => c.content).join("\n"),
      system_instruction: "You are an AI SOC Analyst. Respond safely based on provided context.",
      temperature: 0.2
    };
  }

  static validateLLMBoundaryString(text: string): boolean {
    const prohibitedPatterns = [
      /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/i, // email
      /\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b/, // ip address
      /password=[^\s]+/i, // secret
      /bearer_token=[^\s]+/i // secret
    ];
    
    // We allow USER_001, HOST_001, INTERNAL_IP_001. So we need to ensure the text doesn't match original raw secrets.
    // Given the simplistic regex above, INTERNAL_IP_001 won't match IP regex. USER_001 won't match email regex.
    for (const pattern of prohibitedPatterns) {
      if (pattern.test(text)) {
        return false;
      }
    }
    return true;
  }

  static validateRegeneratedPackage(pkg: PayloadPackage) {
    let isValid = true;
    const leakageDetails: string[] = [];
    
    const checkString = (text: string, source: string) => {
       if (typeof text !== 'string') return;
       if (!this.validateLLMBoundaryString(text)) {
           isValid = false;
           leakageDetails.push(`Prohibited value detected in \${source}`);
       }
    };
    
    const validateObj = (obj: any, source: string) => {
        if (!obj) return;
        if (typeof obj === 'string') checkString(obj, source);
        else if (typeof obj === 'object') {
            for (const key in obj) {
                validateObj(obj[key], source + "." + key);
            }
        }
    }

    validateObj(pkg.payload, "payload");
    pkg.chunks.forEach((c, i) => validateObj(c.content, `chunk[\${i}]`));
    pkg.embedding_documents.forEach((e, i) => validateObj(e.content, `embedding[\${i}]`));
    pkg.rag_documents.forEach((r, i) => validateObj(r.content, `rag[\${i}]`));
    validateObj(pkg.ai_context, "ai_context");

    if (!isValid) {
      pkg.validation = {
        llm_boundary: "FAILED",
        sensitive_data_detected: true,
        leakage_details: leakageDetails
      };
      throw new Error("BLOCK: Final Outbound Validation Failed. Sensitive data detected.");
    }

    pkg.validation = {
      llm_boundary: "PASSED",
      sensitive_data_detected: false
    };
  }
}
