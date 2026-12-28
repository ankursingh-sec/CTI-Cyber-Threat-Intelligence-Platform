import {
  IAIEvidenceContext,
  IAIAnalysisResult,
  IAIExplanation,
  IAIRecommendation,
  AIConfidenceLevel,
} from './ai.types.js';

export interface IAIProvider {
  name: string;
  generateAnalysis(evidence: IAIEvidenceContext): Promise<IAIAnalysisResult>;
  generateSummary(
    evidence: IAIEvidenceContext
  ): Promise<{
    summary: string;
    keyFindings: string[];
    confidence: AIConfidenceLevel;
    limitations: string[];
  }>;
  explainAnalysis(evidence: IAIEvidenceContext): Promise<IAIExplanation>;
  generateRecommendations(evidence: IAIEvidenceContext): Promise<IAIRecommendation[]>;
}
