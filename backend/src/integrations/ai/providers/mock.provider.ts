import { IAIProvider } from '../ai.provider.js';
import {
  IAIEvidenceContext,
  IAIAnalysisResult,
  IAIExplanation,
  IAIRecommendation,
  AIConfidenceLevel,
  IAISourceContribution,
} from '../ai.types.js';

export class MockAIProvider implements IAIProvider {
  public name = 'Mock (Rule-Based Analyst Synthesizer)';

  public async generateAnalysis(evidence: IAIEvidenceContext): Promise<IAIAnalysisResult> {
    const summaryData = await this.generateSummary(evidence);
    const explanation = await this.explainAnalysis(evidence);
    const recommendations = await this.generateRecommendations(evidence);

    return {
      summary: summaryData.summary,
      keyFindings: summaryData.keyFindings,
      confidence: summaryData.confidence,
      limitations: summaryData.limitations,
      explanation,
      recommendations,
      generatedAt: new Date().toISOString(),
      model: 'mock-analyst-v1',
      provider: 'Mock',
    };
  }

  public async generateSummary(evidence: IAIEvidenceContext): Promise<{
    summary: string;
    keyFindings: string[];
    confidence: AIConfidenceLevel;
    limitations: string[];
  }> {
    const { indicator, virusTotal, abuseIPDB, otx, nvd, mitre } = evidence;
    const keyFindings: string[] = [];
    const limitations: string[] = [];
    let successfulSourcesCount = 0;

    // Check individual intelligence sources
    if (virusTotal) {
      if (virusTotal.status === 'SUCCESS') {
        successfulSourcesCount++;
        const malicious = virusTotal.malicious || 0;
        const total = virusTotal.total || 0;
        if (malicious > 0) {
          keyFindings.push(
            `VirusTotal flagged indicator as malicious (${malicious}/${total} security vendors).`
          );
        } else {
          keyFindings.push(`VirusTotal reported 0 malicious detections across security vendors.`);
        }
        if (virusTotal.maliciousNames && virusTotal.maliciousNames.length > 0) {
          keyFindings.push(
            `Associated malware detection signatures: ${virusTotal.maliciousNames.slice(0, 3).join(', ')}.`
          );
        }
      } else if (virusTotal.status === 'RATE_LIMITED' || virusTotal.status === 'UNAVAILABLE') {
        limitations.push(`VirusTotal telemetry was unavailable due to status: ${virusTotal.status}.`);
      }
    }

    if (abuseIPDB) {
      if (abuseIPDB.status === 'SUCCESS') {
        successfulSourcesCount++;
        const score = abuseIPDB.score || 0;
        const reports = abuseIPDB.totalReports || 0;
        if (score > 0 || reports > 0) {
          keyFindings.push(
            `AbuseIPDB abuse confidence score is ${score}% across ${reports} distinct report(s).`
          );
        } else {
          keyFindings.push(`AbuseIPDB reports clean history (0% abuse confidence rating).`);
        }
      } else if (abuseIPDB.status === 'RATE_LIMITED' || abuseIPDB.status === 'UNAVAILABLE') {
        limitations.push(`AbuseIPDB intelligence was unavailable (${abuseIPDB.status}).`);
      }
    }

    if (otx) {
      if (otx.status === 'SUCCESS') {
        successfulSourcesCount++;
        const pulses = otx.pulsesCount || 0;
        if (pulses > 0) {
          keyFindings.push(`AlienVault OTX identified ${pulses} active threat intelligence pulse(s).`);
        } else {
          keyFindings.push(`AlienVault OTX reported no associated threat pulses.`);
        }
        if (otx.malware && otx.malware.length > 0) {
          keyFindings.push(`AlienVault OTX correlates indicator with malware: ${otx.malware.slice(0, 3).join(', ')}.`);
        }
        if (otx.threatActors && otx.threatActors.length > 0) {
          keyFindings.push(`AlienVault OTX correlates indicator with threat actor group(s): ${otx.threatActors.slice(0, 3).join(', ')}.`);
        }
      } else if (otx.status === 'RATE_LIMITED' || otx.status === 'UNAVAILABLE') {
        limitations.push(`AlienVault OTX telemetry was unavailable (${otx.status}).`);
      }
    }

    if (nvd) {
      if (nvd.status === 'SUCCESS') {
        successfulSourcesCount++;
        if (nvd.cveId) {
          keyFindings.push(
            `NIST NVD records ${nvd.cveId} with CVSS base score ${nvd.cvssScore ?? 'N/A'} (${nvd.severity ?? 'UNKNOWN'}).`
          );
        }
      } else if (nvd.status === 'RATE_LIMITED' || nvd.status === 'UNAVAILABLE') {
        limitations.push(`NIST NVD dataset was unavailable (${nvd.status}).`);
      }
    }

    if (mitre) {
      if (mitre.status === 'SUCCESS' && mitre.techniques && mitre.techniques.length > 0) {
        successfulSourcesCount++;
        const techSummary = mitre.techniques.map((t) => `${t.id} (${t.name})`).slice(0, 3).join(', ');
        keyFindings.push(`MITRE ATT&CK framework correlates indicator with techniques: ${techSummary}.`);
      } else if (mitre.status === 'NOT_FOUND' || !mitre.techniques || mitre.techniques.length === 0) {
        keyFindings.push(`No corresponding MITRE ATT&CK technique context was found for this indicator.`);
      } else if (mitre.status === 'UNAVAILABLE') {
        limitations.push(`MITRE ATT&CK correlation was unavailable.`);
      }
    }

    if (keyFindings.length === 0) {
      keyFindings.push(`No suspicious indicators or positive threat signals were identified in available sources.`);
    }

    // Determine confidence based strictly on evidence completeness & multi-source consistency
    let confidence: AIConfidenceLevel = 'LOW';
    if (successfulSourcesCount >= 3) {
      confidence = 'HIGH';
    } else if (successfulSourcesCount >= 1) {
      confidence = 'MEDIUM';
    }

    if (limitations.length === 0) {
      limitations.push('Analysis based on real-time aggregated CTI provider feeds.');
    }

    // Construct concise summary
    let summary = `Indicator ${indicator.value} (${indicator.type}) has an authoritative deterministic risk score of ${indicator.riskScore}/100 (${indicator.riskLevel}). `;
    if (indicator.riskLevel === 'CRITICAL' || indicator.riskLevel === 'HIGH') {
      summary += `Multiple threat intelligence feeds demonstrate verified malicious signals, requiring active SOC investigation and network telemetry checks.`;
    } else if (indicator.riskLevel === 'MEDIUM') {
      summary += `Telemetry shows moderate suspicious activity or single-source threat pulse sightings. Monitoring is advised.`;
    } else {
      summary += `No elevated risk signals were detected across active threat intelligence providers.`;
    }

    return {
      summary,
      keyFindings,
      confidence,
      limitations,
    };
  }

  public async explainAnalysis(evidence: IAIEvidenceContext): Promise<IAIExplanation> {
    const { indicator, virusTotal, abuseIPDB, otx, nvd, mitre } = evidence;
    const sourceContributions: IAISourceContribution[] = [];

    if (virusTotal) {
      sourceContributions.push({
        source: 'VirusTotal',
        status: virusTotal.status,
        summary:
          virusTotal.status === 'SUCCESS'
            ? `Reported ${virusTotal.malicious || 0} malicious and ${virusTotal.suspicious || 0} suspicious detections out of ${virusTotal.total || 0} security vendors.`
            : `Source status was ${virusTotal.status}. ${virusTotal.errorMessage || ''}`,
      });
    }

    if (abuseIPDB) {
      sourceContributions.push({
        source: 'AbuseIPDB',
        status: abuseIPDB.status,
        summary:
          abuseIPDB.status === 'SUCCESS'
            ? `Reported ${abuseIPDB.score || 0}% abuse confidence rating with ${abuseIPDB.totalReports || 0} total reports.`
            : `Source status was ${abuseIPDB.status}. ${abuseIPDB.errorMessage || ''}`,
      });
    }

    if (otx) {
      sourceContributions.push({
        source: 'AlienVault OTX',
        status: otx.status,
        summary:
          otx.status === 'SUCCESS'
            ? `Identified ${otx.pulsesCount || 0} community threat pulses.`
            : `Source status was ${otx.status}. ${otx.errorMessage || ''}`,
      });
    }

    if (nvd) {
      sourceContributions.push({
        source: 'NIST NVD',
        status: nvd.status,
        summary:
          nvd.status === 'SUCCESS'
            ? `Vulnerability database records CVSS score ${nvd.cvssScore ?? 'N/A'} for ${nvd.cveId || indicator.value}.`
            : `Source status was ${nvd.status}. ${nvd.errorMessage || ''}`,
      });
    }

    let mitreContext = 'No direct MITRE ATT&CK technique mapping identified for this indicator.';
    if (mitre && mitre.status === 'SUCCESS' && mitre.techniques && mitre.techniques.length > 0) {
      mitreContext = `Indicator aligns with ${mitre.techniques.length} MITRE ATT&CK technique(s): ` +
        mitre.techniques.map((t) => `${t.id} (${t.name})`).join(', ') + '.';
    }

    const riskAnalysis =
      `The deterministic risk engine calculated a risk score of ${indicator.riskScore}/100 (${indicator.riskLevel}) ` +
      `by evaluating multi-source detection weights across active threat intelligence integrations.`;

    const unavailableSources = sourceContributions.filter((s) => s.status !== 'SUCCESS' && s.status !== 'NOT_APPLICABLE');
    let missingOrConflictingEvidence = 'All applicable intelligence feeds responded successfully without conflicting telemetry.';
    if (unavailableSources.length > 0) {
      missingOrConflictingEvidence =
        `Note: The following intelligence provider(s) were unavailable or rate limited during analysis: ` +
        unavailableSources.map((s) => `${s.source} (${s.status})`).join(', ') + '.';
    }

    return {
      riskAnalysis,
      sourceContributions,
      mitreContext,
      missingOrConflictingEvidence,
    };
  }

  public async generateRecommendations(evidence: IAIEvidenceContext): Promise<IAIRecommendation[]> {
    const { indicator, virusTotal, abuseIPDB, otx } = evidence;
    const recommendations: IAIRecommendation[] = [];

    if (indicator.riskLevel === 'CRITICAL' || indicator.riskLevel === 'HIGH') {
      recommendations.push({
        priority: 'HIGH',
        action: `Search firewall, proxy, and DNS query logs for active connections to ${indicator.value}.`,
        reason: `The indicator exhibits elevated risk (${indicator.riskScore}/100) with multiple malicious threat signals.`,
      });

      recommendations.push({
        priority: 'HIGH',
        action: `Isolate endpoints attempting communication with ${indicator.value} and trigger immediate EDR scanning.`,
        reason: `Prevent potential command-and-control (C2) communication or data exfiltration.`,
      });

      recommendations.push({
        priority: 'MEDIUM',
        action: `Query SIEM telemetry for historical network activity involving ${indicator.value} over the last 30 days.`,
        reason: `Identify past compromise or lateral movement preceding current intelligence alerts.`,
      });
    } else if (indicator.riskLevel === 'MEDIUM') {
      recommendations.push({
        priority: 'MEDIUM',
        action: `Add ${indicator.value} to SIEM watchlists for temporary monitoring.`,
        reason: `Indicator shows moderate suspicious signals but warrants validation before aggressive containment.`,
      });

      recommendations.push({
        priority: 'LOW',
        action: `Review proxy and perimeter flow logs for internal hosts connecting to ${indicator.value}.`,
        reason: `Determine if network traffic corresponds to benign legitimate usage or suspicious automation.`,
      });
    } else {
      recommendations.push({
        priority: 'LOW',
        action: `No immediate blocking action required. Retain ${indicator.value} in historical CTI audit logs.`,
        reason: `Indicator risk level is low/unknown with no active malicious intelligence reports.`,
      });
    }

    return recommendations;
  }
}
