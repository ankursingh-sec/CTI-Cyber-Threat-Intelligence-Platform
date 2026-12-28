import { IOC } from '../types';

function escapeHtml(value: unknown): string {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

const ALLOWED_RISK_LEVELS = new Set(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN']);

export function exportIOCReportToPdf(ioc: IOC) {
  const printWindow = window.open('', '_blank', 'width=900,height=800');
  if (!printWindow) {
    alert('Please allow popups to export the PDF report.');
    return;
  }
  printWindow.opener = null;

  const safeValue = escapeHtml(ioc.value);
  const safeType = escapeHtml(ioc.type);
  const rawRiskLevel = String(ioc.riskLevel || 'UNKNOWN').toUpperCase();
  const safeRiskLevel = ALLOWED_RISK_LEVELS.has(rawRiskLevel) ? rawRiskLevel : 'UNKNOWN';
  const safeRiskScore = Number.isFinite(Number(ioc.riskScore)) ? Number(ioc.riskScore) : 0;

  const title = `Threat Intelligence Report - ${safeValue}`;
  const analyzedDate = escapeHtml(ioc.analyzedAt ? ioc.analyzedAt.slice(0, 10) : new Date().toISOString().slice(0, 10));

  const sourcesHtml = Object.entries(ioc.sources || {})
    .map(([key, val]: [string, any]) => {
      if (!val || val.status === 'NOT_APPLICABLE') return '';
      const safeKey = escapeHtml(key.replace(/([A-Z])/g, ' $1').toUpperCase());
      const safeStatus = escapeHtml(val.status || 'N/A');
      const statusBadge =
        val.status === 'SUCCESS'
          ? '<span style="color: #10b981; font-weight: bold;">[SUCCESS]</span>'
          : `<span style="color: #6b7280;">[${safeStatus}]</span>`;

      return `
        <div style="border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px; margin-bottom: 12px; background-color: #f8fafc;">
          <h4 style="margin: 0 0 6px 0; text-transform: uppercase; font-size: 13px; color: #1e293b; display: flex; justify-content: space-between;">
            <span>${safeKey}</span>
            ${statusBadge}
          </h4>
          <pre style="font-family: monospace; font-size: 11px; color: #334155; white-space: pre-wrap; margin: 0; background: #ffffff; padding: 8px; border-radius: 4px; border: 1px solid #cbd5e1;">${escapeHtml(JSON.stringify(
            val,
            null,
            2
          ))}</pre>
        </div>
      `;
    })
    .join('');

  const safeSummary = ioc.aiSummary ? escapeHtml(ioc.aiSummary) : '';
  const safeMalwareList = (ioc.relatedMalware || (ioc as any).malware || []).map(escapeHtml);
  const safeActorsList = (ioc.relatedActors || (ioc as any).threatActors || []).map(escapeHtml);
  const safeMitreList = (ioc.mitreTechniques || []).map(escapeHtml);

  const html = `
    <!DOCTYPE html>
    <html>
      <head>
        <title>${title}</title>
        <style>
          body {
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
            color: #0f172a;
            margin: 0;
            padding: 24px;
            background-color: #ffffff;
          }
          .header {
            border-bottom: 2px solid #0284c7;
            padding-bottom: 16px;
            margin-bottom: 24px;
            display: flex;
            justify-content: space-between;
            align-items: flex-start;
          }
          .title {
            font-size: 24px;
            font-weight: 800;
            margin: 0;
            color: #0f172a;
            font-family: monospace;
          }
          .subtitle {
            font-size: 13px;
            color: #64748b;
            margin-top: 4px;
          }
          .badge {
            display: inline-block;
            padding: 6px 14px;
            border-radius: 20px;
            font-size: 12px;
            font-weight: 700;
            text-transform: uppercase;
            letter-spacing: 0.5px;
          }
          .CRITICAL { background-color: #fee2e2; color: #dc2626; border: 1px solid #fca5a5; }
          .HIGH { background-color: #ffedd5; color: #ea580c; border: 1px solid #fdba74; }
          .MEDIUM { background-color: #fef9c3; color: #ca8a04; border: 1px solid #fde047; }
          .LOW { background-color: #dcfce7; color: #16a34a; border: 1px solid #86efac; }
          .UNKNOWN { background-color: #f1f5f9; color: #64748b; border: 1px solid #cbd5e1; }
          .grid {
            display: grid;
            grid-template-columns: repeat(3, 1fr);
            gap: 16px;
            margin-bottom: 24px;
          }
          .card {
            border: 1px solid #e2e8f0;
            border-radius: 8px;
            padding: 12px;
            background: #f8fafc;
          }
          .card-label {
            font-size: 11px;
            color: #64748b;
            text-transform: uppercase;
            font-weight: 600;
          }
          .card-value {
            font-size: 18px;
            font-weight: 700;
            color: #0f172a;
            margin-top: 4px;
          }
          .section-title {
            font-size: 15px;
            font-weight: 700;
            color: #1e293b;
            border-bottom: 1px solid #e2e8f0;
            padding-bottom: 6px;
            margin-top: 24px;
            margin-bottom: 12px;
            text-transform: uppercase;
            letter-spacing: 0.5px;
          }
          .footer {
            margin-top: 40px;
            border-top: 1px solid #e2e8f0;
            padding-top: 12px;
            font-size: 11px;
            color: #94a3b8;
            text-align: center;
          }
          @media print {
            body { padding: 0; }
            .no-print { display: none; }
          }
        </style>
      </head>
      <body>
        <div class="no-print" style="margin-bottom: 16px; text-align: right;">
          <button onclick="window.print()" style="background: #0284c7; color: #ffffff; border: none; padding: 8px 16px; border-radius: 6px; font-weight: bold; cursor: pointer;">
            Print / Save as PDF
          </button>
        </div>

        <div class="header">
          <div>
            <h1 class="title">${safeValue}</h1>
            <div class="subtitle">${safeType} Indicator • Analyzed ${analyzedDate}</div>
          </div>
          <div>
            <span class="badge ${safeRiskLevel}">${safeRiskLevel} (${safeRiskScore}/100)</span>
          </div>
        </div>

        <div class="grid">
          <div class="card">
            <div class="card-label">IOC Value</div>
            <div class="card-value" style="font-size: 14px; word-break: break-all;">${safeValue}</div>
          </div>
          <div class="card">
            <div class="card-label">Risk Level</div>
            <div class="card-value">${safeRiskLevel}</div>
          </div>
          <div class="card">
            <div class="card-label">Risk Score</div>
            <div class="card-value">${safeRiskScore} / 100</div>
          </div>
        </div>

        ${
          safeSummary
            ? `
          <div class="section-title">Executive Summary</div>
          <div style="background: #f8fafc; border: 1px solid #e2e8f0; padding: 14px; border-radius: 8px; font-size: 13px; line-height: 1.6; color: #334155;">
            ${safeSummary}
          </div>
        `
            : ''
        }

        ${
          safeMalwareList.length > 0
            ? `
          <div class="section-title">Associated Malware / Threats</div>
          <div style="font-size: 12px; color: #ef4444; font-weight: bold;">
            ${safeMalwareList.join(', ')}
          </div>
        `
            : ''
        }

        ${
          safeActorsList.length > 0
            ? `
          <div class="section-title">Associated Threat Actors</div>
          <div style="font-size: 12px; color: #d97706; font-weight: bold;">
            ${safeActorsList.join(', ')}
          </div>
        `
            : ''
        }

        ${
          safeMitreList.length > 0
            ? `
          <div class="section-title">MITRE ATT&CK Techniques</div>
          <div style="font-size: 12px; color: #2563eb; font-weight: bold;">
            ${safeMitreList.join(', ')}
          </div>
        `
            : ''
        }

        <div class="section-title">Intelligence Sources & Telemetry</div>
        ${sourcesHtml || '<p style="color: #94a3b8; font-size: 12px;">No source telemetry available.</p>'}

        <div class="footer">
          Cyber Threat Intelligence Platform • Exported ${escapeHtml(new Date().toLocaleString())} • Confidential
        </div>

        <script>
          window.onload = function() {
            setTimeout(function() {
              window.print();
            }, 300);
          };
        </script>
      </body>
    </html>
  `;

  printWindow.document.write(html);
  printWindow.document.close();
}
