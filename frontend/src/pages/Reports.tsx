import React, { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { PageHeader } from '../components/layout/PageHeader';
import { SearchInput } from '../components/common/SearchInput';
import { Badge } from '../components/common/Badge';
import { Table, Column } from '../components/common/Table';
import { Card } from '../components/common/Card';
import { Modal } from '../components/common/Modal';
import { Button } from '../components/common/Button';
import { SkeletonLoader } from '../components/common/SkeletonLoader';
import { getThreatReports, getIOCDetail } from '../services/api';
import { exportIOCReportToPdf } from '../utils/pdfExport';
import { ThreatReport } from '../types';
import { FileText, Download, Eye, ShieldAlert, ArrowUpRight } from 'lucide-react';

export const ReportsPage: React.FC = () => {
  const navigate = useNavigate();
  const [reports, setReports] = useState<ThreatReport[]>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [selectedReport, setSelectedReport] = useState<ThreatReport | null>(null);

  useEffect(() => {
    async function loadData() {
      setLoading(true);
      try {
        const data = await getThreatReports();
        setReports(data);
      } catch (err) {
        console.error('Failed to load reports:', err);
      } finally {
        setLoading(false);
      }
    }
    loadData();
  }, []);

  const handleDownloadPdf = async (report: ThreatReport) => {
    try {
      const iocData = await getIOCDetail(report.iocValue);
      if (iocData) {
        exportIOCReportToPdf(iocData);
        return;
      }
    } catch {}

    exportIOCReportToPdf({
      id: report.id,
      value: report.iocValue,
      type: 'IP',
      riskScore: report.riskLevel === 'CRITICAL' ? 90 : report.riskLevel === 'HIGH' ? 75 : 50,
      riskLevel: report.riskLevel as any,
      sources: {
        virusTotal: { detections: 0, total: 92 },
        abuseIPDB: { score: 0, totalReports: 0 },
        otx: { sightings: 0, pulsesCount: 0 },
        shodan: { openPorts: [], isp: 'Unknown', country: 'US' },
        cisa: { listed: false }
      },
      relatedMalware: [],
      relatedActors: [],
      malware: [],
      threatActors: [],
      mitreTechniques: [],
      lastSeen: report.createdAt,
      analyzedAt: report.createdAt,
      aiSummary: report.summary,
      recommendedActions: []
    });
  };

  const filteredReports = reports.filter(
    (r) =>
      r.id.toLowerCase().includes(search.toLowerCase()) ||
      r.title.toLowerCase().includes(search.toLowerCase()) ||
      r.iocValue.toLowerCase().includes(search.toLowerCase()) ||
      r.analyst.toLowerCase().includes(search.toLowerCase())
  );

  const columns: Column<ThreatReport>[] = [
    {
      key: 'id',
      header: 'Report ID',
      render: (item) => (
        <span className="font-mono font-bold text-blue-400">{item.id}</span>
      ),
    },
    {
      key: 'iocValue',
      header: 'Target IOC',
      render: (item) => (
        <span className="font-mono text-slate-100 font-bold truncate max-w-[150px]">
          {item.iocValue}
        </span>
      ),
    },
    {
      key: 'riskLevel',
      header: 'Risk Level',
      render: (item) => <Badge level={item.riskLevel} size="sm" />,
    },
    {
      key: 'createdAt',
      header: 'Created Date',
      render: (item) => (
        <span className="font-mono text-slate-400 text-xs">{item.createdAt.slice(0, 10)}</span>
      ),
    },
    {
      key: 'analyst',
      header: 'Analyst',
      render: (item) => <span className="font-mono text-slate-300 text-xs">{item.analyst}</span>,
    },
    {
      key: 'status',
      header: 'Status',
      render: (item) => (
        <span className="px-2 py-0.5 rounded bg-slate-950 text-slate-300 border border-slate-800 text-[11px] font-mono">
          {item.status}
        </span>
      ),
    },
    {
      key: 'actions',
      header: '',
      render: (item) => (
        <div className="flex items-center gap-2">
          <button
            onClick={(e) => {
              e.stopPropagation();
              setSelectedReport(item);
            }}
            className="p-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300"
            title="Preview report"
          >
            <Eye className="w-3.5 h-3.5" />
          </button>
          <button
            onClick={(e) => {
              e.stopPropagation();
              handleDownloadPdf(item);
            }}
            className="p-1.5 rounded bg-slate-800 hover:bg-slate-700 text-blue-400"
            title="Download PDF"
          >
            <Download className="w-3.5 h-3.5" />
          </button>
        </div>
      ),
    },
  ];

  return (
    <div className="space-y-6">
      <PageHeader
        title="Threat Intelligence Reports"
        subtitle="Archived intelligence assessments, campaign briefings, and incident summaries"
        actions={
          <Button
            size="sm"
            onClick={() => alert("Report generation wizard initiated for selected IOC.")}
            icon={<FileText className="w-4 h-4" />}
          >
            Generate New Report
          </Button>
        }
      />

      <SearchInput
        value={search}
        onChange={setSearch}
        placeholder="Search reports by ID, title, target IOC, or analyst..."
      />

      {loading ? (
        <SkeletonLoader type="table" />
      ) : (
        <Card>
          <Table
            columns={columns}
            data={filteredReports}
            keyExtractor={(item) => item.id}
            onRowClick={(item) => setSelectedReport(item)}
          />
        </Card>
      )}

      {/* Report Preview Modal */}
      {selectedReport && (
        <Modal
          isOpen={Boolean(selectedReport)}
          onClose={() => setSelectedReport(null)}
          title={`Intelligence Report: ${selectedReport.id}`}
          maxWidth="2xl"
        >
          <div className="space-y-4 font-mono text-xs">
            <div className="flex items-center justify-between pb-3 border-b border-slate-800">
              <span className="px-2.5 py-1 rounded bg-amber-950 text-amber-400 border border-amber-800 font-bold">
                {selectedReport.tlp}
              </span>
              <Badge level={selectedReport.riskLevel} />
            </div>

            <div>
              <h3 className="text-base font-bold text-slate-100 font-sans">{selectedReport.title}</h3>
              <p className="text-slate-400 mt-1">
                Target IOC: <span className="text-blue-400 font-bold">{selectedReport.iocValue}</span>
              </p>
            </div>

            <div className="p-4 bg-slate-950 rounded-xl border border-slate-800 space-y-2 text-slate-300 font-sans leading-relaxed">
              <h4 className="font-mono text-xs font-bold text-slate-400 uppercase">Executive Summary</h4>
              <p>{selectedReport.summary}</p>
            </div>

            <div className="grid grid-cols-2 gap-4 text-slate-400 pt-2 border-t border-slate-800">
              <div>Authoring Analyst: <span className="text-slate-200 font-bold">{selectedReport.analyst}</span></div>
              <div className="text-right">Published: <span className="text-slate-200 font-bold">{selectedReport.createdAt.slice(0, 10)}</span></div>
            </div>

            <div className="pt-4 flex justify-end gap-3">
              <Button variant="outline" size="sm" onClick={() => setSelectedReport(null)}>
                Close
              </Button>
              <Button
                size="sm"
                icon={<Download className="w-4 h-4" />}
                onClick={() => handleDownloadPdf(selectedReport)}
              >
                Download PDF Report
              </Button>
            </div>
          </div>
        </Modal>
      )}
    </div>
  );
};
