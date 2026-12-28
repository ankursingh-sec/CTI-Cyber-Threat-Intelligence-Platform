import React, { useState, useEffect } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { PageHeader } from '../components/layout/PageHeader';
import { IOCSearch } from '../components/ioc/IOCSearch';
import { RecentAnalyses } from '../components/dashboard/RecentAnalyses';
import { analyzeIOC, getRecentAnalyses } from '../services/api';

export const IOCAnalysis: React.FC = () => {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const queryParam = searchParams.get('query') || '';
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [recentAnalyses, setRecentAnalyses] = useState<any[]>([]);

  const loadRecent = async () => {
    try {
      const data = await getRecentAnalyses();
      setRecentAnalyses(data);
    } catch (err) {
      console.error('Failed to load recent investigations:', err);
    }
  };

  useEffect(() => {
    loadRecent();
  }, []);

  useEffect(() => {
    if (queryParam) {
      handleAnalyze(queryParam);
    }
  }, [queryParam]);

  const handleAnalyze = async (target: string) => {
    if (!target || !target.trim()) return;
    setIsAnalyzing(true);
    try {
      const res = await analyzeIOC(target.trim());
      await loadRecent();
      navigate(`/ioc/${encodeURIComponent(target.trim())}`, {
        state: { initialJob: res },
      });
    } catch (err: any) {
      console.error('Analysis failed:', err);
      // Navigate anyway so the user can see error state or detailed report page
      navigate(`/ioc/${encodeURIComponent(target.trim())}`);
    } finally {
      setIsAnalyzing(false);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="IOC Analysis Engine"
        subtitle="Search and investigate malicious IPs, domains, URLs, hashes, and CVE identifiers"
      />

      <IOCSearch
        onSearch={handleAnalyze}
        initialQuery={queryParam}
        isLoading={isAnalyzing}
      />

      <RecentAnalyses items={recentAnalyses} />
    </div>
  );
};
