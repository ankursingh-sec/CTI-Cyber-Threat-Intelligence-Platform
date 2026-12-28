import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Card } from '../common/Card';
import { Button } from '../common/Button';
import { Modal } from '../common/Modal';
import { SkeletonLoader } from '../common/SkeletonLoader';
import {
  GitFork,
  Shield,
  Bug,
  Users,
  Server,
  AlertTriangle,
  Newspaper,
  Layers,
  Filter,
  Sparkles,
  ExternalLink,
  Info,
  Clock,
  CheckCircle2,
  Share2,
} from 'lucide-react';
import { getCorrelationGraph, getCorrelationPivots, explainCorrelation } from '../../services/api';
import { IOC } from '../../types';

interface RelationshipGraphProps {
  entityType?: string; // 'IOC', 'MALWARE', 'THREAT_ACTOR', 'MITRE', 'CVE', 'NEWS'
  entityId?: string;
  ioc?: IOC;
}

interface GraphNode {
  id: string;
  entityType: string;
  label: string;
  subLabel?: string;
  riskLevel?: string;
  riskScore?: number;
  details?: Record<string, any>;
}

interface GraphEdge {
  id: string;
  source: string;
  target: string;
  sourceEntityType: string;
  targetEntityType: string;
  relationshipType: string;
  confidence: string;
  evidence: string;
  sourceProvider: string;
  firstSeen: string;
  lastSeen: string;
}

export const RelationshipGraph: React.FC<RelationshipGraphProps> = ({
  entityType = 'IOC',
  entityId,
  ioc,
}) => {
  const navigate = useNavigate();

  // Resolve actual target entityType and entityId
  const targetType = ioc ? 'IOC' : entityType.toUpperCase();
  const targetId = ioc ? ioc.id : entityId || '';

  const [loading, setLoading] = useState(true);
  const [nodes, setNodes] = useState<GraphNode[]>([]);
  const [edges, setEdges] = useState<GraphEdge[]>([]);
  const [pivots, setPivots] = useState<any | null>(null);

  // Filters & State
  const [depth, setDepth] = useState<number>(1);
  const [selectedTypeFilter, setSelectedTypeFilter] = useState<string>('ALL');
  const [selectedConfidence, setSelectedConfidence] = useState<string>('LOW');
  const [selectedNode, setSelectedNode] = useState<GraphNode | null>(null);
  const [selectedEdge, setSelectedEdge] = useState<GraphEdge | null>(null);

  // AI Explanation Modal
  const [explanationModalOpen, setExplanationModalOpen] = useState(false);
  const [isExplaining, setIsExplaining] = useState(false);
  const [explanationData, setExplanationData] = useState<any | null>(null);

  useEffect(() => {
    async function loadGraphData() {
      if (!targetId) return;
      setLoading(true);
      try {
        const [graphRes, pivotRes] = await Promise.all([
          getCorrelationGraph(targetType, targetId, {
            depth,
            minConfidence: selectedConfidence,
          }),
          getCorrelationPivots(targetType, targetId),
        ]);

        if (graphRes) {
          setNodes(graphRes.nodes || []);
          setEdges(graphRes.edges || []);
        }
        if (pivotRes) {
          setPivots(pivotRes);
        }
      } catch (err) {
        console.error('Failed to load correlation graph data:', err);
      } finally {
        setLoading(false);
      }
    }
    loadGraphData();
  }, [targetType, targetId, depth, selectedConfidence]);

  const handleExplain = async () => {
    if (!targetId) return;
    setIsExplaining(true);
    try {
      const res = await explainCorrelation(targetType, targetId, depth);
      if (res) {
        setExplanationData(res);
        setExplanationModalOpen(true);
      }
    } catch (err) {
      console.error('Failed to generate AI correlation explanation:', err);
    } finally {
      setIsExplaining(false);
    }
  };

  const getEntityIcon = (type: string) => {
    switch (type.toUpperCase()) {
      case 'IOC':
      case 'IP':
      case 'DOMAIN':
      case 'URL':
      case 'HASH':
        return <Server className="w-4 h-4 text-blue-400" />;
      case 'MALWARE':
        return <Bug className="w-4 h-4 text-red-400" />;
      case 'THREAT_ACTOR':
        return <Users className="w-4 h-4 text-purple-400" />;
      case 'MITRE':
        return <Shield className="w-4 h-4 text-amber-400" />;
      case 'CVE':
        return <AlertTriangle className="w-4 h-4 text-orange-400" />;
      case 'NEWS':
        return <Newspaper className="w-4 h-4 text-emerald-400" />;
      default:
        return <Share2 className="w-4 h-4 text-cyan-400" />;
    }
  };

  const getEntityBadgeStyle = (type: string) => {
    switch (type.toUpperCase()) {
      case 'IOC':
        return 'bg-blue-950/80 border-blue-500/50 text-blue-300';
      case 'MALWARE':
        return 'bg-red-950/80 border-red-500/50 text-red-300';
      case 'THREAT_ACTOR':
        return 'bg-purple-950/80 border-purple-500/50 text-purple-300';
      case 'MITRE':
        return 'bg-amber-950/80 border-amber-500/50 text-amber-300';
      case 'CVE':
        return 'bg-orange-950/80 border-orange-500/50 text-orange-300';
      case 'NEWS':
        return 'bg-emerald-950/80 border-emerald-500/50 text-emerald-300';
      default:
        return 'bg-slate-900 border-slate-700 text-slate-300';
    }
  };

  const getConfidenceBadge = (confidence: string) => {
    switch (confidence.toUpperCase()) {
      case 'VERY_HIGH':
        return <span className="px-2 py-0.5 rounded text-[10px] font-bold uppercase bg-emerald-950 text-emerald-400 border border-emerald-800">Very High</span>;
      case 'HIGH':
        return <span className="px-2 py-0.5 rounded text-[10px] font-bold uppercase bg-blue-950 text-blue-400 border border-blue-800">High</span>;
      case 'MEDIUM':
        return <span className="px-2 py-0.5 rounded text-[10px] font-bold uppercase bg-amber-950 text-amber-400 border border-amber-800">Medium</span>;
      default:
        return <span className="px-2 py-0.5 rounded text-[10px] font-bold uppercase bg-slate-900 text-slate-400 border border-slate-800">Low</span>;
    }
  };

  const handlePivot = (node: GraphNode) => {
    const type = node.entityType.toUpperCase();
    const id = encodeURIComponent(node.id);

    if (type === 'IOC') navigate(`/ioc/${id}`);
    else if (type === 'MALWARE') navigate(`/malware/${id}`);
    else if (type === 'THREAT_ACTOR') navigate(`/threat-actors/${id}`);
    else if (type === 'MITRE') navigate(`/mitre/${id}`);
    else if (type === 'CVE') navigate(`/cve/${id}`);
    else if (type === 'NEWS') navigate(`/news/${id}`);
    else navigate(`/ioc/${id}`);
  };

  const filteredNodes = selectedTypeFilter === 'ALL'
    ? nodes
    : nodes.filter((n) => n.entityType.toUpperCase() === selectedTypeFilter);

  const rootNode = nodes.find((n) => n.id === targetId) || nodes[0];

  return (
    <Card
      title={
        <div className="flex flex-wrap items-center justify-between gap-4 w-full">
          <div className="flex items-center gap-2">
            <GitFork className="w-5 h-5 text-blue-400" />
            <span className="font-mono font-bold text-slate-100">Advanced CTI Relationship Graph</span>
          </div>

          <Button
            variant="outline"
            size="sm"
            icon={<Sparkles className="w-4 h-4 text-purple-400" />}
            onClick={handleExplain}
            disabled={isExplaining}
          >
            {isExplaining ? 'Synthesizing Explanation...' : 'Explain Relationships'}
          </Button>
        </div>
      }
      subtitle="Deterministic, explainable multi-hop entity relationships and evidence provenance"
    >
      <div className="space-y-6 pt-2 font-mono">
        {/* Analyst Pivot Summary Counts Bar */}
        {pivots && (
          <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-6 gap-3">
            <div
              onClick={() => setSelectedTypeFilter('IOC')}
              className={`p-3 rounded-xl border text-center cursor-pointer transition-all ${
                selectedTypeFilter === 'IOC'
                  ? 'bg-blue-950/80 border-blue-500 text-blue-300'
                  : 'bg-slate-950/60 border-slate-800 hover:border-slate-700 text-slate-400'
              }`}
            >
              <div className="text-xl font-extrabold text-blue-400">{pivots.counts?.iocs || 0}</div>
              <div className="text-[11px] font-bold uppercase tracking-wider mt-0.5">Related IOCs</div>
            </div>

            <div
              onClick={() => setSelectedTypeFilter('MALWARE')}
              className={`p-3 rounded-xl border text-center cursor-pointer transition-all ${
                selectedTypeFilter === 'MALWARE'
                  ? 'bg-red-950/80 border-red-500 text-red-300'
                  : 'bg-slate-950/60 border-slate-800 hover:border-slate-700 text-slate-400'
              }`}
            >
              <div className="text-xl font-extrabold text-red-400">{pivots.counts?.malware || 0}</div>
              <div className="text-[11px] font-bold uppercase tracking-wider mt-0.5">Malware</div>
            </div>

            <div
              onClick={() => setSelectedTypeFilter('THREAT_ACTOR')}
              className={`p-3 rounded-xl border text-center cursor-pointer transition-all ${
                selectedTypeFilter === 'THREAT_ACTOR'
                  ? 'bg-purple-950/80 border-purple-500 text-purple-300'
                  : 'bg-slate-950/60 border-slate-800 hover:border-slate-700 text-slate-400'
              }`}
            >
              <div className="text-xl font-extrabold text-purple-400">{pivots.counts?.threatActors || 0}</div>
              <div className="text-[11px] font-bold uppercase tracking-wider mt-0.5">Threat Actors</div>
            </div>

            <div
              onClick={() => setSelectedTypeFilter('MITRE')}
              className={`p-3 rounded-xl border text-center cursor-pointer transition-all ${
                selectedTypeFilter === 'MITRE'
                  ? 'bg-amber-950/80 border-amber-500 text-amber-300'
                  : 'bg-slate-950/60 border-slate-800 hover:border-slate-700 text-slate-400'
              }`}
            >
              <div className="text-xl font-extrabold text-amber-400">{pivots.counts?.mitreTechniques || 0}</div>
              <div className="text-[11px] font-bold uppercase tracking-wider mt-0.5">MITRE</div>
            </div>

            <div
              onClick={() => setSelectedTypeFilter('CVE')}
              className={`p-3 rounded-xl border text-center cursor-pointer transition-all ${
                selectedTypeFilter === 'CVE'
                  ? 'bg-orange-950/80 border-orange-500 text-orange-300'
                  : 'bg-slate-950/60 border-slate-800 hover:border-slate-700 text-slate-400'
              }`}
            >
              <div className="text-xl font-extrabold text-orange-400">{pivots.counts?.cves || 0}</div>
              <div className="text-[11px] font-bold uppercase tracking-wider mt-0.5">CVEs</div>
            </div>

            <div
              onClick={() => setSelectedTypeFilter('NEWS')}
              className={`p-3 rounded-xl border text-center cursor-pointer transition-all ${
                selectedTypeFilter === 'NEWS'
                  ? 'bg-emerald-950/80 border-emerald-500 text-emerald-300'
                  : 'bg-slate-950/60 border-slate-800 hover:border-slate-700 text-slate-400'
              }`}
            >
              <div className="text-xl font-extrabold text-emerald-400">{pivots.counts?.newsArticles || 0}</div>
              <div className="text-[11px] font-bold uppercase tracking-wider mt-0.5">News</div>
            </div>
          </div>
        )}

        {/* Graph Controls Toolbar */}
        <div className="flex flex-wrap items-center justify-between gap-4 p-3.5 bg-slate-950/80 rounded-xl border border-slate-800 text-xs">
          <div className="flex flex-wrap items-center gap-3">
            <span className="flex items-center gap-1.5 font-bold text-slate-400">
              <Filter className="w-3.5 h-3.5 text-blue-400" /> Entity Filter:
            </span>
            <select
              value={selectedTypeFilter}
              onChange={(e) => setSelectedTypeFilter(e.target.value)}
              className="bg-slate-900 border border-slate-800 rounded px-2.5 py-1 text-slate-200 focus:outline-none focus:border-blue-500"
            >
              <option value="ALL">All Entity Types</option>
              <option value="IOC">IOC / Infrastructure</option>
              <option value="MALWARE">Malware Families</option>
              <option value="THREAT_ACTOR">Threat Actors</option>
              <option value="MITRE">MITRE Techniques</option>
              <option value="CVE">CVE Vulnerabilities</option>
              <option value="NEWS">News Articles</option>
            </select>

            <span className="flex items-center gap-1.5 font-bold text-slate-400 ml-2">
              Confidence Min:
            </span>
            <select
              value={selectedConfidence}
              onChange={(e) => setSelectedConfidence(e.target.value)}
              className="bg-slate-900 border border-slate-800 rounded px-2.5 py-1 text-slate-200 focus:outline-none focus:border-blue-500"
            >
              <option value="LOW">LOW +</option>
              <option value="MEDIUM">MEDIUM +</option>
              <option value="HIGH">HIGH +</option>
              <option value="VERY_HIGH">VERY HIGH</option>
            </select>
          </div>

          <div className="flex items-center gap-3">
            <span className="flex items-center gap-1.5 font-bold text-slate-400">
              <Layers className="w-3.5 h-3.5 text-purple-400" /> Graph Depth:
            </span>
            <div className="flex rounded border border-slate-800 overflow-hidden bg-slate-900">
              <button
                onClick={() => setDepth(1)}
                className={`px-3 py-1 text-xs font-bold transition-all ${
                  depth === 1 ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                1 Hop
              </button>
              <button
                onClick={() => setDepth(2)}
                className={`px-3 py-1 text-xs font-bold transition-all ${
                  depth === 2 ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                2 Hops
              </button>
              <button
                onClick={() => setDepth(3)}
                className={`px-3 py-1 text-xs font-bold transition-all ${
                  depth === 3 ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                3 Hops
              </button>
            </div>
          </div>
        </div>

        {loading ? (
          <SkeletonLoader type="card" />
        ) : nodes.length === 0 ? (
          <div className="py-12 text-center text-slate-400 space-y-2">
            <Info className="w-8 h-8 text-slate-500 mx-auto" />
            <p className="text-sm">No connected intelligence relationships match the selected filter parameters.</p>
          </div>
        ) : (
          <div className="space-y-4">
            {/* Interactive Visual Network Topology */}
            <div className="p-6 bg-slate-950/90 rounded-2xl border border-slate-800 min-h-[340px] flex flex-col justify-between relative overflow-hidden">
              {/* Central Target Root Node */}
              {rootNode && (
                <div className="flex justify-center mb-6 z-10">
                  <div className="p-4 bg-blue-950/90 border-2 border-blue-500 rounded-2xl subtle-glow text-center max-w-sm w-full shadow-xl">
                    <div className="flex items-center justify-center gap-2 text-blue-400 text-xs font-bold mb-1 uppercase tracking-wider">
                      {getEntityIcon(rootNode.entityType)} Target {rootNode.entityType}
                    </div>
                    <div className="text-base font-extrabold text-slate-100 truncate">{rootNode.label}</div>
                  </div>
                </div>
              )}

              {/* Connected Entity Nodes Grid */}
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3.5 z-10">
                {filteredNodes
                  .filter((n) => n.id !== rootNode?.id)
                  .map((node) => {
                    const edge = edges.find(
                      (e) =>
                        (e.source === rootNode?.id && e.target === node.id) ||
                        (e.target === rootNode?.id && e.source === node.id) ||
                        e.target === node.id ||
                        e.source === node.id
                    );

                    return (
                      <div
                        key={node.id}
                        onClick={() => setSelectedNode(node)}
                        className={`p-3.5 rounded-xl border transition-all cursor-pointer flex flex-col justify-between hover:scale-[1.02] ${getEntityBadgeStyle(
                          node.entityType
                        )}`}
                      >
                        <div className="flex items-start justify-between gap-2">
                          <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider truncate">
                            {getEntityIcon(node.entityType)}
                            <span className="truncate">{node.entityType}</span>
                          </div>
                          {edge && getConfidenceBadge(edge.confidence)}
                        </div>

                        <div className="my-2.5 text-sm font-extrabold text-slate-100 truncate">
                          {node.label}
                        </div>

                        {edge && (
                          <div
                            onClick={(e) => {
                              e.stopPropagation();
                              setSelectedEdge(edge);
                            }}
                            className="pt-2 border-t border-slate-800/80 flex items-center justify-between text-[11px] text-slate-400 hover:text-blue-400 transition-colors"
                          >
                            <span className="truncate font-semibold">{edge.relationshipType}</span>
                            <span className="flex items-center gap-1 text-[10px] text-slate-500">
                              <Info className="w-3 h-3" /> Evidence
                            </span>
                          </div>
                        )}
                      </div>
                    );
                  })}
              </div>
            </div>
          </div>
        )}

        {/* Selected Node Inspection Drawer Modal */}
        {selectedNode && (
          <Modal
            isOpen={!!selectedNode}
            onClose={() => setSelectedNode(null)}
            title={`Entity Details: ${selectedNode.label}`}
            maxWidth="md"
          >
            <div className="space-y-4 py-2 font-mono text-xs text-slate-300">
              <div className="p-4 bg-slate-900 rounded-xl border border-slate-800 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-slate-400 uppercase font-bold">Type:</span>
                  <span className="font-bold text-blue-400">{selectedNode.entityType}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-slate-400 uppercase font-bold">Identifier:</span>
                  <span className="font-extrabold text-slate-100 break-all">{selectedNode.id}</span>
                </div>
                {selectedNode.riskLevel && (
                  <div className="flex items-center justify-between">
                    <span className="text-slate-400 uppercase font-bold">Severity:</span>
                    <span className="font-bold text-red-400">{selectedNode.riskLevel}</span>
                  </div>
                )}
              </div>

              <div className="flex justify-end gap-3 pt-2">
                <Button variant="outline" size="sm" onClick={() => setSelectedNode(null)}>
                  Close
                </Button>
                <Button
                  variant="primary"
                  size="sm"
                  icon={<ExternalLink className="w-4 h-4" />}
                  onClick={() => handlePivot(selectedNode)}
                >
                  Pivot to Entity Intelligence
                </Button>
              </div>
            </div>
          </Modal>
        )}

        {/* Selected Edge Evidence Inspection Modal */}
        {selectedEdge && (
          <Modal
            isOpen={!!selectedEdge}
            onClose={() => setSelectedEdge(null)}
            title="Relationship Provenance & Evidence"
            maxWidth="lg"
          >
            <div className="space-y-4 py-2 font-mono text-xs text-slate-300">
              <div className="p-4 bg-slate-900 rounded-xl border border-slate-800 space-y-3">
                <div className="flex items-center justify-between border-b border-slate-800 pb-2">
                  <span className="font-bold text-slate-400">Relationship Type:</span>
                  <span className="font-extrabold text-blue-400 uppercase">{selectedEdge.relationshipType}</span>
                </div>

                <div className="flex items-center justify-between">
                  <span className="font-bold text-slate-400">Confidence Level:</span>
                  {getConfidenceBadge(selectedEdge.confidence)}
                </div>

                <div className="flex items-center justify-between">
                  <span className="font-bold text-slate-400">Source Provider:</span>
                  <span className="font-bold text-emerald-400">{selectedEdge.sourceProvider}</span>
                </div>

                <div className="space-y-1.5 pt-2 border-t border-slate-800">
                  <span className="font-bold text-slate-400 flex items-center gap-1.5">
                    <CheckCircle2 className="w-3.5 h-3.5 text-blue-400" /> Evidence Reason:
                  </span>
                  <p className="p-3 bg-slate-950 rounded-lg border border-slate-800 text-slate-200 leading-relaxed">
                    {selectedEdge.evidence}
                  </p>
                </div>

                <div className="flex items-center justify-between text-slate-500 pt-1 text-[11px]">
                  <span className="flex items-center gap-1">
                    <Clock className="w-3 h-3" /> First Seen: {selectedEdge.firstSeen.slice(0, 10)}
                  </span>
                  <span className="flex items-center gap-1">
                    <Clock className="w-3 h-3" /> Last Updated: {selectedEdge.lastSeen.slice(0, 10)}
                  </span>
                </div>
              </div>

              <div className="flex justify-end pt-2">
                <Button variant="outline" size="sm" onClick={() => setSelectedEdge(null)}>
                  Close
                </Button>
              </div>
            </div>
          </Modal>
        )}

        {/* AI Correlation Explanation Modal */}
        {explanationModalOpen && explanationData && (
          <Modal
            isOpen={explanationModalOpen}
            onClose={() => setExplanationModalOpen(false)}
            title="Analyst Correlation Briefing (Gemini AI)"
            maxWidth="lg"
          >
            <div className="space-y-4 py-2 font-mono text-xs text-slate-300">
              <div className="p-4 bg-purple-950/40 border border-purple-800/60 rounded-xl space-y-2">
                <div className="flex items-center gap-2 text-purple-300 font-bold">
                  <Sparkles className="w-4 h-4 text-purple-400" /> Analyst Executive Briefing
                </div>
                <p className="text-slate-200 leading-relaxed">{explanationData.briefing}</p>
              </div>

              {explanationData.keyPivotPaths && explanationData.keyPivotPaths.length > 0 && (
                <div className="space-y-2">
                  <div className="font-bold text-slate-300 uppercase">Key Pivot Paths & Connections:</div>
                  <div className="space-y-1.5">
                    {explanationData.keyPivotPaths.map((path: string, i: number) => (
                      <div key={i} className="p-2.5 bg-slate-900 border border-slate-800 rounded-lg text-slate-200">
                        {path}
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {explanationData.evidenceAssessment && (
                <div className="p-3 bg-slate-900 border border-slate-800 rounded-lg space-y-1">
                  <div className="font-bold text-slate-400 uppercase">Evidence Assessment:</div>
                  <div className="text-slate-300">{explanationData.evidenceAssessment}</div>
                </div>
              )}

              <div className="flex justify-end pt-2">
                <Button variant="outline" size="sm" onClick={() => setExplanationModalOpen(false)}>
                  Close
                </Button>
              </div>
            </div>
          </Modal>
        )}
      </div>
    </Card>
  );
};
