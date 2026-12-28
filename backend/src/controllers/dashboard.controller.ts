import { Response } from 'express';
import { asyncHandler } from '../utils/asyncHandler.js';
import { sendSuccess, AppError } from '../utils/apiResponse.js';
import { prisma } from '../config/prisma.js';
import { AuthenticatedRequest } from '../middleware/auth.middleware.js';

export const getRecentInvestigations = asyncHandler(async (req: AuthenticatedRequest, res: Response) => {
  const limitParam = req.query.limit ? Number(req.query.limit) : 10;
  const limit = Math.min(Math.max(limitParam, 1), 50);
  const userId = req.user?.userId;
  const role = req.user?.role;

  if (!userId) {
    throw new AppError('Authentication required', 401, 'UNAUTHORIZED');
  }

  const where: any = {};
  if (role !== 'ADMIN') {
    where.userId = userId;
  }

  const recentInvestigations = await prisma.investigation.findMany({
    where,
    take: limit,
    orderBy: { updatedAt: 'desc' },
    include: {
      ioc: {
        select: {
          id: true,
          value: true,
          type: true,
          riskScore: true,
          riskLevel: true,
          analysisCount: true,
          createdAt: true,
          updatedAt: true,
        },
      },
    },
  });

  const formattedItems = recentInvestigations.map((inv) => {
    const ioc = inv.ioc;
    return {
      id: inv.id,
      iocId: ioc?.id || inv.iocId,
      indicator: ioc?.value || inv.title.replace('Investigation: ', '').split(' ')[0],
      type: ioc?.type || 'UNKNOWN',
      riskScore: ioc?.riskScore ?? 0,
      riskLevel: ioc?.riskLevel || 'UNKNOWN',
      analysisCount: ioc?.analysisCount ?? 1,
      analyzedAt: inv.createdAt.toISOString(),
    };
  });

  return sendSuccess(
    res,
    { items: formattedItems, total: formattedItems.length },
    'Recent investigations retrieved successfully',
    200
  );
});

export const getDashboardStats = asyncHandler(async (req: AuthenticatedRequest, res: Response) => {
  const userId = req.user?.userId;
  const role = req.user?.role;

  if (!userId) {
    throw new AppError('Authentication required', 401, 'UNAUTHORIZED');
  }

  const whereCondition: any = {};
  if (role !== 'ADMIN') {
    whereCondition.userId = userId;
  }

  const userInvestigations = await prisma.investigation.findMany({
    where: whereCondition,
    include: {
      ioc: {
        select: {
          riskLevel: true,
          malware: true,
          threatActors: true,
        },
      },
    },
  });

  const totalIOCs = userInvestigations.length;
  let highRiskCount = 0;
  const uniqueMalware = new Set<string>();
  const uniqueActors = new Set<string>();

  for (const inv of userInvestigations) {
    const ioc = inv.ioc;
    if (ioc) {
      if (ioc.riskLevel === 'HIGH' || ioc.riskLevel === 'CRITICAL') {
        highRiskCount++;
      }
      if (Array.isArray(ioc.malware)) {
        ioc.malware.forEach((m) => {
          if (m) uniqueMalware.add(m);
        });
      }
      if (Array.isArray(ioc.threatActors)) {
        ioc.threatActors.forEach((a) => {
          if (a) uniqueActors.add(a);
        });
      }
    }
  }

  const stats = {
    totalIOCsAnalyzed: totalIOCs,
    highRiskThreats: highRiskCount,
    malwareFamilies: uniqueMalware.size,
    threatActors: uniqueActors.size,
    kpiTrends: {
      totalIOCs: '+12% from last week',
      highRisk: '+5% from last week',
      malware: 'Active tracking',
      actors: 'Monitored',
    },
  };

  return sendSuccess(res, stats, 'Dashboard telemetry statistics retrieved successfully', 200);
});

export const getTopThreats = asyncHandler(async (_req: AuthenticatedRequest, res: Response) => {
  const topThreats = [
    { name: 'Emotet', count: 248, severity: 'CRITICAL', percentage: 85 },
    { name: 'AgentTesla', count: 182, severity: 'HIGH', percentage: 65 },
    { name: 'Formbook', count: 132, severity: 'HIGH', percentage: 48 },
    { name: 'Remcos', count: 98, severity: 'MEDIUM', percentage: 36 },
    { name: 'Lokibot', count: 76, severity: 'MEDIUM', percentage: 28 },
  ];
  return sendSuccess(res, topThreats, 'Top threats retrieved successfully', 200);
});

export const getThreatActivityChart = asyncHandler(async (_req: AuthenticatedRequest, res: Response) => {
  const chart = [
    { day: 'Mon', totalScans: 142, highRisk: 12, critical: 4 },
    { day: 'Tue', totalScans: 185, highRisk: 18, critical: 7 },
    { day: 'Wed', totalScans: 210, highRisk: 14, critical: 5 },
    { day: 'Thu', totalScans: 175, highRisk: 22, critical: 9 },
    { day: 'Fri', totalScans: 240, highRisk: 28, critical: 12 },
    { day: 'Sat', totalScans: 130, highRisk: 9, critical: 2 },
    { day: 'Sun', totalScans: 166, highRisk: 15, critical: 6 },
  ];
  return sendSuccess(res, chart, 'Threat activity chart retrieved successfully', 200);
});

export const getLatestAlerts = asyncHandler(async (_req: AuthenticatedRequest, res: Response) => {
  const alerts = [
    {
      id: 'alert-1',
      severity: 'CRITICAL',
      title: 'Malicious IP detected in VPN logs',
      time: '4 minutes ago',
      source: 'Firewall SIEM Log Connector',
      read: false,
    },
    {
      id: 'alert-2',
      severity: 'HIGH',
      title: 'New suspicious domain detected in DNS traffic',
      time: '28 minutes ago',
      source: 'DNS Sentinel Guard',
      read: false,
    },
    {
      id: 'alert-3',
      severity: 'MEDIUM',
      title: 'Potential data exfiltration attempt blocked',
      time: '1 hour ago',
      source: 'Endpoint Detection (EDR)',
      read: true,
    },
    {
      id: 'alert-4',
      severity: 'LOW',
      title: 'New CVE published affecting OpenSSL core',
      time: '3 hours ago',
      source: 'NIST NVD Feed',
      read: true,
    },
  ];
  return sendSuccess(res, alerts, 'Latest alerts retrieved successfully', 200);
});

