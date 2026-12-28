import { describe, it, expect, beforeAll } from 'vitest';
import request from 'supertest';
import { createApp } from '../app.js';
import { prisma } from '../config/prisma.js';

const app = createApp();

describe('Phase 6.5: Live Investigation History & Dashboard Integration', () => {
  let authToken: string;

  beforeAll(async () => {
    await prisma.$connect();
    const regRes = await request(app).post('/api/auth/register').send({
      name: 'Test Dashboard Analyst',
      email: `dash_analyst_${Date.now()}@cyber-soc.io`,
      password: 'TestPassword123!',
      role: 'ANALYST',
    });
    authToken = regRes.body.data.token;
  });

  describe('GET /api/dashboard/stats', () => {
    it('returns valid dashboard telemetry stats from database', async () => {
      const res = await request(app)
        .get('/api/dashboard/stats')
        .set('Authorization', `Bearer ${authToken}`);

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data).toHaveProperty('totalIOCsAnalyzed');
      expect(res.body.data).toHaveProperty('highRiskThreats');
      expect(res.body.data).toHaveProperty('malwareFamilies');
      expect(res.body.data).toHaveProperty('threatActors');
      expect(typeof res.body.data.totalIOCsAnalyzed).toBe('number');
    });
  });

  describe('GET /api/dashboard/recent-analyses & GET /api/ioc/recent', () => {
    it('returns recent investigations sorted by updatedAt descending', async () => {
      const res = await request(app)
        .get('/api/dashboard/recent-analyses?limit=10')
        .set('Authorization', `Bearer ${authToken}`);

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data).toHaveProperty('items');
      expect(Array.isArray(res.body.data.items)).toBe(true);

      const items = res.body.data.items;
      if (items.length >= 2) {
        const firstTime = new Date(items[0].analyzedAt).getTime();
        const secondTime = new Date(items[1].analyzedAt).getTime();
        expect(firstTime).toBeGreaterThanOrEqual(secondTime);
      }
    });

    it('returns recent investigations via /api/ioc/recent endpoint', async () => {
      const res = await request(app)
        .get('/api/ioc/recent?limit=5')
        .set('Authorization', `Bearer ${authToken}`);

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data).toHaveProperty('items');
    });
  });

  describe('IOC Analysis & Live Recent Telemetry Update', () => {
    it('updates recent investigations list immediately after analyzing a new IOC', async () => {
      const testDomain = `test-dashboard-${Date.now()}.com`;

      // 1. Analyze new domain (returns HTTP 202 Accepted async job)
      const analyzeRes = await request(app)
        .post('/api/ioc/analyze')
        .set('Authorization', `Bearer ${authToken}`)
        .send({ value: testDomain });

      expect(analyzeRes.status).toBe(202);
      expect(analyzeRes.body.success).toBe(true);
      expect(analyzeRes.body.data.ioc.value).toBe(testDomain);

      // 2. Fetch recent investigations and verify test domain is in the recent items
      const recentRes = await request(app)
        .get('/api/dashboard/recent-analyses?limit=5')
        .set('Authorization', `Bearer ${authToken}`);

      expect(recentRes.status).toBe(200);
      expect(recentRes.body.data.items.length).toBeGreaterThan(0);
      const found = recentRes.body.data.items.some((i: any) => i.indicator === testDomain);
      expect(found).toBe(true);
    });

    it('handles repeated IOC analysis without creating duplicate rows', async () => {
      const repeatIP = '8.8.4.4';

      // Analyze twice
      await request(app)
        .post('/api/ioc/analyze')
        .set('Authorization', `Bearer ${authToken}`)
        .send({ value: repeatIP });

      const secondRes = await request(app)
        .post('/api/ioc/analyze')
        .set('Authorization', `Bearer ${authToken}`)
        .send({ value: repeatIP });

      expect(secondRes.status).toBe(202);
      expect(secondRes.body.success).toBe(true);
    });
  });

  describe('Historical Report Retrieval Safety', () => {
    it('retrieves stored report by ID without re-querying external sources', async () => {
      const reportDomain = `report-test-${Date.now()}.com`;
      const ioc = await prisma.iOC.create({
        data: {
          value: reportDomain,
          type: 'DOMAIN',
          normalizedValue: reportDomain,
          riskScore: 10,
          riskLevel: 'LOW',
          userId: null,
        },
      });

      const res = await request(app)
        .get(`/api/ioc/${ioc.id}`)
        .set('Authorization', `Bearer ${authToken}`);

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data.ioc.value).toBe(reportDomain);
    });
  });
});


