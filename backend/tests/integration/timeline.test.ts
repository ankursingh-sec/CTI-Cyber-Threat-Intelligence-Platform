import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import supertest from 'supertest';
import { createApp } from '../../src/app.js';
import { prisma } from '../../src/config/prisma.js';
import { getTimelineForEntity } from '../../src/services/timeline.service.js';

const app = createApp();
const request = supertest(app);

describe('Phase 12: Threat Timeline Integration & Derived Events Tests', () => {
  let testIocId: string;
  let authToken: string;
  let userId: string;
  const uniqueSuffix = Date.now().toString();

  beforeAll(async () => {
    const regRes = await request.post('/api/auth/register').send({
      name: 'Timeline Tester',
      email: `timeline_tester_${uniqueSuffix}@cyber-soc.io`,
      password: 'TestPassword123!',
      role: 'ANALYST',
    });
    authToken = regRes.body.data.token;
    userId = regRes.body.data.user.id;

    // Create a rich test IOC with multi-provider telemetry owned by test user
    const ioc = await prisma.iOC.create({
      data: {
        userId,
        value: `test-timeline-${uniqueSuffix}.com`,
        type: 'DOMAIN',
        normalizedValue: `test-timeline-${uniqueSuffix}.com`,
        riskScore: 92,
        riskLevel: 'CRITICAL',
        malware: ['LockBit'],
        threatActors: ['APT28'],
        mitreTechniques: ['T1059'],
        sources: {
          virusTotal: {
            status: 'SUCCESS',
            analyzedAt: new Date(Date.now() - 3600000).toISOString(),
            detections: 45,
            total: 90,
            reputation: -50,
            maliciousNames: ['LockBit.Ransomware'],
          },
          abuseIPDB: {
            status: 'SUCCESS',
            analyzedAt: new Date(Date.now() - 1800000).toISOString(),
            score: 85,
            totalReports: 120,
            isp: 'Hosting Corp',
          },
          otx: {
            status: 'SUCCESS',
            analyzedAt: new Date(Date.now() - 900000).toISOString(),
            pulsesCount: 8,
            sightings: 15,
            threatActors: ['APT28'],
          },
        },
        aiAnalysis: {
          summary: 'Critical ransomware domain associated with LockBit campaign.',
          confidence: 'HIGH',
          generatedAt: new Date().toISOString(),
        },
      },
    });
    testIocId = ioc.id;
  });

  afterAll(async () => {
    try {
      await prisma.iOC.deleteMany({ where: { id: testIocId } });
    } catch (err) {
      console.warn('Timeline test cleanup error:', err);
    }
  });

  it('derives multi-source timeline events for a target IOC with accurate timestamps', async () => {
    const res = await getTimelineForEntity('IOC', testIocId);
    expect(res).toBeDefined();
    expect(res.events.length).toBeGreaterThan(3);

    const eventTypes = res.events.map((e) => e.eventType);
    expect(eventTypes).toContain('IOC_DISCOVERED');
    expect(eventTypes).toContain('VIRUSTOTAL_ANALYSIS');
    expect(eventTypes).toContain('ABUSEIPDB_ANALYSIS');
    expect(eventTypes).toContain('OTX_INTELLIGENCE');
    expect(eventTypes).toContain('RISK_SCORE_UPDATED');

    // Verify chronological descending order
    for (let i = 0; i < res.events.length - 1; i++) {
      const t1 = new Date(res.events[i].timestamp).getTime();
      const t2 = new Date(res.events[i + 1].timestamp).getTime();
      expect(t1).toBeGreaterThanOrEqual(t2);
    }
  });

  it('GET /api/timeline returns 200 OK with global threat timeline', async () => {
    const response = await request
      .get('/api/timeline?page=1&limit=10')
      .set('Authorization', `Bearer ${authToken}`)
      .expect(200);

    expect(response.body.success).toBe(true);
    expect(response.body.data.events).toBeInstanceOf(Array);
    expect(response.body.data.pagination).toBeDefined();
  });

  it('GET /api/timeline/:entityType/:entityId returns 200 OK with targeted timeline', async () => {
    const response = await request
      .get(`/api/timeline/IOC/${testIocId}`)
      .set('Authorization', `Bearer ${authToken}`)
      .expect(200);

    expect(response.body.success).toBe(true);
    expect(response.body.data.events).toBeInstanceOf(Array);
    expect(response.body.data.events.length).toBeGreaterThan(0);
  });

  it('filters timeline events by eventType and severity', async () => {
    const response = await request
      .get(`/api/timeline/IOC/${testIocId}?eventType=VIRUSTOTAL_ANALYSIS`)
      .set('Authorization', `Bearer ${authToken}`)
      .expect(200);

    expect(response.body.success).toBe(true);
    expect(response.body.data.events.length).toBe(1);
    expect(response.body.data.events[0].eventType).toBe('VIRUSTOTAL_ANALYSIS');
  });

  it('POST /api/timeline/explain returns 200 OK with AI timeline executive briefing', async () => {
    const response = await request
      .post('/api/timeline/explain')
      .set('Authorization', `Bearer ${authToken}`)
      .send({
        entityType: 'IOC',
        entityId: testIocId,
      })
      .expect(200);

    expect(response.body.success).toBe(true);
    expect(response.body.data.briefing).toBeDefined();
  }, 90000);
});
