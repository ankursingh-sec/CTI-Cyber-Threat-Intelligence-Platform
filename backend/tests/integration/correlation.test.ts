import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import supertest from 'supertest';
import { createApp } from '../../src/app.js';
import { prisma } from '../../src/config/prisma.js';
import {
  correlateIOCAllEntities,
  getCorrelationGraph,
  getCorrelationPivotSummary,
  upsertRelationship,
} from '../../src/services/correlation.service.js';

const app = createApp();
const request = supertest(app);

describe('Phase 11: Advanced Correlation Engine & Relationship Graph Integration Tests', () => {
  let testIocId: string;
  let testMalwareId: string;
  let testActorId: string;
  let authToken: string;
  let userId: string;
  const uniqueSuffix = Date.now().toString();

  beforeAll(async () => {
    const regRes = await request.post('/api/auth/register').send({
      name: 'Correlation Tester',
      email: `correlation_tester_${uniqueSuffix}@cyber-soc.io`,
      password: 'TestPassword123!',
      role: 'ANALYST',
    });
    authToken = regRes.body.data.token;
    userId = regRes.body.data.user.id;

    // 1. Create a test IOC owned by test user
    const ioc = await prisma.iOC.create({
      data: {
        userId,
        value: `test-correlation-${uniqueSuffix}.com`,
        type: 'DOMAIN',
        normalizedValue: `test-correlation-${uniqueSuffix}.com`,
        riskScore: 85,
        riskLevel: 'HIGH',
        malware: ['Emotet'],
        threatActors: ['APT28'],
        mitreTechniques: ['T1059'],
        sources: {},
      },
    });
    testIocId = ioc.id;

    // 2. Create a test Malware Family
    const malware = await prisma.malwareFamily.create({
      data: {
        name: `Emotet-${uniqueSuffix}`,
        family: 'Emotet',
        type: 'Trojan',
        severity: 'CRITICAL',
        description: 'Test malware family for correlation tests.',
      },
    });
    testMalwareId = malware.id;

    // 3. Create a test Threat Actor
    const actor = await prisma.threatActor.create({
      data: {
        name: `APT28-${uniqueSuffix}`,
        aliases: [`Fancy Bear ${uniqueSuffix}`],
        riskLevel: 'HIGH',
        origin: 'Eastern Europe',
      },
    });
    testActorId = actor.id;
  });

  afterAll(async () => {
    // Clean up test records
    try {
      await prisma.correlationRelationship.deleteMany({
        where: {
          OR: [
            { sourceEntityId: testIocId },
            { targetEntityId: testIocId },
            { sourceEntityId: testMalwareId },
            { targetEntityId: testMalwareId },
            { sourceEntityId: testActorId },
            { targetEntityId: testActorId },
          ],
        },
      });

      await prisma.iOC.deleteMany({ where: { id: testIocId } });
      await prisma.malwareFamily.deleteMany({ where: { id: testMalwareId } });
      await prisma.threatActor.deleteMany({ where: { id: testActorId } });
    } catch (err) {
      console.warn('Cleanup error:', err);
    }
  });

  it('upserts correlation relationship without creating duplicate records', async () => {
    const rel1 = await upsertRelationship({
      sourceEntityType: 'IOC',
      sourceEntityId: testIocId,
      targetEntityType: 'MALWARE',
      targetEntityId: testMalwareId,
      relationshipType: 'ASSOCIATED_WITH',
      confidence: 'MEDIUM',
      evidence: 'Initial VirusTotal match',
      source: 'VirusTotal',
    });

    expect(rel1).not.toBeNull();
    expect(rel1?.confidence).toBe('MEDIUM');

    // Re-upsert with stronger confidence
    const rel2 = await upsertRelationship({
      sourceEntityType: 'IOC',
      sourceEntityId: testIocId,
      targetEntityType: 'MALWARE',
      targetEntityId: testMalwareId,
      relationshipType: 'ASSOCIATED_WITH',
      confidence: 'VERY_HIGH',
      evidence: 'AlienVault OTX independent confirmation',
      source: 'AlienVault OTX',
    });

    expect(rel2?.id).toBe(rel1?.id);
    expect(rel2?.confidence).toBe('VERY_HIGH');
    expect(rel2?.evidence).toContain('Initial VirusTotal match');
    expect(rel2?.evidence).toContain('AlienVault OTX independent confirmation');
  });

  it('correlates IOC across all CTI entity models deterministically', async () => {
    await correlateIOCAllEntities(testIocId);

    const pivots = await getCorrelationPivotSummary('IOC', testIocId);
    expect(pivots).toBeDefined();
    expect(pivots.rootEntity.id).toBe(testIocId);
    expect(pivots.pivots.length).toBeGreaterThan(0);

    const hasMitre = pivots.pivots.some((p: any) => p.targetEntity.entityType === 'MITRE');
    expect(hasMitre).toBe(true);
  });

  it('generates multi-hop graph topology up to specified depth', async () => {
    const graph = await getCorrelationGraph({
      entityType: 'IOC',
      entityId: testIocId,
      depth: 2,
    });

    expect(graph).toBeDefined();
    expect(graph.nodes.length).toBeGreaterThan(0);
    expect(graph.edges.length).toBeGreaterThan(0);
    expect(graph.stats.totalNodes).toBe(graph.nodes.length);
  });

  it('GET /api/correlation/:entityType/:entityId returns 200 OK with pivot summary', async () => {
    const response = await request
      .get(`/api/correlation/IOC/${testIocId}`)
      .set('Authorization', `Bearer ${authToken}`)
      .expect(200);

    expect(response.body.success).toBe(true);
    expect(response.body.data.rootEntity.id).toBe(testIocId);
    expect(response.body.data.counts).toBeDefined();
  });

  it('GET /api/correlation/graph/:entityType/:entityId returns 200 OK with graph data', async () => {
    const response = await request
      .get(`/api/correlation/graph/IOC/${testIocId}?depth=2&minConfidence=LOW`)
      .set('Authorization', `Bearer ${authToken}`)
      .expect(200);

    expect(response.body.success).toBe(true);
    expect(response.body.data.nodes).toBeInstanceOf(Array);
    expect(response.body.data.edges).toBeInstanceOf(Array);
    expect(response.body.data.stats).toBeDefined();
  });

  it('POST /api/correlation/explain returns 200 OK with AI correlation briefing', async () => {
    const response = await request
      .post('/api/correlation/explain')
      .set('Authorization', `Bearer ${authToken}`)
      .send({
        entityType: 'IOC',
        entityId: testIocId,
        depth: 1,
      })
      .expect(200);

    expect(response.body.success).toBe(true);
    expect(response.body.data.briefing).toBeDefined();
  });
});
