import { describe, it, expect, beforeAll } from 'vitest';
import request from 'supertest';
import { createApp } from '../../src/app.js';
import { Express } from 'express';

describe('AI Threat Intelligence Layer Integration Tests (/api/ai/*)', { timeout: 60000 }, () => {
  let app: Express;
  let authToken: string;
  let testIocId: string;
  const testIocValue = `test-ai-${Date.now()}.com`;

  beforeAll(async () => {
    app = createApp();

    const reg = await request(app).post('/api/auth/register').send({
      name: 'AI Integration Tester',
      email: `ai_tester_${Date.now()}@cyber-soc.io`,
      password: 'TestPassword123!',
      role: 'ANALYST',
    });
    authToken = reg.body.data.token;

    // Create an IOC record first via existing Phase 1 endpoint
    const res = await request(app)
      .post('/api/ioc/analyze')
      .set('Authorization', `Bearer ${authToken}`)
      .send({ value: testIocValue });

    expect(res.status).toBe(202);
    expect(res.body.success).toBe(true);
    testIocId = res.body.data.investigationId;
    expect(testIocId).toBeDefined();
  });

  it('POST /api/ai/summary - should return AI threat summary and confidence', async () => {
    const res = await request(app)
      .post('/api/ai/summary')
      .set('Authorization', `Bearer ${authToken}`)
      .send({ investigationId: testIocId });

    expect(res.status).toBe(200);
    expect(res.body.success).toBe(true);
    expect(res.body.data.summary).toBeDefined();
    expect(Array.isArray(res.body.data.keyFindings)).toBe(true);
    expect(['HIGH', 'MEDIUM', 'LOW']).toContain(res.body.data.confidence);
  });

  it('POST /api/ai/explain - should return detailed evidence explanation', async () => {
    const res = await request(app)
      .post('/api/ai/explain')
      .set('Authorization', `Bearer ${authToken}`)
      .send({ investigationId: testIocId });

    expect(res.status).toBe(200);
    expect(res.body.success).toBe(true);
    expect(res.body.data.riskAnalysis).toBeDefined();
    expect(Array.isArray(res.body.data.sourceContributions)).toBe(true);
  });

  it('POST /api/ai/recommendations - should return defensive analyst actions', async () => {
    const res = await request(app)
      .post('/api/ai/recommendations')
      .set('Authorization', `Bearer ${authToken}`)
      .send({ investigationId: testIocId });

    expect(res.status).toBe(200);
    expect(res.body.success).toBe(true);
    expect(Array.isArray(res.body.data.recommendations)).toBe(true);
    expect(res.body.data.recommendations.length).toBeGreaterThan(0);
    expect(res.body.data.recommendations[0].priority).toBeDefined();
    expect(res.body.data.recommendations[0].action).toBeDefined();
  });

  it('POST /api/ai/analyze - should return full AI threat intelligence payload', async () => {
    const res = await request(app)
      .post('/api/ai/analyze')
      .set('Authorization', `Bearer ${authToken}`)
      .send({ investigationId: testIocId });

    expect(res.status).toBe(200);
    expect(res.body.success).toBe(true);
    expect(res.body.data.summary).toBeDefined();
    expect(res.body.data.explanation).toBeDefined();
    expect(res.body.data.recommendations).toBeDefined();
  });

  it('POST /api/ai/summary - should return 400 when investigationId is missing', async () => {
    const res = await request(app)
      .post('/api/ai/summary')
      .set('Authorization', `Bearer ${authToken}`)
      .send({});

    expect(res.status).toBe(400);
    expect(res.body.success).toBe(false);
  });

  it('POST /api/ai/summary - should return 404 for non-existent investigation ID', async () => {
    const res = await request(app)
      .post('/api/ai/summary')
      .set('Authorization', `Bearer ${authToken}`)
      .send({ investigationId: 'non-existent-uuid-99999' });

    expect(res.status).toBe(404);
    expect(res.body.success).toBe(false);
  });
});
