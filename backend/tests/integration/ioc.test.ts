import { describe, it, expect, beforeAll } from 'vitest';
import request from 'supertest';
import { createApp } from '../../src/app.js';
import { processIOCAnalysisJob } from '../../src/jobs/worker.js';

describe('IOC API Endpoints', () => {
  const app = createApp();
  let authToken: string;
  let userId: string;

  beforeAll(async () => {
    const reg = await request(app).post('/api/auth/register').send({
      name: 'IOC Tester',
      email: `ioc_tester_${Date.now()}@cyber-soc.io`,
      password: 'TestPassword123!',
      role: 'ANALYST',
    });
    authToken = reg.body.data.token;
    userId = reg.body.data.user.id;
  });

  describe('POST /api/ioc/analyze', () => {
    it('should reject missing value', async () => {
      const res = await request(app)
        .post('/api/ioc/analyze')
        .set('Authorization', `Bearer ${authToken}`)
        .send({});
      expect(res.status).toBe(400);
      expect(res.body.success).toBe(false);
      expect(res.body.error.code).toBe('VALIDATION_ERROR');
    });

    it('should return INVALID_IOC error for unrecognized input', async () => {
      const res = await request(app)
        .post('/api/ioc/analyze')
        .set('Authorization', `Bearer ${authToken}`)
        .send({
          value: 'invalid indicator format 123',
        });

      expect(res.status).toBe(400);
      expect(res.body.success).toBe(false);
      expect(res.body.error.code).toBe('INVALID_IOC');
      expect(res.body.error.message).toBe('Unable to identify the supplied indicator');
    });

    it('should analyze and accept valid IPv4 address', async () => {
      const res = await request(app)
        .post('/api/ioc/analyze')
        .set('Authorization', `Bearer ${authToken}`)
        .send({
          value: '8.8.8.8',
        });

      expect(res.status).toBe(202);
      expect(res.body.success).toBe(true);
      expect(res.body.data.jobId).toBeDefined();

      const detailRes = await request(app)
        .get(`/api/ioc/${res.body.data.investigationId}`)
        .set('Authorization', `Bearer ${authToken}`);

      expect(detailRes.status).toBe(200);
      expect(detailRes.body.data.ioc.value).toBe('8.8.8.8');
      expect(detailRes.body.data.ioc.type).toBe('IPv4');
    });

    it('should analyze and accept valid Domain indicator', async () => {
      const res = await request(app)
        .post('/api/ioc/analyze')
        .set('Authorization', `Bearer ${authToken}`)
        .send({
          value: 'example.com',
        });

      expect(res.status).toBe(202);
      expect(res.body.success).toBe(true);
      expect(res.body.data.jobId).toBeDefined();

      const detailRes = await request(app)
        .get(`/api/ioc/${res.body.data.investigationId}`)
        .set('Authorization', `Bearer ${authToken}`);

      expect(detailRes.status).toBe(200);
      expect(detailRes.body.data.ioc.type).toBe('DOMAIN');
    });

    it('should analyze and accept valid URL indicator', async () => {
      const res = await request(app)
        .post('/api/ioc/analyze')
        .set('Authorization', `Bearer ${authToken}`)
        .send({
          value: 'https://example.com/login',
        });

      expect(res.status).toBe(202);
      expect(res.body.success).toBe(true);
      expect(res.body.data.jobId).toBeDefined();

      const detailRes = await request(app)
        .get(`/api/ioc/${res.body.data.investigationId}`)
        .set('Authorization', `Bearer ${authToken}`);

      expect(detailRes.status).toBe(200);
      expect(detailRes.body.data.ioc.type).toBe('URL');
    });

    it('should analyze and accept valid CVE identifier', async () => {
      const res = await request(app)
        .post('/api/ioc/analyze')
        .set('Authorization', `Bearer ${authToken}`)
        .send({
          value: 'CVE-2024-1234',
        });

      expect(res.status).toBe(202);
      expect(res.body.success).toBe(true);
      expect(res.body.data.jobId).toBeDefined();

      const detailRes = await request(app)
        .get(`/api/ioc/${res.body.data.investigationId}`)
        .set('Authorization', `Bearer ${authToken}`);

      expect(detailRes.status).toBe(200);
      expect(detailRes.body.data.ioc.type).toBe('CVE');
    });

    it('should handle duplicate IOC analysis by incrementing analysisCount', async () => {
      const duplicateTarget = `dup-ioc-${Date.now()}.com`;

      const res1 = await request(app)
        .post('/api/ioc/analyze')
        .set('Authorization', `Bearer ${authToken}`)
        .send({
          value: duplicateTarget,
        });

      await processIOCAnalysisJob({
        jobId: res1.body.data.jobId,
        userId,
        investigationId: res1.body.data.investigationId,
        iocId: res1.body.data.iocId,
        indicator: duplicateTarget,
        type: 'DOMAIN',
      });

      const detailRes1 = await request(app)
        .get(`/api/ioc/${res1.body.data.investigationId}`)
        .set('Authorization', `Bearer ${authToken}`);
      const count1 = detailRes1.body.data.ioc.analysisCount;

      const res2 = await request(app)
        .post('/api/ioc/analyze')
        .set('Authorization', `Bearer ${authToken}`)
        .send({
          value: duplicateTarget,
        });

      await processIOCAnalysisJob({
        jobId: res2.body.data.jobId,
        userId,
        investigationId: res2.body.data.investigationId,
        iocId: res2.body.data.iocId,
        indicator: duplicateTarget,
        type: 'DOMAIN',
      });

      const detailRes2 = await request(app)
        .get(`/api/ioc/${res2.body.data.investigationId}`)
        .set('Authorization', `Bearer ${authToken}`);
      const count2 = detailRes2.body.data.ioc.analysisCount;

      expect(count2).toBeGreaterThan(count1);
    }, 90000);
  });

  describe('GET /api/ioc', () => {
    it('should retrieve paginated list of IOCs', async () => {
      const res = await request(app)
        .get('/api/ioc?page=1&limit=10')
        .set('Authorization', `Bearer ${authToken}`);

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data.items).toBeDefined();
      expect(Array.isArray(res.body.data.items)).toBe(true);
      expect(res.body.data.pagination).toBeDefined();
      expect(res.body.data.pagination.page).toBe(1);
      expect(res.body.data.pagination.limit).toBe(10);
    });
  });

  describe('GET /api/ioc/:id', () => {
    it('should return 404 when IOC is not found', async () => {
      const res = await request(app)
        .get('/api/ioc/non-existent-id-12345')
        .set('Authorization', `Bearer ${authToken}`);

      expect(res.status).toBe(404);
      expect(res.body.success).toBe(false);
      expect(res.body.error.code).toBe('IOC_NOT_FOUND');
      expect(res.body.error.message).toBe('IOC record not found');
    });
  });
});
