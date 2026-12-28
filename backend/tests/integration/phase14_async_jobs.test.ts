import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import request from 'supertest';
import { createApp } from '../../src/app.js';
import { prisma } from '../../src/config/prisma.js';
import { processIOCAnalysisJob } from '../../src/jobs/worker.js';

const app = createApp();

describe('Phase 14: Redis + BullMQ Background Jobs & Asynchronous CTI Processing', () => {
  let userAToken: string;
  let userAId: string;
  let userBToken: string;
  let userBId: string;
  let viewerToken: string;

  beforeAll(async () => {
    await prisma.$connect();

    // Register User A (ANALYST)
    const resA = await request(app).post('/api/auth/register').send({
      name: 'Phase14 User A',
      email: `p14_usera_${Date.now()}@cti.org`,
      password: 'Password123!',
      role: 'ANALYST',
    });
    userAToken = resA.body.data.token;
    userAId = resA.body.data.user.id;

    // Register User B (ANALYST)
    const resB = await request(app).post('/api/auth/register').send({
      name: 'Phase14 User B',
      email: `p14_userb_${Date.now()}@cti.org`,
      password: 'Password123!',
      role: 'ANALYST',
    });
    userBToken = resB.body.data.token;
    userBId = resB.body.data.user.id;

    // Register Viewer User (VIEWER)
    const resV = await request(app).post('/api/auth/register').send({
      name: 'Phase14 Viewer',
      email: `p14_viewer_${Date.now()}@cti.org`,
      password: 'Password123!',
      role: 'VIEWER',
    });
    viewerToken = resV.body.data.token;
  });

  afterAll(async () => {
    await prisma.$disconnect();
  });

  describe('1. Asynchronous API Response (HTTP 202 Accepted)', () => {
    it('returns HTTP 202 Accepted immediately with jobId, investigationId, and status QUEUED', async () => {
      const targetIOC = `async-target-${Date.now()}.com`;

      const res = await request(app)
        .post('/api/ioc/analyze')
        .set('Authorization', `Bearer ${userAToken}`)
        .send({ value: targetIOC });

      expect(res.status).toBe(202);
      expect(res.body.success).toBe(true);
      expect(res.body.data).toBeDefined();
      expect(res.body.data.jobId).toBeDefined();
      expect(res.body.data.investigationId).toBeDefined();
      expect(res.body.data.iocId).toBeDefined();
      expect(res.body.data.status).toBe('QUEUED');
    });

    it('rejects analysis requests from unauthenticated clients with 401 Unauthorized', async () => {
      const res = await request(app)
        .post('/api/ioc/analyze')
        .send({ value: '8.8.8.8' });

      expect(res.status).toBe(401);
    });

    it('rejects analysis requests from VIEWER role with 403 Forbidden', async () => {
      const res = await request(app)
        .post('/api/ioc/analyze')
        .set('Authorization', `Bearer ${viewerToken}`)
        .send({ value: '8.8.8.8' });

      expect(res.status).toBe(403);
      expect(res.body.error.code).toBe('FORBIDDEN');
    });
  });

  describe('2. Job Ownership & IDOR Protection', () => {
    let userAJobId: string;

    beforeAll(async () => {
      const res = await request(app)
        .post('/api/ioc/analyze')
        .set('Authorization', `Bearer ${userAToken}`)
        .send({ value: `idor-job-${Date.now()}.org` });

      userAJobId = res.body.data.jobId;
    });

    it('allows User A to fetch their own job status via GET /api/jobs/:jobId', async () => {
      const res = await request(app)
        .get(`/api/jobs/${userAJobId}`)
        .set('Authorization', `Bearer ${userAToken}`);

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data.jobId).toBe(userAJobId);
      expect(res.body.data.status).toBeDefined();
    });

    it('IDOR PROTECTION: User B CANNOT fetch User A job status (returns 404 Not Found)', async () => {
      const res = await request(app)
        .get(`/api/jobs/${userAJobId}`)
        .set('Authorization', `Bearer ${userBToken}`);

      expect(res.status).toBe(404);
      expect(res.body.error.code).toBe('JOB_NOT_FOUND');
    });

    it('rejects unauthenticated requests to job status endpoint with 401 Unauthorized', async () => {
      const res = await request(app).get(`/api/jobs/${userAJobId}`);
      expect(res.status).toBe(401);
    });
  });

  describe('3. Asynchronous Worker Processing & State Lifecycle', () => {
    it('worker processes queued job from QUEUED to COMPLETED', async () => {
      const targetIOC = `1.1.1.${Math.floor(Math.random() * 200 + 10)}`;

      const submitRes = await request(app)
        .post('/api/ioc/analyze')
        .set('Authorization', `Bearer ${userAToken}`)
        .send({ value: targetIOC });

      const { jobId, investigationId, iocId } = submitRes.body.data;

      // Execute worker process directly
      await processIOCAnalysisJob({
        jobId,
        userId: userAId,
        investigationId,
        iocId,
        indicator: targetIOC,
        type: 'IPv4',
      });

      // Verify job database record reached COMPLETED status
      const jobRecord = await prisma.analysisJob.findUnique({ where: { id: jobId } });
      expect(jobRecord).toBeDefined();
      expect(['COMPLETED', 'COMPLETED_WITH_WARNINGS']).toContain(jobRecord?.status);
      expect(jobRecord?.progress).toBe(100);
      expect(jobRecord?.completedAt).toBeDefined();

      // Verify investigation was updated
      const invRecord = await prisma.investigation.findUnique({ where: { id: investigationId } });
      expect(invRecord?.status).toBe('ACTIVE');
      expect(invRecord?.iocId).toBeDefined();
    }, 120000);
  });

  describe('4. Idempotency & Re-run Isolation', () => {
    it('running worker job twice on same IOC does not create duplicate investigations or timeline events', async () => {
      const sharedTarget = `idempotent-test-${Date.now()}.com`;

      const submitRes = await request(app)
        .post('/api/ioc/analyze')
        .set('Authorization', `Bearer ${userAToken}`)
        .send({ value: sharedTarget });

      const { jobId, investigationId, iocId } = submitRes.body.data;

      // First run
      await processIOCAnalysisJob({
        jobId,
        userId: userAId,
        investigationId,
        iocId,
        indicator: sharedTarget,
        type: 'DOMAIN',
      });

      const invCountFirst = await prisma.investigation.count({
        where: { userId: userAId, ioc: { value: sharedTarget } },
      });

      // Second run (simulating job retry)
      await processIOCAnalysisJob({
        jobId,
        userId: userAId,
        investigationId,
        iocId,
        indicator: sharedTarget,
        type: 'DOMAIN',
      });

      const invCountSecond = await prisma.investigation.count({
        where: { userId: userAId, ioc: { value: sharedTarget } },
      });

      expect(invCountFirst).toBe(1);
      expect(invCountSecond).toBe(1);
    }, 120000);
  });

  describe('5. Shared Intelligence Baseline vs User Investigation Privacy', () => {
    it('User B analyzing same IOC reuses global IOC baseline while creating isolated User B Investigation', async () => {
      const targetIOC = `shared-global-p14-${Date.now()}.net`;

      // User A scans target
      const resA = await request(app)
        .post('/api/ioc/analyze')
        .set('Authorization', `Bearer ${userAToken}`)
        .send({ value: targetIOC });

      await processIOCAnalysisJob({
        jobId: resA.body.data.jobId,
        userId: userAId,
        investigationId: resA.body.data.investigationId,
        iocId: resA.body.data.iocId,
        indicator: targetIOC,
        type: 'DOMAIN',
      });

      // User B scans same target
      const resB = await request(app)
        .post('/api/ioc/analyze')
        .set('Authorization', `Bearer ${userBToken}`)
        .send({ value: targetIOC });

      await processIOCAnalysisJob({
        jobId: resB.body.data.jobId,
        userId: userBId,
        investigationId: resB.body.data.investigationId,
        iocId: resB.body.data.iocId,
        indicator: targetIOC,
        type: 'DOMAIN',
      });

      // Same global IOC ID is reused
      expect(resA.body.data.iocId).toBe(resB.body.data.iocId);

      // Private Investigation IDs are distinct per user
      expect(resA.body.data.investigationId).not.toBe(resB.body.data.investigationId);

      // IDOR protection: User B cannot access User A's job status
      const idorCheck = await request(app)
        .get(`/api/jobs/${resA.body.data.jobId}`)
        .set('Authorization', `Bearer ${userBToken}`);

      expect(idorCheck.status).toBe(404);
    }, 120000);
  });
});
