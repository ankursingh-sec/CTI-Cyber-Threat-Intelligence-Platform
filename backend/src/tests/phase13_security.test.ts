import { describe, it, expect, beforeAll } from 'vitest';
import request from 'supertest';
import { createApp } from '../app.js';
import { prisma } from '../config/prisma.js';

const app = createApp();

describe('Phase 13: Multi-User Authentication, Authorization & Data Privacy', () => {
  let userAToken: string;
  let userBToken: string;
  let adminToken: string;
  let userAId: string;
  let userBId: string;
  let adminId: string;

  const userAEmail = `analyst_a_${Date.now()}@cyber-soc.io`;
  const userBEmail = `analyst_b_${Date.now()}@cyber-soc.io`;
  const adminEmail = `admin_${Date.now()}@cyber-soc.io`;
  const defaultPassword = 'SecurePassword123!';

  beforeAll(async () => {
    await prisma.$connect();

    // 1. Register User A (ANALYST)
    const regA = await request(app).post('/api/auth/register').send({
      name: 'Analyst Alpha',
      email: userAEmail,
      password: defaultPassword,
      role: 'ANALYST',
    });
    expect(regA.status).toBe(201);
    userAToken = regA.body.data.token;
    userAId = regA.body.data.user.id;

    // 2. Register User B (ANALYST)
    const regB = await request(app).post('/api/auth/register').send({
      name: 'Analyst Beta',
      email: userBEmail,
      password: defaultPassword,
      role: 'ANALYST',
    });
    expect(regB.status).toBe(201);
    userBToken = regB.body.data.token;
    userBId = regB.body.data.user.id;

    // 3. Register Admin User then elevate via Prisma (public register forbids ADMIN self-assignment)
    const regAdmin = await request(app).post('/api/auth/register').send({
      name: 'Admin Boss',
      email: adminEmail,
      password: defaultPassword,
    });
    expect(regAdmin.status).toBe(201);
    adminId = regAdmin.body.data.user.id;
    await prisma.user.update({
      where: { id: adminId },
      data: { role: 'ADMIN' },
    });
    const adminLogin = await request(app).post('/api/auth/login').send({
      email: adminEmail,
      password: defaultPassword,
    });
    expect(adminLogin.status).toBe(200);
    adminToken = adminLogin.body.data.token;
  });

  describe('1. Authentication Security', () => {
    it('allows valid login with correct email and password', async () => {
      const res = await request(app).post('/api/auth/login').send({
        email: userAEmail,
        password: defaultPassword,
      });
      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data).toHaveProperty('token');
      expect(res.body.data.user.email).toBe(userAEmail);
    });

    it('rejects login attempt with incorrect password', async () => {
      const res = await request(app).post('/api/auth/login').send({
        email: userAEmail,
        password: 'WrongPassword!',
      });
      expect(res.status).toBe(401);
      expect(res.body.success).toBe(false);
    });

    it('rejects login attempt with unknown email', async () => {
      const res = await request(app).post('/api/auth/login').send({
        email: `nonexistent_${Date.now()}@cyber-soc.io`,
        password: defaultPassword,
      });
      expect(res.status).toBe(401);
      expect(res.body.success).toBe(false);
    });

    it('rejects protected request without Authorization Bearer header', async () => {
      const res = await request(app).get('/api/auth/me');
      expect(res.status).toBe(401);
      expect(res.body.success).toBe(false);
    });

    it('returns 401 when provided with malformed or invalid JWT token', async () => {
      const res = await request(app)
        .get('/api/auth/me')
        .set('Authorization', 'Bearer invalid-token-string-xyz');
      expect(res.status).toBe(401);
      expect(res.body.success).toBe(false);
    });

    it('rejects hardcoded legacy dev/sso bypass tokens', async () => {
      for (const bypassToken of ['dev-local-jwt-token', 'sso-enterprise-token']) {
        const res = await request(app)
          .get('/api/auth/me')
          .set('Authorization', `Bearer ${bypassToken}`);
        expect(res.status).toBe(401);
        expect(res.body.success).toBe(false);
      }
    });

    it('blocks self-registration with ADMIN role', async () => {
      const res = await request(app).post('/api/auth/register').send({
        name: 'Fake Admin',
        email: `fake_admin_${Date.now()}@cyber-soc.io`,
        password: defaultPassword,
        role: 'ADMIN',
      });
      expect(res.status).toBe(400);
      expect(res.body.success).toBe(false);
    });

    it('returns profile of authenticated user via GET /api/auth/me', async () => {
      const res = await request(app)
        .get('/api/auth/me')
        .set('Authorization', `Bearer ${userAToken}`);
      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data.user.id).toBe(userAId);
    });
  });

  describe('2. User Data Isolation & IDOR/BOLA Protection', () => {
    let userAIocId: string;
    const privateTargetA = `private-target-a-${Date.now()}.com`;

    it('User A analyzes private IOC target successfully', async () => {
      const res = await request(app)
        .post('/api/ioc/analyze')
        .set('Authorization', `Bearer ${userAToken}`)
        .send({ value: privateTargetA });

      expect(res.status).toBe(202);
      expect(res.body.success).toBe(true);
      userAIocId = res.body.data.investigationId;
      expect(userAIocId).toBeDefined();
    });

    it('User A can access own private IOC detail', async () => {
      const res = await request(app)
        .get(`/api/ioc/${userAIocId}`)
        .set('Authorization', `Bearer ${userAToken}`);

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data.ioc.id).toBeDefined();
    });

    it('IDOR PROTECTION: User B CANNOT access User A private IOC detail (returns 404)', async () => {
      const res = await request(app)
        .get(`/api/ioc/${userAIocId}`)
        .set('Authorization', `Bearer ${userBToken}`);

      // Must return 404 to prevent resource enumeration
      expect(res.status).toBe(404);
      expect(res.body.success).toBe(false);
    });

    it('IDOR PROTECTION: User B CANNOT execute AI analysis on User A private target', async () => {
      const res = await request(app)
        .post('/api/ai/summary')
        .set('Authorization', `Bearer ${userBToken}`)
        .send({ investigationId: userAIocId });

      expect(res.status).toBe(404);
      expect(res.body.success).toBe(false);
    });

    it('IDOR PROTECTION: User B CANNOT access correlation pivots for User A private target', async () => {
      const res = await request(app)
        .get(`/api/correlation/IOC/${userAIocId}`)
        .set('Authorization', `Bearer ${userBToken}`);

      expect(res.status).toBe(404);
      expect(res.body.success).toBe(false);
    });

    it('ADMIN User CAN access User A private resource for platform audit', async () => {
      const res = await request(app)
        .get(`/api/ioc/${userAIocId}`)
        .set('Authorization', `Bearer ${adminToken}`);

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
    });
  });

  describe('3. Role-Based Access Control (RBAC)', () => {
    it('Admin can list system users via GET /api/user/users', async () => {
      const res = await request(app)
        .get('/api/user/users')
        .set('Authorization', `Bearer ${adminToken}`);

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data.users.length).toBeGreaterThan(0);
    });

    it('Non-admin Analyst CANNOT list system users (returns 403 Forbidden)', async () => {
      const res = await request(app)
        .get('/api/user/users')
        .set('Authorization', `Bearer ${userAToken}`);

      expect(res.status).toBe(403);
      expect(res.body.success).toBe(false);
    });

    it('Admin can update user active status', async () => {
      const res = await request(app)
        .patch(`/api/user/users/${userBId}/status`)
        .set('Authorization', `Bearer ${adminToken}`)
        .send({ isActive: false });

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data.user.isActive).toBe(false);

      // Deactivated user's existing JWT must be rejected immediately
      const blockedRes = await request(app)
        .get('/api/auth/me')
        .set('Authorization', `Bearer ${userBToken}`);
      expect(blockedRes.status).toBe(403);
      expect(blockedRes.body.success).toBe(false);

      // Re-enable User B for subsequent tests
      await request(app)
        .patch(`/api/user/users/${userBId}/status`)
        .set('Authorization', `Bearer ${adminToken}`)
        .send({ isActive: true });
    });

    it('Admin cannot deactivate or demote their own account', async () => {
      const selfDeactivate = await request(app)
        .patch(`/api/user/users/${adminId}/status`)
        .set('Authorization', `Bearer ${adminToken}`)
        .send({ isActive: false });
      expect(selfDeactivate.status).toBe(400);

      const selfDemote = await request(app)
        .patch(`/api/user/users/${adminId}/status`)
        .set('Authorization', `Bearer ${adminToken}`)
        .send({ role: 'VIEWER' });
      expect(selfDemote.status).toBe(400);
    });

    it('rejects invalid role values on PATCH /api/user/users/:id/status', async () => {
      const res = await request(app)
        .patch(`/api/user/users/${userBId}/status`)
        .set('Authorization', `Bearer ${adminToken}`)
        .send({ role: 'SUPERADMIN' });
      expect(res.status).toBe(400);
      expect(res.body.success).toBe(false);
    });
  });

  describe('4. Shared Intelligence Access Verification (Regression)', () => {
    it('Authenticated users can query shared MITRE ATT&CK intelligence', async () => {
      const res = await request(app)
        .get('/api/mitre/techniques')
        .set('Authorization', `Bearer ${userAToken}`);

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
    });

    it('Authenticated users can query shared CVE vulnerability intelligence', async () => {
      const res = await request(app)
        .get('/api/cves')
        .set('Authorization', `Bearer ${userAToken}`);

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
    });

    it('Authenticated users can query shared Cybersecurity News', async () => {
      const res = await request(app)
        .get('/api/news')
        .set('Authorization', `Bearer ${userAToken}`);

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
    });
  });

  describe('5. Recent Scans Private Isolation & Shared IOC Handling', () => {

    const sharedTarget = `shared-global-target-${Date.now()}.org`;

    it('User A scans sharedTarget -> appears in User A recent scans', async () => {
      const scanRes = await request(app)
        .post('/api/ioc/analyze')
        .set('Authorization', `Bearer ${userAToken}`)
        .send({ value: sharedTarget });
      expect(scanRes.status).toBe(202);

      const recentA = await request(app)
        .get('/api/dashboard/recent-analyses')
        .set('Authorization', `Bearer ${userAToken}`);

      expect(recentA.status).toBe(200);
      const itemsA = recentA.body.data.items;
      const foundA = itemsA.find((item: any) => item.indicator === sharedTarget);
      expect(foundA).toBeDefined();
    });

    it('User B does NOT see User A scan in User B recent scans before User B scans it', async () => {
      const recentB = await request(app)
        .get('/api/dashboard/recent-analyses')
        .set('Authorization', `Bearer ${userBToken}`);

      expect(recentB.status).toBe(200);
      const itemsB = recentB.body.data.items;
      const foundB = itemsB.find((item: any) => item.indicator === sharedTarget);
      expect(foundB).toBeUndefined();
    });

    it('User B scans same sharedTarget -> reuses global IOC & creates private User B investigation in User B recent scans', async () => {
      const scanResB = await request(app)
        .post('/api/ioc/analyze')
        .set('Authorization', `Bearer ${userBToken}`)
        .send({ value: sharedTarget });
      expect(scanResB.status).toBe(202);

      const recentB = await request(app)
        .get('/api/dashboard/recent-analyses')
        .set('Authorization', `Bearer ${userBToken}`);

      expect(recentB.status).toBe(200);
      const itemsB = recentB.body.data.items;
      const foundB = itemsB.find((item: any) => item.indicator === sharedTarget);
      expect(foundB).toBeDefined();
    });
  });
});
