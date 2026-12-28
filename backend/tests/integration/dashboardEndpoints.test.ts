import { describe, it, expect, beforeAll } from 'vitest';
import request from 'supertest';
import { createApp } from '../../src/app.js';
import { Express } from 'express';

describe('Dashboard, Threat Actors, Malware, Reports, Timeline & User Profile Endpoints', () => {
  let app: Express;
  let authToken: string;

  beforeAll(async () => {
    app = createApp();
    const reg = await request(app).post('/api/auth/register').send({
      name: 'Integration Test User',
      email: `integration_${Date.now()}@cyber-soc.io`,
      password: 'TestPassword123!',
      role: 'ANALYST',
    });
    authToken = reg.body.data.token;
  });

  it('GET /api/dashboard/top-threats - should return 200 OK with top threats', async () => {
    const res = await request(app)
      .get('/api/dashboard/top-threats')
      .set('Authorization', `Bearer ${authToken}`);
    expect(res.status).toBe(200);
    expect(res.body.success).toBe(true);
    expect(Array.isArray(res.body.data)).toBe(true);
  });

  it('GET /api/dashboard/activity-chart - should return 200 OK with activity chart', async () => {
    const res = await request(app)
      .get('/api/dashboard/activity-chart')
      .set('Authorization', `Bearer ${authToken}`);
    expect(res.status).toBe(200);
    expect(res.body.success).toBe(true);
    expect(Array.isArray(res.body.data)).toBe(true);
  });

  it('GET /api/dashboard/alerts - should return 200 OK with latest alerts', async () => {
    const res = await request(app)
      .get('/api/dashboard/alerts')
      .set('Authorization', `Bearer ${authToken}`);
    expect(res.status).toBe(200);
    expect(res.body.success).toBe(true);
    expect(Array.isArray(res.body.data)).toBe(true);
  });

  it('GET /api/threat-actors - should return 200 OK with threat actors list', async () => {
    const res = await request(app)
      .get('/api/threat-actors')
      .set('Authorization', `Bearer ${authToken}`);
    expect(res.status).toBe(200);
    expect(res.body.success).toBe(true);
    expect(Array.isArray(res.body.data)).toBe(true);
  });

  it('GET /api/malware - should return 200 OK with malware list', async () => {
    const res = await request(app)
      .get('/api/malware')
      .set('Authorization', `Bearer ${authToken}`);
    expect(res.status).toBe(200);
    expect(res.body.success).toBe(true);
    expect(Array.isArray(res.body.data)).toBe(true);
  });

  it('GET /api/reports - should return 200 OK with threat reports list', async () => {
    const res = await request(app)
      .get('/api/reports')
      .set('Authorization', `Bearer ${authToken}`);
    expect(res.status).toBe(200);
    expect(res.body.success).toBe(true);
    expect(Array.isArray(res.body.data)).toBe(true);
  });

  it('GET /api/timeline - should return 200 OK with timeline events', async () => {
    const res = await request(app)
      .get('/api/timeline')
      .set('Authorization', `Bearer ${authToken}`);
    expect(res.status).toBe(200);
    expect(res.body.success).toBe(true);
    expect(Array.isArray(res.body.data.events)).toBe(true);
  });

  it('GET /api/user/profile - should return 200 OK with user profile', async () => {
    const res = await request(app)
      .get('/api/user/profile')
      .set('Authorization', `Bearer ${authToken}`);
    expect(res.status).toBe(200);
    expect(res.body.success).toBe(true);
    expect(res.body.data.user.name).toBeDefined();
  });

  it('GET /api/cves - should return 200 OK with CVE vulnerabilities list', async () => {
    const res = await request(app)
      .get('/api/cves')
      .set('Authorization', `Bearer ${authToken}`);
    expect(res.status).toBe(200);
    expect(res.body.success).toBe(true);
    expect(Array.isArray(res.body.data)).toBe(true);
  });
});
