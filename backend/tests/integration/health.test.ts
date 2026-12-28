import { describe, it, expect } from 'vitest';
import request from 'supertest';
import { createApp } from '../../src/app.js';

describe('GET /api/health', () => {
  const app = createApp();

  it('should return health check JSON response with timestamp and database status', async () => {
    const res = await request(app).get('/api/health');

    expect(res.status).toBe(200);
    expect(res.body.success).toBe(true);
    expect(res.body.message).toBe('CTI Backend is running');
    expect(res.body.timestamp).toBeDefined();
    expect(res.body.data.database).toBeDefined();
  });

  it('GET /api/health/ready - should return readiness status including services', async () => {
    const res = await request(app).get('/api/health/ready');

    expect(res.status).toBe(200);
    expect(res.body.status).toBe('ok');
    expect(res.body.services).toBeDefined();
    expect(res.body.services.database).toBe('ok');
  });
});

