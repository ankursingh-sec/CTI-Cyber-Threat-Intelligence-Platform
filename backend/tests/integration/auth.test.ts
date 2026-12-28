import { describe, it, expect } from 'vitest';
import request from 'supertest';
import { createApp } from '../../src/app.js';

describe('Auth Endpoints', () => {
  const app = createApp();

  describe('POST /api/auth/register', () => {
    it('should validate invalid email address', async () => {
      const res = await request(app).post('/api/auth/register').send({
        name: 'Analyst One',
        email: 'invalid-email',
        password: 'password123',
      });

      expect(res.status).toBe(400);
      expect(res.body.success).toBe(false);
      expect(res.body.error.code).toBe('VALIDATION_ERROR');
    });

    it('should validate short password', async () => {
      const res = await request(app).post('/api/auth/register').send({
        name: 'Analyst One',
        email: 'analyst@cti.org',
        password: '123',
      });

      expect(res.status).toBe(400);
      expect(res.body.success).toBe(false);
      expect(res.body.error.code).toBe('VALIDATION_ERROR');
    });
  });

  describe('POST /api/auth/login', () => {
    it('should return validation error when password missing', async () => {
      const res = await request(app).post('/api/auth/login').send({
        email: 'analyst@cti.org',
      });

      expect(res.status).toBe(400);
      expect(res.body.success).toBe(false);
      expect(res.body.error.code).toBe('VALIDATION_ERROR');
    });
  });

  describe('GET /api/auth/me', () => {
    it('should return 401 UNAUTHORIZED when Bearer token is missing', async () => {
      const res = await request(app).get('/api/auth/me');

      expect(res.status).toBe(401);
      expect(res.body.success).toBe(false);
      expect(res.body.error.code).toBe('UNAUTHORIZED');
    });
  });
});
