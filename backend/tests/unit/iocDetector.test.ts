import { describe, it, expect } from 'vitest';
import { detectIOC, detectAndNormalizeIOC } from '../../src/utils/iocDetector.js';

describe('IOC Detector Unit Tests', () => {
  describe('IPv4 Detection', () => {
    it('should detect valid IPv4 addresses', () => {
      expect(detectIOC('8.8.8.8')).toEqual({
        value: '8.8.8.8',
        type: 'IPv4',
        normalizedValue: '8.8.8.8',
      });

      expect(detectIOC('192.168.1.1')).toEqual({
        value: '192.168.1.1',
        type: 'IPv4',
        normalizedValue: '192.168.1.1',
      });

      expect(detectIOC('10.0.0.1')).toEqual({
        value: '10.0.0.1',
        type: 'IPv4',
        normalizedValue: '10.0.0.1',
      });
    });

    it('should reject invalid IPv4 addresses', () => {
      expect(detectIOC('999.999.999.999')).toBeNull();
      expect(detectIOC('192.168.1')).toBeNull();
      expect(detectIOC('256.1.1.1')).toBeNull();
    });
  });

  describe('IPv6 Detection', () => {
    it('should detect valid IPv6 addresses', () => {
      expect(detectIOC('::1')).toEqual({
        value: '::1',
        type: 'IPv6',
        normalizedValue: '::1',
      });

      expect(detectIOC('2001:4860:4860::8888')).toEqual({
        value: '2001:4860:4860::8888',
        type: 'IPv6',
        normalizedValue: '2001:4860:4860::8888',
      });

      expect(detectIOC('fe80::1')).toEqual({
        value: 'fe80::1',
        type: 'IPv6',
        normalizedValue: 'fe80::1',
      });
    });
  });

  describe('Domain Detection', () => {
    it('should detect and normalize domain names', () => {
      expect(detectIOC('example.com')).toEqual({
        value: 'example.com',
        type: 'DOMAIN',
        normalizedValue: 'example.com',
      });

      expect(detectIOC('EXAMPLE.COM')).toEqual({
        value: 'EXAMPLE.COM',
        type: 'DOMAIN',
        normalizedValue: 'example.com',
      });

      expect(detectIOC('sub.example.com')).toEqual({
        value: 'sub.example.com',
        type: 'DOMAIN',
        normalizedValue: 'sub.example.com',
      });
    });
  });

  describe('URL Detection', () => {
    it('should detect and normalize URLs', () => {
      expect(detectIOC('https://example.com')).toEqual({
        value: 'https://example.com',
        type: 'URL',
        normalizedValue: 'https://example.com/',
      });

      expect(detectIOC('http://example.com/login')).toEqual({
        value: 'http://example.com/login',
        type: 'URL',
        normalizedValue: 'http://example.com/login',
      });

      expect(detectIOC('https://example.com/path?a=123')).toEqual({
        value: 'https://example.com/path?a=123',
        type: 'URL',
        normalizedValue: 'https://example.com/path?a=123',
      });
    });

    it('should not classify URLs as DOMAIN', () => {
      const res = detectIOC('https://example.com');
      expect(res?.type).toBe('URL');
      expect(res?.type).not.toBe('DOMAIN');
    });
  });

  describe('Hash Detection', () => {
    it('should detect 32-character MD5 hashes', () => {
      const md5 = '44d88612fea8a8f36de82e1278abb02f';
      expect(detectIOC(md5)).toEqual({
        value: md5,
        type: 'MD5',
        normalizedValue: md5.toLowerCase(),
      });
    });

    it('should detect 40-character SHA1 hashes', () => {
      const sha1 = '2bb80d537b1da3e38bd30361aa855686bde0ba8c';
      expect(detectIOC(sha1)).toEqual({
        value: sha1,
        type: 'SHA1',
        normalizedValue: sha1.toLowerCase(),
      });
    });

    it('should detect 64-character SHA256 hashes', () => {
      const sha256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
      expect(detectIOC(sha256)).toEqual({
        value: sha256,
        type: 'SHA256',
        normalizedValue: sha256.toLowerCase(),
      });
    });
  });

  describe('CVE Detection', () => {
    it('should detect and normalize CVE identifiers', () => {
      expect(detectIOC('CVE-2024-1234')).toEqual({
        value: 'CVE-2024-1234',
        type: 'CVE',
        normalizedValue: 'CVE-2024-1234',
      });

      expect(detectIOC('cve-2024-1234')).toEqual({
        value: 'cve-2024-1234',
        type: 'CVE',
        normalizedValue: 'CVE-2024-1234',
      });

      expect(detectIOC('CVE-2023-12345')).toEqual({
        value: 'CVE-2023-12345',
        type: 'CVE',
        normalizedValue: 'CVE-2023-12345',
      });
    });
  });

  describe('Invalid IOC Detection', () => {
    it('should return null for unrecognized inputs', () => {
      expect(detectIOC('hello world')).toBeNull();
      expect(detectIOC('')).toBeNull();
    });

    it('should throw AppError with INVALID_IOC code in detectAndNormalizeIOC', () => {
      expect(() => detectAndNormalizeIOC('hello world')).toThrowError();
      try {
        detectAndNormalizeIOC('hello world');
      } catch (err: any) {
        expect(err.code).toBe('INVALID_IOC');
        expect(err.message).toBe('Unable to identify the supplied indicator');
      }
    });
  });
});
