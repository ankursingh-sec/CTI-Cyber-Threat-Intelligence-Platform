import { z } from 'zod';

export const analyzeIOCSchema = z.object({
  body: z.object({
    value: z
      .string({ error: 'IOC value is required' })
      .trim()
      .min(1, 'IOC value is required')
      .max(2048, 'IOC value exceeds maximum length of 2048 characters'),
  }),
});

export const getIOCsSchema = z.object({
  query: z.object({
    page: z
      .string()
      .optional()
      .transform((val) => (val ? Math.max(1, parseInt(val, 10)) : 1)),
    limit: z
      .string()
      .optional()
      .transform((val) => (val ? Math.min(100, Math.max(1, parseInt(val, 10))) : 20)),
    search: z.string().optional(),
    type: z
      .enum(['IPv4', 'IPv6', 'DOMAIN', 'URL', 'MD5', 'SHA1', 'SHA256', 'CVE'])
      .optional(),
    riskLevel: z
      .enum(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'])
      .optional(),
    sortBy: z
      .enum(['createdAt', 'updatedAt', 'riskScore', 'analysisCount', 'value'])
      .optional()
      .default('createdAt'),
    sortOrder: z.enum(['asc', 'desc']).optional().default('desc'),
  }),
});
