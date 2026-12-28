import { z } from 'zod';

export const updateUserStatusSchema = z.object({
  params: z.object({
    id: z.string().uuid('Invalid user ID format'),
  }),
  body: z
    .object({
      isActive: z.boolean().optional(),
      role: z.enum(['ADMIN', 'ANALYST', 'VIEWER']).optional(),
    })
    .refine((data) => typeof data.isActive === 'boolean' || data.role !== undefined, {
      message: 'At least one of isActive or role must be provided',
    }),
});
