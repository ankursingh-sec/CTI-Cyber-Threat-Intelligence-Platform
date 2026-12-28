import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';
import { prisma } from '../config/prisma.js';
import { env } from '../config/env.js';
import { AppError } from '../utils/apiResponse.js';
import { IAuthTokenPayload, UserRole } from '../types/index.js';
import type { User } from '@prisma/client';

export interface IRegisterDTO {
  name: string;
  email: string;
  password: string;
  role?: UserRole;
}

export interface ILoginDTO {
  email: string;
  password: string;
}

export interface IAuthResult {
  user: {
    id: string;
    name: string;
    email: string;
    role: UserRole;
    createdAt: Date;
  };
  token: string;
}

export function generateToken(user: User): string {
  const payload: IAuthTokenPayload = {
    userId: user.id,
    email: user.email,
    role: user.role as UserRole,
  };

  return jwt.sign(payload, env.JWT_SECRET, {
    expiresIn: env.JWT_EXPIRES_IN as any,
  });
}

export async function registerUser(dto: IRegisterDTO): Promise<IAuthResult> {
  const emailClean = dto.email.toLowerCase().trim();

  const existingUser = await prisma.user.findUnique({
    where: { email: emailClean },
  });

  if (existingUser) {
    throw new AppError('An account with this email address already exists', 409, 'DUPLICATE_EMAIL');
  }

  const salt = await bcrypt.genSalt(10);
  const passwordHash = await bcrypt.hash(dto.password, salt);

  // Prevent privilege escalation via self-registration
  const safeRole: UserRole = dto.role === 'VIEWER' ? 'VIEWER' : 'ANALYST';

  const user = await prisma.user.create({
    data: {
      name: dto.name.trim(),
      email: emailClean,
      passwordHash,
      role: safeRole,
    },
  });

  const token = generateToken(user);

  return {
    user: {
      id: user.id,
      name: user.name,
      email: user.email,
      role: user.role as UserRole,
      createdAt: user.createdAt,
    },
    token,
  };
}

export async function loginUser(dto: ILoginDTO): Promise<IAuthResult> {
  const emailClean = dto.email.toLowerCase().trim();

  const user = await prisma.user.findUnique({
    where: { email: emailClean },
  });

  if (!user) {
    throw new AppError('Invalid email or password', 401, 'INVALID_CREDENTIALS');
  }

  if (!user.isActive) {
    throw new AppError('Account is deactivated. Contact administrator.', 403, 'ACCOUNT_DISABLED');
  }

  const isPasswordValid = await bcrypt.compare(dto.password, user.passwordHash);
  if (!isPasswordValid) {
    throw new AppError('Invalid email or password', 401, 'INVALID_CREDENTIALS');
  }

  const token = generateToken(user);

  return {
    user: {
      id: user.id,
      name: user.name,
      email: user.email,
      role: user.role as UserRole,
      createdAt: user.createdAt,
    },
    token,
  };
}

export async function getUserById(id: string) {
  const user = await prisma.user.findUnique({
    where: { id },
  });

  if (!user) {
    throw new AppError('User profile not found', 404, 'USER_NOT_FOUND');
  }

  return {
    id: user.id,
    name: user.name,
    email: user.email,
    role: user.role as UserRole,
    isActive: user.isActive,
    createdAt: user.createdAt,
    updatedAt: user.updatedAt,
  };
}
