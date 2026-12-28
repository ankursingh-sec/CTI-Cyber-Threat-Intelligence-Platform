-- CreateEnum
CREATE TYPE "UserRole" AS ENUM ('ADMIN', 'ANALYST', 'VIEWER');

-- CreateEnum
CREATE TYPE "IOCType" AS ENUM ('IPv4', 'IPv6', 'DOMAIN', 'URL', 'MD5', 'SHA1', 'SHA256', 'CVE');

-- CreateEnum
CREATE TYPE "RiskLevel" AS ENUM ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN');

-- CreateTable
CREATE TABLE "User" (
    "id" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "email" TEXT NOT NULL,
    "passwordHash" TEXT NOT NULL,
    "role" "UserRole" NOT NULL DEFAULT 'ANALYST',
    "isActive" BOOLEAN NOT NULL DEFAULT true,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "User_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "IOC" (
    "id" TEXT NOT NULL,
    "value" TEXT NOT NULL,
    "type" "IOCType" NOT NULL,
    "normalizedValue" TEXT NOT NULL,
    "riskScore" INTEGER NOT NULL DEFAULT 0,
    "riskLevel" "RiskLevel" NOT NULL DEFAULT 'UNKNOWN',
    "sources" JSONB NOT NULL DEFAULT '{}',
    "malware" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "threatActors" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "mitreTechniques" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "firstSeen" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "lastSeen" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "analysisCount" INTEGER NOT NULL DEFAULT 1,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "IOC_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "User_email_key" ON "User"("email");

-- CreateIndex
CREATE INDEX "User_email_idx" ON "User"("email");

-- CreateIndex
CREATE INDEX "IOC_normalizedValue_idx" ON "IOC"("normalizedValue");

-- CreateIndex
CREATE INDEX "IOC_type_idx" ON "IOC"("type");

-- CreateIndex
CREATE INDEX "IOC_riskLevel_idx" ON "IOC"("riskLevel");

-- CreateIndex
CREATE INDEX "IOC_createdAt_idx" ON "IOC"("createdAt");

-- CreateIndex
CREATE UNIQUE INDEX "IOC_normalizedValue_type_key" ON "IOC"("normalizedValue", "type");

