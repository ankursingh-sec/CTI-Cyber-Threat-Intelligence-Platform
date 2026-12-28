-- CreateEnum
DO $$ BEGIN
    CREATE TYPE "CorrelationConfidence" AS ENUM ('VERY_HIGH', 'HIGH', 'MEDIUM', 'LOW');
EXCEPTION
    WHEN duplicate_object THEN null;
END $$;

-- CreateTable
CREATE TABLE IF NOT EXISTS "CorrelationRelationship" (
    "id" TEXT NOT NULL,
    "sourceEntityType" TEXT NOT NULL,
    "sourceEntityId" TEXT NOT NULL,
    "targetEntityType" TEXT NOT NULL,
    "targetEntityId" TEXT NOT NULL,
    "relationshipType" TEXT NOT NULL,
    "confidence" "CorrelationConfidence" NOT NULL DEFAULT 'HIGH',
    "evidence" TEXT NOT NULL,
    "source" TEXT NOT NULL,
    "firstSeen" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "lastSeen" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "CorrelationRelationship_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX IF NOT EXISTS "CorrelationRelationship_sourceEntityType_sourceEntityId_targ_key" ON "CorrelationRelationship"("sourceEntityType", "sourceEntityId", "targetEntityType", "targetEntityId", "relationshipType");

-- CreateIndex
CREATE INDEX IF NOT EXISTS "CorrelationRelationship_sourceEntityType_sourceEntityId_idx" ON "CorrelationRelationship"("sourceEntityType", "sourceEntityId");

-- CreateIndex
CREATE INDEX IF NOT EXISTS "CorrelationRelationship_targetEntityType_targetEntityId_idx" ON "CorrelationRelationship"("targetEntityType", "targetEntityId");

-- CreateIndex
CREATE INDEX IF NOT EXISTS "CorrelationRelationship_relationshipType_idx" ON "CorrelationRelationship"("relationshipType");

-- CreateIndex
CREATE INDEX IF NOT EXISTS "CorrelationRelationship_confidence_idx" ON "CorrelationRelationship"("confidence");

-- CreateIndex
CREATE INDEX IF NOT EXISTS "CorrelationRelationship_updatedAt_idx" ON "CorrelationRelationship"("updatedAt");
