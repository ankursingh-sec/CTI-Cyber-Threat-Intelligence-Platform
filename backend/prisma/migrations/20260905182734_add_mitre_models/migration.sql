-- CreateTable
CREATE TABLE "MitreTechnique" (
    "id" TEXT NOT NULL,
    "externalId" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "description" TEXT,
    "type" TEXT NOT NULL DEFAULT 'attack-pattern',
    "isSubTechnique" BOOLEAN NOT NULL DEFAULT false,
    "parentTechniqueId" TEXT,
    "tactics" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "url" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "MitreTechnique_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "MitreGroup" (
    "id" TEXT NOT NULL,
    "externalId" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "description" TEXT,
    "aliases" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "url" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "MitreGroup_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "MitreSoftware" (
    "id" TEXT NOT NULL,
    "externalId" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "description" TEXT,
    "aliases" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "type" TEXT NOT NULL DEFAULT 'malware',
    "url" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "MitreSoftware_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "MitreRelationship" (
    "id" TEXT NOT NULL,
    "sourceId" TEXT NOT NULL,
    "targetId" TEXT NOT NULL,
    "relationshipType" TEXT NOT NULL,
    "description" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "MitreRelationship_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "MitreTechnique_externalId_key" ON "MitreTechnique"("externalId");

-- CreateIndex
CREATE INDEX "MitreTechnique_externalId_idx" ON "MitreTechnique"("externalId");

-- CreateIndex
CREATE INDEX "MitreTechnique_isSubTechnique_idx" ON "MitreTechnique"("isSubTechnique");

-- CreateIndex
CREATE INDEX "MitreTechnique_parentTechniqueId_idx" ON "MitreTechnique"("parentTechniqueId");

-- CreateIndex
CREATE UNIQUE INDEX "MitreGroup_externalId_key" ON "MitreGroup"("externalId");

-- CreateIndex
CREATE INDEX "MitreGroup_externalId_idx" ON "MitreGroup"("externalId");

-- CreateIndex
CREATE INDEX "MitreGroup_name_idx" ON "MitreGroup"("name");

-- CreateIndex
CREATE UNIQUE INDEX "MitreSoftware_externalId_key" ON "MitreSoftware"("externalId");

-- CreateIndex
CREATE INDEX "MitreSoftware_externalId_idx" ON "MitreSoftware"("externalId");

-- CreateIndex
CREATE INDEX "MitreSoftware_name_idx" ON "MitreSoftware"("name");

-- CreateIndex
CREATE INDEX "MitreSoftware_type_idx" ON "MitreSoftware"("type");

-- CreateIndex
CREATE INDEX "MitreRelationship_sourceId_idx" ON "MitreRelationship"("sourceId");

-- CreateIndex
CREATE INDEX "MitreRelationship_targetId_idx" ON "MitreRelationship"("targetId");

-- CreateIndex
CREATE INDEX "MitreRelationship_relationshipType_idx" ON "MitreRelationship"("relationshipType");

-- CreateIndex
CREATE UNIQUE INDEX "MitreRelationship_sourceId_targetId_relationshipType_key" ON "MitreRelationship"("sourceId", "targetId", "relationshipType");
