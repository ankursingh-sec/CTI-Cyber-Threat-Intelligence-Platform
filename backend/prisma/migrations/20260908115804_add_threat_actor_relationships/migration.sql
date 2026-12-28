-- CreateTable
CREATE TABLE "ThreatActor" (
    "id" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "aliases" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "description" TEXT,
    "riskLevel" "RiskLevel" NOT NULL DEFAULT 'HIGH',
    "motivation" TEXT,
    "targetSectors" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "targetRegions" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "origin" TEXT,
    "firstObserved" TIMESTAMP(3),
    "lastObserved" TIMESTAMP(3),
    "confidence" TEXT DEFAULT 'HIGH',
    "sources" JSONB DEFAULT '{}',
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "ThreatActor_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "MalwareFamily" (
    "id" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "family" TEXT,
    "type" TEXT DEFAULT 'Trojan',
    "severity" "RiskLevel" NOT NULL DEFAULT 'HIGH',
    "description" TEXT,
    "hashes" JSONB DEFAULT '{}',
    "firstSeen" TIMESTAMP(3),
    "lastSeen" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "MalwareFamily_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Campaign" (
    "id" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "description" TEXT,
    "threatActorId" TEXT,
    "startDate" TIMESTAMP(3),
    "endDate" TIMESTAMP(3),
    "targetedSectors" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "targetedRegions" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "confidence" TEXT DEFAULT 'MEDIUM',
    "sources" JSONB DEFAULT '{}',
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "Campaign_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ThreatActorIOC" (
    "id" TEXT NOT NULL,
    "threatActorId" TEXT NOT NULL,
    "iocId" TEXT NOT NULL,
    "confidence" TEXT NOT NULL DEFAULT 'MEDIUM',
    "source" TEXT NOT NULL DEFAULT 'AlienVault OTX',
    "relationshipType" TEXT NOT NULL DEFAULT 'associated_infrastructure',
    "firstSeen" TIMESTAMP(3),
    "lastSeen" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "ThreatActorIOC_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ThreatActorMalware" (
    "id" TEXT NOT NULL,
    "threatActorId" TEXT NOT NULL,
    "malwareId" TEXT NOT NULL,
    "confidence" TEXT NOT NULL DEFAULT 'HIGH',
    "source" TEXT NOT NULL DEFAULT 'MITRE ATT&CK',
    "relationshipType" TEXT NOT NULL DEFAULT 'uses',
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "ThreatActorMalware_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ThreatActorTechnique" (
    "id" TEXT NOT NULL,
    "threatActorId" TEXT NOT NULL,
    "techniqueId" TEXT,
    "externalId" TEXT NOT NULL,
    "confidence" TEXT NOT NULL DEFAULT 'HIGH',
    "source" TEXT NOT NULL DEFAULT 'MITRE ATT&CK',
    "evidence" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "ThreatActorTechnique_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "ThreatActor_name_key" ON "ThreatActor"("name");

-- CreateIndex
CREATE INDEX "ThreatActor_name_idx" ON "ThreatActor"("name");

-- CreateIndex
CREATE UNIQUE INDEX "MalwareFamily_name_key" ON "MalwareFamily"("name");

-- CreateIndex
CREATE INDEX "MalwareFamily_name_idx" ON "MalwareFamily"("name");

-- CreateIndex
CREATE UNIQUE INDEX "Campaign_name_key" ON "Campaign"("name");

-- CreateIndex
CREATE INDEX "Campaign_name_idx" ON "Campaign"("name");

-- CreateIndex
CREATE INDEX "Campaign_threatActorId_idx" ON "Campaign"("threatActorId");

-- CreateIndex
CREATE INDEX "ThreatActorIOC_threatActorId_idx" ON "ThreatActorIOC"("threatActorId");

-- CreateIndex
CREATE INDEX "ThreatActorIOC_iocId_idx" ON "ThreatActorIOC"("iocId");

-- CreateIndex
CREATE UNIQUE INDEX "ThreatActorIOC_threatActorId_iocId_key" ON "ThreatActorIOC"("threatActorId", "iocId");

-- CreateIndex
CREATE INDEX "ThreatActorMalware_threatActorId_idx" ON "ThreatActorMalware"("threatActorId");

-- CreateIndex
CREATE INDEX "ThreatActorMalware_malwareId_idx" ON "ThreatActorMalware"("malwareId");

-- CreateIndex
CREATE UNIQUE INDEX "ThreatActorMalware_threatActorId_malwareId_key" ON "ThreatActorMalware"("threatActorId", "malwareId");

-- CreateIndex
CREATE INDEX "ThreatActorTechnique_threatActorId_idx" ON "ThreatActorTechnique"("threatActorId");

-- CreateIndex
CREATE INDEX "ThreatActorTechnique_externalId_idx" ON "ThreatActorTechnique"("externalId");

-- CreateIndex
CREATE UNIQUE INDEX "ThreatActorTechnique_threatActorId_externalId_key" ON "ThreatActorTechnique"("threatActorId", "externalId");

-- AddForeignKey
ALTER TABLE "Campaign" ADD CONSTRAINT "Campaign_threatActorId_fkey" FOREIGN KEY ("threatActorId") REFERENCES "ThreatActor"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ThreatActorIOC" ADD CONSTRAINT "ThreatActorIOC_threatActorId_fkey" FOREIGN KEY ("threatActorId") REFERENCES "ThreatActor"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ThreatActorIOC" ADD CONSTRAINT "ThreatActorIOC_iocId_fkey" FOREIGN KEY ("iocId") REFERENCES "IOC"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ThreatActorMalware" ADD CONSTRAINT "ThreatActorMalware_threatActorId_fkey" FOREIGN KEY ("threatActorId") REFERENCES "ThreatActor"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ThreatActorMalware" ADD CONSTRAINT "ThreatActorMalware_malwareId_fkey" FOREIGN KEY ("malwareId") REFERENCES "MalwareFamily"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ThreatActorTechnique" ADD CONSTRAINT "ThreatActorTechnique_threatActorId_fkey" FOREIGN KEY ("threatActorId") REFERENCES "ThreatActor"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ThreatActorTechnique" ADD CONSTRAINT "ThreatActorTechnique_techniqueId_fkey" FOREIGN KEY ("techniqueId") REFERENCES "MitreTechnique"("id") ON DELETE SET NULL ON UPDATE CASCADE;
