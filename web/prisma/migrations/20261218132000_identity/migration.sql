-- CreateTable
CREATE TABLE "IdentitySource" (
    "id" TEXT NOT NULL,
    "assetId" TEXT NOT NULL,
    "issuer" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "tokenHash" TEXT,
    "tokenUntil" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "IdentitySource_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "IdentityBinding" (
    "id" TEXT NOT NULL,
    "sourceId" TEXT NOT NULL,
    "agentId" TEXT NOT NULL,
    "actor" TEXT NOT NULL,
    "subject" TEXT NOT NULL,
    "organization" TEXT NOT NULL,
    "department" TEXT NOT NULL,
    "position" TEXT NOT NULL,
    "evidence" TEXT NOT NULL,
    "channel" TEXT NOT NULL,
    "startsAt" TIMESTAMP(3) NOT NULL,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "allowed" TEXT[],
    "denied" TEXT[],
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "revokedAt" TIMESTAMP(3),

    CONSTRAINT "IdentityBinding_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "IdentitySource_tokenHash_key" ON "IdentitySource"("tokenHash");

-- CreateIndex
CREATE UNIQUE INDEX "IdentitySource_assetId_issuer_key" ON "IdentitySource"("assetId", "issuer");

-- CreateIndex
CREATE INDEX "IdentityBinding_sourceId_expiresAt_idx" ON "IdentityBinding"("sourceId", "expiresAt");

-- CreateIndex
CREATE INDEX "IdentityBinding_agentId_actor_expiresAt_idx" ON "IdentityBinding"("agentId", "actor", "expiresAt");

-- CreateIndex
CREATE UNIQUE INDEX "IdentityBinding_sourceId_evidence_key" ON "IdentityBinding"("sourceId", "evidence");

-- AddForeignKey
ALTER TABLE "IdentitySource" ADD CONSTRAINT "IdentitySource_assetId_fkey" FOREIGN KEY ("assetId") REFERENCES "Asset"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "IdentityBinding" ADD CONSTRAINT "IdentityBinding_sourceId_fkey" FOREIGN KEY ("sourceId") REFERENCES "IdentitySource"("id") ON DELETE CASCADE ON UPDATE CASCADE;

