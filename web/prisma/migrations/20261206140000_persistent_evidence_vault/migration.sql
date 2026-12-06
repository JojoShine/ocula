-- CreateTable: EvidenceVault (persistent AES-256-GCM encrypted raw evidence snapshots)
CREATE TABLE IF NOT EXISTS "EvidenceVault" (
    "id" TEXT NOT NULL,
    "evidenceId" TEXT NOT NULL,
    "algorithm" TEXT NOT NULL DEFAULT 'aes-256-gcm',
    "iv" TEXT NOT NULL,
    "authTag" TEXT NOT NULL,
    "ciphertext" TEXT NOT NULL,
    "byteLength" INTEGER NOT NULL DEFAULT 0,
    "expiresAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "EvidenceVault_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX IF NOT EXISTS "EvidenceVault_evidenceId_key" ON "EvidenceVault"("evidenceId");

-- CreateIndex
CREATE INDEX IF NOT EXISTS "EvidenceVault_expiresAt_idx" ON "EvidenceVault"("expiresAt");

-- AddForeignKey
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'EvidenceVault_evidenceId_fkey'
    ) THEN
        ALTER TABLE "EvidenceVault"
            ADD CONSTRAINT "EvidenceVault_evidenceId_fkey"
            FOREIGN KEY ("evidenceId") REFERENCES "FactEvidence"("id")
            ON DELETE CASCADE ON UPDATE CASCADE;
    END IF;
END $$;
