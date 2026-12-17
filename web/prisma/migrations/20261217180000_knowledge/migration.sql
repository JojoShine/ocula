-- CreateTable
CREATE TABLE "KnowledgeEdition" (
    "id" SERIAL NOT NULL,
    "source" TEXT NOT NULL,
    "version" TEXT NOT NULL,
    "parent" INTEGER NOT NULL,
    "restoredFrom" INTEGER,
    "digest" TEXT NOT NULL,
    "entries" JSONB NOT NULL,
    "total" INTEGER NOT NULL,
    "added" INTEGER NOT NULL,
    "updated" INTEGER NOT NULL,
    "removed" INTEGER NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "KnowledgeEdition_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "KnowledgeLink" (
    "factId" TEXT NOT NULL,
    "cycle" INTEGER NOT NULL,
    "editionId" INTEGER NOT NULL,
    "entryId" TEXT NOT NULL,
    "entry" JSONB NOT NULL,

    CONSTRAINT "KnowledgeLink_pkey" PRIMARY KEY ("factId","cycle")
);

-- CreateIndex
CREATE INDEX "KnowledgeEdition_source_id_idx" ON "KnowledgeEdition"("source", "id");

-- CreateIndex
CREATE UNIQUE INDEX "KnowledgeEdition_source_parent_key" ON "KnowledgeEdition"("source", "parent");

-- CreateIndex
CREATE INDEX "KnowledgeLink_editionId_entryId_idx" ON "KnowledgeLink"("editionId", "entryId");

-- AddForeignKey
ALTER TABLE "KnowledgeLink" ADD CONSTRAINT "KnowledgeLink_factId_fkey" FOREIGN KEY ("factId") REFERENCES "RiskFact"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "KnowledgeLink" ADD CONSTRAINT "KnowledgeLink_editionId_fkey" FOREIGN KEY ("editionId") REFERENCES "KnowledgeEdition"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

