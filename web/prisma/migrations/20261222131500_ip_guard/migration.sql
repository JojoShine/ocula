-- CreateTable
CREATE TABLE "GuardSite" (
    "host" TEXT NOT NULL,
    "tokenHash" TEXT NOT NULL,
    "lastSync" TIMESTAMP(3),
    "applied" TEXT,
    "firewall" BOOLEAN NOT NULL DEFAULT false,

    CONSTRAINT "GuardSite_pkey" PRIMARY KEY ("host")
);

-- CreateTable
CREATE TABLE "GuardEntry" (
    "host" TEXT NOT NULL,
    "ip" TEXT NOT NULL,
    "mode" TEXT NOT NULL,
    "until" TIMESTAMP(3),
    "actor" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "GuardEntry_pkey" PRIMARY KEY ("host","ip")
);

-- CreateIndex
CREATE UNIQUE INDEX "GuardSite_tokenHash_key" ON "GuardSite"("tokenHash");

-- AddForeignKey
ALTER TABLE "GuardSite" ADD CONSTRAINT "GuardSite_host_fkey" FOREIGN KEY ("host") REFERENCES "Asset"("host") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "GuardEntry" ADD CONSTRAINT "GuardEntry_host_fkey" FOREIGN KEY ("host") REFERENCES "GuardSite"("host") ON DELETE CASCADE ON UPDATE CASCADE;
