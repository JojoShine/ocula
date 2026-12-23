CREATE TABLE "PendingHost" (
    "id" TEXT NOT NULL,
    "host" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "port" INTEGER NOT NULL,
    CONSTRAINT "PendingHost_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "PendingHost_host_key" ON "PendingHost"("host");
