-- CreateSchema
CREATE SCHEMA IF NOT EXISTS "public";

-- CreateTable
CREATE TABLE "Asset" (
    "id" TEXT NOT NULL,
    "host" TEXT NOT NULL,
    "serviceName" TEXT,
    "environment" TEXT NOT NULL DEFAULT 'unknown',
    "exposure" TEXT NOT NULL DEFAULT 'unknown',
    "status" TEXT NOT NULL DEFAULT 'shadow',
    "owner" TEXT,
    "tags" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "firstSeenAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "lastSeenAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "Asset_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ApiEndpoint" (
    "id" TEXT NOT NULL,
    "assetId" TEXT NOT NULL,
    "method" TEXT NOT NULL,
    "normalizedPath" TEXT NOT NULL,
    "authType" TEXT NOT NULL DEFAULT 'none',
    "isShadow" BOOLEAN NOT NULL DEFAULT true,
    "hitCount" INTEGER NOT NULL DEFAULT 0,
    "avgResponseBytes" INTEGER NOT NULL DEFAULT 0,
    "statusCodesJson" JSONB NOT NULL DEFAULT '{}',
    "requestKeysJson" JSONB NOT NULL DEFAULT '[]',
    "responseKeysJson" JSONB NOT NULL DEFAULT '[]',
    "firstSeenAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "lastSeenAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ApiEndpoint_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "SensitiveField" (
    "id" TEXT NOT NULL,
    "endpointId" TEXT NOT NULL,
    "direction" TEXT NOT NULL,
    "jsonPath" TEXT NOT NULL,
    "dataType" TEXT NOT NULL,
    "level" TEXT NOT NULL,
    "maxBatchCount" INTEGER NOT NULL DEFAULT 1,
    "hitCount" INTEGER NOT NULL DEFAULT 1,
    "lastSeenAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "SensitiveField_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "RiskRule" (
    "id" TEXT NOT NULL,
    "code" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "description" TEXT NOT NULL,
    "category" TEXT NOT NULL,
    "severity" TEXT NOT NULL,
    "owaspApiTag" TEXT,
    "cveId" TEXT,
    "inTheWild" BOOLEAN NOT NULL DEFAULT false,
    "enabled" BOOLEAN NOT NULL DEFAULT true,
    "isBuiltin" BOOLEAN NOT NULL DEFAULT true,
    "ruleConfigJson" JSONB NOT NULL DEFAULT '{}',
    "remediation" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "RiskRule_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "RiskFact" (
    "id" TEXT NOT NULL,
    "assetId" TEXT NOT NULL,
    "endpointId" TEXT NOT NULL,
    "ruleId" TEXT NOT NULL,
    "title" TEXT NOT NULL,
    "severity" TEXT NOT NULL,
    "priorityScore" INTEGER NOT NULL DEFAULT 0,
    "status" TEXT NOT NULL DEFAULT 'open',
    "occurrenceCount" INTEGER NOT NULL DEFAULT 1,
    "maxAffectedRecords" INTEGER NOT NULL DEFAULT 0,
    "reopenCount" INTEGER NOT NULL DEFAULT 0,
    "firstSeenAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "lastSeenAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "assignee" TEXT,
    "resolutionNote" TEXT,

    CONSTRAINT "RiskFact_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "FactEvidence" (
    "id" TEXT NOT NULL,
    "factId" TEXT NOT NULL,
    "occurredAt" TIMESTAMP(3) NOT NULL,
    "agentId" TEXT,
    "sourceIp" TEXT,
    "actorHash" TEXT,
    "httpStatus" INTEGER NOT NULL,
    "authType" TEXT NOT NULL,
    "matchedDataTypes" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "matchedPaths" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "matchedCount" INTEGER NOT NULL DEFAULT 1,
    "maskedRequestJson" JSONB NOT NULL DEFAULT '{}',
    "maskedResponseSnippet" TEXT,

    CONSTRAINT "FactEvidence_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "GraphEdge" (
    "id" TEXT NOT NULL,
    "fromType" TEXT NOT NULL,
    "fromId" TEXT NOT NULL,
    "relation" TEXT NOT NULL,
    "toType" TEXT NOT NULL,
    "toId" TEXT NOT NULL,
    "weight" INTEGER NOT NULL DEFAULT 1,
    "metadataJson" JSONB NOT NULL DEFAULT '{}',
    "firstSeenAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "lastSeenAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "GraphEdge_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "AgentNode" (
    "id" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "tokenHash" TEXT NOT NULL,
    "tokenPrefix" TEXT NOT NULL,
    "mode" TEXT NOT NULL DEFAULT 'proxy',
    "version" TEXT,
    "status" TEXT NOT NULL DEFAULT 'active',
    "lastHeartbeatAt" TIMESTAMP(3),
    "statsJson" JSONB NOT NULL DEFAULT '{}',
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "AgentNode_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "IngestWhitelist" (
    "id" TEXT NOT NULL,
    "scope" TEXT NOT NULL,
    "assetId" TEXT,
    "endpointId" TEXT,
    "ruleCode" TEXT,
    "jsonPath" TEXT,
    "reason" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "IngestWhitelist_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "AuditLog" (
    "id" TEXT NOT NULL,
    "actor" TEXT NOT NULL,
    "action" TEXT NOT NULL,
    "targetType" TEXT NOT NULL,
    "targetId" TEXT NOT NULL,
    "detailJson" JSONB NOT NULL DEFAULT '{}',
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "AuditLog_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "Asset_host_key" ON "Asset"("host");

-- CreateIndex
CREATE INDEX "Asset_status_idx" ON "Asset"("status");

-- CreateIndex
CREATE INDEX "Asset_environment_exposure_idx" ON "Asset"("environment", "exposure");

-- CreateIndex
CREATE INDEX "Asset_lastSeenAt_idx" ON "Asset"("lastSeenAt");

-- CreateIndex
CREATE INDEX "ApiEndpoint_assetId_isShadow_idx" ON "ApiEndpoint"("assetId", "isShadow");

-- CreateIndex
CREATE INDEX "ApiEndpoint_authType_idx" ON "ApiEndpoint"("authType");

-- CreateIndex
CREATE INDEX "ApiEndpoint_lastSeenAt_idx" ON "ApiEndpoint"("lastSeenAt");

-- CreateIndex
CREATE UNIQUE INDEX "ApiEndpoint_assetId_method_normalizedPath_key" ON "ApiEndpoint"("assetId", "method", "normalizedPath");

-- CreateIndex
CREATE INDEX "SensitiveField_endpointId_level_idx" ON "SensitiveField"("endpointId", "level");

-- CreateIndex
CREATE INDEX "SensitiveField_dataType_level_idx" ON "SensitiveField"("dataType", "level");

-- CreateIndex
CREATE UNIQUE INDEX "SensitiveField_endpointId_direction_jsonPath_dataType_key" ON "SensitiveField"("endpointId", "direction", "jsonPath", "dataType");

-- CreateIndex
CREATE UNIQUE INDEX "RiskRule_code_key" ON "RiskRule"("code");

-- CreateIndex
CREATE INDEX "RiskRule_enabled_severity_idx" ON "RiskRule"("enabled", "severity");

-- CreateIndex
CREATE INDEX "RiskRule_category_idx" ON "RiskRule"("category");

-- CreateIndex
CREATE INDEX "RiskFact_status_priorityScore_idx" ON "RiskFact"("status", "priorityScore" DESC);

-- CreateIndex
CREATE INDEX "RiskFact_severity_lastSeenAt_idx" ON "RiskFact"("severity", "lastSeenAt" DESC);

-- CreateIndex
CREATE INDEX "RiskFact_assetId_status_idx" ON "RiskFact"("assetId", "status");

-- CreateIndex
CREATE INDEX "RiskFact_ruleId_idx" ON "RiskFact"("ruleId");

-- CreateIndex
CREATE UNIQUE INDEX "RiskFact_assetId_endpointId_ruleId_key" ON "RiskFact"("assetId", "endpointId", "ruleId");

-- CreateIndex
CREATE INDEX "FactEvidence_factId_occurredAt_idx" ON "FactEvidence"("factId", "occurredAt" DESC);

-- CreateIndex
CREATE INDEX "FactEvidence_factId_matchedCount_idx" ON "FactEvidence"("factId", "matchedCount" DESC);

-- CreateIndex
CREATE INDEX "FactEvidence_agentId_idx" ON "FactEvidence"("agentId");

-- CreateIndex
CREATE INDEX "GraphEdge_fromType_fromId_idx" ON "GraphEdge"("fromType", "fromId");

-- CreateIndex
CREATE INDEX "GraphEdge_toType_toId_idx" ON "GraphEdge"("toType", "toId");

-- CreateIndex
CREATE INDEX "GraphEdge_relation_idx" ON "GraphEdge"("relation");

-- CreateIndex
CREATE UNIQUE INDEX "GraphEdge_fromType_fromId_relation_toType_toId_key" ON "GraphEdge"("fromType", "fromId", "relation", "toType", "toId");

-- CreateIndex
CREATE UNIQUE INDEX "AgentNode_tokenHash_key" ON "AgentNode"("tokenHash");

-- CreateIndex
CREATE INDEX "AgentNode_status_idx" ON "AgentNode"("status");

-- CreateIndex
CREATE INDEX "IngestWhitelist_scope_idx" ON "IngestWhitelist"("scope");

-- CreateIndex
CREATE INDEX "IngestWhitelist_assetId_idx" ON "IngestWhitelist"("assetId");

-- CreateIndex
CREATE INDEX "IngestWhitelist_endpointId_idx" ON "IngestWhitelist"("endpointId");

-- CreateIndex
CREATE INDEX "IngestWhitelist_ruleCode_idx" ON "IngestWhitelist"("ruleCode");

-- CreateIndex
CREATE INDEX "AuditLog_targetType_targetId_idx" ON "AuditLog"("targetType", "targetId");

-- CreateIndex
CREATE INDEX "AuditLog_createdAt_idx" ON "AuditLog"("createdAt" DESC);

-- AddForeignKey
ALTER TABLE "ApiEndpoint" ADD CONSTRAINT "ApiEndpoint_assetId_fkey" FOREIGN KEY ("assetId") REFERENCES "Asset"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "SensitiveField" ADD CONSTRAINT "SensitiveField_endpointId_fkey" FOREIGN KEY ("endpointId") REFERENCES "ApiEndpoint"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "RiskFact" ADD CONSTRAINT "RiskFact_assetId_fkey" FOREIGN KEY ("assetId") REFERENCES "Asset"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "RiskFact" ADD CONSTRAINT "RiskFact_endpointId_fkey" FOREIGN KEY ("endpointId") REFERENCES "ApiEndpoint"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "RiskFact" ADD CONSTRAINT "RiskFact_ruleId_fkey" FOREIGN KEY ("ruleId") REFERENCES "RiskRule"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "FactEvidence" ADD CONSTRAINT "FactEvidence_factId_fkey" FOREIGN KEY ("factId") REFERENCES "RiskFact"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "FactEvidence" ADD CONSTRAINT "FactEvidence_agentId_fkey" FOREIGN KEY ("agentId") REFERENCES "AgentNode"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "IngestWhitelist" ADD CONSTRAINT "IngestWhitelist_assetId_fkey" FOREIGN KEY ("assetId") REFERENCES "Asset"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "IngestWhitelist" ADD CONSTRAINT "IngestWhitelist_endpointId_fkey" FOREIGN KEY ("endpointId") REFERENCES "ApiEndpoint"("id") ON DELETE CASCADE ON UPDATE CASCADE;

