-- Store low-frequency read-only host firmware, base package, and middleware/container audit results
ALTER TABLE "SshDevice" ADD COLUMN IF NOT EXISTS "softwareAudit" JSONB NOT NULL DEFAULT '{}';
