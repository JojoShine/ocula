# Attack outcome implementation plan

**Goal** Preserve traversal attempts as attack events and show only evidenced traversal impact in risk views.

**Design** [Approved specification](../specs/2026-12-12-attack-outcome-design.md).

1. Add rule-level tests for ordinary error and success responses, proven file content, trusted blocking, correlation boundaries and retries. Implement evidence classification for collected traffic and HAR plus scoped ingestion of audit metadata.
2. Persist attack observations, separate risk eligibility and update all existing risk projections. Backfill retained historical evidence repeatably and verify both database projections in real PostgreSQL.
3. Add a protected attack-event listing with time buckets, counts and evidence detail. Verify the build and the existing risk, graph and collector regressions.
4. Verify the screenshot batch on the running console after release. Use existing data and a read-only check on the site. Keep Nginx service state and configuration untouched.
