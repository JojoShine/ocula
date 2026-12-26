import { Prisma } from "@prisma/client";

// Classify the resolved source, never the socket peer or an unverified forwarding header.
// Local container hops can be registered without granting trust to their headers.
export function attackOrigin(origin="primary") {
  if (origin==="all") return Prisma.empty;
  const hops=[process.env.OCULA_TRUSTED_PROXY_HOPS,process.env.OCULA_LOCAL_HOPS]
    .flatMap(value=>value?.split(",")??[]).map(value=>value.trim()).filter(Boolean);
  const local=Prisma.sql`coalesce(
    o."sourceIp" LIKE '127.%' OR o."sourceIp"='::1'
    OR o."sourceIp" ~ '^::ffff:(7f[0-9a-f]{2}:|127[.])'
    OR o."sourceIp"=o.trace->>'targetIp'
    OR ((o.trace->>'agentId') || '@' || o."sourceIp")=ANY(${hops}::text[]),false)`;
  return origin==="local" ? Prisma.sql`AND ${local}` : Prisma.sql`AND (o.outcome='impact' OR NOT ${local})`;
}
