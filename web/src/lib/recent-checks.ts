import { Prisma, type ServiceCheck } from "@prisma/client";

type Check = Pick<ServiceCheck,"at"|"ok"|"ms"|"message"|"metrics">;

// A nested Prisma take on a list of parents fetches all historical checks.
// Limit each indexed lookup before returning rows to the application.
export async function recentChecks(db:Prisma.TransactionClient, limit:1|3|20, ids?:string[]) {
  const byMonitor=new Map<string,Check[]>();
  if(ids?.length===0)return byMonitor;
  const rows=await db.$queryRaw<(Check & {monitorId:string})[]>`
    SELECT m.id AS "monitorId", c.at, c.ok, c.ms, c.message, c.metrics
    FROM "ServiceMonitor" m CROSS JOIN LATERAL (
      SELECT at,ok,ms,message,metrics FROM "ServiceCheck"
      WHERE "monitorId"=m.id ORDER BY at DESC LIMIT ${limit}
    ) c
    ${ids?Prisma.sql`WHERE m.id IN (${Prisma.join(ids)})`:Prisma.empty}
    ORDER BY m.id,c.at DESC`;
  for(const {monitorId,...check} of rows){
    const checks=byMonitor.get(monitorId)??[];
    checks.push(check);
    byMonitor.set(monitorId,checks);
  }
  return byMonitor;
}
