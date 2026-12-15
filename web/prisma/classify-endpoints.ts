import { Prisma, PrismaClient } from "@prisma/client";
import { classify, type ResourceKind } from "../src/lib/endpoint-kind";

const db = new PrismaClient();
const apply = process.argv.includes("--apply");
type Row = Parameters<typeof classify>[0] & { id:string;resourceKind:string };

async function run() {
  return db.$transaction(async tx=>{
    if (!apply) await tx.$executeRaw`SET TRANSACTION READ ONLY`;
    // The dry run can also precede the migration. Do not read or output response bodies.
    const rows=await tx.$queryRaw<Row[]>`
      SELECT e.id, e.method, e."normalizedPath", e."businessId", e."statusCodesJson", e."responseKeysJson",
        coalesce(to_jsonb(e)->>'resourceKind','api') AS "resourceKind", to_jsonb(e)->>'responseKind' AS "responseKind"
      FROM "ApiEndpoint" e JOIN "Asset" a ON a.id=e."assetId"
      WHERE NOT a."inventoryExcluded" ORDER BY e.id ${apply ? Prisma.sql`FOR UPDATE OF e` : Prisma.empty}`;
    const changes=new Map<ResourceKind,string[]>();
    const counts:Record<string,number>={};
    let changed=0, manual=0;
    for (const row of rows) {
      const kind=classify(row);
      counts[kind]=(counts[kind]??0)+1;
      if (kind===row.resourceKind) continue;
      if (row.businessId) manual++;
      changed++;
      const ids=changes.get(kind)??[];
      ids.push(row.id);
      changes.set(kind,ids);
    }
    if (apply) {
      for (const [resourceKind,ids] of changes) {
        const updated=await tx.apiEndpoint.updateMany({where:{id:{in:ids}},data:{resourceKind}});
        if (updated.count!==ids.length) throw Error("Incomplete classification");
      }
    }
    return {apply,total:rows.length,counts,changed,manual};
  },{timeout:60000});
}

run().then(result=>console.log(JSON.stringify(result))).catch(e=>{
  console.error("Classification failed", e.code??e.name);
  process.exitCode=1;
}).finally(()=>db.$disconnect());
