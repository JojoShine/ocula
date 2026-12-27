import { Prisma } from "@prisma/client";
import { isIP } from "node:net";
import { sessionHost } from "./session-host";

// Older samples have no local address. Only trust the reporting node's own
// interface and its unambiguous dedicated binding. Keep manual dispositions.
export async function egressScope(db:Prisma.TransactionClient){
  const nodes=await db.$queryRaw<{id:string;ip:string}[]>`
    SELECT id,"statsJson"#>>'{host,interfaceIp}' AS ip FROM "AgentNode"
    WHERE mode='unified' AND status='active' AND "statsJson"#>>'{host,interfaceIp}' IS NOT NULL`;
  const samples:Prisma.EgressSampleWhereInput[]=[{remote:"::1"},{remote:{startsWith:"127."}}];
  const risks:Prisma.ObservationRiskWhereInput[]=[{subject:{contains:" / ::1 / "}},{subject:{contains:" / 127."}}];
  const sql=[Prisma.sql`e.remote='::1' OR e.remote LIKE '127.%'`];
  for(const {id:agentId,ip} of nodes){
    if(!isIP(ip))continue;
    const {aliases}=sessionHost(agentId,new Set([ip]));
    const addresses=[ip,...aliases.values()];
    samples.push({agentId,remote:{in:addresses}});
    for(const address of addresses)risks.push({agentId,subject:{contains:" / "+address+" / "}});
    sql.push(Prisma.sql`(e."agentId"=${agentId} AND e.remote=ANY(${addresses}::text[]))`);
  }
  return {
    samples:{NOT:samples},
    risks:{NOT:{kind:"egress",status:{in:["open","observed"]},OR:risks}},
    sql:Prisma.sql`NOT (${Prisma.join(sql," OR ")})`,
  };
}
