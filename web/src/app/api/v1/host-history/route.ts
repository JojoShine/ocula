import { Prisma } from "@prisma/client";
import { jsonError, requireReadSession } from "@/lib/api-auth";
import type { Point } from "@/lib/host-history";
import prisma from "@/lib/prisma";

export async function GET(req:Request) {
  const auth = await requireReadSession(req);
  if (!auth.ok) return auth.response;
  const params = new URL(req.url).searchParams;
  const source = /^(agent|ssh)-([\w-]{1,64})$/.exec(params.get("id") ?? "");
  const hours = Number(params.get("hours") ?? 1);
  if (!source || ![1,24,168,720].includes(hours)) return jsonError("无效的设备或时间范围");
  const [,kind,id] = source;
  const exists = kind==="ssh"
    ? await prisma.sshDevice.findUnique({where:{id},select:{id:true}})
    : await prisma.agentNode.findFirst({where:{id,status:"active"},select:{id:true}});
  if (!exists) return jsonError("设备不存在",404);
  const step = (hours===1 ? 1 : hours===24 ? 10 : hours===168 ? 60 : 240)*60000;
  const end = Date.now();
  const start = end-hours*3600000;
  const column = kind==="ssh" ? Prisma.sql`"sshId"` : Prisma.sql`"agentId"`;
  const points = await prisma.$queryRaw<Point[]>`
    SELECT (${start} + floor(extract(epoch FROM ("at"-${new Date(start)}::timestamp))*1000/${step})*${step})::float8 AS time,
      count(*)::int AS samples, avg(cpu) cpu, avg(memory) memory, avg(disk) disk, avg(load1) load1,
      avg("rxBps") "rxBps", avg("txBps") "txBps", avg("readBps") "readBps", avg("writeBps") "writeBps",
      avg(tcp) tcp, avg("retransPerSec") "retransPerSec"
    FROM "HostSample" WHERE ${column}=${id} AND "at" >= ${new Date(start)} AND "at" < ${new Date(end)}
    GROUP BY 1 ORDER BY 1`;
  return Response.json({points,step,end},{headers:{"Cache-Control":"no-store"}});
}
