import { Prisma } from "@prisma/client";
import { buildPaginationMeta, parsePaginationParams } from "@/lib/pagination";
import { recordHost } from "@/lib/host-history";
import { NextResponse } from "next/server";
import { z } from "zod";
import prisma from "@/lib/prisma";
import { jsonError, parseJsonBody, requireAdminSession, writeAuditLog } from "@/lib/api-auth";
import { deviceInput, address } from "@/lib/ssh-device";
import { readSSH, devicePublicKey, MonitorError, collect } from "@/lib/ssh-monitor";
import { describeDuration } from "@/lib/ssh-diagnostic";
import { PERIOD } from "@/lib/device-scheduler";
import { freshHost } from "@/lib/host-metrics";

export const runtime = "nodejs";
const id = z.string().min(1).max(64);
const actionSchema = z.discriminatedUnion("action",[
  address.extend({action:z.literal("fingerprint")}),
  z.object({action:z.literal("save"),id:id.optional(),device:deviceInput,sealed:z.string().min(1).max(50000)}).strict(),
  z.object({action:z.literal("pause"),id}).strict(),
  z.object({action:z.literal("resume"),id}).strict(),
  z.object({action:z.literal("remove"),id}).strict(),
]);

export async function GET(req: Request) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;
  const params = new URL(req.url).searchParams;
  const hosts = params.get("view") === "hosts";
  const selected = hosts ? params.get("id") : null;
  const { page, pageSize } = parsePaginationParams(params, { defaultPageSize: 10, maxPageSize: 50 });
  const hostWhere = {
    status: "active", statsJson: { path: ["host", "values"], not: Prisma.AnyNull },
  } satisfies Prisma.AgentNodeWhereInput;
  const [sshCount, agentCount] = hosts && !selected
    ? await Promise.all([prisma.sshDevice.count(), prisma.agentNode.count({ where: hostWhere })])
    : [0, 0];
  const pagination = buildPaginationMeta(sshCount + agentCount, page, pageSize);
  const start = (pagination.page - 1) * pageSize;
  const sshTake = Math.min(pageSize, Math.max(0, sshCount - start));
  const [rows, nodes] = await Promise.all([
    hosts && (selected ? !selected.startsWith("ssh-") : !sshTake) ? [] : prisma.sshDevice.findMany({
      ...(selected ? { where: { id: selected.slice(4) } } : hosts ? { skip: start, take: sshTake } : {}),
      orderBy: [{ name: "asc" }, { id: "asc" }],
      select:{id:true,name:true,host:true,port:true,username:true,authType:true,fingerprint:true,
        iface:true,disk:true,paused:true,sampledAt:true,lastError:true,snapshot:true},
    }),
    !hosts || (selected ? !selected.startsWith("agent-") : sshTake === pageSize || !agentCount) ? [] : prisma.agentNode.findMany({
      where: { ...hostWhere, ...(selected ? { id: selected.slice(6) } : {}) },
      orderBy: [{ createdAt: "desc" }, { id: "asc" }],
      skip: Math.max(0, start - sshCount), take: pageSize - sshTake,
      select: { id: true, name: true, version: true, status: true, statsJson: true, lastHeartbeatAt: true },
    }),
  ]);
  const now = Date.now();
  const agents = nodes.map(({statsJson, lastHeartbeatAt, ...node}) => {
    const stats = statsJson as Prisma.JsonObject;
    return { ...node, online: !!lastHeartbeatAt && now - +lastHeartbeatAt <= 120000,
      hostFresh: freshHost(stats.hostReceivedAt, now), statsJson: {host: stats.host, hostReceivedAt: stats.hostReceivedAt} };
  });
  const devices = rows.map(row => ({...row, fresh:!row.paused && !row.lastError && freshHost(row.sampledAt.getTime(),Date.now())}));
  return NextResponse.json({devices, publicKey:devicePublicKey(), ...(hosts ? {agents, sshCount, pagination} : {})},{headers:{"Cache-Control":"no-store"}});
}

export async function POST(req: Request) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;
  if (!req.headers.get("content-type")?.startsWith("application/json") || req.headers.get("sec-fetch-site")==="cross-site") {
    return jsonError("请从管理控制台操作。",403);
  }
  const body = await parseJsonBody(req);
  if (!body.ok) return body.response;
  const result = actionSchema.safeParse(body.data);
  if (!result.success) return jsonError("请检查主机、端口、用户名、设备名和指纹。");
  const input = result.data;
  const started=Date.now();
  const endpoint=input.action==="save"?input.device:input.action==="fingerprint"?input:null;
  const audit = (targetId:string, status:string, failure?:MonitorError,durationMs=Date.now()-started) => writeAuditLog({
    actor:auth.username,action:"device."+input.action,targetType:"sshDevice",targetId,
    detailJson:{status,...(endpoint?{host:endpoint.host,port:endpoint.port,durationMs}:{}),
      ...(failure?{stage:failure.stage,code:failure.code}:{})},
  });
  const failed=async(failure:MonitorError,status=422)=>{
    const durationMs=Date.now()-started;
    let targetId=input.action==="save"?input.id:undefined;
    if(endpoint && !targetId && !(failure.stage==="config" && failure.code==="failed")){
      const {host,port}=endpoint;
      const pending=await prisma.pendingHost.findUnique({where:{host},select:{id:true}});
      targetId=pending?.id??(await prisma.sshDevice.findUnique({where:{host_port:{host,port}},select:{id:true}}))?.id;
    }
    await audit(targetId??endpoint?.host??"new","failed",failure,durationMs);
    return jsonError(failure.message+"（耗时 "+describeDuration(durationMs)+"）",status,
      {stage:failure.stage,code:failure.code,durationMs});
  };
  const missing = () => jsonError("设备不存在。",404);
  let saving=false;
  try {
    if (input.action==="fingerprint") {
      const fingerprint = await readSSH(input);
      await audit(input.host,"ok");
      return NextResponse.json({fingerprint});
    }
    if (input.action==="save") {
      const {device,sealed,id} = input;
      if (!devicePublicKey()) return failed(new MonitorError("config","key"),503);
      if (id && !await prisma.sshDevice.findUnique({where:{id},select:{id:true}})) return failed(new MonitorError("config","missing"),404);
      const duplicate = await prisma.sshDevice.findUnique({where:{host_port:{host:device.host,port:device.port}},select:{id:true}});
      if (duplicate && duplicate.id!==id) return failed(new MonitorError("config","duplicate"),409);
      const sample = await collect(device,sealed);
      const data = {...device,sealed,...sample,paused:false,nextPollAt:new Date(Date.now()+PERIOD)};
      saving=true;
      const saved = await prisma.$transaction(async tx => {
        const row = id
          ? await tx.sshDevice.update({where:{id},data,select:{id:true}})
          : await tx.sshDevice.create({data,select:{id:true}});
        await tx.pendingHost.deleteMany({where:{host:device.host}});
        await recordHost(tx,{sshId:row.id},sample.sampledAt,sample.snapshot);
        return row;
      });
      await audit(saved.id,"ok");
      return NextResponse.json({ok:true,id:saved.id});
    }
    const where = {id:input.id};
    const changed = input.action==="remove"
      ? await prisma.sshDevice.deleteMany({where})
      : await prisma.sshDevice.updateMany({where,data:{paused:input.action==="pause",lastError:null,nextPollAt:new Date()}});
    if (!changed.count) return missing();
    await audit(input.id,"ok");
    return NextResponse.json({ok:true});
  } catch (e) {
    if (e instanceof MonitorError) return failed(e);
    if (endpoint) return failed(new MonitorError(saving?"save":"config","failed"),500);
    if ("id" in input) await audit(input.id??"new","failed");
    return jsonError("设备操作失败，请检查设备状态。",500);
  }
}
