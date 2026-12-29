import { heartbeatTrust } from "@/lib/agent-enrollment";
import {scan,landing,matchFiles} from "@/lib/intel-match";
import {saveDistribution} from "@/lib/log-archive";
import { metric, pendingEvidence } from "@/lib/log-evidence";
import { egressSamples, flowWindow, rejectedFlow } from "@/lib/flow-window";
import { acceptsLogs, desiredPolicy, matchesMode, portPolicy } from "@/lib/agent-policy";
import { activeRoutes } from "@/lib/proxy-routes";
import { reportingPolicy } from "@/lib/agent-reporting";
import { flowWatch, heartbeatStats } from "@/lib/agent-management";
import { NextResponse } from "next/server";
import { Prisma } from "@prisma/client";
import { z } from "zod";
import prisma from "@/lib/prisma";
import { scheduleVersionReview } from "@/lib/review-precompute";
import { randomUUID } from "node:crypto";
import { discovery, snapshot } from "@/lib/log-discovery";
import { collections, supportsSmartLogs, logCollection, logSourceResult, supportsLogSources } from "@/lib/agent-log-sources";
import { recordHost } from "@/lib/host-history";
import {hostSecurity,serviceLogs} from "@/lib/host-security";
import { stampHost,windowsInventory,windowsEvents } from "@/lib/host-metrics";
import { parseSoftwareAudit } from "@/lib/host-advisories";
import { AgentModeSchema } from "@/lib/protocol";
import { jsonError, parseJsonBody, requireAgentAuth } from "@/lib/api-auth";

const HeartbeatBodySchema = z.object({
  flows:z.unknown().optional(),
  version: z.string().trim().min(1).max(64).optional(),
  mode: AgentModeSchema.optional(),
  statsJson: z.record(z.unknown()).optional(),
  stats: z.record(z.unknown()).optional(),
  logSourceResult: logSourceResult.optional(),
});

export async function POST(req: Request) {
  const auth = await requireAgentAuth(req);
  if (!auth.ok) return auth.response;

  const contentLength = req.headers.get("content-length");
  let rawData: unknown = {};
  if (contentLength !== "0") {
    const text = await req.text();
    if (text.trim().length > 0) {
      try {
        rawData = JSON.parse(text);
      } catch {
        return jsonError("Invalid JSON heartbeat payload", 400);
      }
    }
  } else {
    const parsedBody = await parseJsonBody(req).catch(() => ({
      ok: true as const,
      data: {},
    }));
    rawData = parsedBody.ok ? parsedBody.data : {};
  }

  const parsed = HeartbeatBodySchema.safeParse(rawData);
  if (!parsed.success) {
    return jsonError("Invalid heartbeat payload", 400, parsed.error.flatten());
  }

  if (!matchesMode(auth.agent.mode,parsed.data.mode)) {
    return jsonError("Agent token does not match registered mode", 403);
  }
  const at = new Date();
  const policy = auth.agent.mode==="unified" ? desiredPolicy(auth.agent.collectionPolicy) : undefined;
  const stats=parsed.data.statsJson ?? parsed.data.stats;
  const trustDigest = req.headers.get("x-ocula-trust") ?? "";
  if (stats) {
    delete stats.agentTrustDigest;
    if (/^[a-f0-9]{64}$/.test(trustDigest)) stats.agentTrustDigest = trustDigest;
  }
  let distribution:unknown;
  let landed:z.infer<typeof landing>|undefined;
  if(stats?.host && typeof stats.host==="object" && "landing" in stats.host){
    if(policy?.host&&policy.security)landed=landing.safeParse(stats.host.landing).data;
    if(landed)stats.host.landing={at:landed.at,scanned:landed.scanned,skipped:landed.skipped,errors:landed.errors,watched:landed.watched,yara:landed.yara};
    else Reflect.deleteProperty(stats.host,"landing");
  }
  let intel:z.infer<typeof scan>|undefined;
  if(stats?.host && typeof stats.host==="object" && "intel" in stats.host){
    if(policy?.host && policy.security && (stats.platform!=="windows" || policy.windowsInventory && stats.intelEnabled===true))
      intel=scan.safeParse(stats.host.intel).data;
    Reflect.deleteProperty(stats.host,"intel");
  }
  if(stats?.host && typeof stats.host==="object" && "sshSources" in stats.host){
    distribution=stats.host.sshSources;
    Reflect.deleteProperty(stats.host,"sshSources");
  }
  if (stats && policy && !policy.host) delete stats.host;
  if(stats?.host && typeof stats.host==="object"){
    if("windowsEvents" in stats.host){
      const events=policy?.security && windowsEvents.safeParse(stats.host.windowsEvents).data;
      if(events)stats.host.windowsEvents=events;
      else Reflect.deleteProperty(stats.host,"windowsEvents");
    }
    if("windowsInventory" in stats.host){
      const inv=policy?.windowsInventory && windowsInventory.safeParse(stats.host.windowsInventory).data;
      if(inv)stats.host.windowsInventory=inv;
      else Reflect.deleteProperty(stats.host,"windowsInventory");
    }
  }
  if(stats?.host && typeof stats.host==="object" && "security" in stats.host){
    const signals=policy?.host&&policy.security?hostSecurity.safeParse(stats.host.security).data:undefined;
    if(signals)stats.host.security=signals;
    else Reflect.deleteProperty(stats.host,"security");
  }
  if(stats?.host && typeof stats.host==="object" && "serviceLogs" in stats.host){
    const data=policy?.host && serviceLogs.safeParse(stats.host.serviceLogs).data;
    if(data && (policy?.nginxErrors || policy?.dockerLogs)){
      stats.host.serviceLogs={...(policy.nginxErrors && {nginx:data.nginx??null}),
        ...(policy.dockerLogs && {docker:data.docker??null,read:data.read,total:data.total,containers:data.containers})};
    }else Reflect.deleteProperty(stats.host,"serviceLogs");
  }
  const incomingAudit = stats && (stats.platform!=="windows" || policy?.host && policy.windowsInventory) && "softwareAudit" in stats ? parseSoftwareAudit(stats.softwareAudit) : null;
  if (stats && "softwareAudit" in stats) delete stats.softwareAudit;
  const priorAudit = parseSoftwareAudit((auth.agent.statsJson as Record<string, unknown> | null)?.softwareAudit);
  const nextStats = stampHost(stats ? heartbeatStats(stats,auth.agent.statsJson,+at) : undefined, +at);
  if (nextStats) {
    const keepAudit = incomingAudit ?? priorAudit;
    if (keepAudit) nextStats.softwareAudit = keepAudit;
  }

  const update = {
    where: { id: auth.agent.id },
    data: {
      lastHeartbeatAt: at,
      ...(parsed.data.version !== undefined ? { version: parsed.data.version } : {}),
      ...(parsed.data.mode !== undefined ? { mode: parsed.data.mode } : {}),
      ...(nextStats !== undefined ? { statsJson: nextStats as Prisma.InputJsonValue } : {}),
    },
  };
  const capable=policy?.network && typeof stats?.flowActive==="boolean";
  let flowEpoch=capable ? auth.agent.flowEpoch : null;
  const window=flowEpoch && stats?.flowActive===true ? flowWindow(parsed.data.flows,flowEpoch,+at,auth.agent.flowDNS,auth.agent.flowProcess) : null;
  const saveHost=parsed.data.logSourceResult ? undefined : nextStats?.host;
  const rejected=flowEpoch && stats?.flowActive===true && parsed.data.flows && !window
    ? rejectedFlow(parsed.data.flows,flowEpoch,+at) : null;
  if(nextStats){
    delete nextStats.flowWatch;
    if(flowEpoch && stats?.flowActive===true){
      const prior=z.object({flowWatch}).safeParse(auth.agent.statsJson).data?.flowWatch;
      const watch=prior??{since:+at};
      if(window){
        watch.last=Math.max(watch.last??0,+window.at);
        delete watch.error;
      }else if(rejected)watch.error=rejected.reason;
      nextStats.flowWatch=watch;
    }
  }
  let captureAlerts:{id:string;metric:string}[]|undefined;
  if (saveHost || window || rejected) {
    await prisma.$transaction(async tx => {
      const node=await tx.agentNode.update({...update,select:{flowEpoch:true,status:true}});
      if (node.status!=="active" || node.flowEpoch!==flowEpoch) flowEpoch=null;
      if (window && flowEpoch) {
        const inserted=await tx.flowWindow.createMany({data:{agentId:auth.agent.id,...window},skipDuplicates:true});
        if(inserted.count){
          const data=egressSamples(auth.agent.id,window);
          if(data.length)await tx.egressSample.createMany({data,skipDuplicates:true});
        }
      }
      if(rejected && flowEpoch){
        await tx.auditLog.createMany({skipDuplicates:true,data:{
          id:"flow-reject-"+auth.agent.id+"-"+rejected.id,actor:"system",action:"agent.sessions.reject",
          targetType:"agent",targetId:auth.agent.id,detailJson:{reason:rejected.reason},
        }});
      }
      if (saveHost) {
        if(intel&&node.status==="active"&&Math.abs(+at-intel.at)<300000){
          const data={at:new Date(intel.at),sample:intel};
          await tx.intelScan.upsert({where:{agentId:auth.agent.id},create:{agentId:auth.agent.id,...data},update:data});
        }
        const active=await recordHost(tx, {agentId:auth.agent.id}, at, saveHost);
        if(policy && stats?.logEvidence===true && node.status==="active")
          captureAlerts=active?.filter(a=>metric.safeParse(a.metric).success);
        const ssh=captureAlerts?.find(a=>a.metric==="sshFailures");
        if(ssh&&distribution&&policy?.security)
          await saveDistribution(tx,ssh.id,at,distribution,(saveHost as {security?:{sshFailures?:number}}).security?.sshFailures);
      }
    });
  } else {
    await prisma.agentNode.update(update);
  }

  if(saveHost&&landed?.files.length&&Math.abs(+at-landed.at)<300000)
    await matchFiles(auth.agent,"landed",landed.files,new Date(landed.at)).catch(()=>console.warn("Landed file matching failed"));

  if (incomingAudit && nextStats && incomingAudit.auditedAt !== priorAudit?.auditedAt) scheduleVersionReview();
  const result = parsed.data.logSourceResult;
  const config = policy?.logs===false ? [] : collections(auth.agent.logCollection);
  const smart=supportsSmartLogs(nextStats);
  const reporting=policy && await reportingPolicy(prisma,auth.agent.collectionPolicy);
  if(reporting && reporting.packets){
    const routes=await activeRoutes(prisma,auth.agent.id,auth.agent.collectionPolicy,reporting.revision);
    Object.assign(reporting,{proxyScopes:routes.filter(r=>r.approved)});
  }
  const logEvidence=policy && stats?.logEvidence===true && !result ? pendingEvidence(auth.agent.id,policy) : undefined;
  const agentTrust = trustDigest ? await heartbeatTrust(req, trustDigest) : undefined;
  const desired = acceptsLogs(auth.agent.mode)
    ? { agentTrust, captureAlerts, logEvidence, ...(flowEpoch ? {flowEpoch,flowDNS:auth.agent.flowDNS,flowProcess:auth.agent.flowProcess,flowAck:window?.batchId,flowReject:rejected?.id}:{}), ...(policy ? {policy:{...policy,...portPolicy(auth.agent.collectionPolicy)}} : {}), ...(reporting?{reporting}:{}), logCollection:config[0]??null, ...(smart || policy ?{logCollections:config}:{}) }
    : { agentTrust };
  if (result) {
    const match = {
      where: {
        agentId: auth.agent.id,
        requestId: result.id,
        action: result.action,
        expiresAt: { gt: new Date() },
        result: { equals: Prisma.DbNull },
      },
      data: { result },
    };
    if (result.action==="discover" && smart) {
      await prisma.$transaction(async tx=>{
        const saved=await tx.agentLogSourceProbe.updateMany(match);
        if (!saved.count) return;
        const prior=await tx.agentNode.findUniqueOrThrow({where:{id:auth.agent.id},select:{logDiscovery:true}});
        const inventory=snapshot(prior.logDiscovery,result.candidates,result.services??[],Date.now());
        await tx.agentNode.update({where:{id:auth.agent.id},data:{logDiscovery:inventory}});
      });
    } else {
      await prisma.agentLogSourceProbe.updateMany(match);
    }
  } else if (supportsLogSources(nextStats)) {
    const probe = await prisma.agentLogSourceProbe.findUnique({ where: { agentId: auth.agent.id } });
    if (probe && (probe.action!=="discover" || policy?.discovery!==false) && probe.result === null && probe.expiresAt.getTime() > Date.now()) {
      const source = logCollection.safeParse(probe.source);
      return NextResponse.json({
        ok: true,
        ...desired,
        logSourceProbe: {
          id: probe.requestId, action: probe.action,
          ...(probe.path ? { path: probe.path } : {}),
          ...(source.success ? { source: source.data } : {}),
        },
      });
    }
    if (smart && acceptsLogs(auth.agent.mode) && policy?.discovery!==false && (!probe || probe.expiresAt<=at)) {
      const prior=discovery.safeParse(auth.agent.logDiscovery).data;
      if (!prior || +at-prior.at>=600000) {
        const task={requestId:randomUUID(),action:"discover",expiresAt:new Date(+at+120000)};
        const agentId=auth.agent.id;
        // A manual request arriving after our read always takes priority.
        const queued=probe
          ? await prisma.agentLogSourceProbe.updateMany({where:{agentId,requestId:probe.requestId,expiresAt:{lte:at}},
              data:{...task,path:null,source:Prisma.DbNull,result:Prisma.DbNull}})
          : await prisma.agentLogSourceProbe.createMany({data:{agentId,...task},skipDuplicates:true});
        if (queued.count) return NextResponse.json({ok:true,...desired,logSourceProbe:{id:task.requestId,action:task.action}});
      }
    }
  }

  return NextResponse.json(result ? { ok: true } : { ok: true, ...desired });
}
