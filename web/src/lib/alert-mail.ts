import { Prisma, type AlertMailDelivery } from "@prisma/client";
import { createTransport } from "nodemailer";
import { monitored } from "./alert-scope";
import { ACTIONABLE_FACT_WHERE } from "./fact-eligibility";
import {enabled} from "./review-signals";
import {intrusion} from "./review";
import {nginxMetrics,securityDetail} from "./host-security";
import { labels } from "./host-history";
import { mailConfig } from "./incident-mail";
import prisma from "./prisma";

const time=(at:Date)=>at.toLocaleString("zh-CN",{timeZone:"Asia/Shanghai"});
const clean=(name:string)=>name.replace(/[\r\n]/g," ").slice(0,160);
const levels:Record<string,string>={critical:"严重",high:"高危",medium:"中危",low:"低危"};

async function summaries(rows:AlertMailDelivery[]) {
  const hosts=rows.filter(r=>r.kind!=="risk").map(r=>r.sourceId);
  const risks=rows.filter(r=>r.kind==="risk").map(r=>r.sourceId);
  const [alerts,facts]=await Promise.all([
    prisma.hostAlert.findMany({where:{...monitored,metric:{not:"stale"},id:{in:hosts}},
      select:{id:true,metric:true,value:true,threshold:true,openedAt:true,resolvedAt:true,
        agent:{select:{name:true}},ssh:{select:{name:true,host:true}}}}),
    prisma.riskFact.findMany({where:{...ACTIONABLE_FACT_WHERE,id:{in:risks}},
      select:{id:true,reopenCount:true,severity:true,rule:{select:{name:true}},asset:{select:{host:true}}}}),
  ]);
  const lines=new Map<number,string>();
  for (const row of rows) {
    if (row.kind==="risk") {
      if(enabled())continue;
      const f=facts.find(f=>f.id===row.sourceId && f.reopenCount===row.cycle);
      if (f) lines.set(row.id,["API 风险",levels[f.severity],clean(f.asset.host),clean(f.rule.name),f.id].join(" · "));
      continue;
    }
    const a=alerts.find(a=>a.id===row.sourceId);
    if (!a || enabled()&&intrusion.includes(a.metric) || !!a.resolvedAt!==(row.kind==="recovery")) continue;
    const name=a.ssh?a.ssh.name+" ("+a.ssh.host+")":a.agent!.name;
    const metric=labels[a.metric as keyof typeof labels];
    const signal=securityDetail(a.metric,a.value);
    if (nginxMetrics.includes(a.metric)) {
      if (!a.resolvedAt) lines.set(row.id,["服务异常",clean(name),signal,"持续至少 10 分钟",time(a.openedAt)].join(" · "));
      continue;
    }
    const detail=a.value?.toFixed(1)+"% ≥ "+a.threshold+"%";
    if(signal){
      lines.set(row.id,[a.resolvedAt?"主机异常信号已消退，仍需复核":"主机安全提醒",clean(name),signal,
        time(a.openedAt)+(a.resolvedAt?" 至 "+time(a.resolvedAt):"")].join(" · "));
      continue;
    }
    lines.set(row.id,[a.resolvedAt?"主机恢复":"主机告警",clean(name),metric,
      a.resolvedAt?time(a.openedAt)+" 至 "+time(a.resolvedAt):detail+" · "+time(a.openedAt)].join(" · "));
  }
  return lines;
}

export async function flushAlertMail() {
  const smtp=mailConfig();
  if (!smtp) return;
  const config=await prisma.alertMailConfig.findUnique({where:{id:1}});
  if (!config?.enabled) return;
  const {revision,recipients}=config;
  const now=new Date();
  const due={revision,nextTry:{lte:now}};
  // Only upstream errors need a grace period. Sampling gaps are skipped by summaries.
  const batch=await prisma.$queryRaw<{id:number;slot:number}[]>`
    SELECT d.id,d.slot FROM "AlertMailDelivery" d
    WHERE d.revision=${revision} AND d."nextTry"<=${now}
      AND NOT EXISTS (
        SELECT FROM "HostAlert" a WHERE d.kind='host' AND a.id=d."sourceId"
          AND a."resolvedAt" IS NULL AND a.metric IN (${Prisma.join(nginxMetrics)}) AND (
              a."lastSeenAt" < a."openedAt" + interval '10 minutes'
              OR a."lastSeenAt" < ${new Date(+now-120000)}
              OR EXISTS (
                SELECT FROM "HostAlert" prior JOIN "AlertMailDelivery" sent ON sent."sourceId"=prior.id
                WHERE prior.metric=a.metric AND (prior."agentId"=a."agentId" OR prior."sshId"=a."sshId")
                  AND prior."resolvedAt" > ${new Date(+now-3600000)}
                  AND sent.kind='host' AND sent.delivery='sent' AND sent.slot=d.slot AND sent.revision=d.revision
              )
          )
      )
    ORDER BY d.id LIMIT 2000`;
  if (!batch.length) return;
  const {from,...options}=smtp;
  const transport=createTransport({...options,connectionTimeout:10000,greetingTimeout:10000,socketTimeout:15000,
    disableFileAccess:true,disableUrlAccess:true});
  try {
    for (const slot of new Set(batch.map(r=>r.slot))) {
      const ids=batch.filter(r=>r.slot===slot).map(r=>r.id);
      const lease=new Date(Date.now()+120000);
      const rows=await prisma.alertMailDelivery.updateManyAndReturn({where:{...due,id:{in:ids}},
        data:{nextTry:lease,attempts:{increment:1}}});
      if (!rows.length) continue;
      const lines=await summaries(rows);
      const finish=(delivery:string,ids:number[],nextTry:Date|null=null)=>prisma.alertMailDelivery.updateMany({
        where:{id:{in:ids},nextTry:lease},data:{delivery,nextTry}});
      await finish("skipped",rows.filter(r=>!lines.has(r.id)).map(r=>r.id));
      if (!lines.size) continue;
      if (!await prisma.alertMailConfig.count({where:{id:1,enabled:true,revision}})) break;
      const subject="Ocula · "+(lines.size===1?[...lines.values()][0].split(" · ")[0]:"告警动态")+" · "+lines.size+" 条";
      const text=[...lines.values(),"","时间为北京时间，请登录 Ocula，在「事件中心 → 告警明细」查看详情。"].join("\n");
      try {
        await transport.sendMail({from,to:recipients[slot-1],subject,text});
      } catch {
        for (const attempts of new Set(rows.map(r=>r.attempts))) {
          const retry=rows.filter(r=>r.attempts===attempts && lines.has(r.id)).map(r=>r.id);
          if (attempts>=5) await finish("failed",retry);
          else await finish("retry",retry,new Date(Date.now()+60000*2**(attempts-1)));
        }
        continue;
      }
      await finish("sent",[...lines.keys()]);
    }
  } finally { transport.close(); }
}
