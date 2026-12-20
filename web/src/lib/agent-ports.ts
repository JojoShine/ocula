import { z } from "zod";
import type { AgentNode, Prisma } from "@prisma/client";
import { desiredPolicy,moduleStatus,portPolicy } from "./agent-policy";

type Node=Pick<AgentNode,"id"|"statsJson"|"collectionPolicy"|"lastHeartbeatAt">;

export function portState(node:Node) {
  const status=z.object({modules:moduleStatus}).safeParse(node.statsJson).data?.modules;
  const inventory=status?.portInventory;
  const enabled=desiredPolicy(node.collectionPolicy).network;
  const online=!!node.lastHeartbeatAt && +node.lastHeartbeatAt>Date.now()-120000;
  const running=!!status?.applied.network && status.networkState==="running" && enabled && (!inventory || online);
  const configured=status?.ports.split(",").map(Number).filter(p=>Number.isInteger(p)&&p>0&&p<=65535)??[];
  const ports=running ? inventory?.active??configured : [];
  const candidates=inventory?[...new Set([...inventory.candidates,...configured])]:[];
  const rules:Record<string,boolean> = portPolicy(node.collectionPolicy).portRules??{};
  const pending=Object.keys(rules).map(Number).filter(p=>rules[p]!==ports.includes(p));
  return {ports,candidates,pending,rules,enabled,online,running,auto:inventory?.auto??false,managed:!!inventory};
}

// Call only after locking this Agent and validating the complete operation.
export async function changePort(tx:Prisma.TransactionClient,node:Node,port:number,enabled:boolean,actor:string){
  const state=portState(node);
  if(!state.managed || !state.running || !state.online)return "请确认统一 Agent 已升级、在线并开启 HTTP 旁路采集。";
  if(enabled ? !state.candidates.includes(port) : !state.ports.includes(port) && !state.rules[port])
    return "端口状态已变化，请刷新并选择当前候选端口。";
  const portRules={...state.rules,[port]:enabled};
  if(Object.keys(portRules).length>1024)return "该节点的端口配置已达到上限。";
  await tx.agentNode.update({where:{id:node.id},data:{collectionPolicy:{...node.collectionPolicy as Prisma.JsonObject,portRules}}});
  await tx.auditLog.create({data:{actor,action:"agent.port",targetType:"agent",targetId:node.id,detailJson:{port,enabled}}});
}
