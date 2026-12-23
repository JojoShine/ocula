import type { SshDiagnostic } from "./ssh-diagnostic";
import { z } from "zod";

export const hostEntry = z.object({
  host: z.string().trim().ip({version:"v4"}),
  name: z.string().trim().min(1).max(100).regex(/^[^\x00-\x1f\x7f]+$/),
  port: z.number().int().min(1).max(65535),
}).strict();
export const hostBatch = z.array(hostEntry).min(1).max(1000);
export type HostEntry = z.infer<typeof hostEntry>;
export type InventoryStatus = "待接入" | "监控正常" | "连接异常" | "已暂停";
export type InventoryItem = {
  host: string; name: string;
  lastFailure?: SshDiagnostic & { at:string };
  pending?: HostEntry & { id: string; hostTags: string[] };
  sources: { id:string; label:string; address?:string; hostTags:string[]; lastError?:string; status:Exclude<InventoryStatus,"待接入"> }[];
};
export function inventoryStatus(item:InventoryItem): InventoryStatus {
  if (!item.sources.length) return "待接入";
  if (item.sources.some(s=>s.status==="连接异常")) return "连接异常";
  return item.sources.some(s=>s.status==="监控正常") ? "监控正常" : "已暂停";
}

export type SheetRow = { row:number; cells:Record<string,string> };
export function inventoryRows(sheet:SheetRow[]) {
  const header = sheet.findIndex(r=>Object.values(r.cells).some(v=>/^(资产清单|IP|IP地址|主机IP|服务器IP|IPv4)$/i.test(v)));
  if (header<0) throw new Error("首个工作表缺少「资产清单」或「IP」列。");
  const col = (pattern:RegExp) => {
    const matches=Object.entries(sheet[header].cells).filter(([,v])=>pattern.test(v));
    if (matches.length>1) throw new Error("表头存在多个同类字段，请只保留一列。");
    return matches[0]?.[0] ?? "";
  };
  const ip=col(/^(资产清单|IP|IP地址|主机IP|服务器IP|IPv4)$/i);
  const name=col(/^(设备名称|主机名称|主机名)$/) || col(/^业务名称$/);
  const port=col(/^SSH\s*端口$/i), active=col(/^是否在用$/), reclaim=col(/^是否需要回收$/);
  const entries:HostEntry[]=[], issues:string[]=[];
  let skipped=0;
  const seen=new Set<string>();
  for(const {row,cells} of sheet.slice(header+1)){
    if (!Object.values(cells).some(Boolean)) continue;
    if ((active && cells[active]!=="是") || (reclaim && cells[reclaim]!=="否")) { skipped++;continue; }
    const host=cells[ip] || "", raw=cells[port] || "22";
    const result=hostEntry.safeParse({host,name:cells[name]||host,port:/^\d{1,5}$/.test(raw)?Number(raw):0});
    if(!result.success){issues.push("第 "+row+" 行的 IP、名称或 SSH 端口无效");continue;}
    if(seen.has(host)){skipped++;continue;}
    seen.add(host); entries.push(result.data);
  }
  if(entries.length>1000) throw new Error("每次最多登记 1000 台，请拆分工作表。");
  return {entries,issues,skipped};
}
