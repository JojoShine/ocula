import {expect,it} from "vitest";
import {hostBatch,inventoryRows,inventoryStatus} from "../host-inventory";

it("reads only inventory columns and excludes duplicate, retired, ambiguous and invalid rows",()=>{
  const data=inventoryRows([
    {row:1,cells:{C:"业务名称",D:"资产清单",E:"是否在用",F:"是否需要回收",G:"联系电话",H:"内网服务器开放端口"}},
    ...["192.0.2.1","192.0.2.1","192.0.2.2","192.0.2.3","192.0.2.4","invalid"].map((D,i)=>({
      row:i+2,cells:{C:"业务",D,E:i===2?"否":i===3?"":"是",F:i===4?"是":"否",G:"private",H:"443"}})),
  ]);
  expect(data.entries).toEqual([{host:"192.0.2.1",name:"业务",port:22}]);
  expect(data.skipped).toBe(4);
  expect(data.issues).toHaveLength(1);
  expect(hostBatch.safeParse([{...data.entries[0],password:"unexpected"}]).success).toBe(false);
  expect(inventoryRows([{row:1,cells:{A:"IP",B:"SSH 端口"}},{row:2,cells:{A:"192.0.2.1",B:"2222"}}]).entries[0].port).toBe(2222);
  expect(()=>inventoryRows([{row:1,cells:{A:"公网映射及端口"}}])).toThrow();
});
it("keeps unhealthy sources visible on a dual-monitored host",()=>{
  const base={name:"demo",host:"192.0.2.1"};
  expect(inventoryStatus({...base,sources:[]})).toBe("待接入");
  expect(inventoryStatus({...base,sources:[{id:"a",label:"SSH",hostTags:[],status:"连接异常"},{id:"b",label:"Agent",hostTags:[],status:"监控正常"}]})).toBe("连接异常");
});
