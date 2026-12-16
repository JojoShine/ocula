import { beforeEach, expect, it, vi } from "vitest";
import { createSessionToken, SESSION_COOKIE_NAME } from "@/lib/auth";
import { GET, POST } from "../incidents/route";
import { GET as getMembers } from "../incidents/members/route";
import { GET as getInbox } from "../incidents/inbox/route";
import { GET as me } from "../auth/me/route";

const db=vi.hoisted(()=>({
  incidentMember:{findUnique:vi.fn()},
  incident:{findUnique:vi.fn(),findMany:vi.fn(),count:vi.fn()},
  incidentActivity:{count:vi.fn()},
}));
vi.mock("@/lib/prisma",()=>({default:db}));

function request(query="",body?:unknown) {
  const token=createSessionToken("worker",3600,Date.now(),{memberId:"m1",revision:5});
  return new Request("https://unit.test/api/v1/incidents"+query,{
    headers:{cookie:SESSION_COOKIE_NAME+"="+token,"content-type":"application/json"},
    ...(body?{method:"POST",body:JSON.stringify(body)}:{}),
  });
}

beforeEach(()=>{
  vi.clearAllMocks();
  db.incidentMember.findUnique.mockResolvedValue({role:"ops",businessIds:["orders"]});
});

it("uses the current member revision, denies privileged routes and drops disabled sessions",async()=>{
  expect(await (await me(request())).json()).toEqual({authenticated:true,username:"worker",role:"ops"});
  expect(db.incidentMember.findUnique).toHaveBeenCalledWith(expect.objectContaining({
    where:{id:"m1",username:"worker",revision:5,enabled:true},
  }));
  expect((await getMembers(request())).status).toBe(401);
  db.incidentMember.findUnique.mockResolvedValue(null);
  expect((await GET(request())).status).toBe(401);
  expect((await POST(request("",{id:"i",action:"claim",revision:0}))).status).toBe(401);
  expect((await getInbox(request())).status).toBe(401);
  expect(db.incident.count).not.toHaveBeenCalled();
});

it("intersects explicit filters with the member scope for lists, single incidents and notifications",async()=>{
  db.incident.count.mockResolvedValue(0);
  db.incident.findMany.mockResolvedValue([]);
  db.incident.findUnique.mockResolvedValue(null);
  db.incidentActivity.count.mockResolvedValue(0);
  await GET(request("?businessId=private&status=mine"));
  const filter=expect.objectContaining({businessId:{equals:"private",in:["orders"]},assignee:"worker"});
  expect(db.incident.count).toHaveBeenCalledWith({where:filter});
  expect(db.incident.findMany).toHaveBeenCalledWith(expect.objectContaining({where:filter}));
  expect((await GET(request("?id=hidden"))).status).toBe(404);
  expect(db.incident.findUnique).toHaveBeenCalledWith(expect.objectContaining({where:{id:"hidden",businessId:{in:["orders"]}}}));
  await getInbox(request("?summary=1"));
  expect(db.incidentActivity.count).toHaveBeenCalledWith({where:expect.objectContaining({
    recipients:{has:"worker"},incident:{businessId:{in:["orders"]}},
  })});
});
