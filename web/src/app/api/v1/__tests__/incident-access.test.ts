import { beforeEach, expect, it, vi } from "vitest";
import { createSessionToken, SESSION_COOKIE_NAME } from "@/lib/auth";
import { GET, POST } from "../incidents/route";
import { GET as getMembers } from "../incidents/members/route";
import { GET as getInbox, POST as readInbox } from "../incidents/inbox/route";
import { GET as me } from "../auth/me/route";

const db=vi.hoisted(()=>({
  businessSystem:{findMany:vi.fn()},
  incidentMember:{findUnique:vi.fn()},
  incident:{findUnique:vi.fn(),findMany:vi.fn(),count:vi.fn()},
  incidentActivity:{count:vi.fn(),updateMany:vi.fn()},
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
  db.businessSystem.findMany.mockResolvedValue([{id:"orders"}]);
  db.incidentMember.findUnique.mockResolvedValue({id:"m1",accountType:"collaborator",role:"ops",businessIds:["orders"]});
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
  expect((await readInbox(request("/inbox",{all:true}))).status).toBe(401);
  expect(db.incidentActivity.updateMany).not.toHaveBeenCalled();
  expect(db.incident.count).not.toHaveBeenCalled();
});

it("marks all pages of the current member's visible unread notifications without changing single reads",async()=>{
  for (const body of [{},{all:false},{all:"true"},{id:"",all:true},{all:true,username:"other"}]) {
    expect((await readInbox(request("/inbox",body))).status).toBe(400);
  }
  expect(db.incidentActivity.updateMany).not.toHaveBeenCalled();
  const where={recipients:{has:"worker"},incident:{assignee:"worker",assigneeMemberId:"m1",businessId:{in:["orders"]}},NOT:{readBy:{has:"worker"}}};
  const data={readBy:{push:"worker"}};
  expect((await readInbox(request("/inbox",{all:true}))).ok).toBe(true);
  expect(db.incidentActivity.updateMany).toHaveBeenCalledWith({where,data});
  expect((await readInbox(request("/inbox",{id:"note"}))).ok).toBe(true);
  expect(db.incidentActivity.updateMany).toHaveBeenLastCalledWith({where:{...where,id:"note"},data});
});

it("intersects explicit filters with the member scope for lists, single incidents and notifications",async()=>{
  db.incident.count.mockResolvedValue(0);
  db.incident.findMany.mockResolvedValue([]);
  db.incident.findUnique.mockResolvedValue(null);
  db.incidentActivity.count.mockResolvedValue(0);
  await GET(request("?businessId=private&status=mine"));
  const filter=expect.objectContaining({businessId:{equals:"private",in:["orders"]},assigneeMemberId:"m1",assignee:"worker"});
  expect(db.incident.count).toHaveBeenCalledWith({where:filter});
  expect(db.incident.findMany).toHaveBeenCalledWith(expect.objectContaining({where:filter}));
  expect((await GET(request("?id=hidden"))).status).toBe(404);
  expect(db.incident.findUnique).toHaveBeenCalledWith(expect.objectContaining({where:{id:"hidden",assignee:"worker",assigneeMemberId:"m1",businessId:{in:["orders"]}}}));
  await getInbox(request("?summary=1"));
  expect(db.incidentActivity.count).toHaveBeenCalledWith({where:expect.objectContaining({
    recipients:{has:"worker"},incident:{assignee:"worker",assigneeMemberId:"m1",businessId:{in:["orders"]}},
  })});
});
