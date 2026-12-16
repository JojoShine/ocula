import { expect,it,vi } from "vitest";
import { flushDiscoveryMail } from "./incident-mail";

const {findMany,updateMany,sendMail}=vi.hoisted(()=>({findMany:vi.fn(),updateMany:vi.fn(),sendMail:vi.fn()}));
vi.mock("./prisma",()=>({default:{agentNode:{findMany,updateMany}}}));
vi.mock("nodemailer",()=>({createTransport:()=>({sendMail,close:vi.fn()})}));

it("claims a notification once and never emails paths or raw service metadata",async()=>{
  vi.stubEnv("OCULA_ADMIN_EMAIL","admin@example.test");
  vi.stubEnv("SMTP_HOST","smtp.example.test");
  vi.stubEnv("SMTP_FROM_EMAIL","sender@example.test");
  const inventory={at:1,services:[],candidates:[],changes:["新增路径 /secret/access.log"],mailAt:1};
  findMany.mockResolvedValue([{id:"1",name:"test",logDiscovery:inventory}]);
  updateMany.mockResolvedValueOnce({count:0}).mockResolvedValue({count:1});
  await flushDiscoveryMail();
  await flushDiscoveryMail();
  expect(sendMail).toHaveBeenCalledTimes(1);
  expect(sendMail.mock.calls[0][0].to).toBe("admin@example.test");
  expect(sendMail.mock.calls[0][0].text).not.toContain("secret");
  expect(updateMany.mock.lastCall?.[0].data.logDiscovery.mailAt).toBeUndefined();
  vi.unstubAllEnvs();
});
