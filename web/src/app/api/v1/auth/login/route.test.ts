import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { randomBytes } from "node:crypto";
import { GET, POST } from "./route";
import { memberLogin } from "@/lib/incident-access";
import { loginCode } from "@/lib/login-code.cjs";

vi.mock("@/lib/api-auth", async importOriginal => ({
  ...await importOriginal<typeof import("@/lib/api-auth")>(),
  writeAuditLog: vi.fn(),
}));
vi.mock("@/lib/incident-access", () => ({ memberLogin: vi.fn() }));

const url = "https://localhost/api/v1/auth/login";
const password = randomBytes(16).toString("hex");
const secret = randomBytes(32).toString("hex");

beforeEach(() => {
  vi.stubEnv("OCULA_ADMIN_USERNAME", "admin");
  vi.stubEnv("OCULA_ADMIN_PASSWORD", password);
  vi.stubEnv("OCULA_SESSION_SECRET", secret);
  vi.stubEnv("OCULA_COOKIE_SECURE", "true");
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllEnvs();
  vi.resetAllMocks();
});

async function issue(cookie = "") {
  const response = await GET(new Request(url, {headers:{cookie}}));
  expect(response.headers.get("cache-control")).toContain("no-store");
  const header = response.headers.get("set-cookie")!;
  expect(header).toMatch(/HttpOnly/);
  expect(header).toMatch(/Secure/);
  const { image } = await response.json();
  expect(image).toMatch(/^data:image\/png;base64,iVBOR/);
  const next = header.split(";")[0];
  return {cookie:next, captcha:loginCode(next.split("=")[1], secret)};
}

function submit({cookie="", captcha="", username="admin", pass=password} = {}) {
  return POST(new Request(url,{method:"POST",headers:{cookie,"content-type":"application/json"},
    body:JSON.stringify({username,password:pass,captcha})}));
}

it("requires a challenge before admin or member password verification", async () => {
  expect((await submit()).status).toBe(400);
  expect((await submit({username:"member", captcha:"12345"})).status).toBe(400);
  expect(memberLogin).not.toHaveBeenCalled();
});

it("consumes each challenge once even on a wrong answer or concurrent requests", async () => {
  const first = await issue();
  const wrong = first.captcha === "00000" ? "11111" : "00000";
  expect((await submit({...first,captcha:wrong})).status).toBe(400);
  expect((await submit(first)).status).toBe(400);
  const next = await issue();
  const results = await Promise.all([submit(next),submit(next)]);
  expect(results.map(r=>r.status).sort()).toEqual([200,400]);
  expect(results.find(r=>r.ok)?.headers.get("set-cookie")).toContain("ocula_session=");
});

it("invalidates refreshed and expired challenges", async () => {
  vi.useFakeTimers({toFake:["Date"]});
  const first = await issue();
  const second = await issue(first.cookie);
  expect((await submit(first)).status).toBe(400);
  vi.setSystemTime(Date.now()+121000);
  expect((await submit(second)).status).toBe(400);
});

it("keeps member role and throttles repeated password attempts after captcha", async () => {
  vi.useFakeTimers({toFake:["Date"]});
  vi.mocked(memberLogin).mockResolvedValue(null);
  for(let i=0;i<5;i++){
    expect((await submit({...await issue(),username:"member",pass:"invalid"})).status).toBe(401);
  }
  expect((await submit({...await issue(),username:"member"})).status).toBe(429);
  expect(memberLogin).toHaveBeenCalledTimes(5);
  vi.setSystemTime(Date.now()+61000);
  vi.mocked(memberLogin).mockResolvedValue({memberId:"1",revision:2,role:"security"});
  const response = await submit({...await issue(),username:"member"});
  expect(await response.json()).toMatchObject({ok:true,username:"member",role:"security"});
});
