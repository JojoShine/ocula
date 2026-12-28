import { createHash } from "node:crypto";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it, vi } from "vitest";
import { createSessionToken, getAdminCredentials, SESSION_COOKIE_NAME } from "@/lib/auth";
import { GET as list } from "../route";
import { GET } from "./route";

it("prefers the verified Windows EXE and preserves authenticated ZIP downloads", async () => {
  const root = await mkdtemp(join(tmpdir(), "ocula-win-"));
  try {
    vi.spyOn(process, "cwd").mockReturnValue(join(root, "web"));
    vi.stubEnv("NEXT_PUBLIC_OCULA_BASE_PATH", "/ocula");
    const url = "https://example.test/ocula/api/v1/agents/packages/windows";
    const cookie = SESSION_COOKIE_NAME + "=" + createSessionToken(getAdminCredentials().username);
    const request = new Request(url, { headers: { cookie } });
    expect((await GET(new Request(url))).status).toBe(401);
    expect((await GET(request)).status).toBe(404);
    const dir = join(root, "windows-agent", "dist");
    await mkdir(dir, { recursive: true });
    const name = "ocula-windows-amd64.zip";
    const file = join(dir, name);
    const digest = createHash("sha256").update("zip").digest("hex");
    await writeFile(file, "zip");
    await writeFile(file + ".sha256", digest + "  " + name + "\n");
    const { packages } = await (await list(request)).json();
    expect(packages).toContainEqual(expect.objectContaining({
      os: "windows", available: true, downloadPath: new URL(url).pathname, sha256: digest, sizeBytes: 3,
    }));
    const response = await GET(request);
    expect(response.headers.get("Content-Disposition")).toContain(name);
    expect(response.headers.get("X-Ocula-Sha256")).toBe(digest);
    expect(await response.text()).toBe("zip");
    const setup = "ocula-windows-amd64-setup.exe";
    const setupFile = join(dir, setup);
    const setupUrl = url + "?format=exe";
    const setupRequest = new Request(setupUrl, { headers: { cookie } });
    expect((await GET(new Request(setupUrl))).status).toBe(401);
    expect((await GET(setupRequest)).status).toBe(404);
    await writeFile(setupFile, "exe");
    const setupDigest = createHash("sha256").update("exe").digest("hex");
    await writeFile(setupFile + ".sha256", setupDigest + "  " + setup + "\n");
    expect((await (await list(request)).json()).packages).toContainEqual(expect.objectContaining({
      os: "windows", filename: setup, downloadPath: new URL(url).pathname + "?format=exe", sha256: setupDigest,
    }));
    const installer = await GET(setupRequest);
    expect(installer.headers.get("Content-Disposition")).toContain(setup);
    expect(installer.headers.get("Content-Type")).toBe("application/octet-stream");
    expect(installer.headers.get("X-Ocula-Sha256")).toBe(setupDigest);
    expect(await installer.text()).toBe("exe");
    expect(await (await GET(request)).text()).toBe("zip");
    await writeFile(setupFile, "changed");
    expect((await GET(setupRequest)).status).toBe(404);
    await writeFile(file, "changed");
    expect((await GET(request)).ok).toBe(false);
    expect((await (await list(request)).json()).packages.some((p: {os:string}) => p.os === "windows")).toBe(false);
  } finally {
    vi.restoreAllMocks();
    vi.unstubAllEnvs();
    await rm(root, { recursive: true, force: true });
  }
});
