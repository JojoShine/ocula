import { readWindowsPackage } from "@/lib/windows-package";
import { NextResponse } from "next/server";
import { listAgentPackages, releaseVersion } from "@/lib/agent-deploy";
import { jsonError, requireReadSession } from "@/lib/api-auth";
import { appPath } from "@/lib/app-path";

export const runtime = "nodejs";

export async function GET(req: Request) {
  const auth = await requireReadSession(req);
  if (!auth.ok) return auth.response;

  try {
    const [{ distRoot, packages }, windows] = await Promise.all([listAgentPackages(), readWindowsPackage()]);
    return NextResponse.json({
      version:await releaseVersion(distRoot),
      distRoot,
      packages: windows ? [...packages, windows.info] : packages,
      installScriptPath: appPath("/api/v1/agents/install.sh"),
    });
  } catch (err) {
    return jsonError(
      err instanceof Error ? err.message : "Failed to list agent packages",
      500
    );
  }
}
