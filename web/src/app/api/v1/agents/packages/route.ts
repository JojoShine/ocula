import { NextResponse } from "next/server";
import { listAgentPackages } from "@/lib/agent-deploy";
import { jsonError, requireAdminSession } from "@/lib/api-auth";
import { appPath } from "@/lib/app-path";

export const runtime = "nodejs";

export async function GET(req: Request) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;

  try {
    const { distRoot, packages } = await listAgentPackages();
    return NextResponse.json({
      distRoot,
      packages,
      installScriptPath: appPath("/api/v1/agents/install.sh"),
    });
  } catch (err) {
    return jsonError(
      err instanceof Error ? err.message : "Failed to list agent packages",
      500
    );
  }
}
