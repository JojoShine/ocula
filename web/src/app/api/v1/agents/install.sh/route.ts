import { NextResponse } from "next/server";
import { ZodError } from "zod";
import { renderInstallScript } from "@/lib/agent-deploy";
import { jsonError } from "@/lib/api-auth";
import { appPath } from "@/lib/app-path";
import { AgentModeSchema } from "@/lib/protocol";

export const runtime = "nodejs";

function inferRequestOrigin(req: Request): string {
  const url = new URL(req.url);
  const forwardedProto = req.headers.get("x-forwarded-proto")?.split(",")[0]?.trim();
  const forwardedHost = req.headers.get("x-forwarded-host")?.split(",")[0]?.trim();
  if (forwardedProto && forwardedHost) {
    return `${forwardedProto}://${forwardedHost}`;
  }
  return url.origin;
}

export async function GET(req: Request) {
  const url = new URL(req.url);
  const sp = url.searchParams;

  const serverUrl = sp.get("server")?.trim() || `${inferRequestOrigin(req)}${appPath()}`;
  const token = sp.get("token")?.trim() || "";
  const mode = sp.get("mode")?.trim() || "sniff";
  const iface = sp.get("iface")?.trim() || undefined;
  const ports = sp.get("ports")?.trim() || undefined;
  const listen = sp.get("listen")?.trim() || undefined;
  const target = sp.get("target")?.trim() || undefined;

  const template=sp.get("template")==="1";
  if (!token && !template) {
    return jsonError("Missing required query parameter: token", 400);
  }

  try {
    const script = renderInstallScript({
      serverUrl,
      token:template?"prompt_at_install":token,
      mode: AgentModeSchema.parse(mode),
      iface,
      ports,
      listen,
      target,
    },template);

    return new NextResponse(script, {
      status: 200,
      headers: {
        "Content-Type": "text/x-shellscript; charset=utf-8",
        "Content-Disposition": 'inline; filename="ocula-agent-install.sh"',
        "Cache-Control": "no-store",
      },
    });
  } catch (err) {
    if (err instanceof ZodError) {
      return jsonError("Invalid install script parameters", 400, err.flatten());
    }
    return jsonError(
      err instanceof Error ? err.message : "Invalid install script parameters",
      400
    );
  }
}
