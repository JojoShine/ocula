import { NextResponse } from "next/server";
import { AgentBinaryError, readAgentBinary } from "@/lib/agent-deploy";
import { jsonError } from "@/lib/api-auth";

export const runtime = "nodejs";

export async function GET(
  _req: Request,
  context: { params: Promise<{ os: string; arch: string }> }
) {
  const { os, arch } = await context.params;

  try {
    const binary = await readAgentBinary(os, arch);
    return new NextResponse(new Uint8Array(binary.buffer), {
      status: 200,
      headers: {
        "Content-Type": "application/octet-stream",
        "Content-Disposition": `attachment; filename="${binary.filename}"`,
        "Content-Length": String(binary.size),
        "X-Ocula-Sha256": binary.sha256,
        "Cache-Control": "no-store",
      },
    });
  } catch (err) {
    if (err instanceof AgentBinaryError) {
      return jsonError(err.message, err.status, {
        code: err.code,
        hint:
          err.code === "NOT_FOUND"
            ? "请先在 agent 目录运行构建脚本生成多平台静态二进制（agent/dist/ocula-agent-<os>-<arch>）。"
            : undefined,
      });
    }
    return jsonError("Failed to read agent binary", 500);
  }
}
