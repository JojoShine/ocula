import { jsonError, requireReadSession } from "@/lib/api-auth";
import { readWindowsPackage } from "@/lib/windows-package";

export async function GET(req: Request) {
  const auth = await requireReadSession(req);
  if (!auth.ok) return auth.response;
  const format = new URL(req.url).searchParams.get("format") ?? "zip";
  if (format !== "zip" && format !== "exe") return jsonError("不支持的安装包格式", 400);
  const pkg = await readWindowsPackage(format);
  if (!pkg) return jsonError("Windows 安装包缺失或未通过校验", 404);

  return new Response(new Uint8Array(pkg.bytes), {
    headers: {
      "Content-Type": format === "exe" ? "application/octet-stream" : "application/zip",
      "X-Content-Type-Options": "nosniff",
      "Content-Disposition": `attachment; filename="${pkg.info.filename}"`,
      "Content-Length": String(pkg.info.sizeBytes),
      "X-Ocula-Sha256": pkg.info.sha256,
      "Cache-Control": "private, no-store",
    },
  });
}
