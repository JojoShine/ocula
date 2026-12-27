import { jsonError, requireReadSession } from "@/lib/api-auth";
import { readWindowsPackage } from "@/lib/windows-package";

export async function GET(req: Request) {
  const auth = await requireReadSession(req);
  if (!auth.ok) return auth.response;
  const pkg = await readWindowsPackage();
  if (!pkg) return jsonError("Windows 安装包缺失或未通过校验", 404);

  return new Response(new Uint8Array(pkg.bytes), {
    headers: {
      "Content-Type": "application/zip",
      "Content-Disposition": `attachment; filename="${pkg.info.filename}"`,
      "Content-Length": String(pkg.info.sizeBytes),
      "X-Ocula-Sha256": pkg.info.sha256,
      "Cache-Control": "private, no-store",
    },
  });
}
