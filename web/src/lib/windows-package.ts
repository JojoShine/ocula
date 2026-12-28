import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { appPath } from "./app-path";

export async function readWindowsPackage(format?: "exe" | "zip") {
  if (format) return readVerifiedPackage(format);
  return (await readVerifiedPackage("exe")) ?? readVerifiedPackage("zip");
}

async function readVerifiedPackage(format: "exe" | "zip") {
  const filename = format === "exe" ? "ocula-windows-amd64-setup.exe" : "ocula-windows-amd64.zip";
  const file = path.resolve(process.cwd(), "..", "windows-agent", "dist", filename);
  try {
    const [bytes, checksum] = await Promise.all([readFile(file), readFile(file + ".sha256", "utf8")]);
    const sha256 = createHash("sha256").update(bytes).digest("hex");
    if (!bytes.length || checksum.trim() !== sha256 + "  " + filename) return null;

    return {
      bytes,
      info: {
        os: "windows", arch: "amd64", label: "Windows Server x64 · 只读探针 v0.2.0",
        filename, available: true, sizeBytes: bytes.length, sha256, updatedAt: null,
        downloadPath: appPath("/api/v1/agents/packages/windows") + (format === "exe" ? "?format=exe" : ""),
      },
    };
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") console.error("Windows package unavailable", err);
    return null;
  }
}
