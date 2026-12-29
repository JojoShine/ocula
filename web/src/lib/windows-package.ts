import {unzipSync} from "fflate";
import {windowsRelease} from "./agent-management";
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
        os: "windows", arch: "amd64", label: `Windows Server x64 · 统一探针 v${windowsRelease}`,
        filename, available: true, sizeBytes: bytes.length, sha256, updatedAt: null,
        downloadPath: appPath("/api/v1/agents/packages/windows") + (format === "exe" ? "?format=exe" : ""),
      },
    };
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") console.error("Windows package unavailable", err);
    return null;
  }
}

// Legacy packages remain downloadable but must never be promoted as a newer release.
export async function windowsUpdatePackage(){
  const pkg=await readWindowsPackage("zip");
  if(!pkg||pkg.bytes.length>32*1024*1024)return null;
  try{
    const version=unzipSync(pkg.bytes,{filter:f=>f.name==="VERSION"&&f.originalSize<=64}).VERSION;
    if(version&&Buffer.from(version).toString("utf8").trim()==="win-"+windowsRelease)return pkg;
  }catch(error){
    console.warn("Invalid Windows release archive",error instanceof Error?error.name:"unknown");
  }
  return null;
}
