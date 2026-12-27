// Read the NVD API key from stdin, never command-line arguments.
import { readFileSync } from "node:fs";
import { sealBoundCredential } from "../lib/device-seal";
import prisma from "../lib/prisma";
import { devicePublicKey, unsealBoundCredential } from "../lib/ssh-monitor";

async function configure() {
  const key = readFileSync(0, "utf8").trim();
  const pub = devicePublicKey();
  if (!pub || !/^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(key) || process.env.NVD_API_KEY?.trim()) {
    throw Error("invalid configuration");
  }
  const sealed = await sealBoundCredential(pub, "intel:nvd", key);
  if (unsealBoundCredential("intel:nvd", sealed) !== key) throw Error("verification failed");
  const id = "auth:nvd";
  await prisma.$transaction([
    prisma.intelSource.upsert({ where: { id }, create: { id, sealed }, update: { enabled: true, sealed } }),
    prisma.auditLog.create({ data: { actor: "ocula-maintenance", action: "intel.nvd.configure", targetType: "intel", targetId: id, detailJson: {} } }),
  ]);
  console.log("NVD 密钥已加密保存");
}
configure().catch(() => {
  console.error("保存失败，请检查设备密钥、NVD 密钥格式与环境变量");
  process.exitCode = 1;
}).finally(() => prisma.$disconnect());
