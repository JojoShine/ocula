import { createDecipheriv, createHash, createPrivateKey, createPublicKey, privateDecrypt, type KeyObject } from "node:crypto";
import { readFileSync } from "node:fs";
import { Client } from "ssh2";
import { binding, parseSample, READ_METRICS, type DeviceInput } from "./ssh-device";

export class MonitorError extends Error {
  constructor(message: string, readonly pause = false) { super(message); }
}

function master() {
  const path = process.env.OCULA_DEVICE_KEY_FILE;
  if (!path) throw new Error("missing device key");
  return createPrivateKey(readFileSync(path));
}

export function devicePublicKey() {
  try { return createPublicKey(master()).export({ format: "der", type: "spki" }).toString("base64"); }
  catch { return null; }
}

export function unseal(device: DeviceInput, sealed: string, key?: KeyObject) {
  return unsealBoundCredential(binding(device),sealed,key);
}

export function unsealBoundCredential(context:string, sealed:string, key?:KeyObject) {
  try {
    const [wrapped, iv, data] = sealed.split(".").map(s => Buffer.from(s,"base64"));
    const aes = privateDecrypt({ key: key ?? master(), oaepHash:"sha256" }, wrapped);
    const decipher = createDecipheriv("aes-256-gcm", aes, iv);
    decipher.setAAD(Buffer.from(context));
    decipher.setAuthTag(data.subarray(-16));
    const secret = Buffer.concat([decipher.update(data.subarray(0,-16)),decipher.final()]).toString("utf8");
    if (!secret) throw new Error();
    return secret;
  } catch { throw new MonitorError("无法解密凭据，请核对设备密钥并重新录入。", true); }
}

type Address = Pick<DeviceInput, "host" | "port">;
type Login = { device: DeviceInput; secret: string };

// The enrollment handshake stops before authentication. All later connections pin the confirmed host key.
export function readSSH(target: Address, login?: Login): Promise<string> {
  return new Promise((resolve,reject) => {
    const client = new Client();
    let done = false;
    const finish = (error?: MonitorError, result = "") => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      if (error) reject(error); else resolve(result);
      client.destroy();
    };
    const timer = setTimeout(() => finish(new MonitorError("SSH 连接或采集超时。")), 12000);
    client.on("error", (err: Error & { level?: string }) => {
      finish(err.level === "client-authentication"
        ? new MonitorError("SSH 认证失败，请核对账号和凭据。",true)
        : new MonitorError("SSH 连接失败，请检查地址、端口及网络。"));
    });
    client.on("close", () => finish(new MonitorError("SSH 连接已中断。")));
    client.once("ready", () => {
      if (!login || done) return;
      client.exec(READ_METRICS, (err, stream) => {
        if (err) return finish(new MonitorError("此账号无法执行只读采集命令。", true));
        let output = "";
        stream.stderr.resume();
        stream.on("error", () => finish(new MonitorError("读取系统指标失败。")));
        stream.on("data", (chunk: Buffer) => {
          output += chunk.toString("utf8");
          if (output.length > 65536) finish(new MonitorError("系统指标输出超出限制。"));
        });
        stream.on("close", (code: number) => {
          if (code !== 0) finish(new MonitorError("采集命令未成功完成，请核对 Linux 环境。"));
          else finish(undefined, output);
        });
      });
    });
    try {
      client.connect({
        host: target.host, port: target.port, readyTimeout: 9000,
        username: login?.device.username ?? "ocula",
        ...(login && (login.device.authType === "password" ? {password:login.secret} : {privateKey:login.secret})),
        hostVerifier: (raw: Buffer) => {
          const fp = "SHA256:" + createHash("sha256").update(raw).digest("base64").replace(/=+$/, "");
          if (!login) { finish(undefined, fp); return false; }
          if (fp !== login.device.fingerprint) {
            finish(new MonitorError("SSH 主机指纹不匹配，已停止认证。", true));
            return false;
          }
          return true;
        },
      });
    } catch { finish(new MonitorError("SSH 参数或密钥格式无效。", true)); }
  });
}

export async function collect(device: DeviceInput, sealed: string, prior?: Record<string,number>) {
  const raw = await readSSH(device, {device, secret:unseal(device, sealed)});
  try {
    const {host,counters} = parseSample(raw,device,prior);
    return {sampledAt:new Date(),snapshot:host,counters,lastError:null};
  } catch { throw new MonitorError("未读到 Linux 主机指标，请检查只读权限。"); }
}
