import { createDecipheriv, createHash, createPrivateKey, createPublicKey, privateDecrypt, type KeyObject } from "node:crypto";
import { readFileSync } from "node:fs";
import { describeFailure, type Stage, type Reason } from "./ssh-diagnostic";
import { Client } from "ssh2";
import { binding, parseSample, READ_METRICS, type DeviceInput } from "./ssh-device";

export class MonitorError extends Error {
  constructor(readonly stage:Stage, readonly code:Reason, readonly pause=false) {
    super(describeFailure(stage,code));
  }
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
  } catch { throw new MonitorError("config","decrypt",true); }
}

type Address = Pick<DeviceInput, "host" | "port">;
type Login = { device: DeviceInput; secret: string };

const limits = { network:9000, handshake:9000, auth:30000, metrics:10000 };
type Phase = keyof typeof limits;

// Neither server disconnect descriptions nor command output are safe for audit records.
function clientFailure(stage:Phase, err:Error & {level?:string;code?:string|number}){
  if(err.level==="client-authentication") return new MonitorError("auth","rejected",true);
  if(err.level==="client-timeout" || err.code==="ETIMEDOUT") return new MonitorError(stage,"timeout");
  if(err.level==="client-dns" || err.code==="ENOTFOUND" || err.code==="EAI_AGAIN") return new MonitorError("network","dns");
  if(err.code==="ECONNREFUSED") return new MonitorError("network","refused");
  if(err.code==="EHOSTUNREACH" || err.code==="ENETUNREACH") return new MonitorError("network","unreachable");
  if(err.code==="ECONNRESET") return new MonitorError(stage,"reset");
  if(typeof err.code==="number") return new MonitorError(stage,"disconnect");
  if(err.level==="handshake") return new MonitorError("handshake","negotiation");
  return new MonitorError(stage,"failed");
}

// The enrollment handshake stops before authentication. All later connections pin the confirmed host key.
export function readSSH(target: Address, login?: Login, command = READ_METRICS, commandTimeoutMs = limits.metrics): Promise<string> {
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
    let stage:Phase="network";
    let timer:ReturnType<typeof setTimeout>;
    function enter(next:Phase, ms?: number){
      if(done) return;
      clearTimeout(timer);
      stage=next;
      timer=setTimeout(()=>finish(new MonitorError(next,"timeout")),ms ?? limits[next]);
    }
    enter("network");
    client.once("connect",()=>enter("handshake"));
    client.once("handshake",()=>{if(login) enter("auth");});
    client.on("error",err=>finish(clientFailure(stage,err)));
    client.on("close",()=>finish(new MonitorError(stage,"closed")));
    client.once("ready", () => {
      if (!login || done) return;
      enter("metrics", commandTimeoutMs);
      client.exec(command, (err, stream) => {
        if (err) return finish(new MonitorError("metrics","exec", true));
        let output = "";
        stream.stderr.resume();
        stream.on("error", () => finish(new MonitorError("metrics","output")));
        stream.on("data", (chunk: Buffer) => {
          output += chunk.toString("utf8");
          if (output.length > 65536) finish(new MonitorError("metrics","limit"));
        });
        stream.on("close", (code: number) => {
          if (code !== 0) finish(new MonitorError("metrics","exit"));
          else finish(undefined, output);
        });
      });
    });
    try {
      client.connect({
        host: target.host, port: target.port, readyTimeout: limits.network + limits.handshake + limits.auth + 1000,
        username: login?.device.username ?? "ocula",
        ...(login && (login.device.authType === "password" ? {password:login.secret} : {privateKey:login.secret})),
        hostVerifier: (raw: Buffer) => {
          const fp = "SHA256:" + createHash("sha256").update(raw).digest("base64").replace(/=+$/, "");
          if (!login) { finish(undefined, fp); return false; }
          if (fp !== login.device.fingerprint) {
            finish(new MonitorError("handshake","fingerprint", true));
            return false;
          }
          return true;
        },
      });
    } catch { finish(new MonitorError("config","invalid", true)); }
  });
}

export async function collect(device: DeviceInput, sealed: string, prior?: Record<string,number>) {
  const raw = await readSSH(device, {device, secret:unseal(device, sealed)});
  try {
    const {host,counters} = parseSample(raw,device,prior);
    return {sampledAt:new Date(),snapshot:host,counters,lastError:null};
  } catch { throw new MonitorError("metrics","parse"); }
}
