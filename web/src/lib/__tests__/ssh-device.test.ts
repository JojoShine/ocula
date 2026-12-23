import { it, expect } from "vitest";
import { parseSample, deviceInput } from "../ssh-device";

const first = `cpu 100 0 20 180 0 0 0 0
cores 4
boot 10
up 1000.5
mem 1024
avail 250
load 0.25 1.0 2
root 500000 100000 360000
tcp 8 10
net eth0 1024 2048
disk vda 5 8`;
const second = first.replace("1000.5","1060.5").replace("100 0 20 180","140 0 40 340").replace("340 0","340 20")
  .replace("eth0 1024","eth0 1084").replace("vda 5","vda 65").replace("tcp 8 10","tcp 9 22");
const config = { iface:"eth0", disk:"vda" };
it("reads only release identity and running kernel alongside SSH metrics", () => {
  const sample = parseSample(first + '\nos ID="kylin"\nos PRETTY_NAME="Kylin Linux Advanced Server V10 (Halberd)"\nos VERSION_ID="V10"\nkernel 4.19.90-89.11.v2401.ky10.x86_64',config);
  expect(sample.host).toMatchObject({osId:"kylin",osName:"Kylin Linux Advanced Server V10 (Halberd)",osVersion:"V10",kernel:"4.19.90-89.11.v2401.ky10.x86_64"});
  expect(parseSample(first + "\nos ID=../../invalid\nkernel invalid/value",config).host.values).toEqual(parseSample(first,config).host.values);
  expect(READ_METRICS).not.toMatch(/(?:source|\.) +\/?etc\/os-release/);
});
it("keeps distinct local mount totals without changing root metrics or requiring mount data", () => {
  const sample = parseSample(first + "\nmount 500 /\nmount 1073741824 /data  one\nmount 33 /data  one\nmount NaN /bad\nmount 42 /backup",config);
  expect(sample.host.mounts).toEqual([{path:"/data  one",total:1073741824},{path:"/backup",total:42}]);
  expect(sample.host.values.rootTotal).toBe(500000);
  expect(parseSample(first,config).host.mounts).toBeUndefined();
});
it("parses mount usage, free space and paths with spaces from the same df sample", () => {
  const sample = parseSample(first+"\nmount 1000 750 220 /data  one\nmount 20 20 0 /backup",config);
  expect(sample.host.mounts).toEqual([
    {path:"/data  one",total:1000,used:750,available:220},
    {path:"/backup",total:20,used:20,available:0},
  ]);
});
it("derives Linux rates only from continuous samples", () => {
  const a = parseSample(first,config);
  expect(a.host.values.cpuPct).toBeUndefined();
  expect(parseSample(second,config,a.counters).host.values).toMatchObject({
    cpuPct:25, tcp:9, memAvailable:256000, rootTotal:500000, load1:0.25, rxBps:1, txBps:0, readBps:512, retransPerSec:0.2,
  });
  for (const text of [second.replace("boot 10","boot 20"), second.replace("1060","1300"),first]) {
    expect(parseSample(text,config,a.counters).host.values.cpuPct).toBeUndefined();
  }
  expect(parseSample(second.replace("eth0 1084","eth0 12"),config,a.counters).host.values.rxBps).toBeUndefined();
  expect(() => parseSample("invalid",config)).toThrow();
});
it("validates the pinned endpoint and rejects arbitrary commands", () => {
  const input={name:"demo",host:"linux.example",port:22,username:"reader",authType:"password",fingerprint:"SHA256:"+"A".repeat(43),...config};
  expect(deviceInput.safeParse(input).success).toBe(true);
  for(const patch of [{host:"a/b"},{port:0},{fingerprint:""},{iface:"eth0;uname"},{command:"echo test"}]) {
    expect(deviceInput.safeParse({...input,...patch}).success).toBe(false);
  }
});

import { generateKeyPairSync } from "node:crypto";
import { sealCredential } from "../device-seal";
import { unseal } from "../ssh-monitor";
it("encrypts in the browser and binds the stored credential to its destination", async () => {
  const {publicKey,privateKey} = generateKeyPairSync("rsa",{modulusLength:2048});
  const device = deviceInput.parse({name:"test",host:"host.example",port:22,username:"reader",authType:"password",fingerprint:"SHA256:"+"A".repeat(43)});
  const secret = "test-"+ "x".repeat(4000);
  const sealed = await sealCredential(publicKey.export({format:"der",type:"spki"}).toString("base64"),device,secret);
  expect(sealed).not.toContain("test-");
  expect(unseal(device,sealed,privateKey)).toBe(secret);
  expect(() => unseal({...device,host:"other.example"},sealed,privateKey)).toThrow();
  expect(() => unseal({...device,username:"root"},sealed,privateKey)).toThrow();
});

import { Server, utils } from "ssh2";
import { readSSH } from "../ssh-monitor";
import { READ_METRICS } from "../ssh-device";
it("reads only the fixed metrics with password authentication after host key confirmation", async () => {
  let attempts = 0;
  const server = new Server({hostKeys:[utils.generateKeyPairSync("ed25519").private]},client => {
    client.on("error",()=>{}).on("authentication",ctx => {
      attempts++;
      if(ctx.method==="password" && ctx.password==="test-password" && ctx.username==="reader") ctx.accept();
      else ctx.reject();
    }).on("ready",()=>client.on("session",accept=>accept().on("exec",(accept,_,info)=>{
      expect(info.command).toBe(READ_METRICS);
      const stream = accept();
      stream.write(first);
      stream.exit(0);
      stream.end();
    })));
  });
  await new Promise<void>(resolve=>server.listen(0,"127.0.0.1",resolve));
  try {
    const target={host:"127.0.0.1",port:(server.address() as import("node:net").AddressInfo).port};
    const fingerprint=await readSSH(target);
    const device=deviceInput.parse({...target,name:"local",username:"reader",authType:"password",fingerprint});
    const secret="test-password";
    await expect(readSSH(target,{device:{...device,fingerprint:"different"},secret})).rejects.toThrow(/指纹/);
    expect(attempts).toBe(0);
    await expect(readSSH(target,{device,secret})).resolves.toBe(first);
    await expect(readSSH(target,{device,secret:"invalid"})).rejects.toMatchObject({pause:true});
  } finally {server.close();}
});
