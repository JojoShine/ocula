import {describe,it,expect} from "vitest";
import {requestLinks} from "../intel-match";
import {urlIndicators,readUrlhaus,parseExport,parsePack,normalize,upstreamVersion} from "../intel-formats";

describe("threat intelligence",()=>{
  it("accepts metadata only, normalizes SHA256 and skips expired URLs",async()=>{
    const hash="A".repeat(64);
    expect(parseExport("bazaar",'# sha256_hash\n"time", "'+hash+'", "x","x","x","x","x","x","Miner"'))
      .toEqual([{kind:"sha256",value:hash.toLowerCase(),label:"Miner"}]);
    const input='"1","ts","https://Bad.example/a,b","online"\r\n"2","ts","http://old.example/a","offline"\n"3","ts","https://bad.example/ü","online"';
    const stream=new ReadableStream({start(c){
      for(const b of new TextEncoder().encode(input))c.enqueue(Uint8Array.of(b));
      c.close();
    }});
    const indicators=await readUrlhaus(stream);
    expect(indicators.filter(i=>i.kind==="domain")).toEqual([{kind:"domain",value:"bad.example",label:"恶意下载地址关联主机"}]);
    expect(indicators.filter(i=>i.kind==="urlset").flatMap(i=>i.label.split("\n")).sort())
      .toEqual(["https://bad.example/a,b","https://bad.example/ü"].map(u=>urlIndicators(u)[1].value).sort());
    await expect(readUrlhaus(new Response("<html>forbidden</html>").body!)).rejects.toThrow();
    await expect(readUrlhaus(new Response("x".repeat(16385)).body!)).rejects.toThrow();
    expect(()=>parseExport("bazaar","")).toThrow();
  });
  it("checks bounded HTTP links in forms and JSON without retaining paths or values",()=>{
    const url="https://bad.example/private?token=hidden";
    const links=requestLinks({queryString:"url="+encodeURIComponent(url+"#skip")+"&x=4",requestBody:JSON.stringify({next:"http://foo.example/path"})});
    expect(links.get(urlIndicators(url)[1].value)).toBe("bad.example");
    expect([...links.values()]).toContain("foo.example");
    expect(JSON.stringify([...links])).not.toMatch(/private|hidden|path/);
    expect(requestLinks({requestBody:"file:///etc/hosts"}).size).toBe(0);
    expect(requestLinks({queryString:"bad=https://bad.example/a&b=4"}).has(urlIndicators("https://bad.example/a")[1].value)).toBe(true);
    expect(requestLinks({requestBody:" ".repeat(32768)+url}).size).toBe(0);
  });
  it("preserves IP and port, ignores low-confidence IOC, rejects unsafe offline data",()=>{
    const data=[{ioc_type:"ip:port",ioc:"192.0.2.1:443",confidence_level:90,malware_printable:"Bot"},
      {ioc_type:"domain",ioc:"skip.example",confidence_level:10}];
    expect(parseExport("threatfox",JSON.stringify({query_status:"ok",data}))).toEqual([{kind:"endpoint",value:"192.0.2.1:443",label:"Bot"}]);
    expect(()=>normalize("domain","bad.example/abc","")).toThrow();
    expect(()=>parsePack("threatfox",JSON.stringify({source:"urlhaus",indicators:data}))).toThrow();
    expect(()=>parsePack("bazaar",JSON.stringify({source:"bazaar",indicators:[{kind:"domain",value:"ok.example"}]}))).toThrow();
    expect(()=>upstreamVersion("sigma","{}")).toThrow();
  });
  it("keeps WebSocket indicators in mixed ThreatFox batches without treating them as HTTP downloads",async()=>{
    const urls=["wss://relay.example/ws","ws://relay.example/ws","https://relay.example/ws"];
    const data=urls.map(ioc=>({ioc_type:"url",ioc,confidence_level:90}));
    const rows=parseExport("threatfox",JSON.stringify({query_status:"ok",data}));
    const hashes=rows.filter(i=>i.kind==="urlsha").map(i=>i.value);
    expect(new Set(hashes).size).toBe(3);
    expect(rows.filter(i=>i.kind==="domain").map(i=>i.value)).toEqual(["relay.example"]);
    expect([...requestLinks({requestBody:JSON.stringify(urls)}).keys()]).toEqual(hashes);
    expect(requestLinks({queryString:"next=wss%3A%2F%2Frelay.example%2Fws"}).get(hashes[0])).toBe("relay.example");
    expect(requestLinks({requestBody:"news://relay.example/ws"}).size).toBe(0);
    expect(JSON.stringify(rows)).not.toContain("/ws");
    await expect(readUrlhaus(new Response('"1","ts","wss://relay.example/ws","online"').body!)).rejects.toThrow("invalid URL");
    expect(()=>parseExport("threatfox",JSON.stringify({query_status:"ok",data:[{...data[0],ioc:"file:///local"}]}))).toThrow("invalid URL");
  });
});

it("rejects a stalled URLhaus stream even if valid rows arrived before cancellation",async()=>{
  const controller=new AbortController();
  let cancelled=false;
  const stream=new ReadableStream<Uint8Array>({
    start(c){c.enqueue(new TextEncoder().encode('"1","ts","https://example.org/a","online"\n'))},
    cancel(){cancelled=true},
  });
  const reading=readUrlhaus(stream,controller.signal);
  await Promise.resolve();
  controller.abort(new DOMException("deadline","TimeoutError"));
  await expect(reading).rejects.toThrow("deadline");
  expect(cancelled).toBe(true);
});
