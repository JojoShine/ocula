import { expect, it } from "vitest";
import { classify, responseKind } from "../endpoint-kind";

const row = {method:"GET",normalizedPath:"/bundle.JS",statusCodesJson:{"200":1},responseKeysJson:[]};
it("separates read-only assets, documents, pages and dynamic endpoints",()=>{
  expect(classify(row)).toBe("static");
  for (const ext of ["css","woff2","jpg","svg","webp","js.map","mjs"]) {
    expect(classify({...row,normalizedPath:"/v1/app."+ext,method:"HEAD"})).toBe("static");
  }
  expect(classify({...row,normalizedPath:"/report.pdf"})).toBe("file");
  expect(classify({...row,normalizedPath:"/index.html"})).toBe("page");
  expect(classify({...row,normalizedPath:"/upload.do"})).toBe("api");
  expect(classify({...row,normalizedPath:"/a.css/items"})).toBe("api");
  expect(classify({...row,method:"POST"})).toBe("api");
  expect(classify({...row,responseKeysJson:["ok"]})).toBe("api");
});
it("quarantines only missing paths and returns them on evidence of a real endpoint",()=>{
  const missing={...row,normalizedPath:"/unknown",statusCodesJson:{"404":3,"410":1},responseKeysJson:["message"]};
  expect(classify(missing)).toBe("missing");
  expect(classify({...missing,businessId:"manual"})).toBe("api");
  expect(classify({...missing,statusCodesJson:{"404":2,"401":1}})).toBe("api");
  expect(classify({...row,statusCodesJson:{"404":1,"200":2},responseKeysJson:["error"]})).toBe("static");
});
it("uses only successful response signals and keeps known APIs through error pages and cache hits",()=>{
  const signal=(type:string,body="",statusCode=200)=>responseKind({statusCode,responseContentType:type,maskedResponseSnippet:body});
  expect(signal("application/problem+json; charset=utf-8")).toBe("api");
  expect(signal("text/plain",'{"ok":true}')).toBe("api");
  expect(signal("text/css")).toBe("static");
  expect(signal("image/png")).toBe("static");
  expect(signal("application/pdf")).toBe("file");
  expect(signal("text/html")).toBe("page");
  expect(signal("","<!doctype html><html>")).toBe("page");
  expect(signal("text/html","",404)).toBeUndefined();
  expect(signal("application/json","",304)).toBeUndefined();
  expect(classify({...row,responseKind:"api"})).toBe("api");
  expect(classify({...row,responseKind:"api",normalizedPath:"/js/app.js.map"})).toBe("static");
});
