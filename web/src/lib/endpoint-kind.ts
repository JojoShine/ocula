export const STATIC_EXTENSION = /\.(?:[cm]?js|css|png|jpe?g|webp|avif|svg|gif|ico|bmp|woff2?|ttf|otf|eot|wasm)$/i;

// Match whole probe routes only. A shared login page is classified per visit.
export const healthPath=/^\/(?:(?:[^/?#]+\/)*(?:healthz?|readyz|livez)|ready|live|ping)\/?$/i;
export function healthEndpoint(e:{method:string;normalizedPath:string}) {
  return (e.method==="GET" || e.method==="HEAD") && healthPath.test(e.normalizedPath);
}

export const resourceLabels = {
  api:"API 接口", static:"静态资源", page:"网页", file:"文件", missing:"未证实路径",
};
export type ResourceKind = keyof typeof resourceLabels;

type Response = {
  statusCode:number; responseContentType?:string; maskedResponseSnippet?:string; responseKeys?:string[];
};

// Only trust a representation returned successfully. Error pages and cache hits must not replace it.
export function responseKind(event:Response):ResourceKind|undefined {
  if (event.statusCode<200 || event.statusCode>=300) return;
  const type=event.responseContentType?.split(";")[0].trim().toLowerCase()??"";
  const body=event.maskedResponseSnippet?.trimStart()??"";
  if (event.responseKeys?.length || /[/+]json$|^application\/(?:graphql-response\+json|x-ndjson|grpc|protobuf)$|^text\/event-stream$/.test(type)) return "api";
  if (/^[{[]/.test(body)) {
    try { JSON.parse(body); return "api"; } catch { /* The masked preview can be truncated. */ }
  }
  if (/^(?:text\/html|application\/xhtml\+xml)$/.test(type) || /^<(?:!doctype\s+html|html\b)/i.test(body)) return "page";
  if (/^(?:image|font)\/|^(?:application|text)\/(?:css|javascript|x-javascript|ecmascript|wasm|font-woff)$/.test(type)) return "static";
  if (/^(?:audio|video)\/|^application\/(?:pdf|zip|gzip|x-7z-compressed|msword|vnd\.openxmlformats-officedocument\..+)$/.test(type)) return "file";
}

export function classify(row:{
  method:string;normalizedPath:string;statusCodesJson:unknown;responseKeysJson:unknown;
  responseKind?:string|null;businessId?:string|null;
}):ResourceKind {
  const codes=Object.keys(row.statusCodesJson??{});
  if (!row.businessId && codes.length && codes.every(code=>code==="404" || code==="410")) return "missing";
  if (row.method!=="GET" && row.method!=="HEAD") return "api";
  const path=row.normalizedPath.replace(/\/+$/,"");
  // Source maps contain JSON, but they describe generated assets.
  if (/\.(?:[cm]?js|css)\.map$/i.test(path)) return "static";
  const signal=row.responseKind;
  if (signal==="api" || signal==="page" || signal==="file" || signal==="static") return signal;
  // Legacy records merge keys from success and error responses.
  if (Array.isArray(row.responseKeysJson) && row.responseKeysJson.length && codes.every(code=>/^2\d\d$|^304$/.test(code))) return "api";
  if (STATIC_EXTENSION.test(path)) return "static";
  if (/\.x?html?$/i.test(path)) return "page";
  if (/\.(?:pdf|zip|gz|tgz|tar|rar|7z|docx?|xlsx?|pptx?|mp[34]|webm|mov|wav|avi|apk|dmg)$/i.test(path)) return "file";
  return "api";
}
