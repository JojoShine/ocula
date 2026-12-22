import { validBusinessHeader } from "./business-headers";
import { RequestBodyPreviewSchema } from "./protocol";
import type { RawHttpPacketDTO } from "./ui-types";

const SAFE_FIELDS = new Set([
  "username", "user", "email", "password", "passwd", "pwd", "token", "access_token", "refresh_token",
  "authorization", "cookie", "api_key", "secret", "client_secret", "client_id", "grant_type",
  "rememberme", "remember_me", "data", "payload", "items", "page", "limit", "query", "filter",
]);
const REDACTED = "[已遮蔽]";

// Only index the server's authorized projection. Never expand opaque fields or fall back to snippets.
export function visibleResponseMatches(body:string|undefined, paths:string[]) {
  const hits:{path:string;value:string}[]=[];
  if (!body || !paths.length) return hits;
  const wanted=new Set(paths);
  let root:unknown;
  try { root=JSON.parse(body); } catch { return hits; }
  function walk(value:unknown, path:string, pattern:string, depth:number) {
    if (depth>16) return;
    if (Array.isArray(value)) {
      value.forEach((item,i)=>walk(item,path+"["+i+"]",pattern+"[*]",depth+1));
    } else if (value && typeof value==="object") {
      for (const [key,item] of Object.entries(value)) {
        walk(item,path+"."+key,pattern+"."+key,depth+1);
      }
    } else if ((wanted.has(pattern) || wanted.has(path)) &&
      (typeof value==="number" || typeof value==="string" && value && value!==REDACTED && value!=="[filtered]")) {
      hits.push({path,value:String(value)});
    }
  }
  walk(root,"$","$",0);
  return hits;
}

const MEDIA_TYPES = new Set([
  "application/json", "application/x-www-form-urlencoded", "application/xml", "text/xml", "text/plain",
  "text/html", "multipart/form-data", "application/octet-stream",
]);

function redactStructure(value: unknown, depth: number): unknown {
  if (depth === 5 || value === null || typeof value !== "object") return REDACTED;
  if (Array.isArray(value)) return value.slice(0, 12).map((item) => redactStructure(item, depth + 1));

  return Object.fromEntries(Object.entries(value).slice(0, 20).map(([key, item], index) => [
    SAFE_FIELDS.has(key.toLowerCase()) ? key : `字段 ${index + 1}`,
    redactStructure(item, depth + 1),
  ]));
}

export function sanitizeRequestBodyPreview(input: unknown) {
  const parsed = RequestBodyPreviewSchema.safeParse(input);
  if (!parsed.success) return undefined;
  const { kind, shape } = parsed.data;
  if (kind === "empty" || kind === "omitted") return { kind };
  if (!shape) return { kind: "omitted" as const };

  try {
    const structure = JSON.parse(shape) as unknown;
    if (structure === null || typeof structure !== "object") return { kind: "omitted" as const };
    const maskedShape = JSON.stringify(redactStructure(structure, 0));
    return maskedShape.length <= 4096 ? { kind, shape: maskedShape } : { kind: "omitted" as const };
  } catch {
    return { kind: "omitted" as const };
  }
}

export function requestPacketSections(request: unknown, requestHeaders?: Record<string, string>) {
  const metadata = request && typeof request === "object"
    ? request as { headerKeys?: unknown; contentType?: unknown; bodyPreview?: unknown }
    : {};
  const contentType = typeof metadata.contentType === "string"
    ? metadata.contentType.split(";", 1)[0].toLowerCase().trim()
    : "";
  const headerKeys = Array.isArray(metadata.headerKeys) ? metadata.headerKeys : [];
  const recorded = new Set<string>();
  for (const key of headerKeys) {
    if (typeof key === "string" && /^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}$/.test(key)) recorded.add(key.toLowerCase());
  }
  if (MEDIA_TYPES.has(contentType)) recorded.add("content-type");

  const values = new Map(Object.entries(requestHeaders ?? {}).filter(([name, value]) => validBusinessHeader(name, value)));
  for (const name of values.keys()) recorded.add(name);
  const headers = Array.from(recorded, (name) => {
    if (values.has(name)) return `${name}: ${values.get(name)}`;
    if (name === "content-type" && MEDIA_TYPES.has(contentType)) return `${name}: ${contentType}`;
    const isCredential = /cookie|authorization|password|token|secret|api[-_]key/i.test(name);
    return `${name}: ${isCredential ? REDACTED : "[值未记录]"}`;
  }).join("\n");
  const body = sanitizeRequestBodyPreview(metadata.bodyPreview);
  const bodyText = body?.shape
    ? JSON.stringify(JSON.parse(body.shape), null, 2)
    : body?.kind === "empty" ? "（空请求体）"
    : body?.kind === "omitted" ? "这段请求体无法生成脱敏结构" : "这条证据未记录请求体";
  return { headers: headers || "这条证据未记录请求头", body: bodyText };
}

function formatMaybePrettyJson(text: string | undefined, prettyJson?: boolean): string {
  if (!text) return "";
  if (!prettyJson) return text;
  const trimmed = text.trim();
  if (!trimmed) return text;
  try {
    return JSON.stringify(JSON.parse(trimmed), null, 2);
  } catch {
    return text;
  }
}

export function hasRawHttpPacket(
  raw: RawHttpPacketDTO | null | undefined
): raw is RawHttpPacketDTO {
  if (!raw || typeof raw !== "object") return false;
  return (
    Boolean(raw.requestLine?.trim()) ||
    Boolean(raw.requestHeaders && Object.keys(raw.requestHeaders).length > 0) ||
    (typeof raw.requestBody === "string" && raw.requestBody.length > 0) ||
    Boolean(raw.requestSnippet?.trim()) ||
    (typeof raw.responseStatus === "number" && raw.responseStatus > 0) ||
    Boolean(raw.responseHeaders && Object.keys(raw.responseHeaders).length > 0) ||
    (typeof raw.responseBody === "string" && raw.responseBody.length > 0) ||
    Boolean(raw.responseSnippet?.trim())
  );
}

export function formatRawHttpRequest(
  raw: RawHttpPacketDTO,
  opts?: { prettyJson?: boolean; fallbackMethod?: string; fallbackPath?: string }
): string {
  const hasHeaders = Boolean(
    raw.requestHeaders && Object.keys(raw.requestHeaders).length > 0
  );
  const hasBody = typeof raw.requestBody === "string" && raw.requestBody.length > 0;
  const hasLine = Boolean(raw.requestLine?.trim());

  if (hasLine || hasHeaders || hasBody) {
    const method = (opts?.fallbackMethod || "GET").trim().toUpperCase();
    const basePath = (opts?.fallbackPath || "/").trim() || "/";
    const rawQuery = raw.queryString?.trim() ?? "";
    const query = rawQuery
      ? basePath.includes("?")
        ? ""
        : rawQuery.startsWith("?")
          ? rawQuery
          : `?${rawQuery}`
      : "";
    const firstLine =
      raw.requestLine?.trim() || `${method} ${basePath}${query} HTTP/1.1`;

    const lines: string[] = [firstLine];
    if (raw.requestHeaders) {
      for (const [key, value] of Object.entries(raw.requestHeaders)) {
        lines.push(`${key}: ${value ?? ""}`);
      }
    }
    if (hasBody) {
      lines.push("");
      lines.push(formatMaybePrettyJson(raw.requestBody, opts?.prettyJson));
    }
    return lines.join("\n");
  }

  if (typeof raw.requestSnippet === "string" && raw.requestSnippet.length > 0) {
    return formatMaybePrettyJson(raw.requestSnippet, opts?.prettyJson);
  }

  return "";
}

export function formatRawHttpResponse(
  raw: RawHttpPacketDTO,
  opts?: { prettyJson?: boolean; fallbackStatus?: number }
): string {
  const hasStatus =
    typeof raw.responseStatus === "number" && raw.responseStatus > 0;
  const hasHeaders = Boolean(
    raw.responseHeaders && Object.keys(raw.responseHeaders).length > 0
  );
  const hasBody =
    typeof raw.responseBody === "string" && raw.responseBody.length > 0;

  if (hasStatus || hasHeaders || hasBody) {
    const status = hasStatus
      ? raw.responseStatus!
      : typeof opts?.fallbackStatus === "number" && opts.fallbackStatus > 0
        ? opts.fallbackStatus
        : 200;
    const lines: string[] = [`HTTP/1.1 ${status}`];
    if (raw.responseHeaders) {
      for (const [key, value] of Object.entries(raw.responseHeaders)) {
        lines.push(`${key}: ${value ?? ""}`);
      }
    }
    if (hasBody) {
      lines.push("");
      lines.push(formatMaybePrettyJson(raw.responseBody, opts?.prettyJson));
    }
    return lines.join("\n");
  }

  if (
    typeof raw.responseSnippet === "string" &&
    raw.responseSnippet.length > 0
  ) {
    return formatMaybePrettyJson(raw.responseSnippet, opts?.prettyJson);
  }

  return "";
}

export function getUtf8ByteLength(text: string): number {
  if (!text) return 0;
  return new TextEncoder().encode(text).length;
}

export function formatPacketByteSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}
