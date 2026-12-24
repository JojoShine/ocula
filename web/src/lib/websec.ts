import { STATIC_EXTENSION } from "./endpoint-kind";
import type {
  AuthType,
  FindingDirection,
  SecuritySignal,
  SecuritySignalType,
} from "./protocol";

export const WEAK_PASSWORD_MASK = "***(弱口令)";
export const BASIC_AUTH_MASK = "Basic ***";

/**
 * Common Top-100+ weak passwords (lowercase normalized for case-insensitive lookup).
 * Never logged or persisted in evidence; only used for in-memory matching.
 */
export const WEAK_PASSWORD_SET: ReadonlySet<string> = new Set([
  "123456",
  "12345678",
  "123456789",
  "1234567890",
  "12345",
  "1234",
  "1234567",
  "123123",
  "123321",
  "111111",
  "11111111",
  "000000",
  "00000000",
  "222222",
  "333333",
  "444444",
  "555555",
  "666666",
  "66666666",
  "777777",
  "888888",
  "88888888",
  "999999",
  "654321",
  "987654321",
  "112233",
  "121212",
  "5201314",
  "666888",
  "0123456789",
  "admin",
  "admin123",
  "admin1234",
  "admin888",
  "admin@123",
  "admin!@#",
  "administrator",
  "root",
  "root123",
  "root1234",
  "toor",
  "password",
  "password1",
  "password123",
  "password1234",
  "passw0rd",
  "p@ssw0rd",
  "p@ssword",
  "passwd",
  "pass",
  "pass123",
  "pass1234",
  "qwerty",
  "qwerty123",
  "qwertyuiop",
  "qwert",
  "asdfgh",
  "zxcvbn",
  "1qaz2wsx",
  "qazwsx",
  "1q2w3e",
  "1q2w3e4r",
  "zaq12wsx",
  "123qwe",
  "qwe123",
  "qweasd",
  "123abc",
  "abc123",
  "abc123456",
  "abcd1234",
  "a123456",
  "a12345678",
  "aa123456",
  "qq123456",
  "test",
  "test123",
  "test1234",
  "testing",
  "guest",
  "guest123",
  "user",
  "user123",
  "demo",
  "demo123",
  "default",
  "welcome",
  "welcome1",
  "welcome123",
  "letmein",
  "iloveyou",
  "monkey",
  "dragon",
  "baseball",
  "football",
  "superman",
  "batman",
  "master",
  "shadow",
  "sunshine",
  "princess",
  "starwars",
  "trustno1",
  "login",
  "login123",
  "changeme",
  "changeit",
  "secret",
  "secret123",
  "oracle",
  "mysql",
  "postgres",
  "redis",
  "tomcat",
  "jenkins",
  "zabbix",
  "devops",
  "system",
  "manager",
  "service",
  "support",
  "operator",
  "sa",
  "sa123",
  "woaini",
  "nihao123",
  "china123",
  "beijing",
  "shanghai",
]);

const PASSWORD_FIELD_REGEX =
  /(?:^|[_.-])(pass(?:word|wd)?|pwd|login_?pass(?:word)?|user_?pass(?:word)?|new_?pass(?:word)?|old_?pass(?:word)?|confirm_?pass(?:word)?)(?:$|[_.-])|(?:^|[a-z])(?:Password|Passwd|Pwd)$/i;

const XSS_PATTERNS: RegExp[] = [
  /<\s*script\b[^>]*>[\s\S]*?(?:<\s*\/\s*script\s*>|$)/i,
  /<\s*script\b[^>]*>/i,
  /<\s*(?:img|svg|iframe|body|object|embed|details|marquee|video|audio|input|a|div|style|link)\b[^>]*\bon(?:error|load|click|mouseover|mouseenter|focus|blur|toggle|start|animationstart|auxclick)\s*=\s*[^>\s]+/i,
  /\bjavascript\s*:\s*[^\s"'<>]+/i,
  /<\s*iframe\b[^>]*\bsrc\s*=\s*[^>\s]+/i,
];

const SQLI_PATTERNS: RegExp[] = [
  /\bunion\b[\s/+*]+(?:all[\s/+*]+)?\bselect\b/i,
  /['"`]\s*(?:or|and)\s+(?:\d+\s*=\s*\d+|['"`][^'"`]*['"`]\s*=\s*['"`][^'"`]*['"`]|true\b)/i,
  /\b(?:or|and)\s+\d+\s*=\s*\d+\s*(?:--|#|\/\*|$)/i,
  /\b(?:sleep|benchmark)\s*\(\s*\d+/i,
  /\bwaitfor\s+delay\s+['"`]\d/i,
  /\bpg_sleep\s*\(\s*\d+/i,
  /;\s*(?:drop|delete|truncate|alter|insert|update|exec|execute)\s+(?:table|database|into|from|\w+)/i,
  /\b(?:information_schema|extractvalue\s*\(|updatexml\s*\(|load_file\s*\(|into\s+(?:outfile|dumpfile))\b/i,
];

const SQL_ERROR_PATTERNS: RegExp[] = [
  /you have an error in your sql syntax/i,
  /warning:\s*(?:mysqli?|pg_|oci_|sqlite)/i,
  /(?:mysql|mariadb)\s*(?:server version|error|exception)/i,
  /unclosed quotation mark after the character string/i,
  /quoted string not properly terminated/i,
  /\bORA-\d{5}\b/,
  /SQLSTATE\[[0-9A-Z]{5}\]/i,
  /PG::SyntaxError|PSQLException|org\.postgresql\.util\.PSQLException|ERROR:\s+syntax error at or near/i,
  /SQLite(?:3)?(?:Exception|Error)|sqlite3\.OperationalError|SQLITE_ERROR/i,
  /com\.mysql\.jdbc\.exceptions|java\.sql\.SQLSyntaxErrorException|Microsoft OLE DB Provider for SQL Server|ODBC SQL Server Driver|System\.Data\.SqlClient\.SqlException/i,
];

const PATH_TRAVERSAL_PATTERNS: RegExp[] = [
  /(?:\.\.[/\\]|%2e%2e(?:%2f|%5c|[/\\])|\.\.%2f|\.\.%5c|%252e%252e)/i,
  /(?:^|[/\\=\s"'])(?:\/etc\/(?:passwd|shadow|hosts|group)|\/proc\/self\/environ|(?:c:)?[/\\]windows[/\\]win\.ini|boot\.ini)(?:$|[\s"'&?#])/i,
  /(?:php:\/\/(?:filter|input)|file:\/\/\/etc\/)/i,
];

const CMD_INJECTION_OR_SSRF_PATTERNS: RegExp[] = [
  /\$\{\s*jndi\s*:\s*(?:ldap|ldaps|rmi|dns|iiop|corba|http)/i,
  /(?:https?:\/\/)?(?:169\.254\.169\.254|100\.100\.100\.200|metadata\.google\.internal|169\.254\.170\.2)(?:[:/]|$)/i,
  /\b(?:gopher|dict):\/\/[^\s"'<>]+/i,
  /(?:[;|`]\s*|\$\(\s*|&&\s*|\|\|\s*)(?:cat\s+\/|whoami\b|id\b(?:\s|$|[;&|])|uname\s+-a|curl\s+https?:|wget\s+https?:|nc\s+-|bash\s+-i|sh\s+-c|powershell\b|cmd\.exe\b|nslookup\b|ping\s+-[cn]\b)/i,
];

const SENSITIVE_DEBUG_PATH_PATTERNS: RegExp[] = [
  /(?:^|\/)(?:\.env(?:\.[a-z0-9_-]+)?|\.git(?:\/(?:config|head|index|logs\/head))?|\.svn\/entries|\.hg\/|\.ds_store|\.htaccess|\.htpasswd)(?:$|\/)/i,
  /(?:^|\/)(?:actuator(?:\/[a-z0-9_-]+)*|phpinfo(?:\.php)?|druid(?:\/(?:index|login|sql)\.html)?|debug\/pprof(?:\/.*)?|__debug__|elmah\.axd|server-status|wp-config\.php(?:\.bak)?|config\.php\.bak|backup\.(?:sql|zip|tar\.gz))(?:$|\/)/i,
];

const DOCS_PATH = /(?:^|\/)(?:swagger(?:-ui(?:\.html)?|\.(?:json|ya?ml))?|(?:v[23]\/)?api-docs|openapi\.(?:json|ya?ml))(?:$|\/)/i;

// A more specific debug path (e.g. a hidden config file) takes precedence over its parent.
export function apiDocsPath(rawPath:string): "asset" | "docs" | undefined {
  const path = safeDecode(extractPathname(rawPath));
  if (!DOCS_PATH.test(path) || matchFirstPattern(path, SENSITIVE_DEBUG_PATH_PATTERNS)) return;
  if (/\/swagger(?:-ui)?\//i.test(path) && !path.includes("/.") && STATIC_EXTENSION.test(path)) return "asset";
  return "docs";
}

const STACK_TRACE_PATTERNS: RegExp[] = [
  /Traceback \(most recent call last\):\s*File "[^"\n]+", line \d+/i,
  /\bat\s+[\w.$/]+\([\w.$-]+\.(?:java|kt|scala):\d+\)/,
  /(?:Exception|Error|Throwable)(?::[^\n]{0,200})?\r?\n\s+at\s+[A-Za-z0-9_.$]+\([A-Za-z0-9_.$]+:\d+\)/,
  /(?:Error|TypeError|ReferenceError|SyntaxError|RangeError)[^\n]{0,200}\r?\n\s+at\s+(?:[^\n(]+\s+)?\(?[^()\n]+:\d+:\d+\)?/,
  /goroutine\s+\d+\s+\[[^\]]+\]:[\s\S]{0,240}\.go:\d+/,
  /Fatal error:[^\n]+in\s+\/\S+\.php\s+on line\s+\d+/i,
  /Stack trace:\s*\r?\n#0\s+/,
  /Werkzeug Debugger|Django Version:[\s\S]{0,120}Exception Type:/i,
  /System\.[A-Za-z0-9_.]+Exception:[\s\S]{0,200}\bat\s+[A-Za-z0-9_.]+\(/,
];

export function stackEvidence(text:string) {
  if (matchFirstPattern(text, STACK_TRACE_PATTERNS)) {
    if (/Werkzeug Debugger|Django Version:/i.test(text)) return "框架调试页标识";
    if (/\.(?:java|kt|scala|go):\d+|, line \d+|\.php on line \d+/i.test(text)) return "源文件与行号";
    return "异常调用栈";
  }
}

export interface NameValuePair {
  name: string;
  value: string;
}

export interface WebSecurityDetectInput {
  method: string;
  rawPath: string;
  query?: NameValuePair[] | string;
  headers?: NameValuePair[] | Record<string, string>;
  requestBody?: string | null;
  responseBody?: string | null;
  statusCode: number;
  authType?: AuthType | string;
}

export function isWeakPassword(candidate: string): boolean {
  const normalized = candidate.trim().toLowerCase();
  if (!normalized) return false;
  return WEAK_PASSWORD_SET.has(normalized);
}

export function isPasswordFieldKey(key: string): boolean {
  return PASSWORD_FIELD_REGEX.test(key.trim());
}

function safeDecode(value: string): string {
  let out = value;
  for (let i = 0; i < 2; i += 1) {
    try {
      const decoded = decodeURIComponent(out.replace(/\+/g, " "));
      if (decoded === out) break;
      out = decoded;
    } catch {
      break;
    }
  }
  return out;
}

function clipSnippet(value: string, maxLen = 160): string {
  const cleaned = value.replace(/\s+/g, " ").trim();
  if (cleaned.length <= maxLen) return cleaned;
  return `${cleaned.slice(0, maxLen - 3)}...`;
}

function normalizeQueryPairs(query?: NameValuePair[] | string): NameValuePair[] {
  if (!query) return [];
  if (Array.isArray(query)) return query;
  const trimmed = query.startsWith("?") ? query.slice(1) : query;
  if (!trimmed) return [];
  const params = new URLSearchParams(trimmed);
  return Array.from(params.entries()).map(([name, value]) => ({ name, value }));
}

function normalizeHeaders(
  headers?: NameValuePair[] | Record<string, string>
): NameValuePair[] {
  if (!headers) return [];
  if (Array.isArray(headers)) return headers;
  return Object.entries(headers).map(([name, value]) => ({ name, value }));
}

function matchFirstPattern(text: string, patterns: RegExp[]): string | null {
  if (!text) return null;
  for (const re of patterns) {
    const m = text.match(re);
    if (m && m[0]) {
      return m[0];
    }
  }
  return null;
}

function extractPathname(rawPath: string): string {
  let pathOnly = rawPath.trim();
  if (!pathOnly) return "/";
  if (/^https?:\/\//i.test(pathOnly)) {
    try {
      pathOnly = new URL(pathOnly).pathname;
    } catch {
      // keep raw
    }
  }
  const hashIdx = pathOnly.indexOf("#");
  if (hashIdx !== -1) pathOnly = pathOnly.slice(0, hashIdx);
  const queryIdx = pathOnly.indexOf("?");
  if (queryIdx !== -1) pathOnly = pathOnly.slice(0, queryIdx);
  return pathOnly || "/";
}

function extractQueryFromRawPath(rawPath: string): NameValuePair[] {
  const queryIdx = rawPath.indexOf("?");
  if (queryIdx === -1) return [];
  const hashIdx = rawPath.indexOf("#", queryIdx);
  const qs = hashIdx === -1 ? rawPath.slice(queryIdx + 1) : rawPath.slice(queryIdx + 1, hashIdx);
  return normalizeQueryPairs(qs);
}

/**
 * Inspects an HTTP request/response transaction for basic web security attack and exposure signals.
 * Security invariant: weak passwords ALWAYS emit `sampleSnippet: "***(弱口令)"` and NEVER leak raw password text.
 */
export function detectWebSecuritySignals(input: WebSecurityDetectInput): SecuritySignal[] {
  const signalMap = new Map<string, SecuritySignal>();
  const xssPayloadsFound: string[] = [];

  const addSignal = (
    signalType: SecuritySignalType,
    direction: FindingDirection,
    location: string,
    sampleSnippet: string
  ) => {
    const safeLocation = location.trim().slice(0, 256) || "$";
    const key = `${signalType}::${direction}::${safeLocation}`;
    if (signalMap.has(key)) return;
    if (signalMap.size >= 50) return;

    const safeSnippet =
      signalType === "weak_password"
        ? WEAK_PASSWORD_MASK
        : signalType === "cleartext_basic_auth"
          ? BASIC_AUTH_MASK
          : clipSnippet(sampleSnippet, 180);

    signalMap.set(key, {
      signalType,
      direction,
      location: safeLocation,
      sampleSnippet: safeSnippet,
    });
  };

  const inspectStringForAttacks = (
    rawVal: string,
    direction: FindingDirection,
    location: string,
    options: { checkPathTraversal?: boolean } = {}
  ) => {
    if (!rawVal || rawVal.length === 0) return;
    const decoded = safeDecode(rawVal);
    const candidates = decoded !== rawVal ? [rawVal, decoded] : [rawVal];

    for (const candidate of candidates) {
      const xssMatch = matchFirstPattern(candidate, XSS_PATTERNS);
      if (xssMatch) {
        addSignal("xss_payload", direction, location, xssMatch);
        xssPayloadsFound.push(xssMatch);
        if (candidate.length <= 256) {
          xssPayloadsFound.push(candidate);
        }
        break;
      }
    }

    for (const candidate of candidates) {
      const sqliMatch = matchFirstPattern(candidate, SQLI_PATTERNS);
      if (sqliMatch) {
        addSignal("sqli_payload", direction, location, sqliMatch);
        break;
      }
    }

    if (options.checkPathTraversal !== false) {
      for (const candidate of candidates) {
        const ptMatch = matchFirstPattern(candidate, PATH_TRAVERSAL_PATTERNS);
        if (ptMatch) {
          addSignal("path_traversal", direction, location, ptMatch);
          break;
        }
      }
    }

    for (const candidate of candidates) {
      const cmdSsrfMatch = matchFirstPattern(candidate, CMD_INJECTION_OR_SSRF_PATTERNS);
      if (cmdSsrfMatch) {
        addSignal("cmd_injection_or_ssrf", direction, location, cmdSsrfMatch);
        break;
      }
    }
  };

  const pathname = extractPathname(input.rawPath);
  const decodedPathname = safeDecode(pathname);

  // 1. Sensitive debug / config path exposed with HTTP 200
  if (input.statusCode === 200) {
    const debugMatch =
      matchFirstPattern(pathname, SENSITIVE_DEBUG_PATH_PATTERNS) ??
      matchFirstPattern(decodedPathname, SENSITIVE_DEBUG_PATH_PATTERNS);
    if (debugMatch || apiDocsPath(pathname) === "docs") {
      addSignal("sensitive_debug_path", "response_body", pathname, `${input.method.toUpperCase()} ${pathname} -> 200`);
    }
  }

  // Path-level traversal / injection checks
  inspectStringForAttacks(pathname, "query", `$.path`, { checkPathTraversal: true });

  // 2. Headers: Basic Auth + weak password inside Basic Auth + attack headers (JNDI/XSS/SQLi)
  const headers = normalizeHeaders(input.headers);
  let sawBasicHeader = false;
  for (const h of headers) {
    const lower = h.name.toLowerCase();
    if (lower === "authorization") {
      const basicMatch = h.value.match(/^basic\s+([A-Za-z0-9+/=_-]+)$/i);
      if (basicMatch) {
        sawBasicHeader = true;
        addSignal("cleartext_basic_auth", "header", "$.header.authorization", BASIC_AUTH_MASK);
        try {
          const decoded = Buffer.from(basicMatch[1], "base64").toString("utf8");
          const colonIdx = decoded.indexOf(":");
          if (colonIdx !== -1) {
            const password = decoded.slice(colonIdx + 1);
            if (isWeakPassword(password)) {
              addSignal("weak_password", "header", "$.header.authorization", WEAK_PASSWORD_MASK);
            }
          }
        } catch {
          // ignore malformed base64
        }
      }
      continue;
    }

    if (lower === "cookie") {
      continue;
    }

    inspectStringForAttacks(h.value, "header", `$.header.${lower}`, {
      checkPathTraversal: false,
    });
  }

  if (!sawBasicHeader && input.authType === "basic") {
    addSignal("cleartext_basic_auth", "header", "$.header.authorization", BASIC_AUTH_MASK);
  }

  // 3. Query parameters
  const queryPairs =
    input.query !== undefined
      ? normalizeQueryPairs(input.query)
      : extractQueryFromRawPath(input.rawPath);

  for (const q of queryPairs) {
    const location = `$.query.${q.name}`;
    if (isPasswordFieldKey(q.name) && isWeakPassword(q.value)) {
      addSignal("weak_password", "query", location, WEAK_PASSWORD_MASK);
      // Do not copy password value into any attack snippet
      continue;
    }
    inspectStringForAttacks(q.value, "query", location);
  }

  // 4. Request body (JSON, form-urlencoded, or raw text)
  const reqBody = input.requestBody?.trim() ?? "";
  if (reqBody) {
    let parsedAsJson = false;
    if (reqBody.startsWith("{") || reqBody.startsWith("[")) {
      try {
        const parsed = JSON.parse(reqBody) as unknown;
        parsedAsJson = true;

        const walkJson = (node: unknown, path: string, fieldKey?: string): void => {
          if (typeof node === "string") {
            if (fieldKey && isPasswordFieldKey(fieldKey)) {
              if (isWeakPassword(node)) {
                addSignal("weak_password", "request_body", path, WEAK_PASSWORD_MASK);
              }
              // Never emit raw password text into other signal snippets
              return;
            }
            inspectStringForAttacks(node, "request_body", path);
            return;
          }
          if (Array.isArray(node)) {
            const arrPath = `${path}[*]`;
            for (const item of node) {
              walkJson(item, arrPath, fieldKey);
            }
            return;
          }
          if (node !== null && typeof node === "object") {
            for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
              const nextPath = path === "$" ? `$.${k}` : `${path}.${k}`;
              walkJson(v, nextPath, k);
            }
          }
        };

        walkJson(parsed, "$");
      } catch {
        parsedAsJson = false;
      }
    }

    if (!parsedAsJson) {
      // Check form-urlencoded style key=value pairs
      const looksFormEncoded =
        !reqBody.includes("\n") && reqBody.includes("=") && !reqBody.startsWith("<");
      if (looksFormEncoded) {
        const formPairs = normalizeQueryPairs(reqBody);
        for (const pair of formPairs) {
          const location = `$.body.${pair.name}`;
          if (isPasswordFieldKey(pair.name)) {
            if (isWeakPassword(pair.value)) {
              addSignal("weak_password", "request_body", location, WEAK_PASSWORD_MASK);
            }
            continue;
          }
          inspectStringForAttacks(pair.value, "request_body", location);
        }
      } else {
        inspectStringForAttacks(reqBody, "request_body", "$raw");
      }
    }
  }

  // 5. Response body checks: Reflected XSS (200), SQL error leak, Stack trace leak
  const resBody = input.responseBody ?? "";
  if (resBody) {
    if (input.statusCode === 200 && xssPayloadsFound.length > 0) {
      const lowerRes = resBody.toLowerCase();
      for (const payload of xssPayloadsFound) {
        const trimmedPayload = payload.trim();
        if (trimmedPayload.length < 6) continue;
        // Must contain raw unescaped dangerous characters (< or javascript:) and appear unescaped in 200 response
        if (resBody.includes(trimmedPayload) || lowerRes.includes(trimmedPayload.toLowerCase())) {
          addSignal("xss_reflected", "response_body", "$.response_body", trimmedPayload);
          break;
        }
      }
    }

    const sqlErrorMatch = matchFirstPattern(resBody, SQL_ERROR_PATTERNS);
    if (sqlErrorMatch) {
      addSignal("sql_error_leak", "response_body", "$.response_body", sqlErrorMatch);
    }

    const stackMatch = matchFirstPattern(resBody, STACK_TRACE_PATTERNS);
    if (stackMatch) {
      addSignal("stack_trace_leak", "response_body", "$.response_body", stackMatch);
    }
  }

  return Array.from(signalMap.values());
}
