// Keep in sync with headerRules in agent/internal/capture/business.go.
const rules = new Map<string, RegExp>([
  ["accept", /^(?:\*\/\*|application\/(?:json|xml|x-www-form-urlencoded|octet-stream|xhtml\+xml|\*)|text\/(?:plain|html|xml|css|javascript|\*)|image\/(?:webp|avif|png|jpeg|svg\+xml|\*))(?: *; *q=(?:0(?:\.[0-9]{1,3})?|1(?:\.0{1,3})?))?$/i],
  ["accept-encoding", /^(?:gzip|br|deflate|zstd|identity|\*)(?: *; *q=(?:0(?:\.[0-9]{1,3})?|1(?:\.0{1,3})?))?$/i],
  ["accept-language", /^(?:[a-z]{2,3}(?:-[a-z]{2,4}){0,2}|\*)(?: *; *q=(?:0(?:\.[0-9]{1,3})?|1(?:\.0{1,3})?))?$/i],
  ["cache-control", /^(?:no-cache|no-store|must-revalidate|max-age=[0-9]{1,8})$/i],
  ["connection", /^(?:close|keep-alive)$/i],
  ["content-length", /^[0-9]{1,9}$/i],
  ["content-type", /^(?:\*\/\*|application\/(?:json|xml|x-www-form-urlencoded|octet-stream|xhtml\+xml|\*)|text\/(?:plain|html|xml|css|javascript|\*)|image\/(?:webp|avif|png|jpeg|svg\+xml|\*))(?: *; *charset=(?:utf-?8|gbk|gb2312|iso-8859-1))?$/i],
  ["pragma", /^no-cache$/i],
  ["sec-fetch-dest", /^(?:document|empty|image|script|style|font|iframe|worker)$/i],
  ["sec-fetch-mode", /^(?:cors|no-cors|navigate|same-origin|websocket)$/i],
  ["sec-fetch-site", /^(?:same-origin|same-site|cross-site|none)$/i],
  ["sec-fetch-user", /^\?1$/i],
  ["upgrade-insecure-requests", /^1$/i],
  ["x-requested-with", /^XMLHttpRequest$/i],
]);

export function validBusinessHeader(name: string, value: string): boolean {
  const rule = rules.get(name);
  if (!rule || typeof value !== "string" || value.length > 256 || /[^\x20-\x7E\t]/.test(value)) return false;
  const parts = name.startsWith("accept") || name === "cache-control" ? value.split(",") : [value];
  return parts.every(part => rule.test(part.trim()));
}
