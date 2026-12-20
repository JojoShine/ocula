import { expect, it } from "vitest";
import { sanitizeText } from "../detector";

it.each([
  '{"accessToken":"opaqueValue","refreshToken":"opaqueValue","expiresIn":900}',
  '{"session_token":"opaqueValue","refresh-token":["opaqueValue"]}',
  '{"nested":{"REFRESH_TOKEN":"opaqueValue"}}',
  '{"refreshToken":"opaqueValue',
  '{"refresh\\u0054oken":"opaqueValue"}',
  'sessionToken=opaqueValue&access_token=opaqueValue',
  'message: refreshToken: opaqueValue',
])("masks opaque or truncated credential values %#",text=>{
  const result=sanitizeText(text);
  expect(result).not.toContain("opaqueValue");
  expect(sanitizeText(result)).toBe(result);
});
it("keeps unrelated expiry and type fields",()=>{
  const result=sanitizeText('{"refreshToken":"opaqueValue","expiresIn":900,"tokenType":"Bearer"}');
  expect(JSON.parse(result)).toEqual({refreshToken:"[REDACTED_SECRET]",expiresIn:900,tokenType:"Bearer"});
});
