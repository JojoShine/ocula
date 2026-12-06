import { NextResponse } from "next/server";
import { z } from "zod";
import {
  createSessionToken,
  getSessionCookieOptions,
  verifyAdminCredentials,
} from "@/lib/auth";
import { jsonError, parseJsonBody, writeAuditLog } from "@/lib/api-auth";

const LoginBodySchema = z.object({
  username: z.string().trim().min(1, "username is required").max(128),
  password: z.string().min(1, "password is required").max(256),
});

export async function POST(req: Request) {
  const body = await parseJsonBody(req);
  if (!body.ok) return body.response;

  const parsed = LoginBodySchema.safeParse(body.data);
  if (!parsed.success) {
    return jsonError("Invalid login payload", 400, parsed.error.flatten());
  }

  const { username, password } = parsed.data;
  if (!verifyAdminCredentials(username, password)) {
    return jsonError("Invalid username or password", 401);
  }

  const token = createSessionToken(username);
  const cookieOptions = getSessionCookieOptions(undefined, req);

  await writeAuditLog({
    actor: username,
    action: "auth.login",
    targetType: "admin_session",
    targetId: username,
    detailJson: {
      userAgent: req.headers.get("user-agent") ?? "",
    },
  });

  const res = NextResponse.json({ ok: true, username });
  res.cookies.set(cookieOptions.name, token, {
    httpOnly: cookieOptions.httpOnly,
    sameSite: cookieOptions.sameSite,
    secure: cookieOptions.secure,
    path: cookieOptions.path,
    maxAge: cookieOptions.maxAge,
  });

  return res;
}
