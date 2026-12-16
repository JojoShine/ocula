import { memberLogin } from "@/lib/incident-access";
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
  const admin=verifyAdminCredentials(username,password);
  const member=admin ? null : await memberLogin(username,password);
  if (!admin && !member) {
    return jsonError("Invalid username or password", 401);
  }

  const token = createSessionToken(username,undefined,Date.now(),member ? {memberId:member.memberId,revision:member.revision} : undefined);
  const cookieOptions = getSessionCookieOptions(undefined, req);

  await writeAuditLog({
    actor: username,
    action: "auth.login",
    targetType: member ? "member_session" : "admin_session",
    targetId: username,
    detailJson: {
      userAgent: req.headers.get("user-agent") ?? "",
    },
  });

  const res = NextResponse.json({ ok: true, username, ...(member && {role:member.role}) });
  res.cookies.set(cookieOptions.name, token, {
    httpOnly: cookieOptions.httpOnly,
    sameSite: cookieOptions.sameSite,
    secure: cookieOptions.secure,
    path: cookieOptions.path,
    maxAge: cookieOptions.maxAge,
  });

  return res;
}
