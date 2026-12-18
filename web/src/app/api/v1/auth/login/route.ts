import { memberLogin } from "@/lib/incident-access";
import { NextResponse } from "next/server";
import { z } from "zod";
import {
  createSessionToken,
  getSessionCookieOptions,
  verifyAdminCredentials,
} from "@/lib/auth";
import { jsonError, parseJsonBody, writeAuditLog } from "@/lib/api-auth";
import {
  challengeCookie, challengeSeconds, issueChallenge, consumeChallenge,
  reserveLoginAttempt, clearLoginAttempts,
} from "@/lib/login-challenge";

export async function GET(req: Request) {
  if (req.headers.get("sec-fetch-site") === "cross-site") return jsonError("请从登录页获取验证码", 403);
  const challenge = await issueChallenge(req);
  if (!challenge) return jsonError("验证请求过多，请稍后重试", 429);
  const res = NextResponse.json({ image: challenge.image, expiresIn: challengeSeconds }, {
    headers: { "Cache-Control": "private, no-store" },
  });
  const { secure, path } = getSessionCookieOptions(undefined, req);
  res.cookies.set(challengeCookie, challenge.nonce, {
    httpOnly: true, secure, path, sameSite: "strict", maxAge: challengeSeconds,
  });
  return res;
}

const LoginBodySchema = z.object({
  captcha: z.string().regex(/^[0-9]{5}$/),
  username: z.string().trim().min(1, "username is required").max(128),
  password: z.string().min(1, "password is required").max(256),
});

export async function POST(req: Request) {
  if (req.headers.get("sec-fetch-site") === "cross-site" ||
      req.headers.get("content-type")?.split(";")[0].trim() !== "application/json") {
    return jsonError("请从登录页提交验证", 403);
  }
  const body = await parseJsonBody(req);
  if (!body.ok) return body.response;

  const parsed = LoginBodySchema.safeParse(body.data);
  if (!parsed.success) {
    return jsonError("请填写账号、密码和 5 位图形验证码", 400);
  }

  const { username, password } = parsed.data;
  if (!consumeChallenge(req, parsed.data.captcha)) {
    return jsonError("验证码错误或已过期，请重新输入", 400);
  }
  if (!reserveLoginAttempt(username)) return jsonError("尝试次数过多，请 1 分钟后重试", 429);
  const admin=verifyAdminCredentials(username,password);
  const member=admin ? null : await memberLogin(username,password);
  if (!admin && !member) {
    return jsonError("Invalid username or password", 401);
  }

  clearLoginAttempts(username);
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
