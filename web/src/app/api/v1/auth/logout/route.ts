import { NextResponse } from "next/server";
import { getSessionCookieOptions } from "@/lib/auth";

export async function POST(req: Request) {
  const cookieOptions = getSessionCookieOptions(0, req);
  const res = NextResponse.json({ ok: true });
  res.cookies.set(cookieOptions.name, "", {
    httpOnly: cookieOptions.httpOnly,
    sameSite: cookieOptions.sameSite,
    secure: cookieOptions.secure,
    path: cookieOptions.path,
    maxAge: 0,
  });
  return res;
}
