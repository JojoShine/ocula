import { NextResponse } from "next/server";
import { getAdminSessionFromRequest } from "@/lib/api-auth";

export async function GET(req: Request) {
  const session = getAdminSessionFromRequest(req);
  return NextResponse.json({
    authenticated: session !== null,
    username: session ? session.sub : null,
  });
}
