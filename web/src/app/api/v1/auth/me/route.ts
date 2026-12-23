import { NextResponse } from "next/server";
import { incidentAccess } from "@/lib/incident-access";

export async function GET(req: Request) {
  const session = await incidentAccess(req,undefined,true);
  return NextResponse.json({
    authenticated: session !== null,
    username: session?.username ?? null,
    ...(session && session.role!=="admin" && {role:session.role}),
  });
}
