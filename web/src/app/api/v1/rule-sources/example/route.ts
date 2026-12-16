import { examplePack } from "@/lib/rule-source-pack";

export const dynamic = "force-static";
export function GET() {
  return new Response(JSON.stringify(examplePack, null, 2), {
    headers: {"Content-Type":"application/json; charset=utf-8", "Content-Disposition":'attachment; filename="ocula-rules.json"'},
  });
}
