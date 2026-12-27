import { readFile } from "node:fs/promises";
import path from "node:path";

export const dynamic = "force-static";

export async function GET() {
  const source = await readFile(path.join(process.cwd(), "../docs/Guide.md"), "utf8");
  const chapters = source.split(/^## /m).slice(1).map(section => {
    const [label, ...body] = section.split("\n");
    return { label: label.trim(), content: body.join("\n").trim() };
  });
  return Response.json(chapters);
}
