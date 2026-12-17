import { readFile } from "node:fs/promises";
import path from "node:path";

export const dynamic = "force-static";

export async function GET() {
  const files = ["Getting-Started.md", "Quick-Start.md", "User-Guide.md", "Business-Setup.md", "Migration-Deployment.md"];
  const chapters = await Promise.all(files.map(async file => {
    const source = await readFile(path.join(process.cwd(), "../docs", file), "utf8");
    const sections = source.split(/(?=^## )/m);
    const group = sections[0].split("\n", 1)[0].replace(/^# Ocula /, "");
    if (file !== "User-Guide.md") sections.shift();
    return sections.map((content, index) => {
      const title = content.split("\n", 1)[0].replace(/^#+ (Ocula )?/, "");
      const slug = title.replace(/[.，]/g, "").replaceAll(" ", "-");
      const value = content.startsWith("## ") ? file + "#" + slug : file;
      return { group, value, label: file === "User-Guide.md" && !index ? "参考目录" : title, content };
    });
  }));
  return Response.json(chapters.flat());
}
