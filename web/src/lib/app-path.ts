export function appPath(path = ""): string {
  return `${process.env.NEXT_PUBLIC_OCULA_BASE_PATH ?? ""}${path}`;
}
