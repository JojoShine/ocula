import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  basePath: process.env.NEXT_PUBLIC_OCULA_BASE_PATH ?? "",
  reactStrictMode: true,
  serverExternalPackages: ["ssh2"],
};

export default nextConfig;
