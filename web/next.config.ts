import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  basePath: process.env.NEXT_PUBLIC_OCULA_BASE_PATH ?? "",
  reactStrictMode: true,
  serverExternalPackages: ["ssh2", "ip2region", "net-snmp"],
};

export default nextConfig;
