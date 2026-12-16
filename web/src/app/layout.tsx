import React from "react";
import type { Metadata } from "next";
import { initialThemeScript } from "@/lib/theme";
import "./globals.css";

export const metadata: Metadata = {
  title: "Ocula · API 与数据安全知识图谱",
  description: "API 资产发现、敏感数据流监测与风险事实知识图谱安全控制台。",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="zh-CN" className="dark" suppressHydrationWarning>
      <head>
        <script dangerouslySetInnerHTML={{ __html: initialThemeScript }} />
      </head>
      <body className="min-h-screen bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100 antialiased">
        {children}
      </body>
    </html>
  );
}
