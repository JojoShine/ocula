import type { Metadata } from "next";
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
    <html lang="zh-CN" suppressHydrationWarning>
      <body className="min-h-screen bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100 antialiased">
        {children}
      </body>
    </html>
  );
}
