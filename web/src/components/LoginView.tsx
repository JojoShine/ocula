"use client";

import React, { useEffect, useState } from "react";
import {
  AlertCircle,
  Eye,
  EyeOff,
  Lock,
  Moon,
  CirclePlay,
  ShieldCheck,
  Sun,
  User,
} from "lucide-react";
import {
  ApiError,
  apiFetch,
  type LoginResponse,
  type ThemeMode,
} from "@/lib/ui-types";
import { appPath } from "@/lib/app-path";
import { Input } from "@/components/ui/Input";
import { OculaLogo } from "@/components/ui/OculaLogo";
import { THEME_STORAGE_KEY } from "@/components/AppShell";

export interface LoginViewProps {
  onLoginSuccess: (username: string,role?:string) => void;
}

export function LoginView({ onLoginSuccess }: LoginViewProps) {
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [theme, setTheme] = useState<ThemeMode>("dark");

  useEffect(() => {
    try {
      const saved = window.localStorage.getItem(THEME_STORAGE_KEY);
      if (saved === "light" || saved === "dark") {
        setTheme(saved);
        document.documentElement.classList.toggle("dark", saved === "dark");
      } else {
        document.documentElement.classList.toggle("dark", true);
      }
    } catch {
      document.documentElement.classList.toggle("dark", true);
    }
  }, []);

  const toggleTheme = () => {
    setTheme((prev) => {
      const next: ThemeMode = prev === "dark" ? "light" : "dark";
      document.documentElement.classList.toggle("dark", next === "dark");
      try {
        window.localStorage.setItem(THEME_STORAGE_KEY, next);
      } catch {
        // ignore
      }
      return next;
    });
  };

  const handleSubmit = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const trimmedUser = username.trim();
    if (!trimmedUser || !password) {
      setError("请输入登录账号与密码。");
      return;
    }

    setSubmitting(true);
    setError(null);
    try {
      const res = await apiFetch<LoginResponse>("/api/v1/auth/login", {
        method: "POST",
        body: JSON.stringify({
          username: trimmedUser,
          password,
        }),
      });
      if (res.ok) {
        onLoginSuccess(res.username || trimmedUser,res.role);
      } else {
        setError("登录验证未通过，请检查账号密码。");
      }
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.status === 401) {
          setError("账号或密码错误，请核对后重试。");
        } else {
          setError(err.message || `登录失败 (${err.status})`);
        }
      } else {
        setError("无法连接至 Ocula 认证服务，请确认后端已启动。");
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="relative flex min-h-screen w-full flex-col items-center justify-center bg-slate-50 px-4 py-12 text-slate-900 transition-colors dark:bg-slate-950 dark:text-slate-100">
      {/* Subtle Top Right Theme Switch */}
      <div className="absolute right-6 top-6">
        <button
          type="button"
          onClick={toggleTheme}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 shadow-sm transition-colors hover:bg-slate-100 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
        >
          {theme === "dark" ? (
            <>
              <Sun className="h-3.5 w-3.5 text-amber-400" />
              <span>亮色模式</span>
            </>
          ) : (
            <>
              <Moon className="h-3.5 w-3.5 text-slate-700" />
              <span>深色模式</span>
            </>
          )}
        </button>
      </div>

      {/* Login Card */}
      <div className="w-full max-w-md rounded-2xl border border-slate-200 bg-white p-8 shadow-xl shadow-slate-200/60 dark:border-slate-800 dark:bg-slate-900 dark:shadow-black/40">
        {/* Brand Mark */}
        <div className="mb-7 flex flex-col items-center text-center">
          <OculaLogo size={72} className="mb-4" />
          <h1 className="text-2xl font-bold tracking-[0.14em] text-slate-900 dark:text-white">
            OCULA
          </h1>
          <p className="mt-1.5 text-sm text-slate-500 dark:text-slate-400">
            API 资产发现、敏感数据流与风险事实知识图谱
          </p>
        </div>

        {/* Error Alert */}
        {error && (
          <div
            role="alert"
            className="mb-5 flex items-start gap-2.5 rounded-lg border border-rose-300 bg-rose-50 px-3.5 py-3 text-sm text-rose-800 dark:border-rose-800/80 dark:bg-rose-950/60 dark:text-rose-200"
          >
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-600 dark:text-rose-400" />
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label
              htmlFor="ocula-username"
              className="mb-1.5 block text-xs font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400"
            >
              登录账号
            </label>
            <Input
              id="ocula-username"
              name="username"
              type="text"
              size="md"
              autoComplete="username"
              autoFocus
              required
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="admin"
              leftIcon={<User className="h-4 w-4" />}
            />
          </div>

          <div>
            <label
              htmlFor="ocula-password"
              className="mb-1.5 block text-xs font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400"
            >
              登录密码
            </label>
            <Input
              id="ocula-password"
              name="password"
              type={showPassword ? "text" : "password"}
              size="md"
              autoComplete="current-password"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="请输入密码"
              leftIcon={<Lock className="h-4 w-4" />}
              rightElement={
                <button
                  type="button"
                  tabIndex={-1}
                  onClick={() => setShowPassword((prev) => !prev)}
                  aria-label={showPassword ? "隐藏密码" : "显示密码"}
                  className="rounded p-1 text-slate-400 transition-colors hover:text-slate-700 focus:outline-none focus:ring-2 focus:ring-cyan-500/20 dark:text-slate-500 dark:hover:text-slate-200"
                >
                  {showPassword ? (
                    <EyeOff className="h-4 w-4" />
                  ) : (
                    <Eye className="h-4 w-4" />
                  )}
                </button>
              }
            />
          </div>

          <button
            type="submit"
            disabled={submitting}
            className="mt-2 flex w-full items-center justify-center gap-2 rounded-lg bg-cyan-600 px-4 py-2.5 text-sm font-medium text-white shadow-sm transition-colors hover:bg-cyan-500 active:bg-cyan-700 focus:outline-none focus:ring-2 focus:ring-cyan-500/40 disabled:cursor-not-allowed disabled:opacity-60 dark:bg-cyan-600 dark:text-white dark:hover:bg-cyan-500"
          >
            <ShieldCheck className="h-4 w-4" />
            <span>{submitting ? "正在验证身份..." : "登录安全控制台"}</span>
          </button>
        </form>
        <a href={appPath("/demo")}
          className="mt-3 flex min-h-11 items-center justify-center gap-2 rounded-lg border border-slate-300 text-sm font-medium hover:bg-slate-50 dark:border-slate-700 dark:hover:bg-slate-800">
          <CirclePlay className="size-4 text-cyan-600 dark:text-cyan-400" />
          在线演示
          <span className="text-xs font-normal text-slate-500 dark:text-slate-400">免登录 · 模拟数据</span>
        </a>

        <div className="mt-6 border-t border-slate-200 pt-4 text-center text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
          会话由 HttpOnly 安全 Cookie 保护
        </div>
      </div>
    </div>
  );
}

export default LoginView;
