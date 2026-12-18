"use client";

import React, { useEffect, useRef, useState } from "react";
import {
  AlertCircle,
  Eye,
  EyeOff,
  LoaderCircle,
  Lock,
  RefreshCw,
  ScanLine,
  CirclePlay,
  ShieldCheck,
  User,
} from "lucide-react";
import {
  ApiError,
  apiFetch,
  type LoginResponse,
} from "@/lib/ui-types";
import { appPath } from "@/lib/app-path";
import { Input } from "@/components/ui/Input";
import { OculaLogo } from "@/components/ui/OculaLogo";
import { ThemeToggle } from "@/components/ui/ThemeToggle";
import { LoginParticles } from "./LoginParticles";
import styles from "./LoginView.module.css";

export interface LoginViewProps {
  onLoginSuccess: (username: string,role?:string) => void;
}

export function LoginView({ onLoginSuccess }: LoginViewProps) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [captcha, setCaptcha] = useState("");
  const [challenge, setChallenge] = useState<{image:string; expiresIn:number} | null>(null);
  const [refresh, setRefresh] = useState(0);
  const [imageState, setImageState] = useState<"loading"|"ready"|"expired"|"failed">("loading");
  const [capsLock, setCapsLock] = useState(false);
  const passwordInput = useRef<HTMLInputElement>(null);
  const codeInput = useRef<HTMLInputElement>(null);
  const eye = useRef<HTMLSpanElement>(null);
  const pointer = useRef<{ x: number; y: number } | null>(null);

  function followPointer(event: React.PointerEvent<HTMLDivElement>) {
    const mark = eye.current;
    if (!mark || event.pointerType !== "mouse" || showPassword || submitting ||
        window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    pointer.current = { x: event.clientX, y: event.clientY };
    const rect = mark.getBoundingClientRect();
    const x = event.clientX - rect.left - rect.width / 2;
    const y = event.clientY - rect.top - rect.height / 2;
    // Limit travel to the space inside the octagonal iris.
    const scale = 4 / Math.max(120, Math.hypot(x, y));
    mark.style.setProperty("--gaze", `translate(${x * scale}px, ${y * scale}px)`);
  }

  function clearPointer() {
    pointer.current = null;
    eye.current?.style.removeProperty("--gaze");
  }

  function changeImage() {
    setCaptcha("");
    setImageState("loading");
    setChallenge(null);
    setRefresh(value => value + 1);
  }

  function refreshImage() {
    setError(null);
    changeImage();
    codeInput.current?.focus();
  }

  useEffect(() => {
    const controller = new AbortController();
    apiFetch<{image:string; expiresIn:number}>("/api/v1/auth/login", {
      cache: "no-store", signal: controller.signal,
    }).then(data => {
      if (controller.signal.aborted) return;
      setChallenge(data);
      setImageState("ready");
    }).catch(err => {
      if (controller.signal.aborted) return;
      setImageState("failed");
      setError(err instanceof ApiError ? err.message : "验证码加载失败，请点击重试。");
    });
    return () => controller.abort();
  }, [refresh]);

  useEffect(() => {
    if (!challenge) return;
    const timeout = window.setTimeout(() => {
      setCaptcha("");
      setImageState("expired");
    }, challenge.expiresIn * 1000);
    return () => window.clearTimeout(timeout);
  }, [challenge]);

  useEffect(() => {
    if (!showPassword) return;
    const hide = () => setShowPassword(false);
    const timeout = window.setTimeout(hide, 8000);
    window.addEventListener("blur", hide);
    return () => {
      window.clearTimeout(timeout);
      window.removeEventListener("blur", hide);
    };
  }, [showPassword]);

  const handleSubmit = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const trimmedUser = username.trim();
    if (!trimmedUser || !password) {
      setError("请输入登录账号与密码。");
      return;
    }

    if (submitting || imageState !== "ready" || captcha.length !== 5) return;
    setShowPassword(false);
    setSubmitting(true);
    setError(null);
    try {
      const res = await apiFetch<LoginResponse>("/api/v1/auth/login", {
        method: "POST",
        body: JSON.stringify({
          username: trimmedUser,
          password,
          captcha,
        }),
      });
      if (res.ok) {
        onLoginSuccess(res.username || trimmedUser,res.role);
      } else {
        changeImage();
        setError("登录验证未通过，请检查账号密码。");
      }
    } catch (err) {
      changeImage();
      if (err instanceof ApiError) {
        if (err.status === 401) {
          setPassword("");
          setError("账号或密码错误，请核对后重试。");
          passwordInput.current?.focus();
        } else {
          setError(err.message || `登录失败 (${err.status})`);
          if (err.status === 400) codeInput.current?.focus();
        }
      } else {
        setError("无法连接至 Ocula 认证服务，请确认后端已启动。");
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div onPointerMove={followPointer} onPointerLeave={clearPointer}
      className={`${styles.screen} relative flex min-h-dvh w-full flex-col items-center justify-center bg-slate-50 px-4 pb-8 pt-20 text-slate-900 motion-safe:transition-colors dark:bg-slate-950 dark:text-slate-100`}>
      <div aria-hidden="true" className="pointer-events-none absolute inset-0 bg-[radial-gradient(ellipse_at_50%_30%,rgba(6,182,212,0.09),transparent_65%)]" />
      <LoginParticles pointer={pointer} />
      <div className="absolute right-6 top-6">
        <ThemeToggle variant="login"
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 shadow-sm transition-colors hover:bg-slate-100 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800" />
      </div>

      {/* Login Card */}
      <div className={`${styles.card} relative w-full max-w-md rounded-2xl border border-slate-200 bg-white p-5 sm:p-8 shadow-xl shadow-slate-200/60 dark:border-slate-800 dark:bg-slate-900 dark:shadow-black/40`}>
        {/* Brand Mark */}
        <div className="mb-6 flex flex-col items-center text-center">
          <div className="mb-3 flex w-full items-center justify-center gap-4" aria-hidden="true">
            <span className={styles.signal} key={`left-${refresh}-${submitting}`} />
            <span ref={eye} className={styles.eye} data-closed={showPassword} data-busy={submitting}>
              <OculaLogo size={72} />
              <svg className={styles.lid} viewBox="0 0 64 44" fill="none" stroke="currentColor" strokeWidth="2.6" strokeLinecap="round">
                <path d="M6 20 Q32 38 58 20" />
                <path d="M18 26l-3 4m17-1v5m14-8 3 4" className="text-cyan-600 dark:text-cyan-400" />
              </svg>
            </span>
            <span className={`${styles.signal} rotate-180`} key={`right-${refresh}-${submitting}`} />
          </div>
          <h1 className="text-2xl font-bold tracking-[0.14em] text-slate-900 dark:text-white">
            OCULA
          </h1>
          <p className="mt-1.5 text-sm text-slate-500 dark:text-slate-400">
            API 资产发现与数据安全监测
          </p>
        </div>

        {/* Error Alert */}
        {error && (
          <div
            role="alert"
            className={`${styles.reveal} mb-5 flex items-start gap-2.5 rounded-lg border border-rose-300 bg-rose-50 px-3.5 py-3 text-sm text-rose-800 dark:border-rose-800/80 dark:bg-rose-950/60 dark:text-rose-200`}
          >
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-600 dark:text-rose-400" />
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div className={styles.field}>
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
              maxLength={128}
              placeholder="请输入账号"
              leftIcon={<User className="h-4 w-4" />}
            />
          </div>

          <div className={styles.field}>
            <label
              htmlFor="ocula-password"
              className="mb-1.5 block text-xs font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400"
            >
              登录密码
              {capsLock && <span role="status" className="ml-2 normal-case text-amber-600 dark:text-amber-400">大写锁定已开启</span>}
            </label>
            <Input
              ref={passwordInput}
              id="ocula-password"
              name="password"
              type={showPassword ? "text" : "password"}
              size="md"
              autoComplete="current-password"
              maxLength={256}
              onKeyUp={e => setCapsLock(e.getModifierState("CapsLock"))}
              onBlur={() => setCapsLock(false)}
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="请输入密码"
              leftIcon={<Lock className="h-4 w-4" />}
              rightElement={
                <button
                  type="button"
                  aria-pressed={showPassword}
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

          <div className={styles.field}>
            <div className="mb-1.5 flex items-center justify-between text-xs">
              <label htmlFor="ocula-captcha" className="flex items-center gap-2 font-semibold tracking-wider text-slate-600 dark:text-slate-400">
                图形验证码
                <span aria-hidden="true" className="flex gap-1">
                  {Array.from({ length: 5 }, (_, index) => (
                    <span key={index} className={styles.tick} data-filled={index < captcha.length} />
                  ))}
                </span>
              </label>
              <button type="button" disabled={submitting || imageState==="loading"}
                onClick={refreshImage}
                className="group flex items-center gap-1 rounded text-cyan-700 disabled:opacity-50 dark:text-cyan-400">
                <RefreshCw className={`size-3 ${imageState==="loading" ? "motion-safe:animate-spin" : "motion-safe:transition-transform motion-safe:group-hover:rotate-45"}`} />换一张
              </button>
            </div>
            <div className="flex items-center gap-3">
              <Input ref={codeInput} id="ocula-captcha" name="captcha" inputMode="numeric"
                autoComplete="off" required pattern="[0-9]{5}" maxLength={5} placeholder="5 位数字"
                containerClassName="min-w-0 flex-1" className="font-mono tracking-widest placeholder:tracking-normal"
                leftIcon={<ScanLine className="size-4" />} value={captcha}
                onChange={e => setCaptcha(e.target.value.replace(/[^0-9]/g, ""))} />
              <button type="button" disabled={submitting || imageState==="loading"}
                className="h-10 w-32 shrink-0 overflow-hidden rounded-lg bg-slate-100 text-xs text-slate-600 hover:ring-2 hover:ring-cyan-500/40 dark:bg-slate-800 dark:text-slate-300"
                onClick={refreshImage}
                aria-live="polite" aria-label="刷新图形验证码">
                {imageState==="ready" && challenge
                  ? <img className={styles.reveal} alt="图形验证码" width={130} height={40} src={challenge.image} />
                  : imageState==="loading" ? "加载中…" : imageState==="expired" ? "已过期，点击刷新" : "点击重试"}
              </button>
            </div>
          </div>

          <button
            type="submit"
            aria-busy={submitting}
            disabled={submitting || imageState !== "ready" || captcha.length !== 5}
            className="mt-2 flex w-full items-center justify-center gap-2 rounded-lg bg-cyan-700 px-4 py-2.5 text-sm font-medium text-white shadow-sm enabled:hover:bg-cyan-800 enabled:hover:shadow-md enabled:hover:shadow-cyan-600/20 disabled:cursor-not-allowed disabled:opacity-60 aria-busy:cursor-wait aria-busy:opacity-100"
          >
            {submitting ? <LoaderCircle className="size-4 motion-safe:animate-spin" /> : <ShieldCheck className="size-4" />}
            <span aria-live="polite">{submitting ? "正在验证身份…" : "登录安全控制台"}</span>
          </button>
        </form>
        <a href={appPath("/demo")}
          className="group mt-3 flex min-h-11 items-center justify-center gap-2 rounded-lg border border-slate-300 text-sm font-medium hover:bg-slate-50 dark:border-slate-700 dark:hover:bg-slate-800">
          <CirclePlay className="size-4 text-cyan-600 motion-safe:transition-transform motion-safe:group-hover:scale-110 dark:text-cyan-400" />
          在线演示
          <span className="text-xs font-normal text-slate-500 dark:text-slate-400">免登录 · 模拟数据</span>
        </a>

        <div className="mt-6 border-t border-slate-200 pt-4 text-center text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
          验证码 2 分钟内有效，仅可使用一次
        </div>
      </div>
    </div>
  );
}

export default LoginView;
