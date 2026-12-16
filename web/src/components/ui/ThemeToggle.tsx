"use client";

import React from "react";
import { Moon, Sun } from "lucide-react";
import { toggleTheme } from "@/lib/theme";

type Props = { variant: "login" | "sidebar" | "header"; className: string };

export function ThemeToggle({ variant, className }: Props) {
  return (
    <button type="button" onClick={toggleTheme} className={className}>
      {(["light", "dark"] as const).map(target => {
        const light = target === "light";
        const label = light ? "亮色" : "深色";
        const action = "切换至" + label + "模式";
        return (
          <span key={target} title={variant === "sidebar" ? action : undefined}
            className={"items-center gap-1.5 " + (light ? "hidden dark:inline-flex" : "inline-flex dark:hidden")}>
            {light ? <Sun className="size-3.5 text-amber-400"/> : <Moon className="size-3.5 text-slate-700"/>}
            {variant === "login" ? label + "模式" : <span className="sr-only">{action}</span>}
            {variant === "header" && <span aria-hidden="true" className="hidden sm:inline">{label}</span>}
          </span>
        );
      })}
    </button>
  );
}
