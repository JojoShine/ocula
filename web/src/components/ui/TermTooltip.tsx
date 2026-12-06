"use client";

import React, { useCallback, useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { HelpCircle } from "lucide-react";
import { GLOSSARY, type GlossaryKey } from "@/lib/glossary";

export interface TermTooltipProps {
  termKey?: GlossaryKey;
  title?: string;
  summary?: string;
  why?: string;
  className?: string;
  iconSize?: number;
}

interface TooltipCoords {
  top: number;
  left: number;
  arrowLeft: number;
  placement: "top" | "bottom";
  ready: boolean;
}

const VIEWPORT_PADDING = 12;
const GAP = 10;
const FALLBACK_WIDTH = 288;
const FALLBACK_HEIGHT = 132;

export function TermTooltip({
  termKey,
  title,
  summary,
  why,
  className = "",
  iconSize = 13,
}: TermTooltipProps) {
  const entry = termKey ? GLOSSARY[termKey] : undefined;
  const resolvedTitle = title ?? entry?.title ?? "";
  const resolvedSummary = summary ?? entry?.summary ?? "";
  const resolvedWhy = why ?? entry?.why ?? "";

  const tooltipId = useId();
  const triggerRef = useRef<HTMLSpanElement | null>(null);
  const tooltipRef = useRef<HTMLDivElement | null>(null);

  const [mounted, setMounted] = useState(false);
  const [open, setOpen] = useState(false);
  const [coords, setCoords] = useState<TooltipCoords>({
    top: -9999,
    left: -9999,
    arrowLeft: 144,
    placement: "top",
    ready: false,
  });

  useEffect(() => {
    setMounted(true);
  }, []);

  const updatePosition = useCallback(() => {
    const triggerEl = triggerRef.current;
    if (!triggerEl || typeof window === "undefined") return;

    const triggerRect = triggerEl.getBoundingClientRect();
    const tooltipRect = tooltipRef.current?.getBoundingClientRect();
    const tipWidth =
      tooltipRect && tooltipRect.width > 0 ? tooltipRect.width : FALLBACK_WIDTH;
    const tipHeight =
      tooltipRect && tooltipRect.height > 0
        ? tooltipRect.height
        : FALLBACK_HEIGHT;

    const vw = window.innerWidth;
    const vh = window.innerHeight;

    const triggerCenterX = triggerRect.left + triggerRect.width / 2;
    const rawLeft = triggerCenterX - tipWidth / 2;
    const clampedLeft = Math.max(
      VIEWPORT_PADDING,
      Math.min(rawLeft, vw - tipWidth - VIEWPORT_PADDING)
    );

    const spaceAbove = triggerRect.top - VIEWPORT_PADDING;
    const spaceBelow = vh - triggerRect.bottom - VIEWPORT_PADDING;
    const preferTop =
      spaceAbove >= tipHeight + GAP || spaceAbove >= spaceBelow;

    let placement: "top" | "bottom" = preferTop ? "top" : "bottom";
    let top =
      placement === "top"
        ? triggerRect.top - tipHeight - GAP
        : triggerRect.bottom + GAP;

    if (placement === "top" && top < VIEWPORT_PADDING) {
      if (spaceBelow >= tipHeight + GAP) {
        placement = "bottom";
        top = triggerRect.bottom + GAP;
      } else {
        top = VIEWPORT_PADDING;
      }
    } else if (
      placement === "bottom" &&
      top + tipHeight > vh - VIEWPORT_PADDING
    ) {
      top = Math.max(VIEWPORT_PADDING, vh - tipHeight - VIEWPORT_PADDING);
    }

    const arrowLeft = Math.max(
      14,
      Math.min(triggerCenterX - clampedLeft, tipWidth - 14)
    );

    setCoords({
      top,
      left: clampedLeft,
      arrowLeft,
      placement,
      ready: true,
    });
  }, []);

  useLayoutEffect(() => {
    if (!open) return;
    updatePosition();
    const raf = window.requestAnimationFrame(updatePosition);
    return () => window.cancelAnimationFrame(raf);
  }, [open, updatePosition, resolvedTitle, resolvedSummary, resolvedWhy]);

  useEffect(() => {
    if (!open) return;
    const handleReposition = () => updatePosition();
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    window.addEventListener("scroll", handleReposition, true);
    window.addEventListener("resize", handleReposition);
    window.addEventListener("keydown", handleKeyDown);
    return () => {
      window.removeEventListener("scroll", handleReposition, true);
      window.removeEventListener("resize", handleReposition);
      window.removeEventListener("keydown", handleKeyDown);
    };
  }, [open, updatePosition]);

  if (!resolvedTitle && !resolvedSummary) {
    return null;
  }

  return (
    <>
      <span
        ref={triggerRef}
        role="button"
        tabIndex={0}
        aria-label={`查看术语说明：${resolvedTitle}`}
        aria-describedby={open ? tooltipId : undefined}
        onMouseEnter={() => setOpen(true)}
        onMouseLeave={() => setOpen(false)}
        onFocus={() => setOpen(true)}
        onBlur={() => setOpen(false)}
        onClick={(e) => {
          e.stopPropagation();
          setOpen((prev) => !prev);
        }}
        onKeyDown={(e) => {
          if (e.key === "Escape") {
            e.stopPropagation();
            setOpen(false);
          } else if (e.key === "Enter" || e.key === " ") {
            e.preventDefault();
            e.stopPropagation();
            setOpen((prev) => !prev);
          }
        }}
        className={`ml-1 inline-flex shrink-0 cursor-help items-center justify-center rounded-full align-middle text-slate-400 transition-colors hover:text-cyan-600 focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500/70 dark:text-slate-500 dark:hover:text-cyan-400 ${className}`}
      >
        <HelpCircle
          style={{ width: `${iconSize}px`, height: `${iconSize}px` }}
          className="shrink-0"
          aria-hidden="true"
        />
      </span>

      {mounted &&
        open &&
        createPortal(
          <div
            ref={tooltipRef}
            id={tooltipId}
            role="tooltip"
            style={{
              position: "fixed",
              top: `${coords.top}px`,
              left: `${coords.left}px`,
              opacity: coords.ready ? 1 : 0,
            }}
            className="pointer-events-none z-[9999] w-72 max-w-[calc(100vw-24px)] rounded-xl border border-slate-200/95 bg-white p-3.5 text-left text-slate-800 shadow-xl shadow-slate-900/15 transition-opacity duration-100 dark:border-slate-700/95 dark:bg-slate-900 dark:text-slate-100 dark:shadow-2xl dark:shadow-black/70"
          >
            {/* Arrow indicator */}
            <span
              style={{ left: `${coords.arrowLeft - 5}px` }}
              className={`absolute h-2.5 w-2.5 rotate-45 border-slate-200/95 bg-white dark:border-slate-700/95 dark:bg-slate-900 ${
                coords.placement === "top"
                  ? "-bottom-[6px] border-b border-r"
                  : "-top-[6px] border-l border-t"
              }`}
              aria-hidden="true"
            />

            <div className="flex items-center gap-1.5">
              <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-cyan-500 dark:bg-cyan-400" />
              <span className="text-xs font-semibold tracking-tight text-slate-900 dark:text-slate-50">
                {resolvedTitle}
              </span>
            </div>

            {resolvedSummary && (
              <p className="mt-1.5 text-[11.5px] leading-relaxed text-slate-600 dark:text-slate-300">
                {resolvedSummary}
              </p>
            )}

            {resolvedWhy && (
              <div className="mt-2 rounded-lg border border-cyan-200/80 bg-cyan-50/75 px-2.5 py-1.5 text-[11px] leading-relaxed text-cyan-950 dark:border-cyan-800/70 dark:bg-cyan-950/50 dark:text-cyan-100">
                <span className="font-semibold text-cyan-800 dark:text-cyan-300">
                  关注原因：
                </span>
                {resolvedWhy}
              </div>
            )}
          </div>,
          document.body
        )}
    </>
  );
}

export default TermTooltip;
