"use client";

import React, { useEffect, useLayoutEffect, useId, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { Check, ChevronDown } from "lucide-react";

export interface SelectOption<T extends string = string> {
  value: T;
  label: string;
  description?: string;
}

export interface SelectProps<T extends string = string> {
  value: T;
  onChange: (value: T) => void;
  options: SelectOption<T>[];
  placeholder?: string;
  size?: "sm" | "md";
  className?: string;
  disabled?: boolean;
  ariaLabel?: string;
}

export function Select<T extends string = string>({
  value,
  onChange,
  options,
  placeholder = "请选择",
  size = "md",
  className = "",
  disabled = false,
  ariaLabel,
}: SelectProps<T>) {
  const [open, setOpen] = useState(false);
  const [activeIndex, setActiveIndex] = useState<number>(-1);
  const containerRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const optionRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const menuRef = useRef<HTMLDivElement>(null);
  const listboxId = useId();

  const selectedIndex = useMemo(
    () => options.findIndex((opt) => opt.value === value),
    [options, value]
  );
  const selectedOption = selectedIndex >= 0 ? options[selectedIndex] : undefined;

  // The trigger can be inside a scrollable table, drawer or pagination footer.
  useLayoutEffect(() => {
    if (!open) return;
    const menu = menuRef.current;
    const trigger = triggerRef.current;
    if (!menu || !trigger) return;
    const place = () => {
      const r = trigger.getBoundingClientRect();
      const w = document.documentElement.clientWidth;
      const h = window.innerHeight;
      if (r.bottom <= 0 || r.top >= h || r.right <= 0 || r.left >= w) {
        setOpen(false);
        return;
      }
      const width = Math.min(w - 16, Math.max(160, r.width));
      const above = r.top - 14, below = h - r.bottom - 14;
      const flip = below < Math.min(256, menu.scrollHeight + 2) && above > below;
      Object.assign(menu.style, {
        width: width + "px",
        left: Math.max(8, Math.min(r.left, w - width - 8)) + "px",
        maxHeight: Math.max(0, Math.min(256, flip ? above : below)) + "px",
        top: flip ? "auto" : r.bottom + 6 + "px",
        bottom: flip ? h - r.top + 6 + "px" : "auto",
      });
    };
    place();
    const outside = (event: Event) => {
      const target = event.target as Node;
      if (!containerRef.current?.contains(target) && !menu.contains(target)) setOpen(false);
    };
    const scroll = (event: Event) => {
      if (!menu.contains(event.target as Node)) place();
    };
    document.addEventListener("pointerdown", outside, true);
    document.addEventListener("focusin", outside);
    document.addEventListener("scroll", scroll, true);
    window.addEventListener("resize", place);
    return () => {
      document.removeEventListener("pointerdown", outside, true);
      document.removeEventListener("focusin", outside);
      document.removeEventListener("scroll", scroll, true);
      window.removeEventListener("resize", place);
    };
  }, [open, options.length]);

  useEffect(() => {
    if (open && activeIndex >= 0) optionRefs.current[activeIndex]?.scrollIntoView({block:"nearest"});
  }, [open, activeIndex]);

  const openMenu = (initialIndex?: number) => {
    if (disabled || options.length === 0) return;
    const nextIdx =
      initialIndex !== undefined
        ? initialIndex
        : selectedIndex >= 0
          ? selectedIndex
          : 0;
    setActiveIndex(nextIdx);
    setOpen(true);
  };

  const commitSelection = (option: SelectOption<T>) => {
    onChange(option.value);
    setOpen(false);
    triggerRef.current?.focus();
  };

  const handleKeyDown = (event: React.KeyboardEvent<HTMLButtonElement>) => {
    if (disabled) return;

    if (!open) {
      if (
        event.key === "ArrowDown" ||
        event.key === "ArrowUp" ||
        event.key === "Enter" ||
        event.key === " "
      ) {
        event.preventDefault();
        openMenu();
      }
      return;
    }

    switch (event.key) {
      case "ArrowDown": {
        event.preventDefault();
        if (options.length === 0) return;
        setActiveIndex((prev) => (prev + 1) % options.length);
        break;
      }
      case "ArrowUp": {
        event.preventDefault();
        if (options.length === 0) return;
        setActiveIndex((prev) =>
          prev <= 0 ? options.length - 1 : prev - 1
        );
        break;
      }
      case "Home": {
        event.preventDefault();
        if (options.length > 0) setActiveIndex(0);
        break;
      }
      case "End": {
        event.preventDefault();
        if (options.length > 0) setActiveIndex(options.length - 1);
        break;
      }
      case "Enter":
      case " ": {
        event.preventDefault();
        const opt = options[activeIndex];
        if (opt) commitSelection(opt);
        break;
      }
      case "Escape": {
        event.stopPropagation();
        event.preventDefault();
        setOpen(false);
        break;
      }
      case "Tab": {
        setOpen(false);
        break;
      }
      default:
        break;
    }
  };

  const sizeClasses =
    size === "sm"
      ? "h-8 px-2.5 text-xs"
      : "h-9 px-3 text-sm";

  const optionTextClasses = size === "sm" ? "text-xs" : "text-sm";
  const chevronClasses = size === "sm" ? "h-3.5 w-3.5" : "h-4 w-4";

  return (
    <div ref={containerRef} className={`relative min-w-0 ${className}`}>
      <button
        ref={triggerRef}
        type="button"
        role="combobox"
        aria-expanded={open}
        aria-haspopup="listbox"
        aria-controls={open ? listboxId : undefined}
        aria-activedescendant={open && activeIndex >= 0 ? listboxId + "-" + activeIndex : undefined}
        aria-label={ariaLabel}
        disabled={disabled || !options.length}
        onClick={() => {
          if (open) setOpen(false);
          else openMenu();
        }}
        onKeyDown={handleKeyDown}
        className={`inline-flex w-full min-w-0 items-center justify-between gap-2 rounded-lg border bg-white text-left font-normal transition-colors select-none focus:outline-none focus:border-cyan-500 focus:ring-2 focus:ring-cyan-500/20 disabled:cursor-not-allowed disabled:opacity-50 dark:bg-slate-900 dark:focus:border-cyan-400 dark:focus:ring-cyan-400/20 ${sizeClasses} ${
          open
            ? "border-cyan-500 text-slate-900 ring-2 ring-cyan-500/20 dark:border-cyan-400 dark:text-slate-100 dark:ring-cyan-400/20"
            : "border-slate-200 text-slate-900 hover:border-slate-300 dark:border-slate-700 dark:text-slate-100 dark:hover:border-slate-600"
        }`}
      >
        <span
          className={`truncate ${
            selectedOption
              ? "text-slate-900 dark:text-slate-100"
              : "text-slate-400 dark:text-slate-500"
          }`}
        >
          {selectedOption ? selectedOption.label : placeholder}
        </span>
        <ChevronDown
          className={`shrink-0 text-slate-400 transition-transform duration-150 dark:text-slate-500 ${chevronClasses} ${
            open ? "rotate-180 text-cyan-600 dark:text-cyan-400" : ""
          }`}
        />
      </button>

      {open && createPortal(
        <div
          ref={menuRef}
          id={listboxId}
          role="listbox"
          aria-label={ariaLabel}
          className="fixed z-[200] overflow-y-auto overscroll-contain rounded-xl border border-slate-200 bg-white p-1 shadow-xl shadow-slate-900/10 ring-1 ring-slate-950/5 dark:border-slate-700/80 dark:bg-slate-900 dark:shadow-black/50 dark:ring-white/5"
        >
          {options.map((option, index) => {
            const isSelected = option.value === value;
            const isActive = index === activeIndex;
            return (
              <button
                key={option.value || `__empty_${index}`}
                ref={(el) => {
                  optionRefs.current[index] = el;
                }}
                type="button"
                role="option"
                id={listboxId + "-" + index}
                tabIndex={-1}
                title={option.label}
                aria-selected={isSelected}
                onMouseEnter={() => setActiveIndex(index)}
                onMouseDown={(e) => e.preventDefault()}
                onClick={() => commitSelection(option)}
                className={`flex w-full items-center justify-between gap-2 rounded-lg px-2.5 py-1.5 text-left transition-colors ${optionTextClasses} ${
                  isSelected
                    ? "bg-cyan-50 font-medium text-cyan-900 dark:bg-cyan-950/60 dark:text-cyan-200"
                    : isActive
                      ? "bg-slate-100 text-slate-900 dark:bg-slate-800/90 dark:text-slate-100"
                      : "text-slate-700 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-200 dark:hover:bg-slate-800/80 dark:hover:text-slate-100"
                }`}
              >
                <span className="min-w-0 flex-1">
                  <span className="block truncate">{option.label}</span>
                  {option.description && (
                    <span className="mt-0.5 block truncate text-[11px] font-normal text-slate-500 dark:text-slate-400">
                      {option.description}
                    </span>
                  )}
                </span>
                {isSelected && (
                  <Check className="h-3.5 w-3.5 shrink-0 text-cyan-600 dark:text-cyan-400" />
                )}
              </button>
            );
          })}
        </div>,
        triggerRef.current?.closest("dialog") ?? document.body
      )}
    </div>
  );
}

export default Select;
