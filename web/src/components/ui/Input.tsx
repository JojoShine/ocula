"use client";

import React, { forwardRef } from "react";
import { Check } from "lucide-react";

export type InputSize = "sm" | "md";

export interface InputProps
  extends Omit<React.InputHTMLAttributes<HTMLInputElement>, "size"> {
  size?: InputSize;
  leftIcon?: React.ReactNode;
  rightElement?: React.ReactNode;
  containerClassName?: string;
}

export interface TextareaProps
  extends React.TextareaHTMLAttributes<HTMLTextAreaElement> {
  size?: InputSize;
}

export const BASE_FIELD_CLASSES =
  "w-full min-w-0 rounded-lg border border-slate-200 bg-white text-slate-900 placeholder:text-slate-400 transition-colors hover:border-slate-300 focus:outline-none focus:border-cyan-500 focus:ring-2 focus:ring-cyan-500/20 disabled:cursor-not-allowed disabled:opacity-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100 dark:placeholder:text-slate-500 dark:hover:border-slate-600 dark:focus:border-cyan-400 dark:focus:ring-cyan-400/20";

export const Input = forwardRef<HTMLInputElement, InputProps>(function Input(
  {
    size = "md",
    leftIcon,
    rightElement,
    containerClassName = "",
    className = "",
    type = "text",
    ...props
  },
  ref
) {
  const heightTextClasses = size === "sm" ? "h-8 text-xs" : "h-9 text-sm";
  const leftPadding = leftIcon
    ? size === "sm"
      ? "pl-8"
      : "pl-9"
    : size === "sm"
      ? "px-2.5"
      : "px-3";
  const rightPadding = rightElement
    ? size === "sm"
      ? "pr-8"
      : "pr-9"
    : leftIcon
      ? size === "sm"
        ? "pr-2.5"
        : "pr-3"
      : "";

  const inputClasses = [
    BASE_FIELD_CLASSES,
    heightTextClasses,
    leftPadding,
    rightPadding,
    className,
  ]
    .filter(Boolean)
    .join(" ");

  if (!leftIcon && !rightElement) {
    return (
      <input
        ref={ref}
        type={type}
        className={[inputClasses, containerClassName].filter(Boolean).join(" ")}
        {...props}
      />
    );
  }

  return (
    <div
      className={["relative flex w-full items-center", containerClassName]
        .filter(Boolean)
        .join(" ")}
    >
      {leftIcon && (
        <span
          className={`pointer-events-none absolute flex items-center text-slate-400 dark:text-slate-500 ${
            size === "sm" ? "left-2.5" : "left-3"
          }`}
        >
          {leftIcon}
        </span>
      )}
      <input ref={ref} type={type} className={inputClasses} {...props} />
      {rightElement && (
        <span
          className={`absolute flex items-center ${
            size === "sm" ? "right-1.5" : "right-2"
          }`}
        >
          {rightElement}
        </span>
      )}
    </div>
  );
});

export const Textarea = forwardRef<HTMLTextAreaElement, TextareaProps>(
  function Textarea({ size = "md", className = "", ...props }, ref) {
    const sizeClasses =
      size === "sm" ? "px-2.5 py-1.5 text-xs" : "px-3 py-2 text-sm";

    return (
      <textarea
        ref={ref}
        className={[BASE_FIELD_CLASSES, sizeClasses, className]
          .filter(Boolean)
          .join(" ")}
        {...props}
      />
    );
  }
);

export function Checkbox(props: Omit<React.InputHTMLAttributes<HTMLInputElement>, "type" | "className">) {
  return (
    <span className="relative inline-flex size-4 shrink-0 align-middle">
      <input
        {...props}
        type="checkbox"
        className="peer size-full cursor-pointer appearance-none rounded border border-slate-400 bg-white transition-colors checked:border-cyan-700 checked:bg-cyan-700 enabled:hover:border-cyan-500 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-cyan-500 disabled:cursor-not-allowed disabled:opacity-50 dark:border-slate-600 dark:bg-slate-950 dark:checked:border-cyan-500 dark:checked:bg-cyan-500 forced-colors:appearance-auto"
      />
      <Check aria-hidden="true" strokeWidth={3}
        className="pointer-events-none absolute inset-0 m-auto hidden size-3 text-white peer-checked:block peer-disabled:opacity-50 dark:text-slate-950 forced-colors:!hidden" />
    </span>
  );
}

export default Input;
