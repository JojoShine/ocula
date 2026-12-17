"use client";

import { useEffect, useRef, useState, type ReactNode } from "react";
import Markdown from "markdown-to-jsx";
import Image, { type StaticImageData } from "next/image";
import { apiFetch } from "@/lib/ui-types";
import { Select } from "./ui/Select";
import workbench from "../../../docs/images/workbench.png";
import details from "../../../docs/images/business-details.png";
import agents from "../../../docs/images/agents.png";

const images = new Map<string, StaticImageData>([
  ["images/workbench.png", workbench],
  ["images/business-details.png", details],
  ["images/agents.png", agents],
]);

type Chapter = { group: string; label: string; value: string; content: string };
const isMainGuide = ({ value }: Chapter) =>
  value.startsWith("Getting-Started.md#") || value.startsWith("Quick-Start.md#");

function Screenshot({ src, alt }: { src: string; alt: string }) {
  const [zoom, setZoom] = useState(false);
  const image = images.get(src);
  if (!image) return alt;
  return (
    <span className="my-4 block overflow-x-auto rounded-xl border border-slate-200 dark:border-slate-800">
      <button type="button" aria-label={zoom ? "缩小截图" : "放大截图"} aria-pressed={zoom}
        className={zoom ? "block w-max cursor-zoom-out" : "block w-full cursor-zoom-in"}
        onClick={() => setZoom(!zoom)}>
        <Image src={image} unoptimized alt={alt} className={zoom ? "max-w-none" : "w-full"} />
      </button>
    </span>
  );
}

export default function GuideContent() {
  const [chapters, setChapters] = useState<Chapter[]>([]);
  const [index, setIndex] = useState(0);
  const [error, setError] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const nav = useRef<HTMLElement>(null);

  useEffect(() => {
    const controller = new AbortController();
    apiFetch<Chapter[]>("/guide", { signal: controller.signal })
      .then(data => {
        if (!Array.isArray(data) || !data.length) throw new Error("指南内容为空");
        setChapters(data);
      })
      .catch(() => { if (!controller.signal.aborted) setError(true); });
    return () => controller.abort();
  }, [attempt]);

  useEffect(() => {
    nav.current?.querySelector('[aria-current="page"]')?.scrollIntoView({ block: "nearest" });
  }, [index]);

  if (error) return <div role="alert" className="m-auto text-sm">操作指南加载失败
    <button type="button" className="ml-2 text-cyan-600" onClick={() => { setError(false); setAttempt(n => n + 1); }}>重新加载</button>
  </div>;
  const chapter = chapters[index];
  if (!chapter) return <p role="status" className="m-auto text-sm">正在加载操作指南…</p>;
  const main = isMainGuide(chapter);
  const directory = chapters.filter(c => isMainGuide(c) === main);
  const other = chapters.findIndex(c => isMainGuide(c) !== main);
  const switchGuide = other >= 0 && (
    <button type="button" onClick={() => setIndex(other)}
      className="shrink-0 rounded-lg px-3 py-2 text-sm font-medium text-cyan-700 hover:bg-slate-100 dark:text-cyan-300 dark:hover:bg-slate-800">
      {main ? "详细参考" : "返回使用指南"}
    </button>
  );

  function GuideLink({ href, children }: { href: string; children: ReactNode }) {
    const target = decodeURIComponent(href);
    const value = target.startsWith("#") ? chapter.value.split("#")[0] + target : target;
    const next = chapters.findIndex(c => c.value === value || c.value.startsWith(value + "#"));
    if (target.startsWith("../")) return <span>{children}（<code>{target.slice(3)}</code>）</span>;
    if (next < 0) return <span>{children}</span>;
    return <button type="button" className="text-left font-medium text-cyan-700 hover:underline dark:text-cyan-300"
      onClick={() => setIndex(next)}>{children}</button>;
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col md:flex-row">
      <nav ref={nav} aria-label="指南目录" className="hidden w-60 shrink-0 overflow-y-auto border-r border-slate-200 bg-slate-50 p-3 md:block dark:border-slate-800 dark:bg-slate-950">
        {!main && switchGuide}
        {directory.map((c, i) => (
          <div key={c.value}>
            {directory[i - 1]?.group !== c.group && <h3 className="px-3 pb-2 pt-4 text-xs font-semibold text-slate-500 dark:text-slate-400">{c.group}</h3>}
            <button type="button" aria-current={c === chapter ? "page" : undefined} onClick={() => setIndex(chapters.indexOf(c))}
              className="w-full rounded-lg px-3 py-2 text-left text-sm text-slate-600 hover:bg-slate-100 aria-[current=page]:bg-cyan-50 aria-[current=page]:font-semibold aria-[current=page]:text-cyan-800 dark:text-slate-300 dark:hover:bg-slate-800 dark:aria-[current=page]:bg-cyan-950/50 dark:aria-[current=page]:text-cyan-300">
              {c.label}
            </button>
          </div>
        ))}
        {main && <div className="mt-3 border-t border-slate-200 pt-3 dark:border-slate-800">{switchGuide}</div>}
      </nav>
      <div className="flex items-center gap-2 px-5 pt-3 md:hidden">
        <Select className="min-w-0 flex-1" ariaLabel="指南目录" value={chapter.value}
          options={directory.map(c => ({ value: c.value, label: c.label, description: c.group }))}
          onChange={value => setIndex(chapters.findIndex(c => c.value === value))} />
        {switchGuide}
      </div>
      <article key={chapter.value} aria-label={chapter.label} tabIndex={0}
        className="min-w-0 flex-1 overflow-y-auto overscroll-contain p-5 text-sm leading-7 text-slate-700 focus-visible:outline-cyan-500 md:px-10 md:py-8 dark:text-slate-300">
        <Markdown className="guide-prose" options={{
          disableParsingRawHTML: true,
          disableAutoLink: true,
          overrides: { a: GuideLink, img: Screenshot },
        }}>{chapter.content}</Markdown>
      </article>
    </div>
  );
}
