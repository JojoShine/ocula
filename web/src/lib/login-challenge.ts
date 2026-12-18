import { randomBytes, randomInt } from "node:crypto";
import { ImageResponse } from "next/og";
import { createElement } from "react";
import { constantTimeEqual } from "./auth";
import { loginCode } from "./login-code.cjs";

export const challengeSeconds = 120;
export const challengeCookie = "ocula_login";
const fallbackSecret = randomBytes(32).toString("hex");
const challenges = new Map<string, number>();
const attempts = new Map<string, { expires: number; count: number }>();
let rendering = 0;

function nonceOf(req: Request) {
  return req.headers.get("cookie")?.match(/(?:^|;\s*)ocula_login=([a-f0-9]{48})(?:;|$)/)?.[1] ?? "";
}

function answer(nonce: string) {
  return loginCode(nonce, process.env.OCULA_SESSION_SECRET || fallbackSecret);
}

// Stroke outlines keep the image independent of fonts in the Alpine container.
const digits = [
  "M7 1C-1 1 -1 21 7 21S15 1 7 1Z", "M2 6L8 1V21M3 21H13",
  "M1 6C2 -2 14 0 13 7Q13 10 1 21H14", "M1 2H13L6 10C17 8 15 24 2 20",
  "M11 21V1L1 15H15", "M13 1H3L2 10C16 4 17 25 2 20",
  "M12 2C1 -1 -4 21 7 21C16 21 15 6 2 11", "M1 1H14L5 21",
  "M7 10C-2 9 0 1 7 1S16 9 7 10C-3 11 0 21 7 21S17 12 7 10Z",
  "M2 20C13 24 18 1 7 1C-2 1 -1 16 12 11",
];

async function render(code: string) {
  const noise = Array.from({ length: 3 }, () =>
    `<path d="M0 ${randomInt(40)} Q65 ${randomInt(40)} 130 ${randomInt(40)}" stroke="#0891b2" opacity=".38"/>`
  ).join("");
  const outline = [...code].map((c, i) =>
    `<path d="${digits[Number(c)]}" transform="translate(${10+i*24+randomInt(-2,3)} ${randomInt(6,12)}) rotate(${randomInt(-14,15)} 7 11) skewX(${randomInt(-8,9)})" stroke-width="2.8" stroke="#164e63"/>`
  ).join("");
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="260" height="80" viewBox="0 0 130 40" fill="none" stroke-linecap="round" stroke-linejoin="round"><rect width="130" height="40" fill="#cffafe"/>${outline}${noise}</svg>`;
  // The native image library requires x86-64-v2 on Alpine. Keep older hosts supported.
  const src = "data:image/svg+xml;base64," + Buffer.from(svg).toString("base64");
  const size = { width: 260, height: 80 };
  const image = new ImageResponse(createElement("img", { src, ...size }), size);
  return "data:image/png;base64," + Buffer.from(await image.arrayBuffer()).toString("base64");
}

export async function issueChallenge(req: Request) {
  const now = Date.now();
  challenges.delete(nonceOf(req));
  for (const [nonce, expires] of challenges) {
    if (expires > now) break;
    challenges.delete(nonce);
  }
  if (rendering >= 8) return null;
  rendering++;
  try {
    const nonce = randomBytes(24).toString("hex");
    const image = await render(answer(nonce));
    // Drop the oldest image rather than blocking every login until the queue expires.
    if (challenges.size >= 2048) {
      const oldest = challenges.keys().next();
      if (!oldest.done) challenges.delete(oldest.value);
    }
    challenges.set(nonce, Date.now() + challengeSeconds * 1000);
    return {nonce, image};
  } finally {
    rendering--;
  }
}

export function consumeChallenge(req: Request, code: string) {
  const nonce = nonceOf(req);
  const expires = challenges.get(nonce);
  // Consume synchronously before any password lookup, including on incorrect answers.
  challenges.delete(nonce);
  return !!expires && expires > Date.now() && constantTimeEqual(answer(nonce), code);
}

export function reserveLoginAttempt(username: string) {
  const now = Date.now();
  for (const [name, entry] of attempts) {
    if (entry.expires > now) break;
    attempts.delete(name);
  }
  const entry = attempts.get(username);
  if (entry) {
    if (entry.count >= 5) return false;
    entry.count++;
  } else {
    if (attempts.size >= 4096) return false;
    attempts.set(username, {count:1, expires:now + 60000});
  }
  return true;
}

export function clearLoginAttempts(username: string) {
  attempts.delete(username);
}
