import type { Config } from "tailwindcss";
import colors from "tailwindcss/colors";

// Preserve the original light palette and opacity modifiers, including SVG fills.
const slate = Object.fromEntries(Object.entries(colors.slate).map(([step, hex]) => {
  const rgb = hex.slice(1).match(/../g)?.map(pair => parseInt(pair, 16)).join(" ");
  return [step, `rgb(var(--slate-${step}, ${rgb}) / <alpha-value>)`];
}));

const config: Config = {
  // Tailwind's class preset emits :is(.dark *), ignored by older Chromium.
  darkMode: ["variant", ".dark &"],
  content: [
    "./src/pages/**/*.{js,ts,jsx,tsx,mdx}",
    "./src/components/**/*.{js,ts,jsx,tsx,mdx}",
    "./src/app/**/*.{js,ts,jsx,tsx,mdx}",
  ],
  theme: {
    extend: { colors: { slate } },
  },
  plugins: [],
};

export default config;
