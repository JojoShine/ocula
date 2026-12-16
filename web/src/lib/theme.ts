const storageKey = "ocula-theme";

// Runs in the document head before React or the session check can delay first paint.
export const initialThemeScript = `try{if(localStorage.getItem("${storageKey}")==="light")document.documentElement.classList.remove("dark")}catch{}`;

export function toggleTheme() {
  const dark = document.documentElement.classList.toggle("dark");
  try {
    localStorage.setItem(storageKey, dark ? "dark" : "light");
  } catch {
    // Browsers that block storage can still switch themes for this document.
  }
}
