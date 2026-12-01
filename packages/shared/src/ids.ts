/** Assessment IDs look like NIV-20261102-7F3A9C. Random, not derived from file contents. */
export function createAssessmentId(date = new Date()): string {
  const d = date.toISOString().slice(0, 10).replace(/-/g, "");
  // Web Crypto works in Node 18+ and in browsers, so this module can be bundled client-side.
  const bytes = globalThis.crypto.getRandomValues(new Uint8Array(3));
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return `NIV-${d}-${hex.toUpperCase()}`;
}
