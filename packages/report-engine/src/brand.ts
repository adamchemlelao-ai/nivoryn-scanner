/**
 * NIVORYN mark: two brackets forming a boundary, with a single square action inside it.
 * The action sits inside the boundary only because it was admitted — controlled access, not a shield.
 */
export function brandMarkSvg(
  opts: { size?: number; stroke?: string; accent?: string } = {},
): string {
  const size = opts.size ?? 28;
  const stroke = opts.stroke ?? "currentColor";
  const accent = opts.accent ?? "#3B82F6";
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${size}" height="${size}" viewBox="0 0 32 32" fill="none" aria-hidden="true"><path d="M11 4H4v24h7" stroke="${stroke}" stroke-width="2.5" stroke-linecap="square"/><path d="M21 4h7v24h-7" stroke="${stroke}" stroke-width="2.5" stroke-linecap="square"/><rect x="12.5" y="12.5" width="7" height="7" fill="${accent}"/></svg>`;
}

export const BRAND_COLORS = {
  graphite: "#0E1013",
  graphite2: "#16191E",
  line: "#2A2F37",
  offWhite: "#ECEAE4",
  muted: "#9AA0A9",
  accent: "#3B82F6",
} as const;
