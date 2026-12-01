declare const __NIVORYN_VERSION__: string | undefined;

/** Injected at build time by tsup; falls back for tests run from source. */
export const VERSION: string =
  typeof __NIVORYN_VERSION__ === "string" ? __NIVORYN_VERSION__ : "0.1.0-dev";
