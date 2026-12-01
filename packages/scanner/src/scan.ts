import { readFile, stat } from "node:fs/promises";
import { basename, resolve } from "node:path";
import { homedir } from "node:os";
import type { ScanResult } from "@nivoryn/shared";
import { discover, displayPath } from "./discovery";
import {
  evaluateSources,
  MAX_FILE_BYTES,
  ScanError,
  type ScanOptions,
  type SourceText,
} from "./evaluate";

export * from "./evaluate";

export async function scan(opts: ScanOptions = {}): Promise<ScanResult> {
  const root = resolve(opts.path ?? process.cwd());
  const home = opts.home ?? homedir();
  let rootStat;
  try {
    rootStat = await stat(root);
  } catch {
    throw new ScanError(`Scan path does not exist: ${root}`);
  }
  if (!rootStat.isDirectory()) throw new ScanError(`Scan path is not a directory: ${root}`);
  const extraFiles = (opts.files ?? []).map((f) => resolve(f));
  for (const f of extraFiles) {
    const st = await stat(f).catch(() => null);
    if (!st?.isFile()) throw new ScanError(`File does not exist: ${f}`);
  }

  const includeUserConfig = opts.includeUserConfig ?? false;
  const files = await discover({
    root,
    includeUserConfig,
    home,
    os: opts.os,
    env: opts.env,
    extraFiles,
  });
  const entries: SourceText[] = [];
  for (const f of files) {
    try {
      const st = await stat(f.absPath);
      if (st.size > MAX_FILE_BYTES) {
        entries.push({
          source: f.source,
          probe: f.probe,
          failure: {
            status: "skipped",
            detail: `File larger than ${MAX_FILE_BYTES / 1024 / 1024} MB; not evaluated.`,
          },
        });
        continue;
      }
      entries.push({ source: f.source, probe: f.probe, text: await readFile(f.absPath, "utf8") });
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code ?? "unknown error";
      entries.push({
        source: f.source,
        probe: f.probe,
        failure: {
          status: "unreadable",
          detail: `Could not read file (${code}). The file was not evaluated.`,
        },
      });
    }
  }
  return evaluateSources(entries, {
    includeUserConfig,
    projectName: basename(root),
    projectRoot: displayPath(root, "/nonexistent-root-for-display", home),
    now: opts.now,
  });
}
