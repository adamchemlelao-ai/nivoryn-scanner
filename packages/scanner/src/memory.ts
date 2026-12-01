// Filesystem-free entry point for server-side use (e.g. scanning uploaded configuration).
export {
  scanFiles,
  evaluateSources,
  classifyVirtualPath,
  MAX_VIRTUAL_FILES,
  ScanError,
} from "./evaluate";
