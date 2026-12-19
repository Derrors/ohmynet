export interface BundleChunkInfo {
  file: string;
  rawBytes: number;
  gzipBytes: number;
  staticDeps: string[];
  dynamicDeps: string[];
  packages: string[];
  libraries: string[];
}

export interface VerifyBundleOptions {
  distDir?: string;
  graphReportPath?: string | null;
  routePrefixes?: string[];
  requireAllLibraries?: boolean;
}

export interface VerifyBundleResult {
  hasErrors: boolean;
  errors: string[];
  chunks: BundleChunkInfo[];
  entryGzip: number;
  loginGzip: number;
  overviewGzip: number;
  entryClosure: string[];
  loginClosure: string[];
  overviewClosure: string[];
  routeIncrements: Record<
    string,
    { gzipBytes: number; chunkCount: number; chunks: string[] }
  >;
  linkDiagChunkGzip: number | null;
  detectedLibraries: Record<
    "recharts" | "xyflow" | "world-map" | "d3-zoom-kit",
    string[]
  >;
  graphReportUsed: boolean;
}

export declare const ROUTE_CHUNK_PREFIXES: string[];
export declare function verifyBundle(
  options?: VerifyBundleOptions,
): VerifyBundleResult;
