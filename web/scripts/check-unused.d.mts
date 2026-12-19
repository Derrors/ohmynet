export interface UnusedExportIssue {
  file: string;
  symbol: string;
  line: number;
  isTypeOnly: boolean;
}

export interface AnalyzeUnusedOptions {
  webRoot?: string;
  prodEntries?: string[];
  testSetupFiles?: string[];
  whitelist?: Map<string, string>;
}

export interface AnalyzeUnusedResult {
  hasErrors: boolean;
  scannedFiles: number;
  prodReachableCount: number;
  ambientFiles: string[];
  testEntryCount: number;
  whitelistedCount: number;
  unreachableFiles: string[];
  testOnlyFiles: string[];
  unusedExports: UnusedExportIssue[];
  testOnlyExports: UnusedExportIssue[];
  invalidWhitelistEntries: string[];
  staleWhitelistEntries: string[];
}

export declare const UNUSED_EXPORT_WHITELIST: Map<string, string>;
export declare function analyzeUnused(
  options?: AnalyzeUnusedOptions,
): AnalyzeUnusedResult;
