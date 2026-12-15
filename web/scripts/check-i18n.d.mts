export interface I18nCheckSourceFile {
  relPath: string;
  content: string;
}

export interface I18nCheckOptions {
  zh: Record<string, unknown>;
  en: Record<string, unknown>;
  files: I18nCheckSourceFile[];
  whitelist?: Map<string, string>;
}

export interface I18nCheckResult {
  hasErrors: boolean;
  keyCount: number;
  fileCount: number;
  scannedStaticCalls: number;
  scannedTemplateCalls: number;
  whitelistedDynamicCount: number;
  missingInEn: string[];
  missingInZh: string[];
  placeholderMismatches: Array<{
    key: string;
    zhVars: string[];
    enVars: string[];
  }>;
  missingStaticKeys: string[];
  missingTemplatePrefixes: string[];
  unwhitelistedDynamicCalls: string[];
  unsupportedPatterns: string[];
  staleWhitelistEntries: string[];
}

export declare const DYNAMIC_KEY_WHITELIST: Map<string, string>;
export declare function runI18nCheck(opts: I18nCheckOptions): I18nCheckResult;
