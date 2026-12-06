export const ENVY_VERSION: string;
export const SUPPORTED_EMIT_TARGETS: string[];

export interface Evidence {
  file: string;
  line: number;
  language: string;
  pattern: string;
  reason: string;
}

export interface Conflict {
  file: string;
  line: number;
  has_fallback: boolean;
  reason: string;
}

export interface VariableContract {
  name: string;
  required: boolean;
  type_hint: 'string' | 'number' | 'boolean' | 'url' | 'list' | 'json';
  default_value?: string;
  evidence: Evidence[];
  conflicts?: Conflict[];
}

export interface DynamicRead {
  file: string;
  line: number;
  language: string;
  expression: string;
}

export interface LiteralSecret {
  file: string;
  line: number;
  kind: string;
  hash: string;
}

export interface EnvyManifest {
  envy_version: string;
  schema_version: number;
  scanned: string;
  languages_detected: string[];
  stats: {
    files_scanned: number;
    variables_total: number;
    variables_required: number;
    variables_optional: number;
    dynamic_reads: number;
    literal_secrets: number;
  };
  variables: VariableContract[];
  dynamic_reads: DynamicRead[];
  literal_secrets: LiteralSecret[];
  coverage_note: string;
}

export interface ScanOptions {
  languages?: string[];
  include?: string[];
  exclude?: string[];
  requiredMode?: 'strict' | 'lenient';
  scanSecrets?: boolean;
  configPath?: string;
  scannedLabel?: string;
}

export function scanProject(targetDir: string, options?: ScanOptions): EnvyManifest;
export function formatManifest(manifest: EnvyManifest): string;
export function formatEnvExample(manifest: EnvyManifest): string;
export function emitCode(manifest: EnvyManifest, target: string): string;
export function checkEnvironment(
  manifest: EnvyManifest,
  options?: {
    env?: Record<string, string | undefined>;
    envFile?: string;
    lenient?: boolean;
    failOnDynamic?: boolean;
  },
): {
  ok: boolean;
  exitCode: number;
  lenient: boolean;
  checked_total: number;
  present_count: number;
  missing_required: Array<{ name: string; location: string; type_hint: string }>;
  missing_optional: Array<{ name: string; location: string; type_hint: string }>;
  dynamic_reads_count: number;
};
export function formatCheckReport(result: ReturnType<typeof checkEnvironment>): string;
export function diffManifests(baseManifest: EnvyManifest, headManifest: EnvyManifest): {
  has_changes: boolean;
  has_breaking_changes: boolean;
  added: Array<{ name: string; required: boolean; type_hint: string; location: string }>;
  removed: Array<{ name: string; required: boolean; type_hint: string; location: string }>;
  became_required: Array<{ name: string; location: string }>;
  became_optional: Array<{ name: string; location: string }>;
  type_changed: Array<{ name: string; from: string; to: string; location: string }>;
  dynamic_reads_delta: number;
  literal_secrets_delta: number;
};
export function formatDiffReport(diff: ReturnType<typeof diffManifests>): string;
export function resolveManifestInput(target: string, repoDir?: string): EnvyManifest;
export function initProject(targetDir: string, options?: { force?: boolean }): {
  configPath: string;
  languagesDetected: string[];
  variablesFound: number;
  emitTarget: string;
};
export function watchProject(
  targetDir: string,
  options?: {
    debounceMs?: number;
    scanOptions?: ScanOptions;
    onInitial?: (manifest: EnvyManifest) => void;
    onChange?: (event: { manifest: EnvyManifest; diff: ReturnType<typeof diffManifests>; triggerFile: string }) => void;
    onError?: (err: Error) => void;
  },
): { getLastManifest(): EnvyManifest; close(): void };
export function listLanguages(opts?: { category?: string }): Array<{
  id: string;
  name: string;
  category: string;
  extensions: string[];
  filenames: string[];
}>;
export function registerLanguage(adapter: {
  id: string;
  name: string;
  category?: string;
  extensions?: string[];
  filenames?: string[];
  scan: (input: { content: string; file: string; language: string }) => {
    reads: any[];
    dynamicReads: any[];
  };
}): void;
export function parseToml(source: string): Record<string, any>;
export function loadConfig(rootDir: string, configPath?: string): Record<string, any>;
