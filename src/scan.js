import path from 'node:path';
import { loadConfig } from './config.js';
import { inferVariables } from './infer.js';
import { resolveAdapter } from './languages/registry.js';
import { scanLiteralSecrets } from './secrets.js';
import { walkProject } from './walk.js';

export const ENVY_VERSION = '1.0.0';

/**
 * Scan a project directory and produce a deterministic envy manifest.
 *
 * Security contracts:
 * - Never executes project code or package scripts.
 * - Never accesses the network.
 * - Never reads .env or .env.* files.
 * - Never emits raw secret values.
 *
 * @param {string} targetDir
 * @param {{
 *   languages?: string[],
 *   include?: string[],
 *   exclude?: string[],
 *   requiredMode?: 'strict' | 'lenient',
 *   scanSecrets?: boolean,
 *   configPath?: string,
 *   scannedLabel?: string,
 * }} [options]
 */
export function scanProject(targetDir, options = {}) {
  const resolvedRoot = path.resolve(targetDir);
  const config = loadConfig(resolvedRoot, options.configPath);

  const include = options.include && options.include.length > 0 ? options.include : config.scan.include;
  const exclude = options.exclude && options.exclude.length > 0 ? options.exclude : config.scan.exclude;
  const langFilterList = options.languages && options.languages.length > 0 ? options.languages : config.scan.languages;
  const allowedLanguages = langFilterList && langFilterList.length > 0 ? new Set(langFilterList) : null;
  const requiredMode = options.requiredMode || config.infer.required || 'strict';
  const scanSecrets = options.scanSecrets !== undefined ? options.scanSecrets : config.secrets.scan_literals !== false;
  const allowlist = config.secrets.allowlist || [];

  const files = walkProject(resolvedRoot, {
    include,
    exclude,
    maxFileSizeBytes: config.scan.maxFileSizeBytes,
  });

  const allReads = [];
  const allDynamicReads = [];
  const allSecrets = [];
  const detectedLanguages = new Set();
  let scannedFilesCount = 0;

  for (const fileObj of files) {
    const adapter = resolveAdapter(fileObj.relPath, fileObj.content, allowedLanguages);
    if (!adapter) continue;

    scannedFilesCount++;
    detectedLanguages.add(adapter.id);

    try {
      const res = adapter.scan({
        content: fileObj.content,
        file: fileObj.relPath,
        language: adapter.id,
      });
      if (res && Array.isArray(res.reads)) {
        allReads.push(...res.reads);
      }
      if (res && Array.isArray(res.dynamicReads)) {
        allDynamicReads.push(...res.dynamicReads);
      }
    } catch {
      // Tolerant of syntax errors per file
    }

    if (scanSecrets) {
      const secrets = scanLiteralSecrets({
        content: fileObj.content,
        file: fileObj.relPath,
        allowlist,
      });
      allSecrets.push(...secrets);
    }
  }

  const variables = inferVariables(allReads, { requiredMode });

  // Deterministic sorting of dynamic_reads and literal_secrets
  const dynamicReads = dedupAndSortDynamic(allDynamicReads);
  const literalSecrets = allSecrets.sort((a, b) => {
    if (a.file !== b.file) return a.file < b.file ? -1 : 1;
    if (a.line !== b.line) return a.line - b.line;
    return a.kind < b.kind ? -1 : a.kind > b.kind ? 1 : 0;
  });

  const languagesSorted = [...detectedLanguages].sort();

  const manifest = {
    envy_version: ENVY_VERSION,
    schema_version: 1,
    scanned: options.scannedLabel ?? normalizeScannedLabel(targetDir),
    languages_detected: languagesSorted,
    stats: {
      files_scanned: scannedFilesCount,
      variables_total: variables.length,
      variables_required: variables.filter((v) => v.required).length,
      variables_optional: variables.filter((v) => !v.required).length,
      dynamic_reads: dynamicReads.length,
      literal_secrets: literalSecrets.length,
    },
    variables,
    dynamic_reads: dynamicReads,
    literal_secrets: literalSecrets,
    coverage_note: 'Static scan of recognized patterns — runtime-computed keys and external config layers may not appear.',
  };

  return manifest;
}

function normalizeScannedLabel(targetDir) {
  return targetDir.replace(/\\/g, '/');
}

function dedupAndSortDynamic(items) {
  const seen = new Set();
  const out = [];
  for (const item of items) {
    const key = `${item.file}:${item.line}:${item.expression}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(item);
  }
  return out.sort((a, b) => {
    if (a.file !== b.file) return a.file < b.file ? -1 : 1;
    if (a.line !== b.line) return a.line - b.line;
    return a.expression < b.expression ? -1 : a.expression > b.expression ? 1 : 0;
  });
}

/**
 * Serialize manifest to deterministic canonical JSON (trailing newline).
 * @param {object} manifest
 * @returns {string}
 */
export function formatManifest(manifest) {
  return JSON.stringify(manifest, null, 2) + '\n';
}
