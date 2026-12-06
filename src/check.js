import fs from 'node:fs';

/**
 * Parse an env file strictly into a Set of defined variable NAMES (values are checked for non-empty
 * and immediately discarded — never stored or returned).
 * @param {string} filePath
 * @returns {Set<string>}
 */
export function parseEnvFileKeys(filePath) {
  const raw = fs.readFileSync(filePath, 'utf8');
  const presentKeys = new Set();
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const cleaned = trimmed.startsWith('export ') ? trimmed.slice(7).trim() : trimmed;
    const eq = cleaned.indexOf('=');
    if (eq <= 0) continue;
    const key = cleaned.slice(0, eq).trim();
    const val = cleaned.slice(eq + 1).trim();
    if (key && val !== '' && val !== '""' && val !== "''") {
      presentKeys.add(key);
    }
  }
  return presentKeys;
}

/**
 * Check a manifest against an environment source (defaults to process.env).
 * Guarantees that environment VALUES are NEVER included in the returned result or formatted output.
 *
 * @param {any} manifest
 * @param {{
 *   env?: Record<string, string | undefined>,
 *   envFile?: string,
 *   lenient?: boolean,
 *   failOnDynamic?: boolean,
 * }} [options]
 */
export function checkEnvironment(manifest, options = {}) {
  const presentKeys = new Set();

  if (options.envFile) {
    for (const k of parseEnvFileKeys(options.envFile)) {
      presentKeys.add(k);
    }
  } else {
    const envObj = options.env || process.env;
    for (const [k, v] of Object.entries(envObj)) {
      if (v !== undefined && v !== '') {
        presentKeys.add(k);
      }
    }
  }

  const missingRequired = [];
  const missingOptional = [];
  const present = [];

  for (const v of manifest.variables || []) {
    const loc = v.evidence?.[0] ? `${v.evidence[0].file}:${v.evidence[0].line}` : 'unknown';
    if (presentKeys.has(v.name)) {
      present.push({ name: v.name, required: v.required });
    } else if (v.required) {
      missingRequired.push({ name: v.name, location: loc, type_hint: v.type_hint });
    } else {
      missingOptional.push({ name: v.name, location: loc, type_hint: v.type_hint });
    }
  }

  const dynamicReads = manifest.dynamic_reads || [];
  const hasMissing = missingRequired.length > 0;
  const hasDynamicFailure = Boolean(options.failOnDynamic && dynamicReads.length > 0);
  const ok = options.lenient ? !hasDynamicFailure : (!hasMissing && !hasDynamicFailure);

  return {
    ok,
    exitCode: ok ? 0 : 1,
    lenient: Boolean(options.lenient),
    checked_total: (manifest.variables || []).length,
    present_count: present.length,
    missing_required: missingRequired,
    missing_optional: missingOptional,
    dynamic_reads_count: dynamicReads.length,
  };
}

/**
 * Format check result as human-readable names-only diagnostic text.
 * @param {ReturnType<typeof checkEnvironment>} result
 * @returns {string}
 */
export function formatCheckReport(result) {
  const lines = [];
  if (result.missing_required.length === 0) {
    lines.push(`OK: all required environment variables are set (${result.present_count}/${result.checked_total} present).`);
  } else {
    const prefix = result.lenient ? 'WARN (lenient)' : 'MISSING';
    for (const item of result.missing_required) {
      lines.push(`${prefix}: ${item.name} (${item.location})`);
    }
  }

  if (result.dynamic_reads_count > 0) {
    lines.push(`NOTE: ${result.dynamic_reads_count} dynamic read(s) cannot be checked statically.`);
  }

  return lines.join('\n');
}
