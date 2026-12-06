/**
 * Evidence aggregation, requiredness/conflict resolution, and type-hint inference.
 */

const TYPE_PRIORITY = {
  json: 5,
  url: 4,
  boolean: 3,
  number: 2,
  list: 2,
  string: 1,
};

/**
 * Aggregate raw ConfigRead records into deterministic manifest variable definitions.
 *
 * Rules:
 * - Requiredness: in 'strict' mode (default), strictest-wins across call sites.
 *   If some sites are required and others have fallbacks, variable is marked required
 *   with a `conflicts` list recording the fallback sites.
 *   In 'lenient' mode, any fallback site makes the variable optional (still recording conflicts).
 * - Type hint: highest-specificity type hint wins across call sites.
 * - Evidence: deduplicated and sorted deterministically by (file, line, pattern).
 *
 * @param {Array<any>} reads
 * @param {{ requiredMode?: 'strict' | 'lenient' }} [options]
 */
export function inferVariables(reads, options = {}) {
  const requiredMode = options.requiredMode === 'lenient' ? 'lenient' : 'strict';
  /** @type {Map<string, Array<any>>} */
  const byName = new Map();

  for (const r of reads) {
    if (!byName.has(r.name)) byName.set(r.name, []);
    byName.get(r.name).push(r);
  }

  const variables = [];
  const sortedNames = [...byName.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  for (const name of sortedNames) {
    const sites = byName.get(name);

    // Deduplicate identical (file, line, pattern) evidence entries
    const dedupMap = new Map();
    for (const s of sites) {
      const key = `${s.file}:${s.line}:${s.pattern}`;
      if (!dedupMap.has(key)) {
        dedupMap.set(key, s);
      } else {
        // Keep the more specific/fallback-bearing record if duplicate on same line
        const prev = dedupMap.get(key);
        if (prev.required && !s.required) {
          dedupMap.set(key, s);
        }
      }
    }

    const uniqueSites = [...dedupMap.values()].sort((a, b) => {
      if (a.file !== b.file) return a.file < b.file ? -1 : 1;
      if (a.line !== b.line) return a.line - b.line;
      return a.pattern < b.pattern ? -1 : a.pattern > b.pattern ? 1 : 0;
    });

    const requiredSites = uniqueSites.filter((s) => s.required);
    const optionalSites = uniqueSites.filter((s) => !s.required);

    const hasConflict = requiredSites.length > 0 && optionalSites.length > 0;
    const required = requiredMode === 'strict'
      ? requiredSites.length > 0
      : optionalSites.length === 0;

    // Pick best type hint
    let bestType = 'string';
    for (const s of uniqueSites) {
      const candidate = s.typeHint || 'string';
      if ((TYPE_PRIORITY[candidate] || 1) > (TYPE_PRIORITY[bestType] || 1)) {
        bestType = candidate;
      }
    }

    // Pick first safe non-secret default if all optional or conflict
    let defaultValue;
    for (const s of optionalSites) {
      if (s.defaultValue !== undefined && s.defaultValue !== '') {
        defaultValue = s.defaultValue;
        break;
      }
    }

    const evidence = uniqueSites.map((s) => ({
      file: s.file,
      line: s.line,
      language: s.language,
      pattern: s.pattern,
      reason: s.reason,
    }));

    const conflicts = hasConflict
      ? optionalSites.map((s) => ({
          file: s.file,
          line: s.line,
          has_fallback: true,
          reason: s.reason,
        }))
      : [];

    const entry = {
      name,
      required,
      type_hint: bestType,
      evidence,
    };

    if (defaultValue !== undefined && !required) {
      entry.default_value = defaultValue;
    }
    if (conflicts.length > 0) {
      entry.conflicts = conflicts;
    }

    variables.push(entry);
  }

  return variables;
}
