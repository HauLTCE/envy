import path from 'node:path';
import { JSTS_LANGUAGES } from './jsts.js';
import { PYTHON_LANGUAGES } from './python.js';
import { SYSTEMS_LANGUAGES } from './systems.js';
import { JVM_AND_WEB_LANGUAGES } from './jvm_and_web.js';
import { SCRIPTING_AND_DATA_LANGUAGES } from './scripting_and_data.js';
import { INFRA_AND_CONFIG_LANGUAGES } from './infra_and_config.js';

/** @type {Array<any>} */
const BUILTIN_LANGUAGES = [
  ...JSTS_LANGUAGES,
  ...PYTHON_LANGUAGES,
  ...SYSTEMS_LANGUAGES,
  ...JVM_AND_WEB_LANGUAGES,
  ...SCRIPTING_AND_DATA_LANGUAGES,
  ...INFRA_AND_CONFIG_LANGUAGES,
];

const customLanguages = [];

/**
 * Register a custom language or environment adapter at runtime.
 * @param {object} adapter
 */
export function registerLanguage(adapter) {
  if (!adapter || !adapter.id || typeof adapter.scan !== 'function') {
    throw new Error('Custom language adapter must provide { id, name, scan }');
  }
  const idx = customLanguages.findIndex((l) => l.id === adapter.id);
  if (idx >= 0) customLanguages[idx] = adapter;
  else customLanguages.push(adapter);
}

/**
 * Return all registered language and environment adapters.
 */
export function getAllLanguages() {
  return [...customLanguages, ...BUILTIN_LANGUAGES];
}

/**
 * List metadata for all supported languages & environments.
 * @param {{ category?: string }} [opts]
 */
export function listLanguages(opts = {}) {
  const all = getAllLanguages();
  const filtered = opts.category
    ? all.filter((l) => l.category === opts.category)
    : all;
  return filtered.map((l) => ({
    id: l.id,
    name: l.name,
    category: l.category || 'general',
    extensions: l.extensions || [],
    filenames: l.filenames || [],
  }));
}

/**
 * Resolve the best language/environment adapter for a given project-relative POSIX path
 * and optional content snippet (for shebang / content disambiguation).
 * @param {string} relPosixPath
 * @param {string} [content]
 * @param {Set<string>|null} [allowedLanguages]
 */
export function resolveAdapter(relPosixPath, content = '', allowedLanguages = null) {
  const all = getAllLanguages();
  const candidates = allowedLanguages && allowedLanguages.size > 0
    ? all.filter((l) => allowedLanguages.has(l.id))
    : all;

  const base = path.posix.basename(relPosixPath);
  const ext = path.posix.extname(base).toLowerCase();
  const origExt = path.posix.extname(base);

  // 1. Exact path patterns (most specific, e.g., .github/workflows/*.yml, k8s/*.yaml, supabase/config.toml)
  for (const lang of candidates) {
    if (lang.pathPatterns && lang.pathPatterns.some((re) => re.test(relPosixPath))) {
      return lang;
    }
  }

  // 2. Exact filename matches (e.g., Dockerfile, docker-compose.yml, Caddyfile, Makefile, next.config.ts)
  for (const lang of candidates) {
    if (lang.filenames && lang.filenames.includes(base)) {
      return lang;
    }
  }

  // 3. Filename patterns (e.g., Dockerfile.prod, docker-compose.prod.yml, supervisord.conf)
  for (const lang of candidates) {
    if (lang.filenamePatterns && lang.filenamePatterns.some((re) => re.test(base))) {
      return lang;
    }
  }

  // 4. Content-hint specific environments for generic YAML/Python files (e.g., Kubernetes, Ansible, FastAPI)
  if ((ext === '.yml' || ext === '.yaml') && content) {
    for (const lang of candidates) {
      if (lang.contentHint && (lang.id === 'kubernetes' || lang.id === 'ansible') && lang.contentHint.test(content)) {
        return lang;
      }
    }
  }

  // 5. Disambiguate overlapping extensions (.hh, .pp, .m)
  if (ext === '.hh' && content) {
    const id = /^\s*<\?hh\b/.test(content) ? 'hack' : 'cpp';
    const found = candidates.find((l) => l.id === id);
    if (found) return found;
  }
  if (ext === '.pp' && content) {
    const id = /\b(?:program|unit|uses|GetEnvironmentVariable)\b/i.test(content) ? 'pascal' : 'puppet';
    const found = candidates.find((l) => l.id === id);
    if (found) return found;
  }
  if (ext === '.m' && content) {
    const id = /@interface|@implementation|NSProcessInfo|#import\b/.test(content) ? 'objc' : 'matlab';
    const found = candidates.find((l) => l.id === id);
    if (found) return found;
  }

  // 6. Multi-part extensions first (e.g., .pkr.hcl, .mat.m)
  for (const lang of candidates) {
    if (lang.extensions && lang.extensions.some((e) => e.includes('.', 1) && base.toLowerCase().endsWith(e.toLowerCase()))) {
      return lang;
    }
  }

  // 7. Standard extension match (preferring exact case first for .R vs .r, then case-insensitive)
  if (origExt) {
    for (const lang of candidates) {
      if (lang.extensions && lang.extensions.includes(origExt)) {
        return lang;
      }
    }
    for (const lang of candidates) {
      if (lang.extensions && lang.extensions.some((e) => e.toLowerCase() === ext)) {
        return lang;
      }
    }
  }

  // 8. Shebang detection for extensionless scripts
  if (content && content.startsWith('#!')) {
    const firstLine = content.slice(0, content.indexOf('\n') === -1 ? content.length : content.indexOf('\n')).toLowerCase();
    const shebangMap = [
      ['python', 'python'],
      ['node', 'javascript'],
      ['deno', 'deno'],
      ['bun', 'bun'],
      ['bash', 'bash'],
      ['zsh', 'zsh'],
      ['fish', 'fish'],
      ['ksh', 'ksh'],
      ['sh', 'bash'],
      ['ruby', 'ruby'],
      ['perl', 'perl'],
      ['php', 'php'],
      ['lua', 'lua'],
      ['pwsh', 'powershell'],
      ['nu', 'nushell'],
      ['rscript', 'rlang'],
      ['julia', 'julia'],
      ['awk', 'awk'],
      ['tclsh', 'tcl'],
      ['elixir', 'elixir'],
      ['escript', 'erlang'],
    ];
    for (const [token, langId] of shebangMap) {
      if (firstLine.includes(token)) {
        const found = candidates.find((l) => l.id === langId);
        if (found) return found;
      }
    }
  }

  return null;
}
