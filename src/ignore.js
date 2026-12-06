import fs from 'node:fs';
import path from 'node:path';

/**
 * Default directory and file patterns always ignored during scanning.
 * Note: .env and .env.* are strictly excluded so envy NEVER reads secret env files.
 */
export const DEFAULT_IGNORE_DIRS = new Set([
  '.git',
  '.hg',
  '.svn',
  'node_modules',
  '.pnpm-store',
  'dist',
  'build',
  'out',
  'target',
  'coverage',
  '.next',
  '.nuxt',
  '.svelte-kit',
  '.astro',
  '.vercel',
  '.netlify',
  '.venv',
  'venv',
  '__pycache__',
  '.mypy_cache',
  '.pytest_cache',
  '.ruff_cache',
  '.tox',
  '.gradle',
  '.idea',
  '.vscode',
  '.vs',
  '.terraform',
  '.envy-cache',
  'vendor',
  'Pods',
  'DerivedData',
  '.dart_tool',
  '_build',
  'deps',
  'elm-stuff',
  '.stack-work',
  'dist-newstyle',
  '.zig-cache',
  'zig-out',
  'bin',
  'obj',
]);

/**
 * Check if a basename is a forbidden secret/dotenv file that envy must never read.
 * @param {string} basename
 * @returns {boolean}
 */
export function isForbiddenEnvFile(basename) {
  const lower = basename.toLowerCase();
  if (lower === '.env') return true;
  if (lower.startsWith('.env.')) return true;
  if (lower.endsWith('.pem') || lower.endsWith('.key') || lower.endsWith('.p12') || lower.endsWith('.pfx')) {
    return true;
  }
  return false;
}

/**
 * Convert a gitignore-style glob pattern to a RegExp.
 * @param {string} pattern
 * @returns {{ regex: RegExp, negated: boolean, dirOnly: boolean }}
 */
function compilePattern(pattern) {
  let raw = pattern.trim();
  const negated = raw.startsWith('!');
  if (negated) raw = raw.slice(1);

  const dirOnly = raw.endsWith('/');
  if (dirOnly) raw = raw.slice(0, -1);

  const anchored = raw.startsWith('/');
  if (anchored) raw = raw.slice(1);

  const hasSlash = raw.includes('/');

  // Escape regex metacharacters except * and ?
  let expr = raw.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  // Replace **/, /**, **
  expr = expr.replace(/\\\*\\\*\\\//g, '(?:.*/)?'); // unreachable because * wasn't escaped
  expr = expr
    .replace(/\*\*\//g, '(?:.*/)?')
    .replace(/\/\*\*/g, '(?:/.*)?')
    .replace(/\*\*/g, '.*')
    .replace(/\*/g, '[^/]*')
    .replace(/\?/g, '[^/]');

  const prefix = anchored || hasSlash ? '^' : '(?:^|/)';
  const suffix = dirOnly ? '(?:/|$)' : '(?:/.*|$)';

  return {
    regex: new RegExp(prefix + expr + suffix),
    negated,
    dirOnly,
  };
}

/**
 * Create a matcher from gitignore/envyignore pattern lists.
 * @param {string[]} patterns
 */
export function createIgnoreMatcher(patterns = []) {
  const rules = [];
  for (const line of patterns) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    rules.push(compilePattern(trimmed));
  }

  return {
    /**
     * @param {string} relPosixPath
     * @param {boolean} [isDir=false]
     * @returns {boolean}
     */
    ignores(relPosixPath, isDir = false) {
      let ignored = false;
      for (const rule of rules) {
        if (rule.dirOnly && !isDir) {
          // Directory rule also ignores files inside that directory
          if (rule.regex.test(relPosixPath + '/')) {
            ignored = !rule.negated;
          }
          continue;
        }
        if (rule.regex.test(relPosixPath)) {
          ignored = !rule.negated;
        }
      }
      return ignored;
    },
  };
}

/**
 * Load .gitignore and .envyignore rules from a directory.
 * @param {string} rootDir
 * @param {string[]} extraPatterns
 */
export function loadIgnoreMatcher(rootDir, extraPatterns = []) {
  const lines = [];
  for (const name of ['.gitignore', '.envyignore']) {
    const filePath = path.join(rootDir, name);
    if (fs.existsSync(filePath)) {
      try {
        const content = fs.readFileSync(filePath, 'utf8');
        lines.push(...content.split(/\r?\n/));
      } catch {
        // Ignore unreadable ignore files
      }
    }
  }
  lines.push(...extraPatterns);
  return createIgnoreMatcher(lines);
}

/**
 * Compile a simple glob pattern for include/exclude CLI filters.
 * @param {string} glob
 * @returns {RegExp}
 */
export function globToRegExp(glob) {
  const normalized = glob.replace(/\\/g, '/').replace(/^\.\//, '');
  let expr = normalized.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  expr = expr
    .replace(/\*\*\//g, '(?:.*/)?')
    .replace(/\/\*\*/g, '(?:/.*)?')
    .replace(/\*\*/g, '.*')
    .replace(/\*/g, '[^/]*')
    .replace(/\?/g, '[^/]');
  return new RegExp('^' + expr + '$');
}
