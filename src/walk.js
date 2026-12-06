import fs from 'node:fs';
import path from 'node:path';
import {
  DEFAULT_IGNORE_DIRS,
  globToRegExp,
  isForbiddenEnvFile,
  loadIgnoreMatcher,
} from './ignore.js';

const BINARY_EXTENSIONS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.bmp', '.tiff', '.svgz',
  '.mp3', '.mp4', '.wav', '.ogg', '.webm', '.mov', '.avi', '.flac',
  '.zip', '.tar', '.gz', '.tgz', '.bz2', '.xz', '.7z', '.rar', '.jar', '.war', '.whl',
  '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx',
  '.woff', '.woff2', '.ttf', '.otf', '.eot',
  '.exe', '.dll', '.so', '.dylib', '.o', '.a', '.pyc', '.pyo', '.class', '.wasm',
  '.sqlite', '.db', '.parquet', '.bin', '.dat', '.lockb',
]);

/**
 * Check if a buffer appears to be binary (contains a NUL byte in the first 4KB).
 * @param {Buffer} buf
 * @returns {boolean}
 */
function isBinaryBuffer(buf) {
  const len = Math.min(buf.length, 4096);
  for (let i = 0; i < len; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

/**
 * Safely walk a project directory, respecting .gitignore/.envyignore, skipping binaries,
 * symlinks escaping root, and strictly NEVER reading .env or .env.* files.
 *
 * Returns deterministically sorted entries with project-relative POSIX paths.
 *
 * @param {string} rootDir
 * @param {{ include?: string[], exclude?: string[], maxFileSizeBytes?: number }} [options]
 * @returns {Array<{ relPath: string, absPath: string, content: string }>}
 */
export function walkProject(rootDir, options = {}) {
  const resolvedRoot = path.resolve(rootDir);
  if (!fs.existsSync(resolvedRoot)) {
    throw new Error(`Target path does not exist: ${rootDir}`);
  }

  const stat = fs.statSync(resolvedRoot);
  if (!stat.isDirectory()) {
    throw new Error(`Target path is not a directory: ${rootDir}`);
  }

  const maxFileSizeBytes = options.maxFileSizeBytes ?? 2 * 1024 * 1024;
  const includeRegexes = (options.include || []).map(globToRegExp);
  const excludeRegexes = (options.exclude || []).map(globToRegExp);
  const ignoreMatcher = loadIgnoreMatcher(resolvedRoot, options.exclude || []);

  const results = [];

  function visit(currentDir, relPrefix) {
    let entries;
    try {
      entries = fs.readdirSync(currentDir, { withFileTypes: true });
    } catch {
      return;
    }

    // Sort deterministically by UTF-16 code unit order
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

    for (const entry of entries) {
      const name = entry.name;
      // Skip symlinks to prevent traversal loops or escaping root
      if (entry.isSymbolicLink()) continue;

      const relPath = relPrefix ? `${relPrefix}/${name}` : name;
      const absPath = path.join(currentDir, name);

      if (entry.isDirectory()) {
        if (DEFAULT_IGNORE_DIRS.has(name)) continue;
        if (ignoreMatcher.ignores(relPath, true)) continue;
        visit(absPath, relPath);
        continue;
      }

      if (!entry.isFile()) continue;

      // Hard security contract: NEVER read .env, .env.*, or key files
      if (isForbiddenEnvFile(name)) continue;
      if (name === 'envy.manifest.json' || name === 'package-lock.json' || name === 'yarn.lock' || name === 'pnpm-lock.yaml') {
        continue;
      }

      if (ignoreMatcher.ignores(relPath, false)) continue;

      if (excludeRegexes.length > 0 && excludeRegexes.some((re) => re.test(relPath))) {
        continue;
      }
      if (includeRegexes.length > 0 && !includeRegexes.some((re) => re.test(relPath))) {
        continue;
      }

      const ext = path.extname(name).toLowerCase();
      if (BINARY_EXTENSIONS.has(ext)) continue;

      let fileStat;
      try {
        fileStat = fs.statSync(absPath);
      } catch {
        continue;
      }
      if (fileStat.size === 0 || fileStat.size > maxFileSizeBytes) continue;

      let buf;
      try {
        buf = fs.readFileSync(absPath);
      } catch {
        continue;
      }
      if (isBinaryBuffer(buf)) continue;

      results.push({
        relPath,
        absPath,
        content: buf.toString('utf8'),
      });
    }
  }

  visit(resolvedRoot, '');
  results.sort((a, b) => (a.relPath < b.relPath ? -1 : a.relPath > b.relPath ? 1 : 0));
  return results;
}
