import fs from 'node:fs';
import path from 'node:path';
import { diffManifests } from './diff.js';
import { DEFAULT_IGNORE_DIRS, isForbiddenEnvFile } from './ignore.js';
import { scanProject } from './scan.js';

/**
 * Watch a project directory with debounced rescans and live diff notifications.
 * Returns a controller with `.close()` for clean shutdown.
 *
 * @param {string} targetDir
 * @param {{
 *   debounceMs?: number,
 *   scanOptions?: object,
 *   onChange?: (event: { manifest: any, diff: any, triggerFile: string }) => void,
 *   onInitial?: (manifest: any) => void,
 *   onError?: (err: Error) => void,
 * }} [options]
 */
export function watchProject(targetDir, options = {}) {
  const resolvedRoot = path.resolve(targetDir);
  const debounceMs = options.debounceMs ?? 150;
  let lastManifest = scanProject(resolvedRoot, options.scanOptions);

  if (options.onInitial) {
    options.onInitial(lastManifest);
  }

  let timer = null;
  let closed = false;
  let lastTrigger = '';
  const watchers = [];

  function scheduleRescan(triggerFile) {
    if (closed) return;
    lastTrigger = triggerFile || '';
    if (timer) clearTimeout(timer);
    timer = setTimeout(() => {
      if (closed) return;
      try {
        const nextManifest = scanProject(resolvedRoot, options.scanOptions);
        const diff = diffManifests(lastManifest, nextManifest);
        lastManifest = nextManifest;
        if (options.onChange) {
          options.onChange({ manifest: nextManifest, diff, triggerFile: lastTrigger });
        }
      } catch (err) {
        if (options.onError) options.onError(err);
      }
    }, debounceMs);
  }

  function shouldIgnoreFilename(filename) {
    if (!filename) return false;
    const normalized = String(filename).replace(/\\/g, '/');
    const parts = normalized.split('/');
    for (const part of parts) {
      if (DEFAULT_IGNORE_DIRS.has(part)) return true;
    }
    const base = path.posix.basename(normalized);
    if (isForbiddenEnvFile(base) || base === 'envy.manifest.json') return true;
    return false;
  }

  // Watch directories non-recursively for maximum cross-platform reliability (Linux/macOS/Windows)
  function attachWatchers(dir) {
    try {
      const watcher = fs.watch(dir, { persistent: true }, (_eventType, filename) => {
        if (shouldIgnoreFilename(filename)) return;
        const rel = path.relative(resolvedRoot, path.join(dir, filename || '')).replace(/\\/g, '/');
        scheduleRescan(rel);
      });
      watcher.on('error', (err) => {
        if (options.onError) options.onError(err);
      });
      watchers.push(watcher);
    } catch {
      return;
    }

    let entries = [];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (entry.isSymbolicLink() || !entry.isDirectory()) continue;
      if (DEFAULT_IGNORE_DIRS.has(entry.name)) continue;
      attachWatchers(path.join(dir, entry.name));
    }
  }

  attachWatchers(resolvedRoot);

  return {
    getLastManifest() {
      return lastManifest;
    },
    close() {
      closed = true;
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      for (const w of watchers) {
        try {
          w.close();
        } catch {
          // ignore
        }
      }
      watchers.length = 0;
    },
  };
}
