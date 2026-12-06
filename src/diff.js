import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { scanProject } from './scan.js';

/**
 * Compare two envy manifests and classify every configuration drift change.
 * @param {any} baseManifest
 * @param {any} headManifest
 */
export function diffManifests(baseManifest, headManifest) {
  const baseVars = new Map((baseManifest.variables || []).map((v) => [v.name, v]));
  const headVars = new Map((headManifest.variables || []).map((v) => [v.name, v]));

  const added = [];
  const removed = [];
  const becameRequired = [];
  const becameOptional = [];
  const typeChanged = [];

  const allNames = [...new Set([...baseVars.keys(), ...headVars.keys()])].sort();

  for (const name of allNames) {
    const b = baseVars.get(name);
    const h = headVars.get(name);

    if (!b && h) {
      const loc = h.evidence?.[0] ? `${h.evidence[0].file}:${h.evidence[0].line}` : 'unknown';
      added.push({ name, required: h.required, type_hint: h.type_hint, location: loc });
      continue;
    }

    if (b && !h) {
      const loc = b.evidence?.[0] ? `${b.evidence[0].file}:${b.evidence[0].line}` : 'unknown';
      removed.push({ name, required: b.required, type_hint: b.type_hint, location: loc });
      continue;
    }

    if (b && h) {
      const loc = h.evidence?.[0] ? `${h.evidence[0].file}:${h.evidence[0].line}` : 'unknown';
      if (!b.required && h.required) {
        becameRequired.push({ name, location: loc });
      } else if (b.required && !h.required) {
        becameOptional.push({ name, location: loc });
      }
      if (b.type_hint !== h.type_hint) {
        typeChanged.push({ name, from: b.type_hint, to: h.type_hint, location: loc });
      }
    }
  }

  const baseDynCount = (baseManifest.dynamic_reads || []).length;
  const headDynCount = (headManifest.dynamic_reads || []).length;
  const baseSecCount = (baseManifest.literal_secrets || []).length;
  const headSecCount = (headManifest.literal_secrets || []).length;

  const hasChanges =
    added.length > 0 ||
    removed.length > 0 ||
    becameRequired.length > 0 ||
    becameOptional.length > 0 ||
    typeChanged.length > 0 ||
    headDynCount !== baseDynCount ||
    headSecCount !== baseSecCount;

  const hasBreakingChanges =
    added.some((v) => v.required) ||
    becameRequired.length > 0 ||
    headSecCount > baseSecCount;

  return {
    has_changes: hasChanges,
    has_breaking_changes: hasBreakingChanges,
    added,
    removed,
    became_required: becameRequired,
    became_optional: becameOptional,
    type_changed: typeChanged,
    dynamic_reads_delta: headDynCount - baseDynCount,
    literal_secrets_delta: headSecCount - baseSecCount,
  };
}

/**
 * Load a manifest from a JSON file path, a directory (by scanning it), or a git ref.
 * @param {string} target
 * @param {string} [repoDir]
 */
export function resolveManifestInput(target, repoDir = process.cwd()) {
  if (fs.existsSync(target)) {
    const stat = fs.statSync(target);
    if (stat.isFile()) {
      return JSON.parse(fs.readFileSync(target, 'utf8'));
    }
    if (stat.isDirectory()) {
      return scanProject(target);
    }
  }

  // Try git ref snapshot in a clean temp directory
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'envy-git-'));
  try {
    const archiveBuf = execFileSync('git', ['archive', '--format=tar', target], {
      cwd: repoDir,
      maxBuffer: 50 * 1024 * 1024,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    execFileSync('tar', ['-xf', '-'], {
      cwd: tmpDir,
      input: archiveBuf,
      stdio: ['pipe', 'ignore', 'pipe'],
    });
    return scanProject(tmpDir, { scannedLabel: target });
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

/**
 * Format a manifest diff as concise human-readable text.
 * @param {ReturnType<typeof diffManifests>} diff
 * @returns {string}
 */
export function formatDiffReport(diff) {
  if (!diff.has_changes) {
    return 'No configuration surface changes detected.';
  }

  const lines = [];
  for (const v of diff.added) {
    lines.push(`+${v.name} (${v.required ? 'required' : 'optional'}, ${v.type_hint}, ${v.location})`);
  }
  for (const v of diff.removed) {
    lines.push(`-${v.name} (was ${v.required ? 'required' : 'optional'}, ${v.location})`);
  }
  for (const v of diff.became_required) {
    lines.push(`!${v.name} became required (${v.location})`);
  }
  for (const v of diff.became_optional) {
    lines.push(`~${v.name} became optional (${v.location})`);
  }
  for (const v of diff.type_changed) {
    lines.push(`~${v.name} type changed: ${v.from} -> ${v.to} (${v.location})`);
  }
  if (diff.dynamic_reads_delta !== 0) {
    const sign = diff.dynamic_reads_delta > 0 ? '+' : '';
    lines.push(`~dynamic reads: ${sign}${diff.dynamic_reads_delta}`);
  }
  if (diff.literal_secrets_delta !== 0) {
    const sign = diff.literal_secrets_delta > 0 ? '+' : '';
    lines.push(`!literal secrets: ${sign}${diff.literal_secrets_delta}`);
  }
  return lines.join('\n');
}
