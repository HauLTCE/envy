import fs from 'node:fs';
import path from 'node:path';

/**
 * Default envy configuration.
 */
export const DEFAULT_CONFIG = {
  scan: {
    languages: [],
    adapters: [],
    include: [],
    exclude: [],
    maxFileSizeBytes: 2 * 1024 * 1024,
  },
  infer: {
    required: 'strict', // 'strict' | 'lenient'
    unknown: 'warn',    // 'warn' | 'fail' | 'ignore'
  },
  emit: {
    target: 'zod',
    out: '',
  },
  secrets: {
    scan_literals: true,
    allowlist: [],
  },
};

/**
 * Lightweight, zero-dependency TOML parser supporting sections,
 * strings, booleans, integers/floats, arrays (single/multi-line), and comments.
 * @param {string} source
 * @returns {Record<string, any>}
 */
export function parseToml(source) {
  const result = {};
  let currentSection = result;
  const lines = source.replace(/\r\n/g, '\n').split('\n');

  let i = 0;
  while (i < lines.length) {
    let line = stripTomlComment(lines[i]).trim();
    i++;
    if (!line) continue;

    // Section header: [section] or [section.sub]
    if (line.startsWith('[') && line.endsWith(']') && !line.startsWith('[[')) {
      const sectionPath = line.slice(1, -1).trim().split('.').map((s) => s.trim());
      let target = result;
      for (const key of sectionPath) {
        if (!target[key] || typeof target[key] !== 'object') {
          target[key] = {};
        }
        target = target[key];
      }
      currentSection = target;
      continue;
    }

    const eqIdx = line.indexOf('=');
    if (eqIdx === -1) continue;

    const key = line.slice(0, eqIdx).trim().replace(/^["']|["']$/g, '');
    let valRaw = line.slice(eqIdx + 1).trim();

    // Handle multi-line arrays
    if (valRaw.startsWith('[') && !isBalancedBrackets(valRaw)) {
      while (i < lines.length && !isBalancedBrackets(valRaw)) {
        const nextLine = stripTomlComment(lines[i]).trim();
        i++;
        if (nextLine) {
          valRaw += ' ' + nextLine;
        }
      }
    }

    currentSection[key] = parseTomlValue(valRaw);
  }

  return result;
}

function stripTomlComment(line) {
  let inDouble = false;
  let inSingle = false;
  let escaped = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === '\\' && inDouble) {
      escaped = true;
      continue;
    }
    if (ch === '"' && !inSingle) inDouble = !inDouble;
    else if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '#' && !inDouble && !inSingle) {
      return line.slice(0, i);
    }
  }
  return line;
}

function isBalancedBrackets(str) {
  let depth = 0;
  let inDouble = false;
  let inSingle = false;
  let escaped = false;
  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === '\\' && inDouble) {
      escaped = true;
      continue;
    }
    if (ch === '"' && !inSingle) inDouble = !inDouble;
    else if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (!inDouble && !inSingle) {
      if (ch === '[') depth++;
      else if (ch === ']') depth--;
    }
  }
  return depth <= 0;
}

function parseTomlValue(raw) {
  const trimmed = raw.trim();
  if (trimmed === 'true') return true;
  if (trimmed === 'false') return false;
  if (/^-?\d+$/.test(trimmed)) return Number.parseInt(trimmed, 10);
  if (/^-?\d+\.\d+$/.test(trimmed)) return Number.parseFloat(trimmed);

  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    const inner = trimmed.slice(1, -1);
    return trimmed.startsWith('"')
      ? inner.replace(/\\n/g, '\n').replace(/\\t/g, '\t').replace(/\\"/g, '"').replace(/\\\\/g, '\\')
      : inner;
  }

  if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
    const inner = trimmed.slice(1, -1).trim();
    if (!inner) return [];
    const items = [];
    let current = '';
    let inDouble = false;
    let inSingle = false;
    let depth = 0;
    let escaped = false;
    for (let i = 0; i < inner.length; i++) {
      const ch = inner[i];
      if (escaped) {
        current += ch;
        escaped = false;
        continue;
      }
      if (ch === '\\' && inDouble) {
        current += ch;
        escaped = true;
        continue;
      }
      if (ch === '"' && !inSingle) inDouble = !inDouble;
      else if (ch === "'" && !inDouble) inSingle = !inSingle;
      else if (!inDouble && !inSingle) {
        if (ch === '[') depth++;
        else if (ch === ']') depth--;
        else if (ch === ',' && depth === 0) {
          if (current.trim()) items.push(parseTomlValue(current));
          current = '';
          continue;
        }
      }
      current += ch;
    }
    if (current.trim()) items.push(parseTomlValue(current));
    return items;
  }

  return trimmed;
}

/**
 * Load envy.toml from a project root if present and merge with defaults.
 * @param {string} rootDir
 * @param {string} [configPath]
 * @returns {typeof DEFAULT_CONFIG}
 */
export function loadConfig(rootDir, configPath) {
  const filePath = configPath ? path.resolve(configPath) : path.join(rootDir, 'envy.toml');
  const merged = structuredClone(DEFAULT_CONFIG);

  if (!fs.existsSync(filePath)) {
    return merged;
  }

  const raw = fs.readFileSync(filePath, 'utf8');
  const parsed = parseToml(raw);

  if (parsed.scan && typeof parsed.scan === 'object') {
    Object.assign(merged.scan, parsed.scan);
  }
  if (parsed.infer && typeof parsed.infer === 'object') {
    Object.assign(merged.infer, parsed.infer);
  }
  if (parsed.emit && typeof parsed.emit === 'object') {
    Object.assign(merged.emit, parsed.emit);
  }
  if (parsed.secrets && typeof parsed.secrets === 'object') {
    Object.assign(merged.secrets, parsed.secrets);
  }
  return merged;
}
