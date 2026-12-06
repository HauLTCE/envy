import { stripComments } from '../comments.js';
import {
  ENV_NAME_RE,
  getLine,
  inferRequirednessFromLine,
  inferTypeHint,
  lineAt,
  makeDynamicRead,
  makeRead,
  stripQuotes,
} from './helpers.js';

/**
 * Deep scanner for JavaScript, TypeScript, JSX, TSX, ESM/CJS, Vue/Svelte/Astro scripts,
 * plus Node.js, Vite, Next.js, Nuxt, SvelteKit, NestJS, Deno, Bun, Cloudflare Workers,
 * Expo, React, Remix, Angular, Convict, Envalid, CoffeeScript, and LiveScript.
 */
export function scanJsTs({ content, file, language }) {
  const commentStyle = language === 'coffeescript' || language === 'livescript' ? 'hash' : 'c';
  const cleaned = stripComments(content, commentStyle);
  const rawLines = content.replace(/\r\n/g, '\n').split('\n');
  const reads = [];
  const dynamicReads = [];

  // Track aliases: const env = process.env; const { env } = process;
  const envAliases = new Set();
  const aliasRe = /\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:globalThis\.)?(?:process\.env|import\.meta\.env|Bun\.env)\b/g;
  let m;
  while ((m = aliasRe.exec(cleaned)) !== null) {
    envAliases.add(m[1]);
  }
  const procDestructRe = /\b(?:const|let|var)\s*\{\s*env(?:\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*))?\s*\}\s*=\s*process\b/g;
  while ((m = procDestructRe.exec(cleaned)) !== null) {
    envAliases.add(m[1] || 'env');
  }

  // 1. Direct member access: process.env.FOO, import.meta.env.VITE_FOO, Bun.env.FOO
  const memberRe = /\b(?:globalThis\.)?(process\.env|import\.meta\.env|Bun\.env)\.([A-Za-z_][A-Za-z0-9_]*)\b/g;
  while ((m = memberRe.exec(cleaned)) !== null) {
    const sourceObj = m[1];
    const name = m[2];
    const line = lineAt(cleaned, m.index);
    const rawLine = getLine(rawLines, line);
    const inferred = inferRequirednessFromLine(rawLine, m[0]);
    reads.push(makeRead({
      name,
      file,
      line,
      language,
      pattern: sourceObj === 'import.meta.env' ? 'import_meta_env' : sourceObj === 'Bun.env' ? 'bun_env' : 'member_access',
      required: inferred.required,
      reason: inferred.reason,
      typeHint: inferTypeHint(name, rawLine),
      defaultValue: inferred.defaultValue,
    }));
  }

  // 2. Bracket access with static string literal: process.env['FOO'] or process.env["FOO"]
  const bracketStaticRe = /\b(?:globalThis\.)?(process\.env|import\.meta\.env|Bun\.env)\s*\[\s*(['"`])([A-Za-z_][A-Za-z0-9_.-]*)\2\s*\]/g;
  while ((m = bracketStaticRe.exec(cleaned)) !== null) {
    const name = m[3];
    const line = lineAt(cleaned, m.index);
    const rawLine = getLine(rawLines, line);
    const inferred = inferRequirednessFromLine(rawLine, m[0]);
    reads.push(makeRead({
      name,
      file,
      line,
      language,
      pattern: 'bracket_access',
      required: inferred.required,
      reason: inferred.reason,
      typeHint: inferTypeHint(name, rawLine),
      defaultValue: inferred.defaultValue,
    }));
  }

  // 3. Dynamic bracket access: process.env[key], process.env[`PREFIX_${x}`]
  const bracketDynamicRe = /\b(?:globalThis\.)?(process\.env|import\.meta\.env|Bun\.env)\s*\[\s*([^\]'"]+?)\s*\]/g;
  while ((m = bracketDynamicRe.exec(cleaned)) !== null) {
    const expr = m[2].trim();
    // Skip if it was a template literal without interpolation like `FOO`
    if (/^`[^`$]+`$/.test(expr)) continue;
    const line = lineAt(cleaned, m.index);
    dynamicReads.push(makeDynamicRead({
      file,
      line,
      language,
      expression: m[0],
    }));
  }

  // 4. Destructuring: const { A, B = 'default', C: alias = 3000 } = process.env
  const destructRe = /\b(?:const|let|var)\s*\{([^}]+)\}\s*=\s*(?:globalThis\.)?(process\.env|import\.meta\.env|Bun\.env)\b/g;
  while ((m = destructRe.exec(cleaned)) !== null) {
    const block = m[1];
    const baseOffset = m.index + m[0].indexOf('{') + 1;
    const parts = splitTopLevelCommas(block);
    let cursor = 0;
    for (const part of parts) {
      const partIdx = block.indexOf(part, cursor);
      cursor = partIdx + part.length;
      const trimmed = part.trim();
      if (!trimmed || trimmed.startsWith('...')) continue;
      // Match NAME, NAME = default, NAME: localVar, NAME: localVar = default
      const itemMatch = trimmed.match(/^([A-Za-z_][A-Za-z0-9_]*)(?:\s*:\s*[A-Za-z_$][A-Za-z0-9_$]*)?(?:\s*=\s*([\s\S]+))?$/);
      if (!itemMatch) continue;
      const name = itemMatch[1];
      const defExpr = itemMatch[2]?.trim();
      const line = lineAt(cleaned, baseOffset + Math.max(0, partIdx));
      const rawLine = getLine(rawLines, line);
      const hasFallback = defExpr !== undefined;
      reads.push(makeRead({
        name,
        file,
        line,
        language,
        pattern: 'destructuring',
        required: !hasFallback,
        reason: hasFallback ? 'has_fallback' : 'unconditional_use',
        typeHint: inferTypeHint(name, rawLine),
        defaultValue: hasFallback ? stripQuotes(defExpr) : undefined,
      }));
    }
  }

  // 5. Aliased env reads: const env = process.env; env.FOO
  for (const alias of envAliases) {
    const esc = alias.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const aliasReadRe = new RegExp(`(?<!\\.)\\b${esc}\\.([A-Za-z_][A-Za-z0-9_]*)\\b`, 'g');
    while ((m = aliasReadRe.exec(cleaned)) !== null) {
      const name = m[1];
      const line = lineAt(cleaned, m.index);
      const rawLine = getLine(rawLines, line);
      const inferred = inferRequirednessFromLine(rawLine, m[0]);
      reads.push(makeRead({
        name,
        file,
        line,
        language,
        pattern: 'alias_access',
        required: inferred.required,
        reason: inferred.reason,
        typeHint: inferTypeHint(name, rawLine),
        defaultValue: inferred.defaultValue,
      }));
    }
  }

  // 6. Deno: Deno.env.get("FOO") / Deno.env.get(var)
  const denoStaticRe = /\bDeno\.env\.get\s*\(\s*(['"`])([A-Za-z_][A-Za-z0-9_.-]*)\1\s*\)/g;
  while ((m = denoStaticRe.exec(cleaned)) !== null) {
    const name = m[2];
    const line = lineAt(cleaned, m.index);
    const rawLine = getLine(rawLines, line);
    const inferred = inferRequirednessFromLine(rawLine, m[0]);
    reads.push(makeRead({
      name,
      file,
      line,
      language,
      pattern: 'deno_env_get',
      required: inferred.required,
      reason: inferred.reason,
      typeHint: inferTypeHint(name, rawLine),
      defaultValue: inferred.defaultValue,
    }));
  }
  const denoDynRe = /\bDeno\.env\.get\s*\(\s*([^'"`\s)][^)]*)\)/g;
  while ((m = denoDynRe.exec(cleaned)) !== null) {
    dynamicReads.push(makeDynamicRead({ file, line: lineAt(cleaned, m.index), language, expression: m[0] }));
  }

  // 7. SvelteKit: import { FOO, BAR } from '$env/static/private' | '$env/static/public' | '$env/dynamic/...'
  const svelteRe = /import\s*\{([^}]+)\}\s*from\s*['"]\$env\/(static|dynamic)\/(private|public)['"]/g;
  while ((m = svelteRe.exec(cleaned)) !== null) {
    const kind = m[2];
    const items = m[1].split(',').map((s) => s.trim()).filter(Boolean);
    const line = lineAt(cleaned, m.index);
    for (const item of items) {
      const name = item.split(/\s+as\s+/)[0].trim();
      if (kind === 'dynamic' && name === 'env') continue;
      if (!ENV_NAME_RE.test(name)) continue;
      reads.push(makeRead({
        name,
        file,
        line,
        language,
        pattern: 'sveltekit_env_import',
        required: kind === 'static',
        reason: kind === 'static' ? 'unconditional_use' : 'has_fallback',
        typeHint: inferTypeHint(name, ''),
      }));
    }
  }

  // 8. NestJS ConfigService: configService.get('FOO', 'default') / getOrThrow('FOO')
  const nestRe = /\b[A-Za-z_$][\w$]*\.(getOrThrow|get)\s*(?:<[^>]+>)?\s*\(\s*(['"])([A-Z][A-Z0-9_]{1,})\2(?:\s*,\s*([^)]+))?\s*\)/g;
  while ((m = nestRe.exec(cleaned)) !== null) {
    const method = m[1];
    const name = m[3];
    const def = m[4];
    const line = lineAt(cleaned, m.index);
    const rawLine = getLine(rawLines, line);
    const isGuard = method === 'getOrThrow';
    const hasFallback = !isGuard && def !== undefined;
    const inferred = inferRequirednessFromLine(rawLine, m[0], hasFallback, isGuard);
    reads.push(makeRead({
      name,
      file,
      line,
      language,
      pattern: isGuard ? 'nestjs_get_or_throw' : 'nestjs_config_get',
      required: inferred.required,
      reason: inferred.reason,
      typeHint: inferTypeHint(name, rawLine),
      defaultValue: hasFallback ? stripQuotes(def) : inferred.defaultValue,
    }));
  }

  // 9. Convict schema: { env: 'FOO', default: ... }
  const convictRe = /\benv\s*:\s*(['"])([A-Z][A-Z0-9_]{1,})\1/g;
  while ((m = convictRe.exec(cleaned)) !== null) {
    const name = m[2];
    const line = lineAt(cleaned, m.index);
    const rawLine = getLine(rawLines, line);
    const windowText = cleaned.slice(Math.max(0, m.index - 80), Math.min(cleaned.length, m.index + 120));
    const hasDefault = /\bdefault\s*:\s*(?!null\b|undefined\b)/.test(windowText);
    reads.push(makeRead({
      name,
      file,
      line,
      language,
      pattern: 'convict_schema',
      required: !hasDefault,
      reason: hasDefault ? 'has_fallback' : 'unconditional_use',
      typeHint: inferTypeHint(name, rawLine),
    }));
  }

  // 10. Envalid: cleanEnv(process.env, { PORT: port(), API_KEY: str() })
  const envalidRe = /\bcleanEnv\s*\([^,]+,\s*\{([\s\S]*?)\}\s*\)/g;
  while ((m = envalidRe.exec(cleaned)) !== null) {
    const body = m[1];
    const baseOffset = m.index + m[0].indexOf('{') + 1;
    const entryRe = /\b([A-Z][A-Z0-9_]{1,})\s*:\s*(str|num|port|bool|url|email|host|json)\s*\(([^)]*)\)/g;
    let em;
    while ((em = entryRe.exec(body)) !== null) {
      const name = em[1];
      const validator = em[2];
      const args = em[3] || '';
      const hasDefault = /\bdefault\s*:/.test(args);
      const typeMap = { str: 'string', num: 'number', port: 'number', bool: 'boolean', url: 'url', email: 'string', host: 'string', json: 'json' };
      reads.push(makeRead({
        name,
        file,
        line: lineAt(cleaned, baseOffset + em.index),
        language,
        pattern: 'envalid_schema',
        required: !hasDefault,
        reason: hasDefault ? 'has_fallback' : 'unconditional_use',
        typeHint: typeMap[validator] || 'string',
      }));
    }
  }

  return { reads, dynamicReads };
}

function splitTopLevelCommas(str) {
  const parts = [];
  let current = '';
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  let inBacktick = false;
  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    if (ch === "'" && !inDouble && !inBacktick) inSingle = !inSingle;
    else if (ch === '"' && !inSingle && !inBacktick) inDouble = !inDouble;
    else if (ch === '`' && !inSingle && !inDouble) inBacktick = !inBacktick;
    else if (!inSingle && !inDouble && !inBacktick) {
      if (ch === '(' || ch === '[' || ch === '{') depth++;
      else if (ch === ')' || ch === ']' || ch === '}') depth--;
      else if (ch === ',' && depth === 0) {
        parts.push(current);
        current = '';
        continue;
      }
    }
    current += ch;
  }
  if (current) parts.push(current);
  return parts;
}

export const JSTS_LANGUAGES = [
  { id: 'javascript', name: 'JavaScript', category: 'web', extensions: ['.js', '.mjs', '.cjs'], scan: scanJsTs },
  { id: 'typescript', name: 'TypeScript', category: 'web', extensions: ['.ts', '.mts', '.cts'], scan: scanJsTs },
  { id: 'jsx', name: 'React JSX', category: 'web', extensions: ['.jsx'], scan: scanJsTs },
  { id: 'tsx', name: 'React TSX', category: 'web', extensions: ['.tsx'], scan: scanJsTs },
  { id: 'vue', name: 'Vue SFC', category: 'web', extensions: ['.vue'], scan: scanJsTs },
  { id: 'svelte', name: 'Svelte / SvelteKit', category: 'web', extensions: ['.svelte'], scan: scanJsTs },
  { id: 'astro', name: 'Astro', category: 'web', extensions: ['.astro'], scan: scanJsTs },
  { id: 'nextjs', name: 'Next.js', category: 'framework', filenames: ['next.config.js', 'next.config.mjs', 'next.config.ts'], scan: scanJsTs },
  { id: 'vite', name: 'Vite', category: 'framework', filenames: ['vite.config.js', 'vite.config.ts', 'vite.config.mjs'], scan: scanJsTs },
  { id: 'nuxt', name: 'Nuxt', category: 'framework', filenames: ['nuxt.config.js', 'nuxt.config.ts'], scan: scanJsTs },
  { id: 'remix', name: 'Remix', category: 'framework', filenames: ['remix.config.js', 'remix.config.ts'], scan: scanJsTs },
  { id: 'angular', name: 'Angular', category: 'framework', filenames: ['angular.json'], scan: scanJsTs },
  { id: 'expo', name: 'Expo / React Native', category: 'mobile', filenames: ['app.config.js', 'app.config.ts'], scan: scanJsTs },
  { id: 'nestjs', name: 'NestJS', category: 'framework', filenames: ['nest-cli.json'], scan: scanJsTs },
  { id: 'deno', name: 'Deno', category: 'runtime', filenames: ['deno.json', 'deno.jsonc'], scan: scanJsTs },
  { id: 'bun', name: 'Bun', category: 'runtime', filenames: ['bunfig.toml'], scan: scanJsTs },
  { id: 'coffeescript', name: 'CoffeeScript', category: 'web', extensions: ['.coffee'], scan: scanJsTs },
  { id: 'livescript', name: 'LiveScript', category: 'web', extensions: ['.ls'], scan: scanJsTs },
];
