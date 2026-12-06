/**
 * Shared helpers for language/environment adapters.
 */

export const ENV_NAME_RE = /^[A-Za-z_][A-Za-z0-9_:.-]{0,127}$/;

/**
 * Compute 1-based line number for a character offset in text.
 * @param {string} text
 * @param {number} index
 * @returns {number}
 */
export function lineAt(text, index) {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

/**
 * Return the full text of the 1-based line number.
 * @param {string[]} lines
 * @param {number} lineNum
 * @returns {string}
 */
export function getLine(lines, lineNum) {
  return lines[lineNum - 1] ?? '';
}

/**
 * Infer a type hint from surrounding code line + variable name.
 * Code-level casts/parsers always take priority over naming heuristics.
 * @param {string} name
 * @param {string} contextLine
 * @returns {string}
 */
export function inferTypeHint(name, contextLine = '') {
  const ctx = contextLine || '';

  // Strong code-level hints
  if (/\b(?:JSON\.parse|json\.loads|json\.Unmarshal|serde_json|from_json|JsonSerializer)\b/i.test(ctx)) {
    return 'json';
  }
  if (/\b(?:new\s+URL|urlparse|url\.Parse|Url::parse|Uri\.parse|URI\.parse|env\.url)\b/i.test(ctx)) {
    return 'url';
  }
  if (
    /\b(?:parseInt|parseFloat|Number\s*\(|BigInt\s*\(|int\s*\(|float\s*\(|strconv\.Atoi|strconv\.ParseInt|strconv\.ParseFloat|Integer\.parseInt|Long\.parseLong|Double\.parseDouble|to_i|to_f|int\.fromEnvironment|env\.int|env\.float|vm\.envUint|vm\.envInt|parse::<\s*(?:u|i|f)\d+\s*>|GetValue<\s*(?:int|long|double|decimal)\s*>)\b/.test(ctx) ||
    /(?:^|[^A-Za-z0-9_])\+\s*(?:process\.env|import\.meta\.env|Bun\.env)/.test(ctx)
  ) {
    return 'number';
  }
  if (
    /\b(?:Boolean\s*\(|env\.bool|strconv\.ParseBool|bool\.fromEnvironment|vm\.envBool|parse::<\s*bool\s*>|GetValue<\s*bool\s*>|toLowerCase\(\)\s*===?\s*['"]true['"])\b/.test(ctx) ||
    /===?\s*['"](?:true|false|1|0|yes|no)['"]/i.test(ctx)
  ) {
    return 'boolean';
  }
  if (/\.split\s*\(\s*['"][,;:\s]['"]\s*\)|\benv\.list\b/i.test(ctx)) {
    return 'list';
  }

  // Conservative naming heuristics
  const upper = name.toUpperCase();
  if (/(?:_URL|_URI|_ENDPOINT|_WEBHOOK|_DSN|_ORIGIN|_HOST_URL)$/.test(upper) || upper === 'DATABASE_URL' || upper === 'REDIS_URL') {
    return 'url';
  }
  if (/(?:_PORT|_TIMEOUT|_MS|_SECONDS|_TTL|_LIMIT|_MAX|_MIN|_COUNT|_RETRIES|_WORKERS|_THREADS|_SIZE|_CONCURRENCY)$/.test(upper) || upper === 'PORT') {
    return 'number';
  }
  if (/^(?:IS_|HAS_|ENABLE_|DISABLE_|USE_|ALLOW_|DEBUG|VERBOSE|FEATURE_)/.test(upper) || /(?:_ENABLED|_DISABLED|_DEBUG|_FLAG|_MODE_STRICT)$/.test(upper)) {
    return 'boolean';
  }
  if (/(?:_LIST|_URLS|_HOSTS|_ORIGINS|_DOMAINS|_IDS|_SCOPES|_ROLES|_IPS)$/.test(upper)) {
    return 'list';
  }
  if (/(?:_JSON|_CONFIG_JSON)$/.test(upper)) {
    return 'json';
  }
  return 'string';
}

/**
 * Inspect surrounding code line to see if a read has a fallback or explicit guard.
 * @param {string} lineText
 * @param {string} matchText
 * @param {boolean} [patternHasFallback=false]
 * @param {boolean} [patternIsExplicitGuard=false]
 * @returns {{ required: boolean, reason: string, defaultValue?: string }}
 */
export function inferRequirednessFromLine(lineText, matchText, patternHasFallback = false, patternIsExplicitGuard = false) {
  if (patternIsExplicitGuard) {
    return { required: true, reason: 'explicit_guard' };
  }
  if (patternHasFallback) {
    return { required: false, reason: 'has_fallback' };
  }

  const idx = lineText.indexOf(matchText);
  const after = idx >= 0 ? lineText.slice(idx + matchText.length) : lineText;
  const before = idx >= 0 ? lineText.slice(0, idx) : '';

  // Explicit guard patterns
  if (
    /^\s*(?:\?\?|\|\|)\s*(?:throw\b|raise\b|panic!|die\b|exit\b|process\.exit)/.test(after) ||
    /^\s*(?:\.expect\(|\.unwrap\(\))/.test(after) ||
    /\bif\s*\(\s*!/.test(before) && /\b(?:throw|exit|panic|fatal|return\s+err)\b/i.test(after)
  ) {
    return { required: true, reason: 'explicit_guard' };
  }

  // Fallback operators immediately following the read
  const fallbackMatch = after.match(/^\s*(?:\?\?|\|\||\?:|\bor\b|\belse\b|:-|-)\s*(['"`][^'"`]*['"`]|\d+(?:\.\d+)?|true|false)/);
  if (fallbackMatch) {
    return {
      required: false,
      reason: 'has_fallback',
      defaultValue: stripQuotes(fallbackMatch[1]),
    };
  }
  if (/^\s*(?:\?\?|\|\||\?:|\bunwrap_or(?:_else)?\s*\(|\bget_or_else\s*\(|\bunwrap_or_default\s*\()/.test(after)) {
    return { required: false, reason: 'has_fallback' };
  }

  // Optional chaining / existence checks
  if (/^\s*(?:!==?\s*(?:undefined|null|nil|None|''|"")|===\s*(?:undefined|null|nil|None|''|"")|\?\.)/.test(after)) {
    return { required: false, reason: 'guarded_check' };
  }
  if (/\b(?:if|elif|unless|when|typeof)\b/.test(before) && !/\b(?:throw|raise|panic|fatal|exit)\b/i.test(lineText)) {
    return { required: false, reason: 'conditional_branch' };
  }

  return { required: true, reason: 'unconditional_use' };
}

export function stripQuotes(val) {
  if (!val) return undefined;
  const s = val.trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'")) || (s.startsWith('`') && s.endsWith('`'))) {
    return s.slice(1, -1);
  }
  return s;
}

/**
 * Helper to create a normalized ConfigRead record.
 */
export function makeRead({
  name,
  file,
  line,
  language,
  pattern,
  required = true,
  reason = 'unconditional_use',
  typeHint = 'string',
  defaultValue = undefined,
}) {
  return {
    name,
    file,
    line,
    language,
    pattern,
    required,
    reason,
    typeHint,
    ...(defaultValue !== undefined ? { defaultValue } : {}),
  };
}

/**
 * Helper to create a normalized DynamicRead record.
 */
export function makeDynamicRead({ file, line, language, expression }) {
  return {
    file,
    line,
    language,
    expression: expression.trim().slice(0, 140),
  };
}

/**
 * Run a list of regex rules against comment-stripped code.
 * Each rule: { patternName, regex, nameGroup=1, fallbackGroup=null, isOptional=false, isGuard=false, isDynamic=false, typeHint=null }
 */
export function runRegexRules({ code, rawLines, file, language, rules }) {
  const reads = [];
  const dynamicReads = [];

  for (const rule of rules) {
    const re = new RegExp(rule.regex.source, rule.regex.flags.includes('g') ? rule.regex.flags : rule.regex.flags + 'g');
    let m;
    while ((m = re.exec(code)) !== null) {
      const line = lineAt(code, m.index);
      const rawLine = getLine(rawLines, line);

      if (rule.isDynamic) {
        dynamicReads.push(makeDynamicRead({
          file,
          line,
          language,
          expression: m[0],
        }));
        continue;
      }

      const rawName = m[rule.nameGroup ?? 1];
      if (!rawName) continue;
      const name = rawName.trim();
      if (!ENV_NAME_RE.test(name)) continue;
      if (rule.filter && !rule.filter(name, m, rawLine)) continue;

      const hasFallbackFromGroup = rule.fallbackGroup != null && m[rule.fallbackGroup] !== undefined && m[rule.fallbackGroup].trim() !== '';
      const hasFallback = Boolean(rule.isOptional || hasFallbackFromGroup);
      const inferred = inferRequirednessFromLine(rawLine, m[0], hasFallback, Boolean(rule.isGuard));
      const defaultValue = hasFallbackFromGroup ? stripQuotes(m[rule.fallbackGroup]) : inferred.defaultValue;
      const typeHint = rule.typeHint || inferTypeHint(name, rawLine);

      reads.push(makeRead({
        name,
        file,
        line,
        language,
        pattern: rule.patternName,
        required: inferred.required,
        reason: inferred.reason,
        typeHint,
        defaultValue,
      }));
    }
  }

  return { reads, dynamicReads };
}
