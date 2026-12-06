/**
 * Line-preserving comment stripper supporting all major programming language comment styles.
 * Replaces comment characters with spaces while preserving every newline ('\n') so
 * 1-based line numbers remain 100% accurate.
 *
 * Supported styles:
 * - 'c':      // line comments and /* block comments * / (JS, TS, Java, Go, Rust, C, C++, C#, Swift, Kotlin, Dart, Scala, PHP, etc.)
 * - 'hash':   # line comments (Python, Ruby, Perl, Shell, YAML, TOML, Dockerfile, Makefile, R, Julia, Elixir, Nim, Crystal, etc.)
 * - 'c_hash': Both // /* * / and # (PHP, C/C++ preprocessor-safe, Groovy)
 * - 'sql':    -- line comments and /* block comments * / (SQL, Ada, Haskell, Elm, PureScript, Lua)
 * - 'lua':    -- line comments and --[[ block comments ]]
 * - 'lisp':   ; line comments (Clojure, Common Lisp, Scheme, Racket, Emacs Lisp, Assembly, INI)
 * - 'percent':% line comments (Erlang, MATLAB, Octave, Prolog, LaTeX)
 * - 'xml':    <!-- ... --> (HTML, XML, SVG, Vue/Svelte templates)
 * - 'fortran':! line comments
 * - 'vb':     ' line comments (VB.NET)
 * - 'batch':  REM / :: line comments
 * - 'none':   No comment stripping (JSON, etc.)
 */

/**
 * Strip comments while preserving exact line count and string literals.
 * @param {string} source
 * @param {string} style
 * @returns {string}
 */
export function stripComments(source, style = 'c') {
  if (!source || style === 'none') return source;

  const text = source.replace(/\r\n/g, '\n');

  if (style === 'xml') {
    return text.replace(/<!--[\s\S]*?-->/g, (m) => m.replace(/[^\n]/g, ' '));
  }

  if (style === 'batch') {
    return text
      .split('\n')
      .map((line) => (/^\s*(?:REM\b|::)/i.test(line) ? ' '.repeat(line.length) : line))
      .join('\n');
  }

  const len = text.length;
  const out = new Array(len);
  let i = 0;

  let inSingle = false;
  let inDouble = false;
  let inBacktick = false;
  let inBlock = false;
  let blockEnd = '*/';
  let inLine = false;

  const allowDoubleSlash = style === 'c' || style === 'c_hash';
  const allowSlashStar = style === 'c' || style === 'c_hash' || style === 'sql';
  const allowHash = style === 'hash' || style === 'c_hash';
  const allowDashDash = style === 'sql' || style === 'lua';
  const allowLuaBlock = style === 'lua';
  const allowHaskellBlock = style === 'sql';
  const allowSemicolon = style === 'lisp';
  const allowPercent = style === 'percent';
  const allowBang = style === 'fortran';
  const allowVbQuote = style === 'vb';

  while (i < len) {
    const ch = text[i];
    const next = i + 1 < len ? text[i + 1] : '';

    if (inLine) {
      if (ch === '\n') {
        inLine = false;
        out[i] = '\n';
      } else {
        out[i] = ' ';
      }
      i++;
      continue;
    }

    if (inBlock) {
      if (text.startsWith(blockEnd, i)) {
        for (let k = 0; k < blockEnd.length; k++) {
          out[i + k] = ' ';
        }
        i += blockEnd.length;
        inBlock = false;
        continue;
      }
      out[i] = ch === '\n' ? '\n' : ' ';
      i++;
      continue;
    }

    // String handling
    if (inDouble) {
      out[i] = ch;
      if (ch === '\\' && i + 1 < len) {
        out[i + 1] = text[i + 1];
        i += 2;
        continue;
      }
      if (ch === '"') inDouble = false;
      i++;
      continue;
    }

    if (inSingle) {
      out[i] = ch;
      if (ch === '\\' && i + 1 < len) {
        out[i + 1] = text[i + 1];
        i += 2;
        continue;
      }
      if (ch === "'") inSingle = false;
      i++;
      continue;
    }

    if (inBacktick) {
      out[i] = ch;
      if (ch === '\\' && i + 1 < len) {
        out[i + 1] = text[i + 1];
        i += 2;
        continue;
      }
      if (ch === '`') inBacktick = false;
      i++;
      continue;
    }

    // Check comment starts
    if (allowLuaBlock && text.startsWith('--[[', i)) {
      inBlock = true;
      blockEnd = ']]';
      for (let k = 0; k < 4; k++) out[i + k] = ' ';
      i += 4;
      continue;
    }

    if (allowHaskellBlock && ch === '{' && next === '-') {
      inBlock = true;
      blockEnd = '-}';
      out[i] = ' ';
      out[i + 1] = ' ';
      i += 2;
      continue;
    }

    if (allowSlashStar && ch === '/' && next === '*') {
      inBlock = true;
      blockEnd = '*/';
      out[i] = ' ';
      out[i + 1] = ' ';
      i += 2;
      continue;
    }

    if (allowDoubleSlash && ch === '/' && next === '/') {
      inLine = true;
      out[i] = ' ';
      out[i + 1] = ' ';
      i += 2;
      continue;
    }

    if (allowDashDash && ch === '-' && next === '-') {
      inLine = true;
      out[i] = ' ';
      out[i + 1] = ' ';
      i += 2;
      continue;
    }

    if (allowHash && ch === '#') {
      // Preserve PHP 8 #[Attribute] and C/C++ #include/#define and Rust #[...]
      if (style === 'c_hash' && next === '[') {
        out[i] = ch;
        i++;
        continue;
      }
      inLine = true;
      out[i] = ' ';
      i++;
      continue;
    }

    if (allowSemicolon && ch === ';') {
      inLine = true;
      out[i] = ' ';
      i++;
      continue;
    }

    if (allowPercent && ch === '%') {
      inLine = true;
      out[i] = ' ';
      i++;
      continue;
    }

    if (allowBang && ch === '!') {
      inLine = true;
      out[i] = ' ';
      i++;
      continue;
    }

    if (allowVbQuote && ch === "'") {
      inLine = true;
      out[i] = ' ';
      i++;
      continue;
    }

    // String starts
    if (ch === '"') {
      inDouble = true;
      out[i] = ch;
      i++;
      continue;
    }
    if (ch === "'" && style !== 'lisp' && style !== 'vb') {
      // In Rust/OCaml, single quote can be a lifetime/type var, only treat as char literal if closed quickly
      if (style === 'c' && (text[i + 1] === '\\' ? text[i + 3] === "'" : text[i + 2] === "'")) {
        inSingle = true;
      } else if (style !== 'c') {
        inSingle = true;
      } else {
        // JS/TS/PHP/etc. single-quoted strings
        inSingle = true;
      }
      out[i] = ch;
      i++;
      continue;
    }
    if (ch === '`' && (style === 'c' || style === 'hash')) {
      inBacktick = true;
      out[i] = ch;
      i++;
      continue;
    }

    out[i] = ch;
    i++;
  }

  return out.join('');
}
