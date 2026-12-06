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
 * Scanner for Python, Pydantic BaseSettings, Django, FastAPI, Flask, Starlette,
 * python-decouple, environs, Dynaconf, Airflow, Cython, Mojo, and Jupyter Notebooks (.ipynb).
 */
export function scanPython({ content, file, language }) {
  let source = content;
  if (language === 'jupyter') {
    source = extractNotebookCode(content);
  }

  const cleaned = stripComments(source, 'hash');
  const rawLines = source.replace(/\r\n/g, '\n').split('\n');
  const reads = [];
  const dynamicReads = [];

  let m;

  // 1. os.environ["X"] / os.environ['X'] -> required
  const environSubRe = /\bos\.environ\s*\[\s*(['"])([A-Za-z_][A-Za-z0-9_.-]*)\1\s*\]/g;
  while ((m = environSubRe.exec(cleaned)) !== null) {
    const name = m[2];
    const line = lineAt(cleaned, m.index);
    const rawLine = getLine(rawLines, line);
    const inferred = inferRequirednessFromLine(rawLine, m[0]);
    reads.push(makeRead({
      name,
      file,
      line,
      language,
      pattern: 'os_environ_subscript',
      required: inferred.required,
      reason: inferred.reason,
      typeHint: inferTypeHint(name, rawLine),
      defaultValue: inferred.defaultValue,
    }));
  }

  // 2. Dynamic os.environ[key]
  const environDynRe = /\bos\.environ\s*\[\s*([^'"\s\]][^\]]*)\]/g;
  while ((m = environDynRe.exec(cleaned)) !== null) {
    dynamicReads.push(makeDynamicRead({ file, line: lineAt(cleaned, m.index), language, expression: m[0] }));
  }

  // 3. os.getenv("X") / os.getenv("X", default) / os.environ.get("X", default)
  const getenvRe = /\b(?:os\.getenv|os\.environ\.get)\s*\(\s*(['"])([A-Za-z_][A-Za-z0-9_.-]*)\1(?:\s*,\s*(?:default\s*=\s*)?([^)]+))?\s*\)/g;
  while ((m = getenvRe.exec(cleaned)) !== null) {
    const name = m[2];
    const defArg = m[3]?.trim();
    const line = lineAt(cleaned, m.index);
    const rawLine = getLine(rawLines, line);
    const hasExplicitDefault = defArg !== undefined && defArg !== 'None';
    const inferred = inferRequirednessFromLine(rawLine, m[0], hasExplicitDefault);
    reads.push(makeRead({
      name,
      file,
      line,
      language,
      pattern: 'os_getenv',
      required: inferred.required,
      reason: inferred.reason,
      typeHint: inferTypeHint(name, rawLine),
      defaultValue: hasExplicitDefault ? stripQuotes(defArg) : inferred.defaultValue,
    }));
  }

  // 4. Dynamic os.getenv(var) / os.environ.get(var)
  const getenvDynRe = /\b(?:os\.getenv|os\.environ\.get)\s*\(\s*([^'"\s)][^,)]*)/g;
  while ((m = getenvDynRe.exec(cleaned)) !== null) {
    dynamicReads.push(makeDynamicRead({ file, line: lineAt(cleaned, m.index), language, expression: m[0] + ')' }));
  }

  // 5. django-environ / environs: env("X"), env.bool("X", default=...), env.int("X"), env.str("X"), env.list("X"), env.url("X")
  const envLibRe = /\benv(?:\.(str|int|float|bool|list|dict|json|url|db_url|cache_url|path|decimal))?\s*\(\s*(['"])([A-Z][A-Z0-9_]{1,})\2(?:\s*,\s*([^)]+))?\s*\)/g;
  while ((m = envLibRe.exec(cleaned)) !== null) {
    const method = m[1] || 'str';
    const name = m[3];
    const args = m[4] || '';
    const line = lineAt(cleaned, m.index);
    const rawLine = getLine(rawLines, line);
    const hasDefault = /\bdefault\s*=/.test(args) || (args.trim() !== '' && !/^[a-z_]+\s*=/.test(args.trim()));
    const typeMap = {
      str: 'string', int: 'number', float: 'number', decimal: 'number',
      bool: 'boolean', list: 'list', dict: 'json', json: 'json',
      url: 'url', db_url: 'url', cache_url: 'url', path: 'string',
    };
    reads.push(makeRead({
      name,
      file,
      line,
      language,
      pattern: 'python_env_helper',
      required: !hasDefault,
      reason: hasDefault ? 'has_fallback' : 'unconditional_use',
      typeHint: typeMap[method] || inferTypeHint(name, rawLine),
    }));
  }

  // 6. python-decouple / Starlette Config: config("X", default=..., cast=...)
  const decoupleRe = /\bconfig\s*\(\s*(['"])([A-Z][A-Z0-9_]{1,})\1(?:\s*,\s*([^)]+))?\s*\)/g;
  while ((m = decoupleRe.exec(cleaned)) !== null) {
    const name = m[2];
    const args = m[3] || '';
    const line = lineAt(cleaned, m.index);
    const rawLine = getLine(rawLines, line);
    const hasDefault = /\bdefault\s*=/.test(args);
    let typeHint = inferTypeHint(name, rawLine);
    if (/\bcast\s*=\s*(?:int|float)\b/.test(args)) typeHint = 'number';
    else if (/\bcast\s*=\s*bool\b/.test(args)) typeHint = 'boolean';
    reads.push(makeRead({
      name,
      file,
      line,
      language,
      pattern: 'python_decouple',
      required: !hasDefault,
      reason: hasDefault ? 'has_fallback' : 'unconditional_use',
      typeHint,
    }));
  }

  // 7. Pydantic BaseSettings class fields
  const pydanticClassRe = /class\s+\w+\s*\([^)]*\bBaseSettings\b[^)]*\)\s*:([\s\S]*?)(?=\n(?:class\s|def\s|\S)|$)/g;
  while ((m = pydanticClassRe.exec(cleaned)) !== null) {
    const body = m[1];
    const bodyOffset = m.index + m[0].indexOf(':') + 1;
    // Detect env_prefix if present
    const prefixMatch = body.match(/env_prefix\s*=\s*(['"])([^'"]*)\1/);
    const envPrefix = prefixMatch ? prefixMatch[2] : '';

    const fieldRe = /^[ \t]+([a-zA-Z_][a-zA-Z0-9_]*)\s*:\s*([^=\n#]+?)(?:\s*=\s*([^\n#]+))?$/gm;
    let fm;
    while ((fm = fieldRe.exec(body)) !== null) {
      const fieldName = fm[1];
      if (fieldName === 'model_config' || fieldName.startsWith('_')) continue;
      const pyType = fm[2].trim();
      const defVal = fm[3]?.trim();
      const envName = (envPrefix + fieldName).toUpperCase();
      if (!ENV_NAME_RE.test(envName)) continue;

      const isOptionalType = /\bOptional\b|\|\s*None\b/.test(pyType);
      const hasDefault = defVal !== undefined && !/^Field\s*\(\s*\.\.\./.test(defVal);
      let typeHint = 'string';
      if (/\b(?:int|float|Decimal)\b/.test(pyType)) typeHint = 'number';
      else if (/\bbool\b/.test(pyType)) typeHint = 'boolean';
      else if (/\b(?:AnyUrl|HttpUrl|PostgresDsn|RedisDsn|AnyHttpUrl)\b/.test(pyType)) typeHint = 'url';
      else if (/\b(?:list|List|tuple|set)\b/.test(pyType)) typeHint = 'list';
      else if (/\b(?:dict|Dict)\b/.test(pyType)) typeHint = 'json';
      else typeHint = inferTypeHint(envName, '');

      reads.push(makeRead({
        name: envName,
        file,
        line: lineAt(cleaned, bodyOffset + fm.index),
        language,
        pattern: 'pydantic_base_settings',
        required: !(hasDefault || isOptionalType),
        reason: hasDefault || isOptionalType ? 'has_fallback' : 'unconditional_use',
        typeHint,
        defaultValue: hasDefault && !defVal.startsWith('Field(') ? stripQuotes(defVal) : undefined,
      }));
    }
  }

  // 8. Mojo: os.getenv / Python.import_module("os").getenv
  if (language === 'mojo') {
    const mojoRe = /\bgetenv\s*\(\s*(['"])([A-Za-z_][A-Za-z0-9_.-]*)\1(?:\s*,\s*([^)]+))?\s*\)/g;
    while ((m = mojoRe.exec(cleaned)) !== null) {
      const name = m[2];
      const hasDefault = Boolean(m[3]?.trim());
      const line = lineAt(cleaned, m.index);
      reads.push(makeRead({
        name,
        file,
        line,
        language,
        pattern: 'mojo_getenv',
        required: !hasDefault,
        reason: hasDefault ? 'has_fallback' : 'unconditional_use',
        typeHint: inferTypeHint(name, getLine(rawLines, line)),
      }));
    }
  }

  return { reads, dynamicReads };
}

function extractNotebookCode(rawJson) {
  try {
    const nb = JSON.parse(rawJson);
    if (!Array.isArray(nb.cells)) return '';
    return nb.cells
      .filter((c) => c && c.cell_type === 'code' && Array.isArray(c.source))
      .map((c) => c.source.join(''))
      .join('\n');
  } catch {
    return '';
  }
}

export const PYTHON_LANGUAGES = [
  { id: 'python', name: 'Python', category: 'backend', extensions: ['.py', '.pyw', '.pyi'], scan: scanPython },
  { id: 'cython', name: 'Cython', category: 'backend', extensions: ['.pyx', '.pxd'], scan: scanPython },
  { id: 'mojo', name: 'Mojo', category: 'systems', extensions: ['.mojo', '.🔥'], scan: scanPython },
  { id: 'jupyter', name: 'Jupyter Notebook', category: 'data', extensions: ['.ipynb'], scan: scanPython },
  { id: 'django', name: 'Django', category: 'framework', filenames: ['manage.py'], scan: scanPython },
  { id: 'fastapi', name: 'FastAPI', category: 'framework', contentHint: /\bFastAPI\b/, scan: scanPython },
  { id: 'flask', name: 'Flask', category: 'framework', contentHint: /\bFlask\s*\(/, scan: scanPython },
  { id: 'pydantic', name: 'Pydantic Settings', category: 'framework', contentHint: /\bBaseSettings\b/, scan: scanPython },
  { id: 'airflow', name: 'Apache Airflow', category: 'data', contentHint: /\bfrom\s+airflow\b/, scan: scanPython },
];
