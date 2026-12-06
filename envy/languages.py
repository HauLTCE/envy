"""148-language and environment adapter registry, including Python stdlib AST scanning."""

from __future__ import annotations

import ast
import json
import posixpath
import re
from dataclasses import dataclass, field
from typing import Any, Callable

from .comments import strip_comments

ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_:.-]{0,127}$")

_JSON_HINT_RE = re.compile(r"\b(?:JSON\.parse|json\.loads|json\.Unmarshal|serde_json|from_json|JsonSerializer)\b", re.IGNORECASE)
_URL_HINT_RE = re.compile(r"\b(?:new\s+URL|urlparse|url\.Parse|Url::parse|Uri\.parse|URI\.parse|env\.url)\b", re.IGNORECASE)
_NUM_HINT_RE = re.compile(
    r"\b(?:parseInt|parseFloat|Number\s*\(|BigInt\s*\(|int\s*\(|float\s*\(|strconv\.Atoi|strconv\.ParseInt|"
    r"strconv\.ParseFloat|Integer\.parseInt|Long\.parseLong|Double\.parseDouble|to_i|to_f|int\.fromEnvironment|"
    r"env\.int|env\.float|vm\.envUint|vm\.envInt|parse::<\s*(?:u|i|f)\d+\s*>|GetValue<\s*(?:int|long|double|decimal)\s*>)\b"
)
_BOOL_HINT_RE = re.compile(
    r"\b(?:Boolean\s*\(|env\.bool|strconv\.ParseBool|bool\.fromEnvironment|vm\.envBool|"
    r"parse::<\s*bool\s*>|GetValue<\s*bool\s*>)\b|===?\s*['\"](?:true|false|1|0|yes|no)['\"]",
    re.IGNORECASE,
)
_LIST_HINT_RE = re.compile(r"\.split\s*\(\s*['\"][,;:\s]['\"]\s*\)|\benv\.list\b", re.IGNORECASE)

_GUARD_AFTER_RE = re.compile(r"^\s*(?:\?\?|\|\|)\s*(?:throw\b|raise\b|panic!|die\b|exit\b|process\.exit)|^\s*(?:\.expect\(|\.unwrap\(\))")
_FALLBACK_LIT_RE = re.compile(r"^\s*(?:\?\?|\|\||\?:|\bor\b|\belse\b|:-|-)\s*(['\"`][^'\"`]*['\"`]|\d+(?:\.\d+)?|true|false)")
_FALLBACK_OP_RE = re.compile(r"^\s*(?:\?\?|\|\||\?:|\bunwrap_or(?:_else)?\s*\(|\bget_or_else\s*\(|\bunwrap_or_default\s*\()")
_GUARDED_CHECK_RE = re.compile(r"^\s*(?:!==?\s*(?:undefined|null|nil|None|''|\"\")|===\s*(?:undefined|null|nil|None|''|\"\")|\?\.)")

SHELL_BUILTINS: frozenset[str] = frozenset({
    "PATH", "HOME", "USER", "SHELL", "PWD", "OLDPWD", "IFS", "UID", "EUID", "PPID",
    "RANDOM", "LINENO", "SECONDS", "BASH_SOURCE", "BASH_VERSION", "ZSH_VERSION",
    "SHLVL", "TERM", "LANG", "LC_ALL", "TMPDIR", "HOSTNAME", "OSTYPE", "MACHTYPE",
    "FUNCNAME", "PIPESTATUS", "REPLY", "OPTARG", "OPTIND", "COLUMNS", "LINES",
    "PS1", "PS2", "PS4", "STATUS", "ARGV", "ARGC",
})


def line_at(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def strip_quotes(val: str | None) -> str | None:
    if val is None:
        return None
    s = val.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"', "`"):
        return s[1:-1]
    return s


def infer_type_hint(name: str, context_line: str = "") -> str:
    ctx = context_line or ""
    if _JSON_HINT_RE.search(ctx):
        return "json"
    if _URL_HINT_RE.search(ctx):
        return "url"
    if _NUM_HINT_RE.search(ctx) or re.search(r"(?:^|[^A-Za-z0-9_])\+\s*(?:process\.env|import\.meta\.env|Bun\.env)", ctx):
        return "number"
    if _BOOL_HINT_RE.search(ctx):
        return "boolean"
    if _LIST_HINT_RE.search(ctx):
        return "list"

    upper = name.upper()
    if re.search(r"(?:_URL|_URI|_ENDPOINT|_WEBHOOK|_DSN|_ORIGIN|_HOST_URL)$", upper) or upper in ("DATABASE_URL", "REDIS_URL"):
        return "url"
    if re.search(r"(?:_PORT|_TIMEOUT|_MS|_SECONDS|_TTL|_LIMIT|_MAX|_MIN|_COUNT|_RETRIES|_WORKERS|_THREADS|_SIZE|_CONCURRENCY)$", upper) or upper == "PORT":
        return "number"
    if re.search(r"^(?:IS_|HAS_|ENABLE_|DISABLE_|USE_|ALLOW_|DEBUG|VERBOSE|FEATURE_)|(?:_ENABLED|_DISABLED|_DEBUG|_FLAG|_MODE_STRICT)$", upper):
        return "boolean"
    if re.search(r"(?:_LIST|_URLS|_HOSTS|_ORIGINS|_DOMAINS|_IDS|_SCOPES|_ROLES|_IPS)$", upper):
        return "list"
    if re.search(r"(?:_JSON|_CONFIG_JSON)$", upper):
        return "json"
    return "string"


def infer_requiredness_from_line(
    line_text: str,
    match_text: str,
    pattern_has_fallback: bool = False,
    pattern_is_guard: bool = False,
) -> tuple[bool, str, str | None]:
    if pattern_is_guard:
        return True, "explicit_guard", None
    if pattern_has_fallback:
        return False, "has_fallback", None

    idx = line_text.find(match_text)
    after = line_text[idx + len(match_text):] if idx >= 0 else line_text
    before = line_text[:idx] if idx >= 0 else ""

    if _GUARD_AFTER_RE.search(after) or (re.search(r"\bif\s*\(\s*!", before) and re.search(r"\b(?:throw|exit|panic|fatal|return\s+err)\b", after, re.IGNORECASE)):
        return True, "explicit_guard", None

    m = _FALLBACK_LIT_RE.search(after)
    if m:
        return False, "has_fallback", strip_quotes(m.group(1))
    if _FALLBACK_OP_RE.search(after):
        return False, "has_fallback", None
    if _GUARDED_CHECK_RE.search(after):
        return False, "guarded_check", None
    if re.search(r"\b(?:if|elif|unless|when|typeof)\b", before) and not re.search(r"\b(?:throw|raise|panic|fatal|exit)\b", line_text, re.IGNORECASE):
        return False, "conditional_branch", None

    return True, "unconditional_use", None


def make_read(
    *,
    name: str,
    file: str,
    line: int,
    language: str,
    pattern: str,
    required: bool = True,
    reason: str = "unconditional_use",
    type_hint: str = "string",
    default_value: str | None = None,
) -> dict[str, Any]:
    rec: dict[str, Any] = {
        "name": name,
        "file": file,
        "line": line,
        "language": language,
        "pattern": pattern,
        "required": required,
        "reason": reason,
        "typeHint": type_hint,
    }
    if default_value is not None:
        rec["defaultValue"] = default_value
    return rec


def make_dynamic_read(*, file: str, line: int, language: str, expression: str) -> dict[str, Any]:
    return {
        "file": file,
        "line": line,
        "language": language,
        "expression": expression.strip()[:140],
    }


@dataclass
class RegexRule:
    pattern_name: str
    regex: re.Pattern[str]
    name_group: int = 1
    fallback_group: int | None = None
    is_optional: bool = False
    is_guard: bool = False
    is_dynamic: bool = False
    type_hint: str | None = None
    filter_fn: Callable[[str], bool] | None = None


def run_regex_rules(
    *,
    code: str,
    raw_lines: list[str],
    file: str,
    language: str,
    rules: list[RegexRule],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    reads: list[dict[str, Any]] = []
    dynamic_reads: list[dict[str, Any]] = []

    for rule in rules:
        for m in rule.regex.finditer(code):
            line = line_at(code, m.start())
            raw_line = raw_lines[line - 1] if 0 < line <= len(raw_lines) else ""
            if rule.is_dynamic:
                dynamic_reads.append(make_dynamic_read(file=file, line=line, language=language, expression=m.group(0)))
                continue

            raw_name = m.group(rule.name_group)
            if not raw_name:
                continue
            name = raw_name.strip()
            if not ENV_NAME_RE.match(name):
                continue
            if rule.filter_fn and not rule.filter_fn(name):
                continue

            fb_val = None
            has_fb_group = False
            if rule.fallback_group is not None and rule.fallback_group <= len(m.groups()):
                g = m.group(rule.fallback_group)
                if g is not None and g.strip() != "":
                    has_fb_group = True
                    fb_val = strip_quotes(g)

            has_fb = bool(rule.is_optional or has_fb_group)
            req, reason, inferred_def = infer_requiredness_from_line(raw_line, m.group(0), has_fb, rule.is_guard)
            default_val = fb_val if has_fb_group else inferred_def
            th = rule.type_hint or infer_type_hint(name, raw_line)

            reads.append(make_read(
                name=name,
                file=file,
                line=line,
                language=language,
                pattern=rule.pattern_name,
                required=req,
                reason=reason,
                type_hint=th,
                default_value=default_val,
            ))

    return reads, dynamic_reads


def _make_rule_scanner(comment_style: str, rules: list[RegexRule]) -> Callable[[str, str, str], tuple[list[dict[str, Any]], list[dict[str, Any]]]]:
    def _scan(content: str, file: str, language: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        code = strip_comments(content, comment_style)
        raw_lines = content.replace("\r\n", "\n").split("\n")
        return run_regex_rules(code=code, raw_lines=raw_lines, file=file, language=language, rules=rules)

    return _scan


# ---------------------------------------------------------------------------
# Deep JS / TS Scanner
# ---------------------------------------------------------------------------

def _split_top_level_commas(text: str) -> list[str]:
    parts: list[str] = []
    cur: list[str] = []
    depth = 0
    in_s = in_d = in_b = False
    for ch in text:
        if ch == "'" and not in_d and not in_b:
            in_s = not in_s
        elif ch == '"' and not in_s and not in_b:
            in_d = not in_d
        elif ch == "`" and not in_s and not in_d:
            in_b = not in_b
        elif not in_s and not in_d and not in_b:
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
            elif ch == "," and depth == 0:
                parts.append("".join(cur))
                cur = []
                continue
        cur.append(ch)
    if cur:
        parts.append("".join(cur))
    return parts


def scan_jsts(content: str, file: str, language: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    comment_style = "hash" if language in ("coffeescript", "livescript") else "c"
    cleaned = strip_comments(content, comment_style)
    raw_lines = content.replace("\r\n", "\n").split("\n")
    reads: list[dict[str, Any]] = []
    dynamic_reads: list[dict[str, Any]] = []

    env_aliases: set[str] = set()
    for m in re.finditer(r"\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:globalThis\.)?(?:process\.env|import\.meta\.env|Bun\.env)\b", cleaned):
        env_aliases.add(m.group(1))
    for m in re.finditer(r"\b(?:const|let|var)\s*\{\s*env(?:\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*))?\s*\}\s*=\s*process\b", cleaned):
        env_aliases.add(m.group(1) or "env")

    # 1. Direct member access
    for m in re.finditer(r"\b(?:globalThis\.)?(process\.env|import\.meta\.env|Bun\.env)\.([A-Za-z_][A-Za-z0-9_]*)\b", cleaned):
        src_obj, name = m.group(1), m.group(2)
        line = line_at(cleaned, m.start())
        raw_line = raw_lines[line - 1] if 0 < line <= len(raw_lines) else ""
        req, reason, def_val = infer_requiredness_from_line(raw_line, m.group(0))
        pat = "import_meta_env" if src_obj == "import.meta.env" else ("bun_env" if src_obj == "Bun.env" else "member_access")
        reads.append(make_read(
            name=name, file=file, line=line, language=language, pattern=pat,
            required=req, reason=reason, type_hint=infer_type_hint(name, raw_line), default_value=def_val,
        ))

    # 2. Static bracket access
    for m in re.finditer(r"\b(?:globalThis\.)?(process\.env|import\.meta\.env|Bun\.env)\s*\[\s*(['\"`])([A-Za-z_][A-Za-z0-9_.-]*)\2\s*\]", cleaned):
        name = m.group(3)
        line = line_at(cleaned, m.start())
        raw_line = raw_lines[line - 1] if 0 < line <= len(raw_lines) else ""
        req, reason, def_val = infer_requiredness_from_line(raw_line, m.group(0))
        reads.append(make_read(
            name=name, file=file, line=line, language=language, pattern="bracket_access",
            required=req, reason=reason, type_hint=infer_type_hint(name, raw_line), default_value=def_val,
        ))

    # 3. Dynamic bracket access
    for m in re.finditer(r"\b(?:globalThis\.)?(process\.env|import\.meta\.env|Bun\.env)\s*\[\s*([^\]'\"]+?)\s*\]", cleaned):
        expr = m.group(2).strip()
        if re.match(r"^`[^`$]+`$", expr):
            continue
        dynamic_reads.append(make_dynamic_read(file=file, line=line_at(cleaned, m.start()), language=language, expression=m.group(0)))

    # 4. Destructuring
    for m in re.finditer(r"\b(?:const|let|var)\s*\{([^}]+)\}\s*=\s*(?:globalThis\.)?(process\.env|import\.meta\.env|Bun\.env)\b", cleaned):
        block = m.group(1)
        base_offset = m.start() + m.group(0).find("{") + 1
        cursor = 0
        for part in _split_top_level_commas(block):
            idx = block.find(part, cursor)
            cursor = idx + len(part)
            trimmed = part.strip()
            if not trimmed or trimmed.startswith("..."):
                continue
            im = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)(?:\s*:\s*[A-Za-z_$][A-Za-z0-9_$]*)?(?:\s*=\s*([\s\S]+))?$", trimmed)
            if not im:
                continue
            name = im.group(1)
            def_expr = im.group(2).strip() if im.group(2) is not None else None
            line = line_at(cleaned, base_offset + max(0, idx))
            raw_line = raw_lines[line - 1] if 0 < line <= len(raw_lines) else ""
            has_fb = def_expr is not None
            reads.append(make_read(
                name=name, file=file, line=line, language=language, pattern="destructuring",
                required=not has_fb, reason="has_fallback" if has_fb else "unconditional_use",
                type_hint=infer_type_hint(name, raw_line),
                default_value=strip_quotes(def_expr) if has_fb else None,
            ))

    # 5. Aliased reads (with negative lookbehind so process.env.X is not double-counted)
    for alias in env_aliases:
        esc = re.escape(alias)
        for m in re.finditer(rf"(?<!\.)\b{esc}\.([A-Za-z_][A-Za-z0-9_]*)\b", cleaned):
            name = m.group(1)
            line = line_at(cleaned, m.start())
            raw_line = raw_lines[line - 1] if 0 < line <= len(raw_lines) else ""
            req, reason, def_val = infer_requiredness_from_line(raw_line, m.group(0))
            reads.append(make_read(
                name=name, file=file, line=line, language=language, pattern="alias_access",
                required=req, reason=reason, type_hint=infer_type_hint(name, raw_line), default_value=def_val,
            ))

    # 6. Deno, SvelteKit, NestJS, Convict, Envalid
    for m in re.finditer(r"\bDeno\.env\.get\s*\(\s*(['\"`])([A-Za-z_][A-Za-z0-9_.-]*)\1\s*\)", cleaned):
        name = m.group(2)
        line = line_at(cleaned, m.start())
        raw_line = raw_lines[line - 1] if 0 < line <= len(raw_lines) else ""
        req, reason, def_val = infer_requiredness_from_line(raw_line, m.group(0))
        reads.append(make_read(name=name, file=file, line=line, language=language, pattern="deno_env_get", required=req, reason=reason, type_hint=infer_type_hint(name, raw_line), default_value=def_val))
    for m in re.finditer(r"\bDeno\.env\.get\s*\(\s*([^'\"`\s)][^)]*)\)", cleaned):
        dynamic_reads.append(make_dynamic_read(file=file, line=line_at(cleaned, m.start()), language=language, expression=m.group(0)))

    for m in re.finditer(r"import\s*\{([^}]+)\}\s*from\s*['\"]\$env/(static|dynamic)/(private|public)['\"]", cleaned):
        kind = m.group(2)
        line = line_at(cleaned, m.start())
        for item in (s.strip() for s in m.group(1).split(",") if s.strip()):
            name = re.split(r"\s+as\s+", item)[0].strip()
            if kind == "dynamic" and name == "env":
                continue
            if ENV_NAME_RE.match(name):
                reads.append(make_read(name=name, file=file, line=line, language=language, pattern="sveltekit_env_import", required=(kind == "static"), reason="unconditional_use" if kind == "static" else "has_fallback", type_hint=infer_type_hint(name)))

    for m in re.finditer(r"\b[A-Za-z_$][\w$]*\.(getOrThrow|get)\s*(?:<[^>]+>)?\s*\(\s*(['\"])([A-Z][A-Z0-9_]{1,})\2(?:\s*,\s*([^)]+))?\s*\)", cleaned):
        method, name, def_val = m.group(1), m.group(3), m.group(4)
        line = line_at(cleaned, m.start())
        raw_line = raw_lines[line - 1] if 0 < line <= len(raw_lines) else ""
        is_guard = method == "getOrThrow"
        has_fb = (not is_guard) and (def_val is not None)
        req, reason, inf_def = infer_requiredness_from_line(raw_line, m.group(0), has_fb, is_guard)
        reads.append(make_read(name=name, file=file, line=line, language=language, pattern="nestjs_get_or_throw" if is_guard else "nestjs_config_get", required=req, reason=reason, type_hint=infer_type_hint(name, raw_line), default_value=strip_quotes(def_val) if has_fb else inf_def))

    for m in re.finditer(r"\benv\s*:\s*(['\"])([A-Z][A-Z0-9_]{1,})\1", cleaned):
        name = m.group(2)
        line = line_at(cleaned, m.start())
        raw_line = raw_lines[line - 1] if 0 < line <= len(raw_lines) else ""
        window = cleaned[max(0, m.start() - 80):min(len(cleaned), m.start() + 120)]
        has_def = bool(re.search(r"\bdefault\s*:\s*(?!null\b|undefined\b)", window))
        reads.append(make_read(name=name, file=file, line=line, language=language, pattern="convict_schema", required=not has_def, reason="has_fallback" if has_def else "unconditional_use", type_hint=infer_type_hint(name, raw_line)))

    for m in re.finditer(r"\bcleanEnv\s*\([^,]+,\s*\{([\s\S]*?)\}\s*\)", cleaned):
        body = m.group(1)
        base_offset = m.start() + m.group(0).find("{") + 1
        type_map = {"str": "string", "num": "number", "port": "number", "bool": "boolean", "url": "url", "email": "string", "host": "string", "json": "json"}
        for em in re.finditer(r"\b([A-Z][A-Z0-9_]{1,})\s*:\s*(str|num|port|bool|url|email|host|json)\s*\(([^)]*)\)", body):
            name, validator, args = em.group(1), em.group(2), em.group(3) or ""
            has_def = bool(re.search(r"\bdefault\s*:", args))
            reads.append(make_read(name=name, file=file, line=line_at(cleaned, base_offset + em.start()), language=language, pattern="envalid_schema", required=not has_def, reason="has_fallback" if has_def else "unconditional_use", type_hint=type_map.get(validator, "string")))

    return reads, dynamic_reads


# ---------------------------------------------------------------------------
# Deep Python AST + Ecosystem Scanner
# ---------------------------------------------------------------------------

def _extract_notebook_code(raw_json: str) -> str:
    try:
        nb = json.loads(raw_json)
        cells = nb.get("cells", [])
        if not isinstance(cells, list):
            return ""
        return "\n".join("".join(c.get("source", [])) for c in cells if isinstance(c, dict) and c.get("cell_type") == "code")
    except Exception:
        return ""


def _const_str(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _const_repr(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and node.value is not None:
        return str(node.value)
    return None


def _is_os_environ(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Attribute)
        and node.attr == "environ"
        and isinstance(node.value, ast.Name)
        and node.value.id == "os"
    )


def scan_python(content: str, file: str, language: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    source = _extract_notebook_code(content) if language == "jupyter" else content
    raw_lines = source.replace("\r\n", "\n").split("\n")
    reads: list[dict[str, Any]] = []
    dynamic_reads: list[dict[str, Any]] = []

    # Try full Python stdlib AST analysis first for .py / .ipynb
    if language not in ("cython", "mojo"):
        try:
            tree = ast.parse(source)
            _walk_python_ast(tree, raw_lines, file, language, reads, dynamic_reads)
            return reads, dynamic_reads
        except SyntaxError:
            pass

    # Fallback regex scan for Cython, Mojo, or syntax-error-tolerant Python files
    cleaned = strip_comments(source, "hash")
    rules = [
        RegexRule("os_environ_subscript", re.compile(r"\bos\.environ\s*\[\s*(['\"])([A-Za-z_][A-Za-z0-9_.-]*)\1\s*\]"), name_group=2),
        RegexRule("os_environ_dyn", re.compile(r"\bos\.environ\s*\[\s*([^'\"\s\]][^\]]*)\]"), is_dynamic=True),
        RegexRule("os_getenv", re.compile(r"\b(?:os\.getenv|os\.environ\.get)\s*\(\s*(['\"])([A-Za-z_][A-Za-z0-9_.-]*)\1(?:\s*,\s*(?:default\s*=\s*)?([^)]+))?\s*\)"), name_group=2, fallback_group=3),
        RegexRule("mojo_getenv", re.compile(r"\bgetenv\s*\(\s*(['\"])([A-Za-z_][A-Za-z0-9_.-]*)\1(?:\s*,\s*([^)]+))?\s*\)"), name_group=2, fallback_group=3),
    ]
    return run_regex_rules(code=cleaned, raw_lines=raw_lines, file=file, language=language, rules=rules)


def _walk_python_ast(
    tree: ast.AST,
    raw_lines: list[str],
    file: str,
    language: str,
    reads: list[dict[str, Any]],
    dynamic_reads: list[dict[str, Any]],
) -> None:
    env_type_map = {
        "str": "string", "int": "number", "float": "number", "decimal": "number",
        "bool": "boolean", "list": "list", "dict": "json", "json": "json",
        "url": "url", "db_url": "url", "cache_url": "url", "path": "string",
    }

    for node in ast.walk(tree):
        # 1. os.environ["X"] / os.environ[dyn]
        if isinstance(node, ast.Subscript) and _is_os_environ(node.value):
            line = getattr(node, "lineno", 1)
            raw_line = raw_lines[line - 1] if 0 < line <= len(raw_lines) else ""
            key = _const_str(node.slice)
            if key and ENV_NAME_RE.match(key):
                reads.append(make_read(
                    name=key, file=file, line=line, language=language,
                    pattern="os_environ_subscript", required=True, reason="unconditional_use",
                    type_hint=infer_type_hint(key, raw_line),
                ))
            else:
                dynamic_reads.append(make_dynamic_read(file=file, line=line, language=language, expression=raw_line.strip() or "os.environ[...]"))

        # 2. Function calls: os.getenv, os.environ.get, env(...), env.int(...), config(...)
        elif isinstance(node, ast.Call):
            line = getattr(node, "lineno", 1)
            raw_line = raw_lines[line - 1] if 0 < line <= len(raw_lines) else ""
            func = node.func

            is_os_getenv = (
                (isinstance(func, ast.Attribute) and func.attr == "getenv" and isinstance(func.value, ast.Name) and func.value.id == "os")
                or (isinstance(func, ast.Attribute) and func.attr == "get" and _is_os_environ(func.value))
            )
            if is_os_getenv and node.args:
                key = _const_str(node.args[0])
                if key and ENV_NAME_RE.match(key):
                    def_node = node.args[1] if len(node.args) >= 2 else next((kw.value for kw in node.keywords if kw.arg == "default"), None)
                    has_def = def_node is not None and not (isinstance(def_node, ast.Constant) and def_node.value is None)
                    req, reason, inf_def = infer_requiredness_from_line(raw_line, key, has_def)
                    reads.append(make_read(
                        name=key, file=file, line=line, language=language,
                        pattern="os_getenv", required=req, reason=reason,
                        type_hint=infer_type_hint(key, raw_line),
                        default_value=_const_repr(def_node) if has_def else inf_def,
                    ))
                else:
                    dynamic_reads.append(make_dynamic_read(file=file, line=line, language=language, expression=raw_line.strip() or "os.getenv(...)"))
                continue

            # django-environ / environs: env("X") / env.bool("X", default=...)
            is_env_call = (
                (isinstance(func, ast.Name) and func.id == "env")
                or (isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id == "env" and func.attr in env_type_map)
            )
            if is_env_call and node.args:
                key = _const_str(node.args[0])
                if key and ENV_NAME_RE.match(key) and key == key.upper():
                    method = func.attr if isinstance(func, ast.Attribute) else "str"
                    def_node = node.args[1] if len(node.args) >= 2 else next((kw.value for kw in node.keywords if kw.arg == "default"), None)
                    has_def = def_node is not None
                    reads.append(make_read(
                        name=key, file=file, line=line, language=language,
                        pattern="python_env_helper", required=not has_def,
                        reason="has_fallback" if has_def else "unconditional_use",
                        type_hint=env_type_map.get(method, infer_type_hint(key, raw_line)),
                        default_value=_const_repr(def_node) if has_def else None,
                    ))
                continue

            # python-decouple / Starlette Config: config("X", default=..., cast=...)
            if isinstance(func, ast.Name) and func.id == "config" and node.args:
                key = _const_str(node.args[0])
                if key and ENV_NAME_RE.match(key) and key == key.upper():
                    def_node = next((kw.value for kw in node.keywords if kw.arg == "default"), None)
                    cast_node = next((kw.value for kw in node.keywords if kw.arg == "cast"), None)
                    has_def = def_node is not None
                    th = infer_type_hint(key, raw_line)
                    if isinstance(cast_node, ast.Name):
                        if cast_node.id in ("int", "float"):
                            th = "number"
                        elif cast_node.id == "bool":
                            th = "boolean"
                    reads.append(make_read(
                        name=key, file=file, line=line, language=language,
                        pattern="python_decouple", required=not has_def,
                        reason="has_fallback" if has_def else "unconditional_use",
                        type_hint=th,
                        default_value=_const_repr(def_node) if has_def else None,
                    ))

        # 3. Pydantic BaseSettings subclasses
        elif isinstance(node, ast.ClassDef):
            is_base_settings = any(
                (isinstance(b, ast.Name) and b.id == "BaseSettings")
                or (isinstance(b, ast.Attribute) and b.attr == "BaseSettings")
                for b in node.bases
            )
            if not is_base_settings:
                continue

            env_prefix = ""
            for stmt in node.body:
                if isinstance(stmt, ast.Assign):
                    for target in stmt.targets:
                        if isinstance(target, ast.Name) and target.id == "model_config" and isinstance(stmt.value, ast.Call):
                            for kw in stmt.value.keywords:
                                if kw.arg == "env_prefix":
                                    p = _const_str(kw.value)
                                    if p:
                                        env_prefix = p

            for stmt in node.body:
                if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                    fname = stmt.target.id
                    if fname == "model_config" or fname.startswith("_"):
                        continue
                    env_name = (env_prefix + fname).upper()
                    if not ENV_NAME_RE.match(env_name):
                        continue
                    ann_src = ast.unparse(stmt.annotation) if hasattr(ast, "unparse") else ""
                    is_opt_ann = "Optional" in ann_src or "| None" in ann_src
                    has_def = stmt.value is not None
                    if isinstance(stmt.value, ast.Call) and stmt.value.args and isinstance(stmt.value.args[0], ast.Constant) and stmt.value.args[0].value is Ellipsis:
                        has_def = False

                    th = "string"
                    if re.search(r"\b(?:int|float|Decimal)\b", ann_src):
                        th = "number"
                    elif re.search(r"\bbool\b", ann_src):
                        th = "boolean"
                    elif re.search(r"\b(?:AnyUrl|HttpUrl|PostgresDsn|RedisDsn|AnyHttpUrl)\b", ann_src):
                        th = "url"
                    elif re.search(r"\b(?:list|List|tuple|set)\b", ann_src):
                        th = "list"
                    elif re.search(r"\b(?:dict|Dict)\b", ann_src):
                        th = "json"
                    else:
                        th = infer_type_hint(env_name)

                    reads.append(make_read(
                        name=env_name, file=file, line=stmt.lineno, language=language,
                        pattern="pydantic_base_settings",
                        required=not (has_def or is_opt_ann),
                        reason="has_fallback" if (has_def or is_opt_ann) else "unconditional_use",
                        type_hint=th,
                        default_value=_const_repr(stmt.value) if has_def else None,
                    ))


# ---------------------------------------------------------------------------
# Language Adapter Definition & Complete 148-Language Registry
# ---------------------------------------------------------------------------

@dataclass
class LanguageAdapter:
    id: str
    name: str
    category: str
    scan: Callable[[str, str, str], tuple[list[dict[str, Any]], list[dict[str, Any]]]]
    extensions: list[str] = field(default_factory=list)
    filenames: list[str] = field(default_factory=list)
    filename_patterns: list[re.Pattern[str]] = field(default_factory=list)
    path_patterns: list[re.Pattern[str]] = field(default_factory=list)
    content_hint: re.Pattern[str] | None = None


def _shell_filter(name: str) -> bool:
    return name not in SHELL_BUILTINS and bool(re.match(r"^[A-Z][A-Z0-9_]{2,}$", name))


_SHELL_RULES = [
    RegexRule("shell_required_param", re.compile(r"\$\{([A-Z][A-Z0-9_]{2,}):\?([^}]*)\}"), is_guard=True, filter_fn=_shell_filter),
    RegexRule("shell_default_param", re.compile(r"\$\{([A-Z][A-Z0-9_]{2,})(?::-|-)([^}]*)\}"), fallback_group=2, filter_fn=_shell_filter),
    RegexRule("shell_braced_var", re.compile(r"\$\{([A-Z][A-Z0-9_]{2,})\}"), filter_fn=_shell_filter),
    RegexRule("shell_var", re.compile(r"\$([A-Z][A-Z0-9_]{2,})\b"), filter_fn=_shell_filter),
]

_ENV_PLACEHOLDER_RULES = [
    RegexRule("placeholder_required", re.compile(r"\$\{([A-Z][A-Z0-9_]{1,}):\?([^}]*)\}"), is_guard=True),
    RegexRule("placeholder_default", re.compile(r"\$\{([A-Z][A-Z0-9_]{1,})(?::-|-)([^}]*)\}"), fallback_group=2),
    RegexRule("placeholder_var", re.compile(r"\$\{([A-Z][A-Z0-9_]{1,})\}")),
]


BUILTIN_LANGUAGES: list[LanguageAdapter] = [
    # --- Web / JS / TS (18) ---
    LanguageAdapter("javascript", "JavaScript", "web", scan_jsts, extensions=[".js", ".mjs", ".cjs"]),
    LanguageAdapter("typescript", "TypeScript", "web", scan_jsts, extensions=[".ts", ".mts", ".cts"]),
    LanguageAdapter("jsx", "React JSX", "web", scan_jsts, extensions=[".jsx"]),
    LanguageAdapter("tsx", "React TSX", "web", scan_jsts, extensions=[".tsx"]),
    LanguageAdapter("vue", "Vue SFC", "web", scan_jsts, extensions=[".vue"]),
    LanguageAdapter("svelte", "Svelte / SvelteKit", "web", scan_jsts, extensions=[".svelte"]),
    LanguageAdapter("astro", "Astro", "web", scan_jsts, extensions=[".astro"]),
    LanguageAdapter("nextjs", "Next.js", "framework", scan_jsts, filenames=["next.config.js", "next.config.mjs", "next.config.ts"]),
    LanguageAdapter("vite", "Vite", "framework", scan_jsts, filenames=["vite.config.js", "vite.config.ts", "vite.config.mjs"]),
    LanguageAdapter("nuxt", "Nuxt", "framework", scan_jsts, filenames=["nuxt.config.js", "nuxt.config.ts"]),
    LanguageAdapter("remix", "Remix", "framework", scan_jsts, filenames=["remix.config.js", "remix.config.ts"]),
    LanguageAdapter("angular", "Angular", "framework", scan_jsts, filenames=["angular.json"]),
    LanguageAdapter("expo", "Expo / React Native", "mobile", scan_jsts, filenames=["app.config.js", "app.config.ts"]),
    LanguageAdapter("nestjs", "NestJS", "framework", scan_jsts, filenames=["nest-cli.json"]),
    LanguageAdapter("deno", "Deno", "runtime", scan_jsts, filenames=["deno.json", "deno.jsonc"]),
    LanguageAdapter("bun", "Bun", "runtime", scan_jsts, filenames=["bunfig.toml"]),
    LanguageAdapter("coffeescript", "CoffeeScript", "web", scan_jsts, extensions=[".coffee"]),
    LanguageAdapter("livescript", "LiveScript", "web", scan_jsts, extensions=[".ls"]),

    # --- Python Ecosystem (9) ---
    LanguageAdapter("python", "Python", "backend", scan_python, extensions=[".py", ".pyw", ".pyi"]),
    LanguageAdapter("cython", "Cython", "backend", scan_python, extensions=[".pyx", ".pxd"]),
    LanguageAdapter("mojo", "Mojo", "systems", scan_python, extensions=[".mojo", ".🔥"]),
    LanguageAdapter("jupyter", "Jupyter Notebook", "data", scan_python, extensions=[".ipynb"]),
    LanguageAdapter("django", "Django", "framework", scan_python, filenames=["manage.py"]),
    LanguageAdapter("fastapi", "FastAPI", "framework", scan_python, content_hint=re.compile(r"\bFastAPI\b")),
    LanguageAdapter("flask", "Flask", "framework", scan_python, content_hint=re.compile(r"\bFlask\s*\(")),
    LanguageAdapter("pydantic", "Pydantic Settings", "framework", scan_python, content_hint=re.compile(r"\bBaseSettings\b")),
    LanguageAdapter("airflow", "Apache Airflow", "data", scan_python, content_hint=re.compile(r"\bfrom\s+airflow\b")),

    # --- Systems, Compiled, Native & Mobile (25) ---
    LanguageAdapter("go", "Go", "systems", _make_rule_scanner("c", [
        RegexRule("go_os_getenv", re.compile(r'\bos\.Getenv\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)')),
        RegexRule("go_os_lookupenv", re.compile(r'\bos\.LookupEnv\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)'), is_optional=True),
        RegexRule("go_os_getenv_dyn", re.compile(r'\bos\.(?:Getenv|LookupEnv)\s*\(\s*([^"\s)][^)]*)\)'), is_dynamic=True),
        RegexRule("go_viper_get", re.compile(r'\bviper\.Get(?:String|Int|Bool|Float64|Duration|StringSlice)?\s*\(\s*"([A-Z][A-Z0-9_.-]*)"\s*\)'), is_optional=True),
        RegexRule("go_env_tag_required", re.compile(r'`[^`]*\b(?:env|envconfig):"([A-Za-z_][A-Za-z0-9_.-]*)(?:,[^"]*required[^"]*)"[^`]*`'), is_guard=True),
        RegexRule("go_env_tag_default", re.compile(r'`[^`]*\b(?:env|envconfig):"([A-Za-z_][A-Za-z0-9_.-]*)"[^`]*\b(?:envDefault|default):"([^"]*)"[^`]*`'), fallback_group=2),
        RegexRule("go_env_tag", re.compile(r'`[^`]*\b(?:env|envconfig):"([A-Za-z_][A-Za-z0-9_.-]*)"[^`]*`')),
    ]), extensions=[".go"]),
    LanguageAdapter("rust", "Rust", "systems", _make_rule_scanner("c", [
        RegexRule("rust_env_macro", re.compile(r'\benv!\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)'), is_guard=True),
        RegexRule("rust_option_env_macro", re.compile(r'\boption_env!\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)'), is_optional=True),
        RegexRule("rust_std_env_var", re.compile(r'\b(?:std::)?env::var(?:_os)?\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)')),
        RegexRule("rust_std_env_dyn", re.compile(r'\b(?:std::)?env::var(?:_os)?\s*\(\s*([^"\s)][^)]*)\)'), is_dynamic=True),
        RegexRule("rust_clap_env", re.compile(r'\benv\s*=\s*"([A-Z][A-Z0-9_.-]*)"'), is_optional=True),
    ]), extensions=[".rs"]),
    LanguageAdapter("c", "C", "systems", _make_rule_scanner("c", [
        RegexRule("c_getenv", re.compile(r'\b(?:secure_getenv|getenv)\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)')),
        RegexRule("c_getenv_dyn", re.compile(r'\b(?:secure_getenv|getenv)\s*\(\s*([^"\s)][^)]*)\)'), is_dynamic=True),
    ]), extensions=[".c", ".h"]),
    LanguageAdapter("cpp", "C++", "systems", _make_rule_scanner("c", [
        RegexRule("cpp_getenv", re.compile(r'\b(?:std::getenv|secure_getenv|getenv|qEnvironmentVariable|qgetenv)\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"(?:\s*,\s*([^)]+))?\s*\)'), fallback_group=2),
        RegexRule("cpp_getenv_dyn", re.compile(r'\b(?:std::getenv|getenv)\s*\(\s*([^"\s)][^)]*)\)'), is_dynamic=True),
    ]), extensions=[".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx"]),
    LanguageAdapter("csharp", "C#", "systems", _make_rule_scanner("c", [
        RegexRule("csharp_env_get", re.compile(r'\bEnvironment\.GetEnvironmentVariable\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"')),
        RegexRule("csharp_env_dyn", re.compile(r'\bEnvironment\.GetEnvironmentVariable\s*\(\s*([^"\s)][^,)]*)'), is_dynamic=True),
        RegexRule("csharp_configuration", re.compile(r'\b(?:_?config(?:uration)?|Configuration)\s*\[\s*"([A-Za-z_][A-Za-z0-9_:.-]*)"\s*\]')),
        RegexRule("csharp_get_value", re.compile(r'\bGetValue\s*<[^>]+>\s*\(\s*"([A-Za-z_][A-Za-z0-9_:.-]*)"(?:\s*,\s*([^)]+))?\s*\)'), fallback_group=2),
        RegexRule("csharp_conn_string", re.compile(r'\bGetConnectionString\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)')),
    ]), extensions=[".cs"]),
    LanguageAdapter("fsharp", "F#", "systems", _make_rule_scanner("c", [
        RegexRule("fsharp_env_get", re.compile(r'\bEnvironment\.GetEnvironmentVariable\s*\(?\s*"([A-Za-z_][A-Za-z0-9_.-]*)"')),
    ]), extensions=[".fs", ".fsx", ".fsi"]),
    LanguageAdapter("vbnet", "VB.NET", "systems", _make_rule_scanner("vb", [
        RegexRule("vb_env_get", re.compile(r'\b(?:Environment\.GetEnvironmentVariable|Environ)\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)', re.IGNORECASE)),
    ]), extensions=[".vb"]),
    LanguageAdapter("swift", "Swift", "mobile", _make_rule_scanner("c", [
        RegexRule("swift_processinfo", re.compile(r'\bProcessInfo\.processInfo\.environment\s*\[\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\]')),
        RegexRule("swift_getenv", re.compile(r'\bgetenv\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)')),
    ]), extensions=[".swift"]),
    LanguageAdapter("objc", "Objective-C", "mobile", _make_rule_scanner("c", [
        RegexRule("objc_processinfo", re.compile(r'\benvironment\s*\[\s*@"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\]')),
        RegexRule("objc_getenv", re.compile(r'\bgetenv\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)')),
    ]), extensions=[".m", ".mm"]),
    LanguageAdapter("zig", "Zig", "systems", _make_rule_scanner("c", [
        RegexRule("zig_getenv", re.compile(r'\b(?:std\.process\.getEnvVarOwned|std\.posix\.getenv|std\.os\.getenv)\s*\([^")]*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)')),
    ]), extensions=[".zig"]),
    LanguageAdapter("nim", "Nim", "systems", _make_rule_scanner("hash", [
        RegexRule("nim_getenv", re.compile(r'\b(?:os\.)?getEnv\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"(?:\s*,\s*([^)]+))?\s*\)'), fallback_group=2),
    ]), extensions=[".nim", ".nims"]),
    LanguageAdapter("dlang", "D", "systems", _make_rule_scanner("c", [
        RegexRule("d_env_get", re.compile(r'\benvironment\.get\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"(?:\s*,\s*([^)]+))?\s*\)'), fallback_group=2),
        RegexRule("d_env_sub", re.compile(r'\benvironment\s*\[\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\]')),
    ]), extensions=[".d"]),
    LanguageAdapter("vlang", "V", "systems", _make_rule_scanner("c", [
        RegexRule("v_getenv_opt", re.compile(r"\bos\.getenv_opt\s*\(\s*'([A-Za-z_][A-Za-z0-9_.-]*)'\s*\)"), is_optional=True),
        RegexRule("v_getenv", re.compile(r"\bos\.getenv\s*\(\s*'([A-Za-z_][A-Za-z0-9_.-]*)'\s*\)")),
    ]), extensions=[".v"]),
    LanguageAdapter("odin", "Odin", "systems", _make_rule_scanner("c", [
        RegexRule("odin_getenv", re.compile(r'\bos\.get_env\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"')),
    ]), extensions=[".odin"]),
    LanguageAdapter("crystal", "Crystal", "systems", _make_rule_scanner("hash", [
        RegexRule("crystal_env_opt", re.compile(r'\bENV\s*\[\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\]\?'), is_optional=True),
        RegexRule("crystal_env_sub", re.compile(r'\bENV\s*\[\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\]')),
        RegexRule("crystal_env_fetch", re.compile(r'\bENV\.fetch\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"(?:\s*,\s*([^)]+))?\s*\)'), fallback_group=2),
    ]), extensions=[".cr"]),
    LanguageAdapter("ada", "Ada", "systems", _make_rule_scanner("sql", [
        RegexRule("ada_env_value", re.compile(r'\b(?:Ada\.)?Environment_Variables\.Value\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"(?:\s*,\s*([^)]+))?\s*\)', re.IGNORECASE), fallback_group=2),
    ]), extensions=[".adb", ".ads"]),
    LanguageAdapter("fortran", "Fortran", "systems", _make_rule_scanner("fortran", [
        RegexRule("fortran_getenv", re.compile(r"\b(?:get_environment_variable|getenv)\s*\(\s*['\"]([A-Za-z_][A-Za-z0-9_.-]*)['\"]", re.IGNORECASE)),
    ]), extensions=[".f90", ".f95", ".f03", ".f08", ".f", ".for"]),
    LanguageAdapter("cobol", "COBOL", "systems", _make_rule_scanner("none", [
        RegexRule("cobol_accept_env", re.compile(r"\bACCEPT\s+\S+\s+FROM\s+ENVIRONMENT\s+['\"]([A-Za-z_][A-Za-z0-9_.-]*)['\"]", re.IGNORECASE)),
    ]), extensions=[".cob", ".cbl", ".cpy"]),
    LanguageAdapter("pascal", "Pascal / Delphi", "systems", _make_rule_scanner("c", [
        RegexRule("pascal_getenv", re.compile(r"\bGetEnvironmentVariable\s*\(\s*'([A-Za-z_][A-Za-z0-9_.-]*)'\s*\)", re.IGNORECASE)),
    ]), extensions=[".pas", ".pp", ".dpr"]),
    LanguageAdapter("hare", "Hare", "systems", _make_rule_scanner("c", [
        RegexRule("hare_getenv", re.compile(r'\bos::getenv\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)')),
    ]), extensions=[".ha"]),
    LanguageAdapter("vala", "Vala", "systems", _make_rule_scanner("c", [
        RegexRule("vala_getenv", re.compile(r'\bEnvironment\.get_variable\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)')),
    ]), extensions=[".vala"]),
    LanguageAdapter("chapel", "Chapel", "systems", _make_rule_scanner("c", [
        RegexRule("chapel_getenv", re.compile(r'\bgetenv\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)')),
    ]), extensions=[".chpl"]),
    LanguageAdapter("cuda", "CUDA", "systems", _make_rule_scanner("c", [
        RegexRule("cuda_getenv", re.compile(r'\b(?:std::)?getenv\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)')),
    ]), extensions=[".cu", ".cuh"]),
    LanguageAdapter("carbon", "Carbon", "systems", _make_rule_scanner("c", [
        RegexRule("carbon_getenv", re.compile(r'\b(?:Os\.)?GetEnv\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)')),
    ]), extensions=[".carbon"]),
    LanguageAdapter("systemverilog", "Verilog / SystemVerilog", "hardware", _make_rule_scanner("c", [
        RegexRule("sv_plusargs", re.compile(r'\$value\$plusargs\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)=')),
    ]), extensions=[".sv", ".svh"]),

    # --- JVM, Functional, Web Backend & Enterprise (28) ---
    LanguageAdapter("java", "Java", "jvm", _make_rule_scanner("c", [
        RegexRule("java_system_getenv", re.compile(r'\bSystem\.getenv\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)')),
        RegexRule("java_system_getenv_dyn", re.compile(r'\bSystem\.getenv\s*\(\s*([^"\s)][^)]*)\)'), is_dynamic=True),
        RegexRule("spring_value", re.compile(r'@Value\s*\(\s*"\$\{([A-Za-z_][A-Za-z0-9_.-]*)(?::([^}]*))?\}"\s*\)'), fallback_group=2),
        RegexRule("quarkus_config", re.compile(r'@ConfigProperty\s*\([^)]*name\s*=\s*"([A-Za-z_][A-Za-z0-9_.-]*)"(?:[^)]*defaultValue\s*=\s*"([^"]*)")?'), fallback_group=2),
    ]), extensions=[".java"]),
    LanguageAdapter("spring", "Spring Boot Properties", "framework", _make_rule_scanner("hash", [
        RegexRule("spring_placeholder", re.compile(r"\$\{([A-Z][A-Z0-9_.-]*)(?::([^}]*))?\}"), fallback_group=2),
    ]), filenames=["application.properties", "bootstrap.properties"]),
    LanguageAdapter("kotlin", "Kotlin", "jvm", _make_rule_scanner("c", [
        RegexRule("kotlin_system_getenv", re.compile(r'\bSystem\.getenv\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)')),
        RegexRule("kotlin_system_getenv_dyn", re.compile(r'\bSystem\.getenv\s*\(\s*([^"\s)][^)]*)\)'), is_dynamic=True),
        RegexRule("kotlin_spring_value", re.compile(r'@Value\s*\(\s*"\$\{([A-Za-z_][A-Za-z0-9_.-]*)(?::([^}]*))?\}"\s*\)'), fallback_group=2),
    ]), extensions=[".kt", ".kts"]),
    LanguageAdapter("scala", "Scala", "jvm", _make_rule_scanner("c", [
        RegexRule("scala_sys_env_get", re.compile(r'\bsys\.env\.get(?:OrElse)?\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"(?:\s*,\s*([^)]+))?\s*\)'), is_optional=True, fallback_group=2),
        RegexRule("scala_sys_env", re.compile(r'\bsys\.env\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)')),
        RegexRule("scala_system_getenv", re.compile(r'\bSystem\.getenv\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)')),
    ]), extensions=[".scala", ".sc"]),
    LanguageAdapter("groovy", "Groovy", "jvm", _make_rule_scanner("c", [
        RegexRule("groovy_getenv", re.compile(r"\bSystem\.getenv\s*\(\s*['\"]([A-Za-z_][A-Za-z0-9_.-]*)['\"]\s*\)")),
        RegexRule("groovy_env_prop", re.compile(r"\benv\.([A-Z][A-Z0-9_]{1,})\b")),
    ]), extensions=[".groovy", ".gradle"]),
    LanguageAdapter("clojure", "Clojure", "jvm", _make_rule_scanner("lisp", [
        RegexRule("clojure_getenv", re.compile(r'\(\s*System/getenv\s+"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)')),
    ]), extensions=[".clj", ".cljs", ".cljc", ".edn"]),
    LanguageAdapter("php", "PHP", "web", _make_rule_scanner("c_hash", [
        RegexRule("php_getenv", re.compile(r"\bgetenv\s*\(\s*['\"]([A-Za-z_][A-Za-z0-9_.-]*)['\"]\s*\)")),
        RegexRule("php_getenv_dyn", re.compile(r"\bgetenv\s*\(\s*(\$[A-Za-z_]\w*)\s*\)"), is_dynamic=True),
        RegexRule("php_superglobal_env", re.compile(r"\$_(?:ENV|SERVER)\s*\[\s*['\"]([A-Z][A-Z0-9_.-]*)['\"]\s*\]")),
        RegexRule("laravel_env", re.compile(r"\benv\s*\(\s*['\"]([A-Z][A-Z0-9_.-]*)['\"](?:\s*,\s*([^)]+))?\s*\)"), fallback_group=2),
    ]), extensions=[".php", ".phtml"]),
    LanguageAdapter("hack", "Hack", "web", _make_rule_scanner("c", [
        RegexRule("hack_getenv", re.compile(r"\bgetenv\s*\(\s*['\"]([A-Za-z_][A-Za-z0-9_.-]*)['\"]\s*\)")),
    ]), extensions=[".hack", ".hh"]),
    LanguageAdapter("ruby", "Ruby", "backend", _make_rule_scanner("hash", [
        RegexRule("ruby_env_fetch", re.compile(r"\bENV\.fetch\s*\(\s*['\"]([A-Za-z_][A-Za-z0-9_.-]*)['\"](?:\s*,\s*([^)]+))?\s*\)"), fallback_group=2),
        RegexRule("ruby_env_sub", re.compile(r"\bENV\s*\[\s*['\"]([A-Za-z_][A-Za-z0-9_.-]*)['\"]\s*\]")),
        RegexRule("ruby_env_dyn", re.compile(r"\bENV\s*\[\s*([^'\"\s\]][^\]]*)\]"), is_dynamic=True),
    ]), extensions=[".rb", ".rake", ".ru"], filenames=["Rakefile", "Gemfile", "Capfile"]),
    LanguageAdapter("erb", "Ruby ERB", "web", _make_rule_scanner("xml", [
        RegexRule("erb_env_fetch", re.compile(r"\bENV\.fetch\s*\(\s*['\"]([A-Za-z_][A-Za-z0-9_.-]*)['\"](?:\s*,\s*([^)]+))?\s*\)"), fallback_group=2),
        RegexRule("erb_env_sub", re.compile(r"\bENV\s*\[\s*['\"]([A-Za-z_][A-Za-z0-9_.-]*)['\"]\s*\]")),
    ]), extensions=[".erb"]),
    LanguageAdapter("perl", "Perl", "scripting", _make_rule_scanner("hash", [
        RegexRule("perl_env", re.compile(r"\$ENV\s*\{\s*['\"]?([A-Za-z_][A-Za-z0-9_.-]*)['\"]?\s*\}")),
    ]), extensions=[".pl", ".pm", ".t"]),
    LanguageAdapter("raku", "Raku", "scripting", _make_rule_scanner("hash", [
        RegexRule("raku_env", re.compile(r"%\*ENV<([A-Za-z_][A-Za-z0-9_.-]*)>")),
        RegexRule("raku_env_sub", re.compile(r"%\*ENV\s*\{\s*['\"]([A-Za-z_][A-Za-z0-9_.-]*)['\"]\s*\}")),
    ]), extensions=[".raku", ".rakumod", ".p6"]),
    LanguageAdapter("dart", "Dart / Flutter", "mobile", _make_rule_scanner("c", [
        RegexRule("dart_platform_env", re.compile(r"\bPlatform\.environment\s*\[\s*['\"]([A-Za-z_][A-Za-z0-9_.-]*)['\"]\s*\]")),
        RegexRule("dart_from_env_str", re.compile(r"\bString\.fromEnvironment\s*\(\s*['\"]([A-Za-z_][A-Za-z0-9_.-]*)['\"](?:[^)]*defaultValue\s*:\s*([^,)]+))?"), fallback_group=2, type_hint="string"),
        RegexRule("dart_from_env_int", re.compile(r"\bint\.fromEnvironment\s*\(\s*['\"]([A-Za-z_][A-Za-z0-9_.-]*)['\"](?:[^)]*defaultValue\s*:\s*([^,)]+))?"), fallback_group=2, type_hint="number"),
        RegexRule("dart_from_env_bool", re.compile(r"\bbool\.fromEnvironment\s*\(\s*['\"]([A-Za-z_][A-Za-z0-9_.-]*)['\"](?:[^)]*defaultValue\s*:\s*([^,)]+))?"), fallback_group=2, type_hint="boolean"),
    ]), extensions=[".dart"]),
    LanguageAdapter("elixir", "Elixir", "functional", _make_rule_scanner("hash", [
        RegexRule("elixir_fetch_env_bang", re.compile(r'\bSystem\.fetch_env!\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)'), is_guard=True),
        RegexRule("elixir_fetch_env", re.compile(r'\bSystem\.fetch_env\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)'), is_optional=True),
        RegexRule("elixir_get_env", re.compile(r'\bSystem\.get_env\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"(?:\s*,\s*([^)]+))?\s*\)'), fallback_group=2),
    ]), extensions=[".ex", ".exs"]),
    LanguageAdapter("erlang", "Erlang", "functional", _make_rule_scanner("percent", [
        RegexRule("erlang_os_getenv", re.compile(r'\bos:getenv\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"(?:\s*,\s*([^)]+))?\s*\)'), fallback_group=2),
    ]), extensions=[".erl", ".hrl"]),
    LanguageAdapter("gleam", "Gleam", "functional", _make_rule_scanner("c", [
        RegexRule("gleam_envoy_get", re.compile(r'\b(?:envoy|os)\.get(?:_env)?\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)')),
    ]), extensions=[".gleam"]),
    LanguageAdapter("haskell", "Haskell", "functional", _make_rule_scanner("sql", [
        RegexRule("haskell_lookup_env", re.compile(r'\blookupEnv\s+"([A-Za-z_][A-Za-z0-9_.-]*)"'), is_optional=True),
        RegexRule("haskell_get_env", re.compile(r'\bgetEnv\s+"([A-Za-z_][A-Za-z0-9_.-]*)"')),
    ]), extensions=[".hs", ".lhs"]),
    LanguageAdapter("ocaml", "OCaml", "functional", _make_rule_scanner("none", [
        RegexRule("ocaml_getenv_opt", re.compile(r'\bSys\.getenv_opt\s+"([A-Za-z_][A-Za-z0-9_.-]*)"'), is_optional=True),
        RegexRule("ocaml_getenv", re.compile(r'\bSys\.getenv\s+"([A-Za-z_][A-Za-z0-9_.-]*)"')),
    ]), extensions=[".ml", ".mli"]),
    LanguageAdapter("purescript", "PureScript", "functional", _make_rule_scanner("sql", [
        RegexRule("purescript_lookup_env", re.compile(r'\b(?:Process\.)?lookupEnv\s+"([A-Za-z_][A-Za-z0-9_.-]*)"'), is_optional=True),
    ]), extensions=[".purs"]),
    LanguageAdapter("rescript", "ReScript / ReasonML", "functional", _make_rule_scanner("c", [
        RegexRule("rescript_env", re.compile(r'\bprocess\.env\["([A-Za-z_][A-Za-z0-9_.-]*)"\]')),
        RegexRule("rescript_env_get", re.compile(r'\bEnv\.get\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)')),
    ]), extensions=[".res", ".resi", ".re"]),
    LanguageAdapter("racket", "Racket", "functional", _make_rule_scanner("lisp", [
        RegexRule("racket_getenv", re.compile(r'\(\s*getenv\s+"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)')),
    ]), extensions=[".rkt"]),
    LanguageAdapter("commonlisp", "Common Lisp", "functional", _make_rule_scanner("lisp", [
        RegexRule("cl_getenv", re.compile(r'\(\s*(?:uiop:getenv|sb-ext:posix-getenv|osicat-posix:getenv|getenv)\s+"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)', re.IGNORECASE)),
    ]), extensions=[".lisp", ".lsp", ".cl"]),
    LanguageAdapter("scheme", "Scheme", "functional", _make_rule_scanner("lisp", [
        RegexRule("scheme_getenv", re.compile(r'\(\s*(?:get-environment-variable|getenv)\s+"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)')),
    ]), extensions=[".scm", ".ss"]),
    LanguageAdapter("smalltalk", "Smalltalk", "functional", _make_rule_scanner("none", [
        RegexRule("smalltalk_env", re.compile(r"\bOSEnvironment\s+current\s+at:\s*'([A-Za-z_][A-Za-z0-9_.-]*)'")),
    ]), extensions=[".st"]),
    LanguageAdapter("ballerina", "Ballerina", "backend", _make_rule_scanner("c", [
        RegexRule("ballerina_getenv", re.compile(r'\bos:getEnv\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)')),
    ]), extensions=[".bal"]),
    LanguageAdapter("coldfusion", "ColdFusion (CFML)", "enterprise", _make_rule_scanner("c", [
        RegexRule("cfml_env", re.compile(r"\bserver\.system\.environment\.([A-Za-z_][A-Za-z0-9_]*)\b", re.IGNORECASE)),
        RegexRule("cfml_env_sub", re.compile(r"\bserver\.system\.environment\s*\[\s*['\"]([A-Za-z_][A-Za-z0-9_.-]*)['\"]\s*\]", re.IGNORECASE)),
    ]), extensions=[".cfm", ".cfc"]),
    LanguageAdapter("abap", "SAP ABAP", "enterprise", _make_rule_scanner("none", [
        RegexRule("abap_getenv", re.compile(r"\bGETENV\b[\s\S]{0,40}?'([A-Z][A-Z0-9_.-]*)'", re.IGNORECASE)),
    ]), extensions=[".abap"]),
    LanguageAdapter("apex", "Salesforce Apex", "enterprise", _make_rule_scanner("c", [
        RegexRule("apex_custom_setting", re.compile(r"\bSystem\.Label\.([A-Za-z_][A-Za-z0-9_]*)\b")),
    ]), extensions=[".cls", ".trigger"]),

    # --- Scripting, Shells, Data, Game & Web3 (28) ---
    LanguageAdapter("bash", "Bash", "shell", _make_rule_scanner("hash", _SHELL_RULES), extensions=[".sh", ".bash"]),
    LanguageAdapter("zsh", "Zsh", "shell", _make_rule_scanner("hash", _SHELL_RULES), extensions=[".zsh"]),
    LanguageAdapter("fish", "Fish Shell", "shell", _make_rule_scanner("hash", [
        RegexRule("fish_var", re.compile(r"\$([A-Z][A-Z0-9_]{2,})\b"), filter_fn=_shell_filter),
    ]), extensions=[".fish"]),
    LanguageAdapter("ksh", "KornShell (ksh)", "shell", _make_rule_scanner("hash", _SHELL_RULES), extensions=[".ksh"]),
    LanguageAdapter("csh", "C Shell (csh/tcsh)", "shell", _make_rule_scanner("hash", _SHELL_RULES), extensions=[".csh", ".tcsh"]),
    LanguageAdapter("powershell", "PowerShell", "shell", _make_rule_scanner("hash", [
        RegexRule("ps_env_var", re.compile(r"\$env:([A-Za-z_][A-Za-z0-9_]*)\b", re.IGNORECASE)),
        RegexRule("ps_get_env", re.compile(r"\[(?:System\.)?Environment\]::GetEnvironmentVariable\s*\(\s*['\"]([A-Za-z_][A-Za-z0-9_.-]*)['\"]\s*\)", re.IGNORECASE)),
    ]), extensions=[".ps1", ".psm1", ".psd1"]),
    LanguageAdapter("batch", "Windows Batch", "shell", _make_rule_scanner("batch", [
        RegexRule("batch_env_var", re.compile(r"%([A-Z][A-Z0-9_]{2,})%"), filter_fn=_shell_filter),
    ]), extensions=[".bat", ".cmd"]),
    LanguageAdapter("nushell", "Nushell", "shell", _make_rule_scanner("hash", [
        RegexRule("nu_env_opt", re.compile(r"\$env\.([A-Za-z_][A-Za-z0-9_]*)\?"), is_optional=True),
        RegexRule("nu_env", re.compile(r"\$env\.([A-Za-z_][A-Za-z0-9_]*)\b")),
    ]), extensions=[".nu"]),
    LanguageAdapter("lua", "Lua", "scripting", _make_rule_scanner("lua", [
        RegexRule("lua_os_getenv", re.compile(r"\bos\.getenv\s*\(\s*['\"]([A-Za-z_][A-Za-z0-9_.-]*)['\"]\s*\)")),
        RegexRule("lua_os_getenv_dyn", re.compile(r"\bos\.getenv\s*\(\s*([^'\"\s)][^)]*)\)"), is_dynamic=True),
    ]), extensions=[".lua"]),
    LanguageAdapter("tcl", "Tcl", "scripting", _make_rule_scanner("hash", [
        RegexRule("tcl_env", re.compile(r"\$env\(([A-Za-z_][A-Za-z0-9_.-]*)\)")),
    ]), extensions=[".tcl"]),
    LanguageAdapter("awk", "AWK", "scripting", _make_rule_scanner("hash", [
        RegexRule("awk_environ", re.compile(r'\bENVIRON\s*\[\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\]')),
    ]), extensions=[".awk"]),
    LanguageAdapter("rlang", "R", "data", _make_rule_scanner("hash", [
        RegexRule("r_sys_getenv", re.compile(r"\bSys\.getenv\s*\(\s*['\"]([A-Za-z_][A-Za-z0-9_.-]*)['\"](?:\s*,\s*(?:unset\s*=\s*)?([^)]+))?\s*\)"), fallback_group=2),
    ]), extensions=[".R", ".r", ".Rmd"]),
    LanguageAdapter("julia", "Julia", "data", _make_rule_scanner("hash", [
        RegexRule("julia_env_get", re.compile(r'\bget\s*\(\s*ENV\s*,\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*,\s*([^)]+)\)'), fallback_group=2),
        RegexRule("julia_env_sub", re.compile(r'\bENV\s*\[\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\]')),
    ]), extensions=[".jl"]),
    LanguageAdapter("matlab", "MATLAB / Octave", "data", _make_rule_scanner("percent", [
        RegexRule("matlab_getenv", re.compile(r"\bgetenv\s*\(\s*['\"]([A-Za-z_][A-Za-z0-9_.-]*)['\"]\s*\)")),
    ]), extensions=[".mat.m", ".oct", ".mlx"]),
    LanguageAdapter("sas", "SAS", "data", _make_rule_scanner("c", [
        RegexRule("sas_sysget", re.compile(r"%sysget\s*\(\s*([A-Za-z_][A-Za-z0-9_.-]*)\s*\)", re.IGNORECASE)),
        RegexRule("sas_sysget_fn", re.compile(r"\bsysget\s*\(\s*['\"]([A-Za-z_][A-Za-z0-9_.-]*)['\"]\s*\)", re.IGNORECASE)),
    ]), extensions=[".sas"]),
    LanguageAdapter("stata", "Stata", "data", _make_rule_scanner("c", [
        RegexRule("stata_env", re.compile(r"\benv\s+([A-Za-z_][A-Za-z0-9_]*)\b")),
    ]), extensions=[".do", ".ado"]),
    LanguageAdapter("sql", "SQL / dbt", "data", _make_rule_scanner("sql", [
        RegexRule("dbt_env_var", re.compile(r"\benv_var\s*\(\s*['\"]([A-Za-z_][A-Za-z0-9_.-]*)['\"](?:\s*,\s*([^)]+))?\s*\)"), fallback_group=2),
    ]), extensions=[".sql"]),
    LanguageAdapter("nix", "Nix", "devops", _make_rule_scanner("hash", [
        RegexRule("nix_getenv", re.compile(r'\bbuiltins\.getEnv\s+"([A-Za-z_][A-Za-z0-9_.-]*)"')),
    ]), extensions=[".nix"]),
    LanguageAdapter("starlark", "Starlark / Bazel", "build", _make_rule_scanner("hash", [
        RegexRule("bazel_os_environ", re.compile(r"\b(?:repository_ctx|ctx)\.os\.environ(?:\.get)?\s*[\[(]\s*['\"]([A-Za-z_][A-Za-z0-9_.-]*)['\"](?:\s*,\s*([^)\]]+))?\s*[\])]"), fallback_group=2),
    ]), extensions=[".bzl", ".star"], filenames=["BUILD", "BUILD.bazel", "WORKSPACE", "MODULE.bazel"]),
    LanguageAdapter("vimscript", "Vimscript", "scripting", _make_rule_scanner("none", [
        RegexRule("vim_getenv", re.compile(r"\bgetenv\s*\(\s*['\"]([A-Za-z_][A-Za-z0-9_.-]*)['\"]\s*\)")),
        RegexRule("vim_env_var", re.compile(r"\$([A-Z][A-Z0-9_]{2,})\b"), filter_fn=_shell_filter),
    ]), extensions=[".vim"]),
    LanguageAdapter("elisp", "Emacs Lisp", "scripting", _make_rule_scanner("lisp", [
        RegexRule("elisp_getenv", re.compile(r'\(\s*getenv\s+"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)')),
    ]), extensions=[".el"]),
    LanguageAdapter("autohotkey", "AutoHotkey", "scripting", _make_rule_scanner("lisp", [
        RegexRule("ahk_envget", re.compile(r"\bEnvGet\s*\(\s*['\"]([A-Za-z_][A-Za-z0-9_.-]*)['\"]\s*\)", re.IGNORECASE)),
    ]), extensions=[".ahk"]),
    LanguageAdapter("applescript", "AppleScript", "scripting", _make_rule_scanner("sql", [
        RegexRule("applescript_env", re.compile(r'\bsystem\s+attribute\s+"([A-Za-z_][A-Za-z0-9_.-]*)"', re.IGNORECASE)),
    ]), extensions=[".applescript", ".scpt"]),
    LanguageAdapter("gdscript", "Godot GDScript", "game", _make_rule_scanner("hash", [
        RegexRule("gdscript_getenv", re.compile(r"\bOS\.get_environment\s*\(\s*['\"]([A-Za-z_][A-Za-z0-9_.-]*)['\"]\s*\)")),
    ]), extensions=[".gd"]),
    LanguageAdapter("solidity", "Solidity / Foundry", "web3", _make_rule_scanner("c", [
        RegexRule("foundry_env_or", re.compile(r'\bvm\.envOr\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*,\s*([^)]+)\)'), fallback_group=2),
        RegexRule("foundry_env", re.compile(r'\bvm\.env(?:String|Uint|Int|Bool|Address|Bytes32|Bytes)\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)')),
    ]), extensions=[".sol"]),
    LanguageAdapter("prolog", "Prolog", "logic", _make_rule_scanner("percent", [
        RegexRule("prolog_getenv", re.compile(r"\bgetenv\s*\(\s*['\"]([A-Za-z_][A-Za-z0-9_.-]*)['\"]")),
    ]), extensions=[".pro", ".plg"]),
    LanguageAdapter("janet", "Janet", "scripting", _make_rule_scanner("hash", [
        RegexRule("janet_getenv", re.compile(r'\(\s*os/getenv\s+"([A-Za-z_][A-Za-z0-9_.-]*)"(?:\s+([^)]+))?\s*\)'), fallback_group=2),
    ]), extensions=[".janet"]),
    LanguageAdapter("haxe", "Haxe", "game", _make_rule_scanner("c", [
        RegexRule("haxe_getenv", re.compile(r"\bSys\.getEnv\s*\(\s*['\"]([A-Za-z_][A-Za-z0-9_.-]*)['\"]\s*\)")),
    ]), extensions=[".hx"]),

    # --- Cloud, Containers, CI/CD, IaC, Servers & PaaS (40) ---
    LanguageAdapter("dockerfile", "Dockerfile", "containers", _make_rule_scanner("hash", [
        RegexRule("docker_arg_default", re.compile(r"^\s*ARG\s+([A-Z][A-Z0-9_]*)\s*=\s*(\S+)", re.MULTILINE), fallback_group=2),
        RegexRule("docker_arg", re.compile(r"^\s*ARG\s+([A-Z][A-Z0-9_]*)\s*$", re.MULTILINE)),
        RegexRule("docker_env_default", re.compile(r"^\s*ENV\s+([A-Z][A-Z0-9_]*)\s*=\s*(\S+)", re.MULTILINE), fallback_group=2),
        RegexRule("docker_env", re.compile(r"^\s*ENV\s+([A-Z][A-Z0-9_]*)\s+([^\s#]+)", re.MULTILINE), fallback_group=2),
    ]), filenames=["Dockerfile", "Containerfile"], filename_patterns=[re.compile(r"^Dockerfile\.", re.IGNORECASE), re.compile(r"\.dockerfile$", re.IGNORECASE)]),
    LanguageAdapter("docker-compose", "Docker Compose", "containers", _make_rule_scanner("hash", [
        *_ENV_PLACEHOLDER_RULES,
        RegexRule("compose_env_passthrough", re.compile(r"^\s*-\s+([A-Z][A-Z0-9_]{2,})\s*$", re.MULTILINE)),
    ]), filenames=["docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"], filename_patterns=[re.compile(r"^docker-compose\.[^.]+\.ya?ml$", re.IGNORECASE)]),
    LanguageAdapter("kubernetes", "Kubernetes Manifest", "containers", _make_rule_scanner("hash", [
        RegexRule("k8s_env_name", re.compile(r"^\s*-\s*name:\s*([A-Z][A-Z0-9_]{2,})\s*$", re.MULTILINE)),
        *_ENV_PLACEHOLDER_RULES,
    ]), path_patterns=[re.compile(r"(?:^|/)(?:k8s|kubernetes|manifests|deploy)/.*\.ya?ml$", re.IGNORECASE)], content_hint=re.compile(r"\bapiVersion:\s*(?:apps/v1|v1|batch/v1|networking\.k8s\.io)")),
    LanguageAdapter("helm", "Helm Chart Template", "containers", _make_rule_scanner("hash", [
        RegexRule("helm_env_name", re.compile(r"^\s*-\s*name:\s*([A-Z][A-Z0-9_]{2,})\s*$", re.MULTILINE)),
        *_ENV_PLACEHOLDER_RULES,
    ]), extensions=[".tpl"], path_patterns=[re.compile(r"(?:^|/)charts?/.*/templates/.*\.ya?ml$", re.IGNORECASE)]),
    LanguageAdapter("github-actions", "GitHub Actions", "ci", _make_rule_scanner("hash", [
        RegexRule("gha_secret", re.compile(r"\$\{\{\s*secrets\.([A-Z][A-Z0-9_]*)\s*\}\}"), is_guard=True),
        RegexRule("gha_env", re.compile(r"\$\{\{\s*(?:env|vars)\.([A-Z][A-Z0-9_]*)\s*\}\}")),
        *_ENV_PLACEHOLDER_RULES,
    ]), path_patterns=[re.compile(r"(?:^|/)\.github/workflows/.*\.ya?ml$", re.IGNORECASE)]),
    LanguageAdapter("gitlab-ci", "GitLab CI", "ci", _make_rule_scanner("hash", [
        *_ENV_PLACEHOLDER_RULES,
        RegexRule("gitlab_var", re.compile(r"\$([A-Z][A-Z0-9_]{2,})\b"), filter_fn=lambda n: not n.startswith("CI_")),
    ]), filenames=[".gitlab-ci.yml"]),
    LanguageAdapter("circleci", "CircleCI", "ci", _make_rule_scanner("hash", [
        *_ENV_PLACEHOLDER_RULES,
        RegexRule("circleci_var", re.compile(r"\$([A-Z][A-Z0-9_]{2,})\b")),
    ]), path_patterns=[re.compile(r"(?:^|/)\.circleci/config\.yml$", re.IGNORECASE)]),
    LanguageAdapter("travis-ci", "Travis CI", "ci", _make_rule_scanner("hash", [
        *_ENV_PLACEHOLDER_RULES,
        RegexRule("travis_var", re.compile(r"\$([A-Z][A-Z0-9_]{2,})\b")),
    ]), filenames=[".travis.yml"]),
    LanguageAdapter("azure-pipelines", "Azure Pipelines", "ci", _make_rule_scanner("hash", [
        RegexRule("azure_var", re.compile(r"\$\(([A-Z][A-Z0-9_]{2,})\)")),
        *_ENV_PLACEHOLDER_RULES,
    ]), filenames=["azure-pipelines.yml", "azure-pipelines.yaml"]),
    LanguageAdapter("bitbucket-pipelines", "Bitbucket Pipelines", "ci", _make_rule_scanner("hash", [
        *_ENV_PLACEHOLDER_RULES,
        RegexRule("bitbucket_var", re.compile(r"\$([A-Z][A-Z0-9_]{2,})\b")),
    ]), filenames=["bitbucket-pipelines.yml"]),
    LanguageAdapter("jenkinsfile", "Jenkinsfile", "ci", _make_rule_scanner("c", [
        RegexRule("jenkins_env", re.compile(r"\benv\.([A-Z][A-Z0-9_]{1,})\b")),
        RegexRule("jenkins_credentials", re.compile(r"\bcredentials\s*\(\s*['\"]([A-Za-z_][A-Za-z0-9_.-]*)['\"]\s*\)"), is_guard=True),
    ]), filenames=["Jenkinsfile"], filename_patterns=[re.compile(r"^Jenkinsfile\.", re.IGNORECASE)]),
    LanguageAdapter("buildkite", "Buildkite", "ci", _make_rule_scanner("hash", _ENV_PLACEHOLDER_RULES), path_patterns=[re.compile(r"(?:^|/)\.buildkite/.*\.ya?ml$", re.IGNORECASE)]),
    LanguageAdapter("terraform", "Terraform / OpenTofu", "iac", _make_rule_scanner("hash", [
        RegexRule("terraform_variable", re.compile(r'\bvariable\s+"([A-Za-z_][A-Za-z0-9_]*)"\s*\{')),
    ]), extensions=[".tf", ".tofu"]),
    LanguageAdapter("terragrunt", "Terragrunt", "iac", _make_rule_scanner("hash", [
        RegexRule("terragrunt_getenv", re.compile(r'\bget_env\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"(?:\s*,\s*([^)]+))?\s*\)'), fallback_group=2),
        RegexRule("hcl_env", re.compile(r'\benv\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)')),
    ]), filenames=["terragrunt.hcl"], extensions=[".hcl"]),
    LanguageAdapter("ansible", "Ansible", "iac", _make_rule_scanner("hash", [
        RegexRule("ansible_lookup_env", re.compile(r"\blookup\s*\(\s*['\"]env['\"]\s*,\s*['\"]([A-Za-z_][A-Za-z0-9_.-]*)['\"]")),
        RegexRule("ansible_env_fact", re.compile(r"\bansible_env\.([A-Za-z_][A-Za-z0-9_]*)\b")),
    ]), path_patterns=[re.compile(r"(?:^|/)(?:ansible|playbooks|roles)/.*\.ya?ml$", re.IGNORECASE)], content_hint=re.compile(r"\blookup\s*\(\s*['\"]env['\"]|\bansible_env\.")),
    LanguageAdapter("packer", "HashiCorp Packer", "iac", _make_rule_scanner("hash", [
        RegexRule("packer_env", re.compile(r'\benv\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)')),
    ]), extensions=[".pkr.hcl"]),
    LanguageAdapter("vagrant", "Vagrant", "iac", _make_rule_scanner("hash", [
        RegexRule("vagrant_env_fetch", re.compile(r"\bENV\.fetch\s*\(\s*['\"]([A-Za-z_][A-Za-z0-9_.-]*)['\"](?:\s*,\s*([^)]+))?\s*\)"), fallback_group=2),
        RegexRule("vagrant_env", re.compile(r"\bENV\s*\[\s*['\"]([A-Za-z_][A-Za-z0-9_.-]*)['\"]\s*\]")),
    ]), filenames=["Vagrantfile"]),
    LanguageAdapter("puppet", "Puppet", "iac", _make_rule_scanner("hash", [
        RegexRule("puppet_env", re.compile(r"\b(?:facts|env)\s*\[\s*['\"]([A-Z][A-Z0-9_.-]*)['\"]\s*\]")),
    ]), extensions=[".pp"]),
    LanguageAdapter("makefile", "Makefile", "build", _make_rule_scanner("hash", [
        RegexRule("make_default_assign", re.compile(r"^([A-Z][A-Z0-9_]{2,})\s*\?=\s*(.+)$", re.MULTILINE), fallback_group=2),
        RegexRule("make_ifndef", re.compile(r"^\s*(?:ifndef|ifdef)\s+([A-Z][A-Z0-9_]{2,})\b", re.MULTILINE), is_optional=True),
    ]), filenames=["Makefile", "GNUmakefile"], extensions=[".mk"]),
    LanguageAdapter("cmake", "CMake", "build", _make_rule_scanner("hash", [
        RegexRule("cmake_env", re.compile(r"\$ENV\{([A-Za-z_][A-Za-z0-9_.-]*)\}")),
    ]), filenames=["CMakeLists.txt"], extensions=[".cmake"]),
    LanguageAdapter("justfile", "Justfile", "build", _make_rule_scanner("hash", [
        RegexRule("just_env_default", re.compile(r"\benv_var_or_default\s*\(\s*['\"]([A-Za-z_][A-Za-z0-9_.-]*)['\"]\s*,\s*([^)]+)\)"), fallback_group=2),
        RegexRule("just_env", re.compile(r"\benv_var\s*\(\s*['\"]([A-Za-z_][A-Za-z0-9_.-]*)['\"]\s*\)")),
    ]), filenames=["Justfile", "justfile"]),
    LanguageAdapter("taskfile", "Taskfile (go-task)", "build", _make_rule_scanner("hash", [
        RegexRule("taskfile_tmpl_env", re.compile(r"\{\{\s*\.([A-Z][A-Z0-9_]{2,})\s*\}\}")),
        *_ENV_PLACEHOLDER_RULES,
    ]), filenames=["Taskfile.yml", "Taskfile.yaml"]),
    LanguageAdapter("nginx", "Nginx Config", "server", _make_rule_scanner("hash", [
        RegexRule("nginx_env_directive", re.compile(r"^\s*env\s+([A-Z][A-Z0-9_]*)\s*;", re.MULTILINE)),
        *_ENV_PLACEHOLDER_RULES,
    ]), filenames=["nginx.conf"], filename_patterns=[re.compile(r"\.nginx\.conf$", re.IGNORECASE), re.compile(r"nginx.*\.template$", re.IGNORECASE)]),
    LanguageAdapter("caddy", "Caddyfile", "server", _make_rule_scanner("hash", [
        RegexRule("caddy_env", re.compile(r"\{\$([A-Z][A-Z0-9_]*)(?::([^}]*))?\}"), fallback_group=2),
    ]), filenames=["Caddyfile"]),
    LanguageAdapter("haproxy", "HAProxy Config", "server", _make_rule_scanner("hash", [
        RegexRule("haproxy_env", re.compile(r'"\$\{([A-Z][A-Z0-9_]*)\}"')),
    ]), filenames=["haproxy.cfg"]),
    LanguageAdapter("systemd", "systemd Unit", "server", _make_rule_scanner("hash", [
        RegexRule("systemd_pass_env", re.compile(r"^\s*PassEnvironment\s*=\s*([A-Z][A-Z0-9_]*)", re.MULTILINE)),
        RegexRule("systemd_env", re.compile(r'^\s*Environment\s*=\s*"?([A-Z][A-Z0-9_]*)=([^"\n]*)"?', re.MULTILINE), fallback_group=2),
    ]), extensions=[".service", ".timer"]),
    LanguageAdapter("supervisor", "Supervisor Config", "server", _make_rule_scanner("lisp", [
        RegexRule("supervisor_env", re.compile(r"%\(ENV_([A-Z][A-Z0-9_]*)\)s")),
    ]), filename_patterns=[re.compile(r"supervisord\.conf$", re.IGNORECASE)]),
    LanguageAdapter("prisma", "Prisma Schema", "database", _make_rule_scanner("c", [
        RegexRule("prisma_env", re.compile(r'\benv\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)')),
    ]), extensions=[".prisma"]),
    LanguageAdapter("serverless", "Serverless Framework", "paas", _make_rule_scanner("hash", [
        RegexRule("sls_env", re.compile(r"\$\{env:([A-Za-z_][A-Za-z0-9_.-]*)(?:\s*,\s*([^}]+))?\}"), fallback_group=2),
        *_ENV_PLACEHOLDER_RULES,
    ]), filenames=["serverless.yml", "serverless.yaml"]),
    LanguageAdapter("vercel", "Vercel Config", "paas", _make_rule_scanner("none", [
        RegexRule("vercel_secret_ref", re.compile(r'"@([a-z0-9_-]+)"')),
        *_ENV_PLACEHOLDER_RULES,
    ]), filenames=["vercel.json"]),
    LanguageAdapter("netlify", "Netlify Config", "paas", _make_rule_scanner("hash", _ENV_PLACEHOLDER_RULES), filenames=["netlify.toml"]),
    LanguageAdapter("flyio", "Fly.io Config", "paas", _make_rule_scanner("hash", [
        *_ENV_PLACEHOLDER_RULES,
        RegexRule("fly_env_key", re.compile(r'^\s*([A-Z][A-Z0-9_]{2,})\s*=\s*"([^"]*)"', re.MULTILINE), fallback_group=2),
    ]), filenames=["fly.toml"]),
    LanguageAdapter("wrangler", "Cloudflare Wrangler", "paas", _make_rule_scanner("hash", [
        *_ENV_PLACEHOLDER_RULES,
        RegexRule("wrangler_var", re.compile(r'^\s*([A-Z][A-Z0-9_]{2,})\s*=\s*"([^"]*)"', re.MULTILINE), fallback_group=2),
    ]), filenames=["wrangler.toml"]),
    LanguageAdapter("render", "Render Blueprint", "paas", _make_rule_scanner("hash", [
        RegexRule("render_env_key", re.compile(r"^\s*-\s*key:\s*([A-Z][A-Z0-9_]{2,})\s*$", re.MULTILINE)),
        *_ENV_PLACEHOLDER_RULES,
    ]), filenames=["render.yaml"]),
    LanguageAdapter("otel", "OpenTelemetry Collector", "observability", _make_rule_scanner("hash", [
        RegexRule("otel_env", re.compile(r"\$\{env:([A-Z][A-Z0-9_]*)\}")),
        *_ENV_PLACEHOLDER_RULES,
    ]), filename_patterns=[re.compile(r"otel.*collector.*\.ya?ml$", re.IGNORECASE)]),
    LanguageAdapter("vector", "Vector Observability", "observability", _make_rule_scanner("hash", _ENV_PLACEHOLDER_RULES), filenames=["vector.toml", "vector.yaml"]),
    LanguageAdapter("supabase", "Supabase Config", "paas", _make_rule_scanner("hash", [
        RegexRule("supabase_env", re.compile(r"\benv\(([A-Z][A-Z0-9_]*)\)")),
    ]), path_patterns=[re.compile(r"(?:^|/)supabase/config\.toml$", re.IGNORECASE)]),
    LanguageAdapter("yaml-generic", "YAML Environment Config", "config", _make_rule_scanner("hash", [
        RegexRule("yaml_env_placeholder_req", re.compile(r"\$\{([A-Z][A-Z0-9_]{2,}):\?([^}]*)\}"), is_guard=True),
        RegexRule("yaml_env_placeholder_def", re.compile(r"\$\{([A-Z][A-Z0-9_]{2,})(?::-|:)([^}]*)\}"), fallback_group=2),
        RegexRule("yaml_env_placeholder", re.compile(r"\$\{([A-Z][A-Z0-9_]{2,})\}")),
        RegexRule("yaml_env_prefix", re.compile(r"\$\{env:([A-Z][A-Z0-9_]{2,})\}")),
        RegexRule("dbt_yaml_env_var", re.compile(r"\benv_var\s*\(\s*['\"]([A-Za-z_][A-Za-z0-9_.-]*)['\"](?:\s*,\s*([^)]+))?\s*\)"), fallback_group=2),
    ]), extensions=[".yml", ".yaml"]),
    LanguageAdapter("toml-generic", "TOML Environment Config", "config", _make_rule_scanner("hash", [
        *_ENV_PLACEHOLDER_RULES,
        RegexRule("toml_env_fn", re.compile(r"""\benv\s*\(\s*["']?([A-Z][A-Z0-9_]{2,})["']?\s*\)""")),
    ]), extensions=[".toml"]),
    LanguageAdapter("npmrc", "npmrc / Registry Config", "config", _make_rule_scanner("hash", _ENV_PLACEHOLDER_RULES), filenames=[".npmrc", ".yarnrc.yml"]),
]

_CUSTOM_LANGUAGES: list[LanguageAdapter] = []


def register_language(adapter: LanguageAdapter) -> None:
    """Register a custom LanguageAdapter at runtime."""
    for idx, existing in enumerate(_CUSTOM_LANGUAGES):
        if existing.id == adapter.id:
            _CUSTOM_LANGUAGES[idx] = adapter
            return
    _CUSTOM_LANGUAGES.append(adapter)


def get_all_languages() -> list[LanguageAdapter]:
    return [*_CUSTOM_LANGUAGES, *BUILTIN_LANGUAGES]


def list_languages(category: str | None = None) -> list[dict[str, Any]]:
    langs = get_all_languages()
    if category:
        langs = [l for l in langs if l.category == category]
    return [
        {
            "id": l.id,
            "name": l.name,
            "category": l.category,
            "extensions": list(l.extensions),
            "filenames": list(l.filenames),
        }
        for l in langs
    ]


def resolve_adapter(
    rel_posix_path: str,
    content: str = "",
    allowed_languages: set[str] | None = None,
) -> LanguageAdapter | None:
    candidates = get_all_languages()
    if allowed_languages:
        candidates = [l for l in candidates if l.id in allowed_languages]

    base = posixpath.basename(rel_posix_path)
    _, orig_ext = posixpath.splitext(base)
    ext = orig_ext.lower()

    for lang in candidates:
        if any(p.search(rel_posix_path) for p in lang.path_patterns):
            return lang
    for lang in candidates:
        if base in lang.filenames:
            return lang
    for lang in candidates:
        if any(p.search(base) for p in lang.filename_patterns):
            return lang

    if ext in (".yml", ".yaml") and content:
        for lang in candidates:
            if lang.id in ("kubernetes", "ansible") and lang.content_hint and lang.content_hint.search(content):
                return lang

    if ext == ".hh" and content:
        target = "hack" if re.match(r"^\s*<\?hh\b", content) else "cpp"
        found = next((l for l in candidates if l.id == target), None)
        if found:
            return found
    if ext == ".pp" and content:
        target = "pascal" if re.search(r"\b(?:program|unit|uses|GetEnvironmentVariable)\b", content, re.IGNORECASE) else "puppet"
        found = next((l for l in candidates if l.id == target), None)
        if found:
            return found
    if ext == ".m" and content:
        target = "objc" if re.search(r"@interface|@implementation|NSProcessInfo|#import\b", content) else "matlab"
        found = next((l for l in candidates if l.id == target), None)
        if found:
            return found

    for lang in candidates:
        if any("." in e[1:] and base.lower().endswith(e.lower()) for e in lang.extensions):
            return lang

    if orig_ext:
        for lang in candidates:
            if orig_ext in lang.extensions:
                return lang
        for lang in candidates:
            if any(e.lower() == ext for e in lang.extensions):
                return lang

    if content.startswith("#!"):
        first = content.splitlines()[0].lower()
        shebang_map = [
            ("python", "python"), ("node", "javascript"), ("deno", "deno"), ("bun", "bun"),
            ("bash", "bash"), ("zsh", "zsh"), ("fish", "fish"), ("ksh", "ksh"), ("sh", "bash"),
            ("ruby", "ruby"), ("perl", "perl"), ("php", "php"), ("lua", "lua"),
            ("pwsh", "powershell"), ("nu", "nushell"), ("rscript", "rlang"), ("julia", "julia"),
            ("awk", "awk"), ("tclsh", "tcl"), ("elixir", "elixir"), ("escript", "erlang"),
        ]
        for token, lang_id in shebang_map:
            if token in first:
                found = next((l for l in candidates if l.id == lang_id), None)
                if found:
                    return found

    return None
