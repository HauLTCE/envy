"""Line-preserving multi-language comment stripper."""

from __future__ import annotations

import re

_XML_COMMENT_RE = re.compile(r"<!--[\s\S]*?-->")
_BATCH_COMMENT_RE = re.compile(r"^\s*(?:REM\b|::)", re.IGNORECASE)


def strip_comments(source: str, style: str = "c") -> str:
    """Replace comment characters with spaces while preserving every newline."""
    if not source or style == "none":
        return source

    text = source.replace("\r\n", "\n")

    if style == "xml":
        return _XML_COMMENT_RE.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), text)

    if style == "batch":
        return "\n".join(
            " " * len(line) if _BATCH_COMMENT_RE.match(line) else line
            for line in text.split("\n")
        )

    length = len(text)
    out: list[str] = []
    i = 0

    in_single = False
    in_double = False
    in_backtick = False
    in_block = False
    block_end = "*/"
    in_line = False

    allow_double_slash = style in ("c", "c_hash")
    allow_slash_star = style in ("c", "c_hash", "sql")
    allow_hash = style in ("hash", "c_hash")
    allow_dash_dash = style in ("sql", "lua")
    allow_lua_block = style == "lua"
    allow_haskell_block = style == "sql"
    allow_semicolon = style == "lisp"
    allow_percent = style == "percent"
    allow_bang = style == "fortran"
    allow_vb_quote = style == "vb"

    while i < length:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < length else ""

        if in_line:
            if ch == "\n":
                in_line = False
                out.append("\n")
            else:
                out.append(" ")
            i += 1
            continue

        if in_block:
            if text.startswith(block_end, i):
                out.append(" " * len(block_end))
                i += len(block_end)
                in_block = False
                continue
            out.append("\n" if ch == "\n" else " ")
            i += 1
            continue

        if in_double:
            out.append(ch)
            if ch == "\\" and i + 1 < length:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue

        if in_single:
            out.append(ch)
            if ch == "\\" and i + 1 < length:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == "'":
                in_single = False
            i += 1
            continue

        if in_backtick:
            out.append(ch)
            if ch == "\\" and i + 1 < length:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == "`":
                in_backtick = False
            i += 1
            continue

        if allow_lua_block and text.startswith("--[[", i):
            in_block = True
            block_end = "]]"
            out.append("    ")
            i += 4
            continue

        if allow_haskell_block and ch == "{" and nxt == "-":
            in_block = True
            block_end = "-}"
            out.append("  ")
            i += 2
            continue

        if allow_slash_star and ch == "/" and nxt == "*":
            in_block = True
            block_end = "*/"
            out.append("  ")
            i += 2
            continue

        if allow_double_slash and ch == "/" and nxt == "/":
            in_line = True
            out.append("  ")
            i += 2
            continue

        if allow_dash_dash and ch == "-" and nxt == "-":
            in_line = True
            out.append("  ")
            i += 2
            continue

        if allow_hash and ch == "#":
            if style == "c_hash" and nxt == "[":
                out.append(ch)
                i += 1
                continue
            in_line = True
            out.append(" ")
            i += 1
            continue

        if allow_semicolon and ch == ";":
            in_line = True
            out.append(" ")
            i += 1
            continue

        if allow_percent and ch == "%":
            in_line = True
            out.append(" ")
            i += 1
            continue

        if allow_bang and ch == "!":
            in_line = True
            out.append(" ")
            i += 1
            continue

        if allow_vb_quote and ch == "'":
            in_line = True
            out.append(" ")
            i += 1
            continue

        if ch == '"':
            in_double = True
            out.append(ch)
            i += 1
            continue
        if ch == "'" and style not in ("lisp", "vb"):
            in_single = True
            out.append(ch)
            i += 1
            continue
        if ch == "`" and style in ("c", "hash"):
            in_backtick = True
            out.append(ch)
            i += 1
            continue

        out.append(ch)
        i += 1

    return "".join(out)
