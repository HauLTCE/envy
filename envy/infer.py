"""Evidence aggregation, requiredness/conflict resolution, and type-hint inference."""

from __future__ import annotations

from typing import Any

TYPE_PRIORITY: dict[str, int] = {
    "json": 5,
    "url": 4,
    "boolean": 3,
    "number": 2,
    "list": 2,
    "string": 1,
}


def infer_variables(reads: list[dict[str, Any]], required_mode: str = "strict") -> list[dict[str, Any]]:
    mode = "lenient" if required_mode == "lenient" else "strict"
    by_name: dict[str, list[dict[str, Any]]] = {}
    for r in reads:
        by_name.setdefault(r["name"], []).append(r)

    variables: list[dict[str, Any]] = []
    for name in sorted(by_name.keys()):
        dedup: dict[str, dict[str, Any]] = {}
        for s in by_name[name]:
            key = f"{s['file']}:{s['line']}:{s['pattern']}"
            if key not in dedup or (dedup[key]["required"] and not s["required"]):
                dedup[key] = s

        unique_sites = sorted(dedup.values(), key=lambda x: (x["file"], x["line"], x["pattern"]))
        req_sites = [s for s in unique_sites if s["required"]]
        opt_sites = [s for s in unique_sites if not s["required"]]

        has_conflict = bool(req_sites and opt_sites)
        required = bool(req_sites) if mode == "strict" else not bool(opt_sites)

        best_type = "string"
        for s in unique_sites:
            cand = s.get("typeHint", "string")
            if TYPE_PRIORITY.get(cand, 1) > TYPE_PRIORITY.get(best_type, 1):
                best_type = cand

        default_val = None
        for s in opt_sites:
            dv = s.get("defaultValue")
            if dv is not None and dv != "":
                default_val = dv
                break

        evidence = [
            {
                "file": s["file"],
                "line": s["line"],
                "language": s["language"],
                "pattern": s["pattern"],
                "reason": s["reason"],
            }
            for s in unique_sites
        ]
        conflicts = (
            [
                {
                    "file": s["file"],
                    "line": s["line"],
                    "has_fallback": True,
                    "reason": s["reason"],
                }
                for s in opt_sites
            ]
            if has_conflict
            else []
        )

        entry: dict[str, Any] = {
            "name": name,
            "required": required,
            "type_hint": best_type,
            "evidence": evidence,
        }
        if default_val is not None and not required:
            entry["default_value"] = default_val
        if conflicts:
            entry["conflicts"] = conflicts

        variables.append(entry)

    return variables
