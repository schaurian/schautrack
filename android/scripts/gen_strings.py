#!/usr/bin/env python3
"""Generate the app's Android string resources from the web's locale catalogue.

The web's i18next JSON (vendored under app/src/main/strings-source/<lang>/<ns>.json,
see SOURCE_REF there) is the one wording table for both clients. This script turns
it into app/src/main/res/values{,-<lang>}/strings_web.xml. Lanes never edit those
files and never hand-write a string the web already has.

Rules (docs/plans/schautrack-app-parity.md, Task A1 "Strings"):
- name: <ns>__<key path, '.' -> '_'>, lowercased, anything outside [a-z0-9_] -> '_'.
- {{x}} becomes a positional %N$s. N is fixed per key by the order the variables
  first appear in the ENGLISH value (for plurals: the English forms, `other` first),
  so every locale passes the same argument in the same position even when a
  translation reorders them. A variable English lacks gets the next free index.
- key_one / key_other (and _zero/_two/_few/_many) become <plurals>. Each locale
  gets exactly the quantities Android needs for it; a needed one the web lacks is
  filled from `other`, which is what i18next falls back to.
- ' " \\ newlines, @ or ? at the start, < and & are escaped. With placeholders a
  literal % becomes %%; without, a value containing % is formatted="false".
- In fr/pt `one` also covers 0; a `one` form without a placeholder is kept as the
  web has it and lint's ImpliedQuantity is suppressed on that element.
- Keys are emitted sorted; output is deterministic (LF, UTF-8, no timestamps).
- A bare key next to its own plural forms (i18next's no-count fallback) is
  dropped: Android always passes a count, so the <plurals> wins.
- A key a locale lacks is left out (Android falls back to English, as i18next
  does); a key only a translation has is dropped.

Usage: gen_strings.py [--check] [--src DIR] [--res DIR]
  --check  exit 1 if the committed files differ from what would be generated.
Standard library only.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_SRC = HERE.parent / "app" / "src" / "main" / "strings-source"
DEFAULT_RES = HERE.parent / "app" / "src" / "main" / "res"
OUT_NAME = "strings_web.xml"
DEFAULT_LANG = "en"

PLURAL_SUFFIXES = ("zero", "one", "two", "few", "many", "other")
# Quantities Android (CLDR integer rules) uses per language. Anything else is dropped.
PLURAL_QUANTITIES = {
    "en": ("one", "other"),
    "de": ("one", "other"),
    "nl": ("one", "other"),
    "es": ("one", "many", "other"),
    "fr": ("one", "many", "other"),
    "it": ("one", "many", "other"),
    "pt": ("one", "many", "other"),
    "pl": ("one", "few", "many", "other"),
}
# Locales whose `one` also covers 0 (CLDR i = 0,1). A `one` form without a
# placeholder there is what the web shows too (i18next uses the same rules), so
# lint's ImpliedQuantity is suppressed on that element instead of rewording it.
ONE_COVERS_ZERO = {"fr", "pt"}
# English forms are scanned in this order to number the placeholders.
FORM_ORDER = ("other", "one", "zero", "two", "few", "many")

PLACEHOLDER = re.compile(r"\{\{\s*-?\s*([A-Za-z0-9_.]+)\s*(?:,[^}]*)?\}\}")
UNSUPPORTED = (re.compile(r"\$t\("), "i18next nesting $t(...)")


class GenError(Exception):
    pass


def flatten(obj, prefix: tuple[str, ...], where: str) -> dict[tuple[str, ...], str]:
    out: dict[tuple[str, ...], str] = {}
    for k, v in obj.items():
        path = prefix + (k,)
        if isinstance(v, dict):
            out.update(flatten(v, path, where))
        elif isinstance(v, str):
            out[path] = v
        else:
            raise GenError(f"{where}: {'.'.join(path)} is a {type(v).__name__}, only strings and objects are supported")
    return out


def res_name(ns: str, path: tuple[str, ...]) -> str:
    raw = ns + "__" + "_".join(path)
    return re.sub(r"[^a-z0-9_]", "_", raw.lower())


def load_locale(src: Path, lang: str) -> dict[str, dict[tuple[str, ...], str]]:
    d = src / lang
    out = {}
    for f in sorted(d.glob("*.json")):
        with f.open(encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict):
            raise GenError(f"{f}: top level must be an object")
        out[f.stem] = flatten(data, (), str(f))
    return out


def split_plural(path: tuple[str, ...]) -> tuple[tuple[str, ...], str] | None:
    last = path[-1]
    for q in PLURAL_SUFFIXES:
        if last.endswith("_" + q) and len(last) > len(q) + 1:
            return path[:-1] + (last[: -len(q) - 1],), q
    return None


def build_entries(catalog: dict[str, dict[tuple[str, ...], str]], plural_bases: set[tuple[str, tuple[str, ...]]]):
    """Returns {name: ("string", value) | ("plurals", {quantity: value})} for one locale."""
    entries: dict[str, tuple[str, object]] = {}
    for ns, keys in catalog.items():
        for path, value in keys.items():
            sp = split_plural(path)
            if sp and (ns, sp[0]) in plural_bases:
                name = res_name(ns, sp[0])
                kind, forms = entries.get(name, ("plurals", {}))
                if kind != "plurals":
                    kind, forms = "plurals", {}
                forms[sp[1]] = value  # type: ignore[index]
                entries[name] = (kind, forms)
            elif (ns, path) in plural_bases:
                # A bare key next to its own _one/_other forms is i18next's no-count
                # fallback. Android always passes a count, so the plural wins.
                continue
            else:
                entries[res_name(ns, path)] = ("string", value)
    return entries


def plural_bases_of(catalog) -> set[tuple[str, tuple[str, ...]]]:
    bases = set()
    for ns, keys in catalog.items():
        for path in keys:
            sp = split_plural(path)
            if sp and sp[1] == "other":
                bases.add((ns, sp[0]))
    for ns, keys in catalog.items():
        for path in keys:
            sp = split_plural(path)
            if sp and sp[1] != "other" and (ns, sp[0]) not in bases:
                raise GenError(f"{ns}:{'.'.join(path)} has a plural suffix but no '{'.'.join(sp[0])}_other' sibling")
    return bases


def check_names(catalog, bases) -> None:
    seen: dict[str, str] = {}
    for ns, keys in catalog.items():
        for path in keys:
            sp = split_plural(path)
            if sp and (ns, sp[0]) in bases:
                key, label = sp[0], f"{ns}:{'.'.join(sp[0])}_*"
            elif (ns, path) in bases:
                continue  # bare fallback of a plural, dropped in build_entries
            else:
                key, label = path, f"{ns}:{'.'.join(path)}"
            name = res_name(ns, key)
            prev = seen.get(name)
            if prev is not None and prev != label:
                raise GenError(f"resource name collision: {prev} and {label} both become '{name}'")
            seen[name] = label


def var_order(values: list[str]) -> list[str]:
    order: list[str] = []
    for v in values:
        for m in PLACEHOLDER.finditer(v):
            if m.group(1) not in order:
                order.append(m.group(1))
    return order


def escape(value: str, order: list[str], where: str) -> tuple[str, bool]:
    """Returns (escaped text, formatted_false)."""
    for rx, what in (UNSUPPORTED,):
        if rx.search(value):
            raise GenError(f"{where}: unsupported {what}")
    has_vars = bool(PLACEHOLDER.search(value)) or bool(order)
    parts: list[str] = []
    pos = 0
    formatted_false = False
    pieces: list[tuple[str, str]] = []  # (kind, text)
    for m in PLACEHOLDER.finditer(value):
        pieces.append(("text", value[pos : m.start()]))
        var = m.group(1)
        if var not in order:
            order.append(var)
        pieces.append(("var", f"%{order.index(var) + 1}$s"))
        pos = m.end()
    pieces.append(("text", value[pos:]))
    for kind, text in pieces:
        if kind == "var":
            parts.append(text)
            continue
        if "%" in text:
            if has_vars:
                text = text.replace("%", "%%")
            else:
                formatted_false = True
        text = (
            text.replace("\\", "\\\\")
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace('"', '\\"')
            .replace("'", "\\'")
            .replace("\n", "\\n")
            .replace("\t", "\\t")
        )
        parts.append(text)
    out = "".join(parts)
    if out.startswith("@") or out.startswith("?"):
        out = "\\" + out
    # Android collapses runs of whitespace and trims the ends of unquoted values.
    out = re.sub(r"^ +", lambda m: "\\u0020" * len(m.group(0)), out)
    out = re.sub(r" +$", lambda m: "\\u0020" * len(m.group(0)), out)
    out = re.sub(r"  +", lambda m: " " + "\\u0020" * (len(m.group(0)) - 1), out)
    return out, formatted_false


def render(lang: str, entries, en_entries, source_ref: str) -> str:
    quantities = PLURAL_QUANTITIES.get(lang)
    if quantities is None:
        raise GenError(f"no plural rules for locale '{lang}'; add it to PLURAL_QUANTITIES")
    lines = ['<?xml version="1.0" encoding="utf-8"?>']
    lines.append(f"<!-- Generated by android/scripts/gen_strings.py from strings-source/{lang} ({source_ref}). Do not edit. -->")
    if lang == DEFAULT_LANG:
        lines.append('<resources xmlns:tools="http://schemas.android.com/tools" tools:ignore="MissingTranslation">')
    else:
        lines.append('<resources xmlns:tools="http://schemas.android.com/tools">')
    for name in sorted(entries):
        kind, val = entries[name]
        en_kind, en_val = en_entries[name]
        if kind != en_kind:
            raise GenError(f"{lang}:{name} is {kind} but English has {en_kind}")
        if kind == "string":
            order = var_order([en_val])  # type: ignore[list-item]
            text, ff = escape(val, order, f"{lang}:{name}")  # type: ignore[arg-type]
            attr = ' formatted="false"' if ff else ""
            lines.append(f'    <string name="{name}"{attr}>{text}</string>')
        else:
            en_forms: dict = en_val  # type: ignore[assignment]
            forms: dict = val  # type: ignore[assignment]
            order = var_order([en_forms[q] for q in FORM_ORDER if q in en_forms])
            if "other" not in forms:
                raise GenError(f"{lang}:{name} plural has no 'other' form")
            items = []
            any_ff = False
            for q in quantities:
                text, ff = escape(forms.get(q, forms["other"]), order, f"{lang}:{name}[{q}]")
                any_ff = any_ff or ff
                items.append(f'        <item quantity="{q}">{text}</item>')
            attr = ' formatted="false"' if any_ff else ""
            one = forms.get("one", forms["other"])
            if lang in ONE_COVERS_ZERO and "one" in quantities and not PLACEHOLDER.search(one):
                attr += ' tools:ignore="ImpliedQuantity"'
            lines.append(f'    <plurals name="{name}"{attr}>')
            lines.extend(items)
            lines.append("    </plurals>")
    lines.append("</resources>")
    return "\n".join(lines) + "\n"


def values_dir(lang: str) -> str:
    return "values" if lang == DEFAULT_LANG else f"values-{lang}"


def generate(src: Path, res: Path) -> dict[Path, str]:
    if not (src / DEFAULT_LANG).is_dir():
        raise GenError(f"{src}/{DEFAULT_LANG} is missing")
    ref_file = src / "SOURCE_REF"
    source_ref = ref_file.read_text(encoding="utf-8").split()[0] if ref_file.exists() else "unknown"
    langs = sorted(p.name for p in src.iterdir() if p.is_dir())
    en = load_locale(src, DEFAULT_LANG)
    bases = plural_bases_of(en)
    check_names(en, bases)
    en_entries = build_entries(en, bases)
    out: dict[Path, str] = {}
    for lang in langs:
        cat = en if lang == DEFAULT_LANG else load_locale(src, lang)
        entries = {n: e for n, e in build_entries(cat, bases).items() if n in en_entries}
        out[res / values_dir(lang) / OUT_NAME] = render(lang, entries, en_entries, source_ref)
    return out


def stale_outputs(res: Path, expected: dict[Path, str]) -> list[Path]:
    return sorted(p for p in res.glob(f"values*/{OUT_NAME}") if p not in expected)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--src", type=Path, default=DEFAULT_SRC)
    ap.add_argument("--res", type=Path, default=DEFAULT_RES)
    a = ap.parse_args(argv)
    try:
        files = generate(a.src, a.res)
    except GenError as e:
        print(f"gen_strings: {e}", file=sys.stderr)
        return 2
    stale = stale_outputs(a.res, files)
    if a.check:
        bad = [p for p, text in files.items() if not p.exists() or p.read_text(encoding="utf-8") != text] + stale
        if bad:
            for p in bad:
                print(f"gen_strings: {p} is out of date; run android/scripts/gen_strings.py", file=sys.stderr)
            return 1
        print(f"gen_strings: {len(files)} files up to date")
        return 0
    for p, text in files.items():
        p.parent.mkdir(parents=True, exist_ok=True)
        with p.open("w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
    for p in stale:
        p.unlink()
    print(f"gen_strings: wrote {len(files)} files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
