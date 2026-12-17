#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 trollkillerin
# SPDX-License-Identifier: GPL-3.0-only
"""Verify the 13 UI language files against the English base.

Checks, for every locale:
  * exactly the expected set of locale directories exists;
  * no duplicate <string>, <plurals>, or <string-array> names;
  * no empty or whitespace-only values;
  * the same translatable keys as the base (translatable="false"
    strings may be omitted from locales, and must match if present);
  * identical format placeholders (%1$s, %2$d, ...) per key;
  * <plurals> carry every quantity the locale's CLDR cardinal rules
    require, with placeholders matching the base;
  * <string-array> item counts and placeholders match the base;
  * no value is left identical to English, except an explicit
    allowlist of brand names and true cognates, and values with no
    letters at all (pure format strings, numbers, punctuation).

It also keeps the documentation honest: any "N strings each" claim in
the Markdown files must equal the current base string count, and
README.md must carry that claim, so the documented count cannot drift
from the resources. Duplicate values under different keys are reported
as warnings only, in every locale, after normalization (NFKC,
case-folding, whitespace collapse), so a translation that collapses
two distinct English strings into one value is visible for review;
they can be legitimate. Three intentional patterns are not warned
about: a key and its *_upper section-header variant (case variants
of one label, identical in scripts without case), the
language/theme "Automatic (system)" pair, which is one label reused
in two settings, and the Display section label sharing its word
with the "Show" button in Japanese and Simplified Chinese, where
one word serves as both the section noun and the button verb.

Usage:
    check_strings.py [--root DIR] [--no-docs-check]
"""
import argparse
import collections
import re
import unicodedata
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

# Locale directory -> CLDR cardinal plural quantities it must provide.
EXPECTED_LOCALES = {
    "values": {"one", "other"},          # English (base)
    "values-ar": {"zero", "one", "two", "few", "many", "other"},
    "values-de": {"one", "other"},
    "values-es": {"one", "other"},
    "values-fr": {"one", "many", "other"},
    "values-hi": {"one", "other"},
    "values-in": {"other"},              # Indonesian
    "values-it": {"one", "other"},
    "values-ja": {"other"},
    "values-ko": {"other"},
    "values-pt": {"one", "many", "other"},
    "values-ru": {"one", "few", "many", "other"},
    "values-zh-rCN": {"other"},
}
VALID_QUANTITIES = {"zero", "one", "two", "few", "many", "other"}

# Values that are legitimately identical to English everywhere:
# the app name, the platform name, and a format label.
IDENTICAL_ALLOWED_ALL = {"app_name", "about_android", "custom_hex"}
# True cognates: the correct word in that language is spelled the same
# as in English. Anything else identical to English is treated as an
# untranslated string.
IDENTICAL_ALLOWED_BY_LOCALE = {
    "values-de": {"agent_generic", "about_version", "color_orange",
                  "color_cyan", "color_indigo"},
    "values-fr": {"agent_generic", "about_version", "color_orange",
                  "color_cyan", "color_indigo"},
    "values-it": {"color_lime"},
}

PLACEHOLDER_RE = re.compile(r"%(?:(\d+)\$)?([a-zA-Z%])")
DOC_COUNT_RE = re.compile(r"(\d+)\s+(?:UI\s+)?strings each\b")


def placeholders(text):
    """Normalized placeholder list: (position, conversion) pairs."""
    result = []
    sequential = 0
    for match in PLACEHOLDER_RE.finditer(text):
        position, conversion = match.groups()
        if conversion == "%":
            continue
        if position is None:
            sequential += 1
            position = sequential
        result.append((int(position), conversion))
    return sorted(result)


def _text(element):
    return "".join(element.itertext())


def load(path):
    """Parse one strings.xml into strings/plurals/arrays plus problems."""
    problems = []
    strings = {}
    plurals = {}
    arrays = {}
    root = ET.parse(path).getroot()
    for element in root:
        name = element.get("name")
        if element.tag == "string":
            if name in strings:
                problems.append(f"duplicate string key {name!r}")
                continue
            strings[name] = {
                "text": _text(element),
                "translatable": element.get("translatable") != "false",
                "formatted": element.get("formatted") != "false",
            }
        elif element.tag == "plurals":
            if name in plurals:
                problems.append(f"duplicate plurals key {name!r}")
                continue
            items = {}
            for item in element.findall("item"):
                quantity = item.get("quantity")
                if quantity in items:
                    problems.append(
                        f"plurals {name!r}: duplicate quantity "
                        f"{quantity!r}")
                items[quantity] = _text(item)
            plurals[name] = items
        elif element.tag == "string-array":
            if name in arrays:
                problems.append(f"duplicate string-array key {name!r}")
                continue
            arrays[name] = [_text(item) for item in element.findall("item")]
    return {"strings": strings, "plurals": plurals, "arrays": arrays}, problems


def _check_empty(rel, kind, name, text, problems):
    if not text.strip():
        problems.append(f"{rel}: {kind} {name!r} is empty")


def check_locale(rel, locale, data, base, problems, warnings):
    strings, plurals, arrays = data["strings"], data["plurals"], data["arrays"]
    base_strings = base["strings"]

    for name, entry in strings.items():
        _check_empty(rel, "string", name, entry["text"], problems)
    for name, items in plurals.items():
        for quantity, text in items.items():
            _check_empty(rel, f"plurals[{quantity}]", name, text, problems)
            if quantity not in VALID_QUANTITIES:
                problems.append(
                    f"{rel}: plurals {name!r} has invalid quantity "
                    f"{quantity!r}")
    for name, items in arrays.items():
        for index, text in enumerate(items):
            _check_empty(rel, f"string-array[{index}]", name, text, problems)

    # Duplicate values warn in every locale (normalized, so case
    # and spacing variants count), except the intentional patterns
    # documented at the top of this file.
    by_value = collections.defaultdict(list)
    for name, entry in strings.items():
        normalized = re.sub(
            r"\s+", " ",
            unicodedata.normalize("NFKC", entry["text"])
            .strip().casefold())
        if normalized:
            by_value[normalized].append(name)
    for names in by_value.values():
        if len(names) < 2:
            continue
        keys = set(names)
        if keys == {"language_auto", "theme_auto"}:
            continue
        if keys == {"section_display", "section_display_upper",
                    "show"}:
            continue  # one word for Display (noun) and Show (verb)
        if all((key.endswith("_upper")
                and key.removesuffix("_upper") in keys)
               or f"{key}_upper" in keys for key in keys):
            continue  # section label and its *_upper variant
        warnings.append(
            f"{rel}: keys {sorted(names)} share the same value")

    if locale == "values":
        return

    translatable = {name for name, entry in base_strings.items()
                    if entry["translatable"]}
    non_translatable = set(base_strings) - translatable
    missing = translatable - set(strings)
    extra = set(strings) - set(base_strings)
    if missing:
        problems.append(f"{rel}: missing keys {sorted(missing)}")
    if extra:
        problems.append(f"{rel}: extra keys {sorted(extra)}")

    allowed_identical = IDENTICAL_ALLOWED_ALL | \
        IDENTICAL_ALLOWED_BY_LOCALE.get(locale, set())
    for name in sorted(set(strings) & set(base_strings)):
        entry, base_entry = strings[name], base_strings[name]
        if entry["formatted"] and base_entry["formatted"]:
            if placeholders(entry["text"]) != \
                    placeholders(base_entry["text"]):
                problems.append(
                    f"{rel}:{name}: placeholders "
                    f"{placeholders(entry['text'])} != base "
                    f"{placeholders(base_entry['text'])}")
        if name in non_translatable:
            if entry["text"] != base_entry["text"]:
                problems.append(
                    f"{rel}:{name}: translatable=false value differs "
                    f"from base")
        elif entry["text"] == base_entry["text"] \
                and name not in allowed_identical \
                and any(ch.isalpha() for ch in entry["text"]):
            problems.append(
                f"{rel}:{name}: identical to English "
                f"(untranslated, or add a justified allowlist entry)")

    if set(plurals) != set(base["plurals"]):
        problems.append(
            f"{rel}: plurals keys {sorted(plurals)} != base "
            f"{sorted(base['plurals'])}")
    required = EXPECTED_LOCALES[locale]
    for name in sorted(set(plurals) & set(base["plurals"])):
        items = plurals[name]
        missing_quantities = required - set(items)
        if missing_quantities:
            problems.append(
                f"{rel}: plurals {name!r} is missing quantities "
                f"{sorted(missing_quantities)} required for this locale")
        base_items = base["plurals"][name]
        reference = base_items.get("other", "")
        for quantity, text in items.items():
            expected = placeholders(base_items.get(quantity, reference))
            if placeholders(text) != expected:
                problems.append(
                    f"{rel}: plurals {name!r}[{quantity}] placeholders "
                    f"{placeholders(text)} != base {expected}")

    if set(arrays) != set(base["arrays"]):
        problems.append(
            f"{rel}: string-array keys {sorted(arrays)} != base "
            f"{sorted(base['arrays'])}")
    for name in sorted(set(arrays) & set(base["arrays"])):
        if len(arrays[name]) != len(base["arrays"][name]):
            problems.append(
                f"{rel}: string-array {name!r} has {len(arrays[name])} "
                f"items, base has {len(base['arrays'][name])}")
            continue
        for index, (text, base_text) in enumerate(
                zip(arrays[name], base["arrays"][name])):
            if placeholders(text) != placeholders(base_text):
                problems.append(
                    f"{rel}: string-array {name!r}[{index}] placeholders "
                    f"{placeholders(text)} != base "
                    f"{placeholders(base_text)}")


def check_docs_count(root, base_count, problems):
    """Every 'N strings each' claim in Markdown must match reality."""
    readme = root / "README.md"
    found_in_readme = False
    markdown = sorted(root.glob("*.md")) + sorted((root / "docs").glob("*.md"))
    for path in markdown:
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        for match in DOC_COUNT_RE.finditer(text):
            claimed = int(match.group(1))
            if path == readme:
                found_in_readme = True
            if claimed != base_count:
                problems.append(
                    f"{path.relative_to(root)}: documents {claimed} "
                    f"strings each, but the base file has {base_count}; "
                    f"update the documentation count")
    if readme.is_file() and not found_in_readme:
        problems.append(
            "README.md: no 'N strings each' claim found; the documented "
            "string count must stay machine-checked")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=str(
        Path(__file__).resolve().parent.parent))
    parser.add_argument("--no-docs-check", action="store_true",
                        help="skip the documentation count check")
    args = parser.parse_args(argv)
    root = Path(args.root).resolve()
    res = root / "app/src/main/res"

    problems = []
    warnings = []
    found = {path.parent.name for path in res.glob("values*/strings.xml")}
    if found != set(EXPECTED_LOCALES):
        problems.append(
            f"locale directories {sorted(found)} != expected "
            f"{sorted(EXPECTED_LOCALES)}")

    loaded = {}
    for locale in sorted(found & set(EXPECTED_LOCALES)):
        path = res / locale / "strings.xml"
        try:
            data, load_problems = load(path)
        except ET.ParseError as exc:
            problems.append(f"{path.relative_to(root)}: XML error: {exc}")
            continue
        loaded[locale] = data
        problems.extend(f"{path.relative_to(root)}: {problem}"
                        for problem in load_problems)

    if "values" not in loaded:
        problems.append("base values/strings.xml could not be loaded")
    else:
        base = loaded["values"]
        for locale in sorted(loaded):
            check_locale(str((res / locale / "strings.xml")
                             .relative_to(root)),
                         locale, loaded[locale], base, problems, warnings)
        if not args.no_docs_check:
            check_docs_count(root, len(base["strings"]), problems)

    for warning in warnings:
        print(f"warning: {warning}", file=sys.stderr)
    if problems:
        print("String check failed:", file=sys.stderr)
        for problem in problems:
            print(f"  {problem}", file=sys.stderr)
        return 1
    base = loaded["values"]
    print(f"String check OK: {len(loaded)} files, "
          f"{len(base['strings'])} strings each, "
          f"{len(base['plurals'])} plurals, "
          f"{len(base['arrays'])} string-arrays")
    return 0


if __name__ == "__main__":
    sys.exit(main())
