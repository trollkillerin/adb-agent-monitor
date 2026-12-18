#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 trollkillerin
# SPDX-License-Identifier: GPL-3.0-only
"""Repository hygiene scan for tracked files and git history.

This is a guardrail, not a substitute for review. It fails on signing
material, key/certificate/environment files, APKs and other archives
or binaries, private keys, bearer-like and other well-known token
shapes, secret-like assignments, non-allowlisted IPv4/IPv6 addresses,
email addresses outside the documentation/noreply allowlist, personal
home-directory paths, phone numbers, device serial/IMEI/MAC values,
unexpected binary files, UTF-16 encoded text (a classic way for a
secret to hide from a plain UTF-8 scan), and specific personal,
product, vendor, or tool names that must never appear in this
generalized public edition -- in file contents, in file paths, and in
commit/tag messages. The specific names are stored only as SHA-256
hashes of their normalized form, so this file does not itself reveal
them, and matching tolerates fragmentation: separators, punctuation,
quotes, string-concatenation syntax, zero-width characters, and
diacritics between the letters do not hide a name. Markdown files in
the current tree must be English (stopword-scored automatically; see
scan_markdown_rules), and the full Apache-2.0 license text for the
one third-party asset must be present and byte-identical to the
pinned copy (see license_text_problems).

The history scan reads every object reachable from refs (main and
tags), HEAD (the pull-request head/merge in CI), and the index:
deleting a secret in a later commit does not hide it. Unreachable
objects are ignored: CI checkouts can carry objects from unrelated
pull-request branches, and they are not part of the history being
published or merged. Blob contents are checked under every path they
ever had in any reachable commit tree (plus the index), so a
forbidden file name or a binary outside the image-asset allowlist is
caught even if the file was later renamed or deleted. Author,
committer, and tagger identities in every reachable commit/tag
object must be the generic project identity, the owner's GitHub
noreply identity, or the exact Dependabot bot identity.

No specific-name occurrence is excepted in history; any
occurrence fails. SPDX headers are enforced on the current tree only,
not on historical
blobs: a missing header in an old blob is not a leak, and flagging it
forever would force a history rewrite for a cosmetic issue. Leak-type
findings (secrets, addresses, names, forbidden paths, binaries) are
enforced over all reachable history, where the only fix is a rewrite.

Findings report only the path, line, and category. Matched values are
never printed, because the match itself may be the secret.

Usage:
    check_repo.py [--root DIR] [--no-history]
"""
import argparse
import bisect
import functools
import hashlib
import ipaddress
import re
import subprocess
import sys
import unicodedata
from pathlib import Path

# Files that must never be committed, whatever they contain.
FORBIDDEN_SUFFIXES = {
    ".apk", ".aab", ".idsig", ".keystore", ".jks", ".p12", ".pfx",
    ".pem", ".key", ".p8", ".ppk", ".der", ".env", ".crt", ".cer",
    ".p7b", ".keytab", ".zip", ".tar", ".tgz", ".gz", ".bz2", ".xz",
    ".7z", ".rar", ".jar", ".war", ".ear", ".class", ".dex", ".bin",
    ".exe", ".dll", ".so", ".dylib", ".o", ".a", ".mp4", ".mov",
    ".webm", ".mkv", ".mp3", ".wav", ".ogg", ".bmp", ".tif", ".tiff",
    ".heic", ".heif", ".avif",
}
ALLOWED_ENV_NAMES = {"config.example.env", ".env.example", "example.env"}
FORBIDDEN_NAMES = {
    "token", "config.env", ".env", ".envrc", "credentials",
    "credentials.json", ".netrc", "events.jsonl",
    "keystore-password.txt", "local.properties", "key.properties",
    "signing.properties", "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa",
}
FORBIDDEN_NAME_PREFIXES = ("id_rsa", "id_ed25519", "id_ecdsa", "id_dsa")

# Binary files are rejected unless they are legitimate image assets in
# the asset directories, with magic bytes matching their extension.
IMAGE_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico"}
ALLOWED_BINARY_PREFIXES = ("docs/assets/", "app/src/main/res/",
                           "fastlane/metadata/")
IMAGE_MAGIC = {
    ".png": (b"\x89PNG\r\n\x1a\n",),
    ".jpg": (b"\xff\xd8\xff",),
    ".jpeg": (b"\xff\xd8\xff",),
    ".gif": (b"GIF87a", b"GIF89a"),
    ".ico": (b"\x00\x00\x01\x00",),
    # WebP is RIFF....WEBP; checked separately.
}
TEXT_SUFFIXES = {
    ".md", ".txt", ".py", ".sh", ".yml", ".yaml", ".xml", ".json",
    ".toml", ".ini", ".cfg", ".conf", ".properties", ".env",
    ".gradle", ".java", ".kt", ".kts", ".c", ".h", ".cpp", ".hpp",
    ".rs", ".go", ".js", ".ts", ".html", ".css", ".csv", ".svg",
    ".gitignore", ".gitattributes", ".editorconfig",
}

# SPDX headers: required on current-tree text files whose format
# allows comments. LICENSE is the full GPL text and carries no header.
# The one third-party asset keeps its Apache-2.0 identifier; everything
# else in this repository is GPL-3.0-only.
SPDX_REQUIRED_SUFFIXES = {
    ".md", ".txt", ".py", ".sh", ".yml", ".yaml", ".xml", ".svg",
    ".java", ".kt", ".kts", ".env", ".gitignore", ".gitattributes",
    ".editorconfig",
}
SPDX_REQUIRED_NAMES = {"CODEOWNERS", ".gitignore", ".gitattributes",
                       ".editorconfig"}
SPDX_EXEMPT_NAMES = {"LICENSE"}
# The full Apache-2.0 text is a verbatim third-party license file
# (REUSE LICENSES/ convention): it carries no project SPDX header,
# and its exact bytes are pinned by hash in license_text_problems.
SPDX_EXEMPT_PATHS = {"LICENSES/Apache-2.0.txt"}
# Fastlane store metadata is published verbatim as the app listing;
# an SPDX header would appear in the store text, so it is exempt.
SPDX_EXEMPT_PREFIXES = ("fastlane/metadata/",)
APACHE_LICENSE_PATH = "LICENSES/Apache-2.0.txt"
APACHE_LICENSE_SHA256 = (
    "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30")
SPDX_LICENSE_BY_NAME = {"ic_settings_qs.xml": "Apache-2.0"}
# Copyright holder is enforced too, not just presence: the one
# third-party asset belongs to its upstream holder, everything else
# to the project owner. A header naming the wrong holder (for
# example claiming the third-party gear as project work) fails.
SPDX_COPYRIGHT_BY_NAME = {"ic_settings_qs.xml": "Google LLC"}
SPDX_DEFAULT_COPYRIGHT = "2026 trollkillerin"
SPDX_COPYRIGHT_RE = re.compile(r"SPDX-FileCopyrightText:\s*(\S.*)")
SPDX_LICENSE_RE = re.compile(r"SPDX-License-Identifier:\s*(\S+)")

# Specific names/tools from private predecessor builds and their
# environment that must not leak into the generalized public edition,
# in contents, paths, or commit/tag messages. Only SHA-256 hashes of
# the normalized names (lowercase ASCII letters, no separators) are
# stored, keyed by name length, so this file does not reveal the
# names it blocks -- not even in fragments. Matching slides a window
# of each length over the letter stream of the normalized text (see
# _specific_name_offsets), so a name split by spaces, hyphens,
# underscores, dots, quotes, concatenation syntax, zero-width
# characters, or diacritics is still caught, while a name merely
# embedded inside a longer word is not flagged. This file is scanned
# like every other file; it needs no exemption.
_SPECIFIC_NAME_HASHES = {
    4: {"4016c3db3bc3c731a4148022f43ebd6d4422b77976763135b9d9afcb9b71b2c1"},
    6: {"5d72436256ada53828b51895a94bb8489e9f1ac4fe937a8024ef1594e7045ff6"},
    7: {"19f046b4005e2a2e8aa6eb8f7ea7d54d03fec7dd1d7ba05afe9e07841b9d765d",
        "6285d10cea4d728cc0252cec0378a450b672a6436432a6b035783e9da7eb5e39",
        "60965168ce762e949600281ba6d01fee136e5b6e8257b1f216f9025ed324474c"},
    8: {"33c7e0ab1b11a824d7d0bda0c29f8d0c60da85e108e95010533926530f9e7b32",
        "9ba3a747d2e934a8964c121dfd29905096d84ca4c99f0e479ea5ca13be5d86be"},
    9: {"795b104abe3e4134960ca245ded0e617f162c751209347b7f003bc35e062f43e"},
    11: {"d3da58fc147e3f79fc7cb1ad480f14195ebdea7d75c5e5fe924833c51f26344e"},
    13: {"9712ff2e561e31d3f4d9430740f8d1b5bf982e7190ee46beb8351bbb9f347c1d"},
}


# One generic code identifier (a notification channel id made of
# two ordinary words joined by an underscore) normalizes to a
# blocked name. It is allowlisted by exact token hash; the same
# words in prose, in a path, or with any other separator still fail.
_SPECIFIC_NAME_TOKEN_ALLOWLIST = {
    "fedc2e725ee613a0f25a8d40b46958c6e7a6d6941fb3658696567e565dbf8438",
}


def _letter_stream(text):
    """ASCII letter stream of normalized text, with source offsets.

    Returns (letters, offsets, run_starts, run_ends, digit_gaps):
    letters is the lowercase ASCII letters of the text after NFKC
    normalization, diacritic stripping, and zero-width/format
    character removal; offsets[i] is the index in the original text
    of letters[i]; run_starts/run_ends are the stream indices where
    a run of adjacent letters starts/ends; digit_gaps holds the
    stream indices i where a digit sits between letters[i-1] and
    letters[i] (a digit inside a window means it is not a plain or
    separator-fragmented name, e.g. letters inside a hex hash).
    """
    letters = []
    offsets = []
    run_starts = set()
    run_ends = set()
    digit_gaps = set()
    previous_end = None
    for index, char in enumerate(text):
        if char.isascii():
            ascii_letters = [char] if char.isalpha() else []
        elif unicodedata.category(char) == "Cf":
            continue
        else:
            decomposed = unicodedata.normalize("NFKD", char)
            ascii_letters = [c for c in decomposed
                             if c.isascii() and c.isalpha()]
        if not ascii_letters:
            continue
        if previous_end is None or index > previous_end:
            run_starts.add(len(letters))
            if previous_end is not None and any(
                    c.isdigit() for c in text[previous_end:index]):
                digit_gaps.add(len(letters))
            if letters:
                run_ends.add(len(letters))
        for letter in ascii_letters:
            letters.append(letter.lower())
            offsets.append(index)
        previous_end = index + 1
    if letters:
        run_ends.add(len(letters))
    return "".join(letters), offsets, run_starts, run_ends, digit_gaps


@functools.lru_cache(maxsize=65536)
def _window_is_blocked(window):
    """Cached hash lookup: most windows repeat across files."""
    return hashlib.sha256(window).hexdigest() in \
        _SPECIFIC_NAME_HASHES[len(window)]


def _specific_name_offsets(text):
    """Offsets of specific names in text, however fragmented.

    A window of the letter stream matches when its hash is blocked,
    it starts and ends on a letter-run boundary (or the text edge,
    or next to a digit, as in a name followed by a version number),
    and no digit interrupts it. That catches plain, spaced,
    punctuated, quoted/concatenated, and letter-by-letter spellings
    without flagging a name embedded in a longer word.
    """
    letters, offsets, run_starts, run_ends, digit_gaps = \
        _letter_stream(text)
    digit_gaps = sorted(digit_gaps)
    found = set()
    for length in _SPECIFIC_NAME_HASHES:
        for start in range(0, len(letters) - length + 1):
            end = start + length
            if start not in run_starts:
                continue
            if end not in run_ends:
                # A digit right after the name (name + version) is
                # still a boundary; a following letter is not.
                after = offsets[end - 1] + 1
                if after >= len(text) or not text[after].isdigit():
                    continue
            gap_index = bisect.bisect_right(digit_gaps, start)
            if gap_index < len(digit_gaps) and \
                    digit_gaps[gap_index] < end:
                continue
            window = letters[start:end].encode("ascii")
            if not _window_is_blocked(window):
                continue
            token_start = offsets[start]
            while token_start > 0 and (
                    text[token_start - 1].isalnum()
                    or text[token_start - 1] in "_.-"):
                token_start -= 1
            token_end = offsets[end - 1] + 1
            while token_end < len(text) and (
                    text[token_end].isalnum()
                    or text[token_end] in "_.-"):
                token_end += 1
            token = text[token_start:token_end].lower().encode(
                "utf-8", "ignore")
            if hashlib.sha256(token).hexdigest() in \
                    _SPECIFIC_NAME_TOKEN_ALLOWLIST:
                continue
            found.add(offsets[start])
    return sorted(found)


# No historical specific-name exceptions: history was rewritten clean.
HISTORY_SPECIFIC_NAME_ALLOWLIST = set()

# Commit/tag identities allowed in history: the generic project
# identity used for release commits, and the owner's GitHub noreply
# identity (web edits). Anything else is a personal identity leak.
ALLOWED_IDENTITY_NAMES = {"ADB Agent Monitor contributors",
                          "trollkillerin"}
# Dependabot commits: only this exact bot identity, nothing else.
DEPENDABOT_IDENTITY = ("dependabot[bot]",
                       "49699333+dependabot[bot]@users.noreply.github.com")
DEPENDABOT_SIGNOFF = ("Signed-off-by: dependabot[bot] "
                      "<49699333+dependabot[bot]@users.noreply.github.com>")
ALLOWED_IDENTITY_EMAIL_SUFFIX = "@users.noreply.github.com"

# Loopback, the unspecified address, the CGNAT network address used in
# documentation, the RFC 5737 documentation ranges, and the exact
# synthetic fixture addresses the client endpoint-validation tests
# need (boundary values, clearly not anyone's real address; adding a
# new fixture means adding it here consciously). Anything else is
# treated as a real address that must not be committed. A CIDR network
# address such as 10.0.0.0/8 is also allowed: it defines a range, it
# does not identify a host.
ALLOWED_IPV4 = {"127.0.0.1", "0.0.0.0", "100.64.0.0", "100.64.0.2",
                "255.255.255.255",
                # Synthetic test fixtures only (endpoint/agent-IP
                # boundary values in the client tests; none of these
                # is anyone's real address).
                "10.0.0.5", "100.64.0.9", "100.127.255.254", "127.5.0.9",
                "172.16.3.4", "192.168.1.5", "8.8.8.8", "1.1.1.1",
                "10.0.0.2", "11.0.0.2", "100.128.0.2", "169.254.1.2",
                "169.254.1.5", "172.31.0.2", "172.32.0.2",
                "192.168.1.2", "192.169.1.2", "127.0.0.2",
                # Four-part JDK version in the fdroid recipe's
                # pinned download URL, not an address.
                "17.0.21.1"}
ALLOWED_IPV6 = {"fd00::1", "fd00::2", "fe80::1", "fe80::2",
                # ULA boundary fixtures (fc00::/7 in/out).
                "fc00::1", "fdff:ffff::1", "fe00::1", "::2",
                "2001:4860:4860::8888"}
ALLOWED_IPV4_NETS = [ipaddress.ip_network(net) for net in
                     ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
ALLOWED_IPV6_NETS = [ipaddress.ip_network("2001:db8::/32")]

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IPV6_CANDIDATE_RE = re.compile(
    r"(?<![0-9A-Za-z:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}"
    r"(?:\.(?:\d{1,3}\.){2}\d{1,3})?(?![0-9A-Za-z:.])")
CIDR_SUFFIX_RE = re.compile(r"/(\d{1,3})\b")
PRIVATE_KEY_RE = re.compile(r"-{5}BEGIN [A-Z0-9 ]*PRIVATE KEY-{5}")
BEARER_RE = re.compile(r"Bearer\s+[A-Za-z0-9._~+/=-]{32,}")
KNOWN_TOKEN_RES = [
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("GitHub fine-grained token",
     re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("age secret key", re.compile(r"\bAGE-SECRET-KEY-1[0-9A-Z]{20,}\b")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}"
                       r"\.[A-Za-z0-9_-]{10,}\b")),
]
SECRET_ASSIGN_RE = re.compile(
    r"(?i)(?<![A-Za-z])(?:token|password|passwd|secret|api[_-]?key|"
    r"access[_-]?key|private[_-]?key|client[_-]?secret|auth[_-]?token)"
    r"(?![A-Za-z])['\"]?\s*[:=]\s*"
    r"(?:['\"]([^'\"]{12,})['\"]|([A-Za-z0-9._~+/=-]{16,}))")
LONG_BASE64_RE = re.compile(r"[A-Za-z0-9+/]{256,}={0,2}")
PLACEHOLDER_MARKERS = (
    "${{", "$", "environ", "getenv", "paste", "example", "placeholder",
    "changeme", "your-", "your_", "xxx", "<", ">", "*", "redacted",
    "null", "none", "env:", "file:", "100.x", "x.y.z",
)


# Personal data that must not be committed: email addresses outside
# the documentation/noreply allowlist, personal home-directory
# paths, phone numbers, and device identifiers (labeled serial /
# IMEI / Android ID values, standalone Luhn-valid IMEIs, MAC
# addresses, and getprop-style serial properties). Matched values
# are never reported, like every other category.
EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@"
    r"([A-Za-z0-9.-]+\.[A-Za-z]{2,})(?![A-Za-z0-9-])")
ALLOWED_EMAIL_DOMAINS = {
    "example.com", "example.net", "example.org", "localhost",
    "users.noreply.github.com", "noreply.github.com",
}
ALLOWED_EMAIL_DOMAIN_SUFFIXES = (".example", ".invalid", ".test",
                                 ".localhost")
PERSONAL_PATH_RES = [
    re.compile(r"(?<![A-Za-z0-9_])/(?:home|Users)/([A-Za-z0-9._-]+)"),
    re.compile(r"(?<![A-Za-z0-9])[A-Za-z]:\\Users\\"
               r"([A-Za-z0-9._ -]+?)(?=\\|$)"),
]
ALLOWED_PATH_USERS = {"user", "username", "runner", "you", "example",
                      "placeholder", "your-username", "your_username"}
PHONE_RES = [
    # International, grouped: +<country> then 2-4 groups.
    re.compile(r"(?<![A-Za-z0-9+])\+[1-9]\d{0,2}"
               r"(?:[ .-]\d{2,4}){2,4}(?![A-Za-z0-9])"),
    # Parenthesized area code, and 3-3-4 / 2-4-4 grouped numbers.
    # The alphanumeric lookbehind keeps dates and version numbers
    # (which start with a longer digit run) from matching.
    re.compile(r"(?<![A-Za-z0-9])\(\d{3}\)[ .-]\d{3}[ .-]\d{4}"
               r"(?![A-Za-z0-9])"),
    re.compile(r"(?<![A-Za-z0-9])\d{3}[ .-]\d{3}[ .-]\d{4}"
               r"(?![A-Za-z0-9])"),
    re.compile(r"(?<![A-Za-z0-9])\d{2}[ .-]\d{4}[ .-]\d{4}"
               r"(?![A-Za-z0-9])"),
]
LABELED_SERIAL_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(?:serial(?:[ _-]?no\.?|number)?|imei|"
    r"imsi|iccid|android[ _-]?id|device[ _-]?id|"
    r"advertising[ _-]?id)(?![A-Za-z0-9_])\s*[:=]\s*"
    r"(['\"]?)([A-Za-z0-9][A-Za-z0-9-]{5,})")
GETPROP_SERIAL_RE = re.compile(
    r"\[ro\.(?:serialno|boot\.serialno)\]:\s*\[([^\]]+)\]")
IMEI_RE = re.compile(r"(?<![0-9A-Za-z])\d{15}(?![0-9A-Za-z])")
MAC_RE = re.compile(
    r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}"
    r"(?![0-9A-Fa-f])")
ALLOWED_MAC_ADDRESSES = {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}


def _luhn_valid(digits):
    total = 0
    for index, char in enumerate(reversed(digits)):
        value = int(char)
        if index % 2 == 1:
            value = value * 2 - 9 if value > 4 else value * 2
        total += value
    return total % 10 == 0


def _is_placeholder(value):
    lowered = value.lower()
    if lowered.startswith(("test-", "test_", "fake-", "fake_",
                           "dummy-", "dummy_", "sample-", "sample_")):
        return True
    return any(marker in lowered for marker in PLACEHOLDER_MARKERS)


def _looks_like_code_identifier(value):
    """Unquoted values that are plainly code, not a pasted secret:
    snake_case names and dotted qualified names."""
    return bool(
        re.fullmatch(r"[a-z][a-z0-9]*(_[a-z0-9]+)+", value)
        or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*"
                        r"(\.[A-Za-z_][A-Za-z0-9_]*)+", value))


def _is_cidr_network(text, end, address, max_prefix):
    """True if the address is immediately followed by /prefix and is
    the network address of that prefix (a range definition)."""
    match = CIDR_SUFFIX_RE.match(text[end:end + 5])
    if not match:
        return False
    prefix = int(match.group(1))
    if prefix >= max_prefix:
        return False
    try:
        ipaddress.ip_network(f"{address}/{prefix}", strict=True)
    except ValueError:
        return False
    return True


def _line_of(text, offset):
    return text.count("\n", 0, offset) + 1


def scan_text(rel, text, check_specific_names=True):
    """Return hygiene problems in decoded text. Values never reported."""
    problems = []

    def add(category, offset):
        problems.append(f"{rel}:{_line_of(text, offset)}: {category}")

    for match in PRIVATE_KEY_RE.finditer(text):
        add("private key material", match.start())
    for match in BEARER_RE.finditer(text):
        add("bearer-like token", match.start())
    for label, pattern in KNOWN_TOKEN_RES:
        for match in pattern.finditer(text):
            add(f"{label}-like value", match.start())
    for match in SECRET_ASSIGN_RE.finditer(text):
        value = match.group(1) or match.group(2) or ""
        if _is_placeholder(value):
            continue
        if match.group(2) and _looks_like_code_identifier(value):
            continue
        add("secret-like assignment", match.start())
    for match in LONG_BASE64_RE.finditer(text):
        add("long base64-like blob (possible encoded key material)",
            match.start())
    if check_specific_names:
        for offset in _specific_name_offsets(text):
            add("specific personal/product/tool name", offset)
    for match in EMAIL_RE.finditer(text):
        domain = match.group(1).lower()
        if domain in ALLOWED_EMAIL_DOMAINS or domain.endswith(
                ALLOWED_EMAIL_DOMAIN_SUFFIXES):
            continue
        add("email address", match.start())
    for pattern in PERSONAL_PATH_RES:
        for match in pattern.finditer(text):
            if match.group(1).strip().lower() in ALLOWED_PATH_USERS:
                continue
            add("personal home-directory path", match.start())
    phone_spans = []
    for pattern in PHONE_RES:
        for match in pattern.finditer(text):
            digits = sum(char.isdigit() for char in match.group(0))
            if not 7 <= digits <= 15:
                continue
            if any(match.start() < end and start < match.end()
                   for start, end in phone_spans):
                continue  # already reported as part of a longer match
            phone_spans.append(match.span())
            add("phone number", match.start())
    serial_spans = []
    for match in LABELED_SERIAL_RE.finditer(text):
        quote, value = match.group(1), match.group(2)
        if _is_placeholder(value) or value.lower() in (
                "unknown", "undefined", "redacted"):
            continue
        # An unquoted value with no digit is code, not a serial.
        if not quote and not any(char.isdigit() for char in value):
            continue
        if _looks_like_code_identifier(value):
            continue
        serial_spans.append(match.span())
        add("device serial/identifier value", match.start())
    for match in GETPROP_SERIAL_RE.finditer(text):
        if not _is_placeholder(match.group(1)):
            add("device serial/identifier value", match.start())
    for match in IMEI_RE.finditer(text):
        if any(start <= match.start() < end
               for start, end in serial_spans):
            continue  # already reported as a labeled value
        if _luhn_valid(match.group(0)):
            add("IMEI-like value", match.start())
    for match in MAC_RE.finditer(text):
        normalized = match.group(0).lower().replace("-", ":")
        if normalized in ALLOWED_MAC_ADDRESSES or normalized.startswith(
                "00:00:5e:00:53:"):  # RFC 7042 documentation range
            continue
        add("MAC address", match.start())
    for match in IPV4_RE.finditer(text):
        candidate = match.group(0)
        try:
            address = ipaddress.IPv4Address(candidate)
        except ValueError:
            continue  # e.g. a four-part version number, not an address
        if candidate in ALLOWED_IPV4:
            continue
        if any(address in net for net in ALLOWED_IPV4_NETS):
            continue
        if _is_cidr_network(text, match.end(), address, 32):
            continue
        add("non-allowlisted IPv4 address", match.start())
    for match in IPV6_CANDIDATE_RE.finditer(text):
        candidate = match.group(0)
        if "::" not in candidate and candidate.count(":") < 7:
            continue
        try:
            address = ipaddress.IPv6Address(candidate)
        except ValueError:
            continue
        if address.is_loopback or address.is_unspecified:
            continue
        if candidate.lower() in ALLOWED_IPV6:
            continue
        mapped = address.ipv4_mapped
        if mapped is not None and str(mapped) in ALLOWED_IPV4:
            continue
        if any(address in net for net in ALLOWED_IPV6_NETS):
            continue
        if _is_cidr_network(text, match.end(), address, 128):
            continue
        add("non-allowlisted IPv6 address", match.start())
    return problems


def scan_path(rel):
    """Problems in a path itself: forbidden names and specific names."""
    problems = []
    category = forbidden_name(rel)
    if category:
        problems.append(f"{rel}: {category}")
    if _specific_name_offsets(rel):
        problems.append(
            f"{rel}: specific personal/product/tool name in path")
    return problems


def spdx_problems(rel, text):
    """Missing or wrong SPDX header on a current-tree text file."""
    name = Path(rel).name
    if name in SPDX_EXEMPT_NAMES or rel in SPDX_EXEMPT_PATHS or \
            rel.startswith(SPDX_EXEMPT_PREFIXES):
        return []
    suffix = Path(rel).suffix.lower()
    if suffix not in SPDX_REQUIRED_SUFFIXES and \
            name not in SPDX_REQUIRED_NAMES:
        return []
    head = "\n".join(text.splitlines()[:6])
    problems = []
    copyright_match = SPDX_COPYRIGHT_RE.search(head)
    expected_copyright = SPDX_COPYRIGHT_BY_NAME.get(
        name, SPDX_DEFAULT_COPYRIGHT)
    if not copyright_match:
        problems.append(f"{rel}: missing SPDX-FileCopyrightText header")
    else:
        holder = copyright_match.group(1).strip()
        if holder.endswith("-->"):
            holder = holder[:-3].strip()
        if holder != expected_copyright:
            problems.append(
                f"{rel}: SPDX-FileCopyrightText is {holder!r}, "
                f"expected {expected_copyright!r}")
    license_match = SPDX_LICENSE_RE.search(head)
    expected = SPDX_LICENSE_BY_NAME.get(name, "GPL-3.0-only")
    if not license_match:
        problems.append(f"{rel}: missing SPDX-License-Identifier header")
    elif license_match.group(1) != expected:
        problems.append(
            f"{rel}: SPDX-License-Identifier is "
            f"{license_match.group(1)}, expected {expected}")
    return problems


def _looks_utf16(data):
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return True
    if len(data) < 4:
        return False
    sample = data[:4096]
    pairs = len(sample) // 2
    if pairs == 0:
        return False
    even_nuls = sum(1 for i in range(0, pairs * 2, 2) if sample[i] == 0)
    odd_nuls = sum(1 for i in range(1, pairs * 2, 2) if sample[i] == 0)
    return max(even_nuls, odd_nuls) > pairs * 0.3 and \
        min(even_nuls, odd_nuls) < pairs * 0.05


def _is_allowed_image(rel, data):
    suffix = Path(rel).suffix.lower()
    if suffix not in IMAGE_SUFFIXES:
        return False
    if not rel.startswith(ALLOWED_BINARY_PREFIXES):
        return False
    if suffix == ".webp":
        return data[:4] == b"RIFF" and data[8:12] == b"WEBP"
    return any(data.startswith(magic) for magic in IMAGE_MAGIC[suffix])


def forbidden_name(rel):
    """Return a category string if the path itself must not be committed."""
    name = Path(rel).name
    lowered = name.lower()
    if lowered.endswith(".keystore.b64") or (
            lowered.endswith(".b64") and any(
                word in lowered
                for word in ("keystore", "secret", "token", "password"))):
        return "encoded keystore/secret file"
    if lowered in FORBIDDEN_NAMES or lowered.startswith(
            FORBIDDEN_NAME_PREFIXES):
        return "forbidden file name"
    if "password" in lowered and lowered.endswith(".txt"):
        return "password file"
    suffix = Path(lowered).suffix
    if suffix in FORBIDDEN_SUFFIXES and lowered not in ALLOWED_ENV_NAMES:
        return f"forbidden file type ({suffix})"
    return None


def scan_bytes(rel, data):
    """Scan one file's bytes, whatever encoding or type it claims."""
    problems = []
    category = forbidden_name(rel)
    if category:
        problems.append(f"{rel}: {category}")
        if b"\x00" in data[:8192] and not _is_allowed_image(rel, data):
            problems.append(f"{rel}: binary file outside the image "
                            f"asset allowlist")
        return problems
    suffix = Path(rel).suffix.lower()
    if _looks_utf16(data):
        try:
            text = data.decode("utf-16")
        except UnicodeDecodeError:
            text = data.decode("utf-16", errors="ignore")
        if suffix in TEXT_SUFFIXES or suffix == "":
            problems.append(f"{rel}: UTF-16 encoded text file")
        problems.extend(scan_text(rel, text))
        return problems
    if b"\x00" in data[:8192]:
        if _is_allowed_image(rel, data):
            # Scan embedded text only. Decoding compressed image data
            # as latin-1/UTF-16 invents address-like garbage from
            # pixels, so PNGs are scanned through their text/EXIF
            # chunks and other formats through printable ASCII runs.
            if data.startswith(b"\x89PNG\r\n\x1a\n"):
                texts = []
                pos = 8
                while pos + 8 <= len(data):
                    size = int.from_bytes(data[pos:pos + 4], "big")
                    kind = data[pos + 4:pos + 8]
                    chunk = data[pos + 8:pos + 8 + size]
                    if kind in (b"tEXt", b"iTXt", b"zTXt", b"eXIf"):
                        texts.append(chunk)
                    pos += 12 + size
                embedded = b"\n".join(texts)
            else:
                embedded = b"\n".join(
                    re.findall(rb"[\x20-\x7e]{8,}", data))
            problems.extend(scan_text(
                rel, embedded.decode("latin-1")))
            return problems
        problems.append(f"{rel}: binary file outside the image "
                        f"asset allowlist")
        # Non-allowlisted binaries are scanned in both UTF-16
        # orientations and as latin-1 so embedded text cannot hide.
        for encoding in ("utf-16-le", "utf-16-be", "latin-1"):
            problems.extend(scan_text(
                rel, data.decode(encoding, errors="ignore")))
        return problems
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        problems.append(f"{rel}: not valid UTF-8 text")
        text = data.decode("latin-1")
    problems.extend(scan_text(rel, text))
    return problems


def _git(root, *args):
    result = subprocess.run(["git", "-C", str(root), *args],
                            capture_output=True)
    if result.returncode != 0:
        return None
    return result.stdout.decode("utf-8", errors="replace")


def _git_bytes(root, *args, stdin=None):
    result = subprocess.run(["git", "-C", str(root), *args],
                            input=stdin, capture_output=True)
    if result.returncode != 0:
        return None
    return result.stdout


def working_tree_files(root):
    out = _git(root, "ls-files", "--cached", "--others",
               "--exclude-standard", "-z")
    if out is None:
        return [path for path in root.rglob("*") if path.is_file()
                and ".git" not in path.parts]
    return [root / name for name in out.split("\0") if name]


def _all_objects(root, only=None):
    """Repository objects: {sha: (type, bytes)}.

    With `only`, just those object ids (the reachable history).
    Fail-closed: returns None if git cannot list or read them all.
    """
    listing = _git(root, "cat-file", "--batch-all-objects",
                   "--batch-check=%(objectname) %(objecttype)")
    if listing is None:
        return None
    types = {}
    for line in listing.splitlines():
        sha, _, typ = line.partition(" ")
        if sha and typ.strip() and (only is None or sha in only):
            types[sha] = typ.strip()
    if not types:
        return {}
    request = ("\n".join(types) + "\n").encode()
    stream = _git_bytes(root, "cat-file", "--batch", stdin=request)
    if stream is None:
        return None
    objects = {}
    pos = 0
    for sha in types:
        newline = stream.find(b"\n", pos)
        if newline == -1:
            return None
        header = stream[pos:newline].decode("utf-8", errors="replace")
        pos = newline + 1
        parts = header.split(" ")
        if len(parts) < 3 or parts[0] != sha or parts[1] == "missing":
            return None
        try:
            size = int(parts[2])
        except ValueError:
            return None
        data = stream[pos:pos + size]
        if len(data) != size:
            return None
        pos += size + 1  # object bytes plus the trailing newline
        objects[sha] = (parts[1], data)
    return objects


def _reachable_objects(root):
    """Objects reachable from refs, HEAD, and the index.

    Refs cover main and tags; HEAD covers the pull-request head/merge
    commit in CI. The index counts so a staged-but-uncommitted blob
    is scanned too. Unreachable objects (for example from unrelated
    pull-request branches fetched by a CI checkout) are out of scope.
    """
    out = _git(root, "rev-list", "--all", "HEAD", "--objects")
    if out is None:
        return None
    reachable = set()
    for line in out.splitlines():
        sha = line.split(" ", 1)[0].strip()
        if sha:
            reachable.add(sha)
    # Annotated tag objects themselves are not listed by rev-list
    # --objects in every git version; add every ref target directly.
    refs = _git(root, "for-each-ref", "--format=%(objectname)")
    if refs is None:
        return None
    reachable.update(line.strip() for line in refs.splitlines()
                     if line.strip())
    head = _git(root, "rev-parse", "-q", "--verify", "HEAD")
    if head:
        reachable.add(head.strip())
    index = _git(root, "ls-files", "--stage", "-z")
    if index is None:
        return None
    for entry in index.split("\0"):
        parts = entry.split()
        if len(parts) >= 2:
            reachable.add(parts[1])
    return reachable


def _parse_headers(data):
    """Split a commit/tag object into (headers dict, message text).

    Continuation lines (gpgsig and friends) are folded into the
    previous header value and never scanned as message text.
    """
    head, _, message = data.partition(b"\n\n")
    headers = {}
    current = None
    for line in head.decode("utf-8", errors="replace").splitlines():
        if line.startswith(" ") and current is not None:
            headers[current][-1] += "\n" + line[1:]
            continue
        key, _, value = line.partition(" ")
        current = key
        headers.setdefault(key, []).append(value)
    return headers, message.decode("utf-8", errors="replace")


_IDENTITY_RE = re.compile(r"^(.*) <([^<>]*)> \d+ [+-]\d{4}$")


def _identity_problems(kind, sha, headers, keys):
    problems = []
    for key in keys:
        for value in headers.get(key, []):
            match = _IDENTITY_RE.match(value.strip())
            if not match:
                problems.append(
                    f"history: {kind} {sha[:12]} has an unparseable "
                    f"{key} identity")
                continue
            name, email = match.groups()
            if (name, email) == DEPENDABOT_IDENTITY:
                continue
            if name not in ALLOWED_IDENTITY_NAMES or not email.endswith(
                    ALLOWED_IDENTITY_EMAIL_SUFFIX):
                problems.append(
                    f"history: {kind} {sha[:12]} has a non-generic "
                    f"{key} identity")
    return problems


def _tree_entries(data):
    """Yield (mode, name, sha) from a raw tree object."""
    pos = 0
    while pos < len(data):
        space = data.find(b" ", pos)
        if space == -1:
            return
        mode = data[pos:space].decode("ascii", errors="replace")
        nul = data.find(b"\0", space)
        if nul == -1 or nul + 21 > len(data):
            return
        name = data[space + 1:nul].decode("utf-8", errors="replace")
        sha = data[nul + 1:nul + 21].hex()
        yield mode, name, sha
        pos = nul + 21


def scan_history(root):
    """Scan reachable objects, paths, and identities."""
    problems = []
    reachable = _reachable_objects(root)
    if reachable is None:
        return ["history: reachability scan failed (fail-closed)"]
    objects = _all_objects(root, only=reachable)
    if objects is None:
        return ["history: git object scan failed (fail-closed)"]

    # Ref names themselves must not carry specific names.
    refs = _git(root, "for-each-ref", "--format=%(refname)")
    if refs is None:
        problems.append("history: ref scan failed (fail-closed)")
    else:
        for ref in refs.splitlines():
            if _specific_name_offsets(ref):
                problems.append(
                    "history: specific personal/product/tool "
                    "name in a ref name")

    # Walk every reachable commit tree collecting the paths each
    # blob ever had there, and each commit's README count.
    blob_paths = {}
    commits = {sha: data for sha, (typ, data) in objects.items()
               if typ == "commit"}
    for sha, data in sorted(commits.items()):
        headers, message = _parse_headers(data)
        problems.extend(_identity_problems(
            "commit", sha, headers, ("author", "committer")))
        for problem in scan_text(f"commit {sha[:12]} message", message.replace(DEPENDABOT_SIGNOFF, "")):
            problems.append(f"history: {problem}")
        tree_sha = (headers.get("tree") or [""])[0].strip()
        paths = []

        def walk(tree, prefix, seen):
            if tree in seen:
                return
            seen = seen | {tree}
            entry = objects.get(tree)
            if entry is None or entry[0] != "tree":
                problems.append(
                    f"history: commit {sha[:12]} references a "
                    f"missing tree object")
                return
            for mode, name, child in _tree_entries(entry[1]):
                rel = f"{prefix}{name}"
                if mode == "40000":
                    walk(child, rel + "/", seen)
                elif mode == "160000":
                    problems.append(
                        f"history: {rel}: submodule/gitlink entries "
                        f"are not used in this repository")
                else:
                    paths.append(rel)
                    blob_paths.setdefault(child, set()).add(rel)
                    if mode == "120000":
                        problems.append(
                            f"history: {rel}: symlink entries are "
                            f"not used in this repository")

        if tree_sha:
            walk(tree_sha, "", frozenset())
        readmes = [p for p in paths
                   if Path(p).name.lower().startswith("readme")]
        if len(readmes) > 1:
            problems.append(
                f"history: commit {sha[:12]} has more than one "
                f"README file")

    for sha, (typ, data) in sorted(objects.items()):
        if typ != "tag":
            continue
        headers, message = _parse_headers(data)
        problems.extend(_identity_problems(
            "tag", sha, headers, ("tagger",)))
        for problem in scan_text(f"tag {sha[:12]} message", message.replace(DEPENDABOT_SIGNOFF, "")):
            problems.append(f"history: {problem}")

    # Index blobs get their staged paths too, so a staged file is
    # scanned under its real name before it is ever committed.
    index = _git(root, "ls-files", "--stage", "-z")
    if index is None:
        problems.append("history: index scan failed (fail-closed)")
    else:
        for entry in index.split("\0"):
            meta, _, path = entry.partition("\t")
            parts = meta.split()
            if len(parts) >= 2 and path:
                blob_paths.setdefault(parts[1], set()).add(path)

    # Basenames from every tree object, for blobs that no commit or
    # index entry references (dangling blobs): their file name alone
    # can still betray a forbidden type.
    tree_basenames = {}
    for _sha, (typ, data) in objects.items():
        if typ != "tree":
            continue
        for mode, name, child in _tree_entries(data):
            if mode != "40000":
                tree_basenames.setdefault(child, set()).add(name)

    for sha, (typ, data) in sorted(objects.items()):
        if typ != "blob":
            continue
        paths = sorted(blob_paths.get(sha, ()))
        if paths:
            for rel in paths:
                for problem in scan_path(rel):
                    problems.append(f"history: {problem}")
                for problem in scan_bytes(rel, data):
                    if sha in HISTORY_SPECIFIC_NAME_ALLOWLIST and \
                            "specific personal/product/tool name" \
                            in problem:
                        continue
                    problems.append(f"history: {problem}")
        else:
            label = f"object {sha[:12]}"
            for name in sorted(tree_basenames.get(sha, ())):
                category = forbidden_name(name)
                if category:
                    problems.append(
                        f"history: {label}: {category} "
                        f"(dangling blob file name)")
            for problem in scan_bytes(label, data):
                problems.append(f"history: {problem}")
    return problems


# Markdown documentation is English-only, enforced automatically by
# stopword scoring: code fences, inline code, URLs, and HTML are
# stripped, then each paragraph (and the file as a whole) is scored
# against English stopwords and distinctive stopwords of the other
# UI languages. A paragraph with enough words whose non-English
# stopwords outnumber its English ones fails, as does a paragraph
# dominated by a non-Latin script. Short snippets, names, and quoted
# UI labels stay below the thresholds. This is a guardrail against
# whole documents or sections landing in another language, not a
# translator: borderline prose still needs human review.
_ENGLISH_STOPWORDS = frozenset(
    "the of and a an in is are was were be been being to for with on "
    "by at from as it its this that these those you your we our they "
    "their he she his her not no do does did can could will would "
    "should may must if when where which who what how all any each "
    "other than then so such into over under between through before "
    "after about only also just more most very".split())
_NON_ENGLISH_STOPWORDS = frozenset(
    # Spanish / Portuguese (distinctive forms only).
    "el la los las una unos unas del en y que es se por para con sin "
    "sobre entre hasta desde como pero más muy ya también este esta "
    "estos estas esto eso son fue han hay tiene tienen puede pueden "
    "debe deben cuando donde quien cual porque así cada todo toda "
    "todos todas otro otra otros otras mismo misma nuestro nuestra "
    "sus al lo le les nos mi tu os um uma uns umas do da dos das em "
    "e ou não pelo pela pelos pelas ao aos seu sua seus suas isso "
    "esse essa este esta são foi têm pode podem deve devem quando "
    "onde quem porque assim cada todo toda todos todas outro outra "
    # French / Italian.
    "le les des du au aux et est dans que qui pour pas sur plus par "
    "avec ce cette ces il elle nous vous ils elles être avoir comme "
    "mais ou donc alors très aussi chez entre vers depuis pendant "
    "il lo gli le di che e è non un una uno per con del della dei "
    "delle nel nella sul sulla come ma anche più molto già dove "
    "quando chi perché questo questa questi queste sono essere avere "
    # German.
    "der die das den dem des ein eine einen einem einer und ist im "
    "am vom zum zur mit sich auf für ist sind war waren werden wird "
    "nicht auch als nach bei einem aus über durch wenn wo wer was "
    "wie so sehr mehr noch nur schon hier dort diese dieser diesem "
    "ihre ihrem seinen meine deine unsere eure".split())
_CODE_FENCE_RE = re.compile(r"```.*?```|~~~.*?~~~", re.DOTALL)
_INLINE_CODE_RE = re.compile(r"`[^`]*`")
_URL_RE = re.compile(r"https?://\S+|<[^>]+>")
_WORD_RE = re.compile(r"[^\W\d_]+", re.UNICODE)


def _markdown_language_problems(rel, text):
    problems = []
    prose = _URL_RE.sub(" ", _INLINE_CODE_RE.sub(
        " ", _CODE_FENCE_RE.sub(" ", text)))
    paragraphs = [chunk for chunk in re.split(r"\n\s*\n", prose)
                  if chunk.strip()]
    for chunk in paragraphs + [prose]:
        words = [word.lower() for word in _WORD_RE.findall(chunk)]
        if len(words) < 25:
            continue
        english = sum(word in _ENGLISH_STOPWORDS for word in words)
        other = sum(word in _NON_ENGLISH_STOPWORDS
                    and word not in _ENGLISH_STOPWORDS
                    for word in words)
        letters = [char for char in chunk if char.isalpha()]
        non_latin = sum(
            1 for char in letters
            if unicodedata.name(char, "").split(" ")[0] in (
                "CYRILLIC", "GREEK", "ARABIC", "HEBREW", "HIRAGANA",
                "KATAKANA", "CJK", "HANGUL", "DEVANAGARI"))
        if (other >= 8 and other > english) or (
                letters and non_latin >= 20
                and non_latin > len(letters) * 0.1):
            problems.append(
                f"{rel}: Markdown documentation must be English "
                f"(non-English prose detected automatically)")
            break
    return problems


def license_text_problems(root):
    """The full Apache-2.0 text must be present and unmodified.

    The gear asset is redistributed in the repository and inside the
    APK, so the complete license text ships in both places; a
    truncated or edited copy must fail here, not at release time.
    """
    path = root / APACHE_LICENSE_PATH
    if not path.is_file():
        return [f"{APACHE_LICENSE_PATH}: full Apache-2.0 license "
                f"text is missing"]
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if digest != APACHE_LICENSE_SHA256:
        return [f"{APACHE_LICENSE_PATH}: Apache-2.0 license text "
                f"does not match the pinned full text"]
    return []


def scan_markdown_rules(root, files):
    problems = []
    readmes = [path for path in files
               if path.name.lower().startswith("readme")]
    if len(readmes) > 1:
        problems.append("more than one README file: " + ", ".join(
            str(path.relative_to(root)) for path in readmes))
    for path in files:
        if path.suffix.lower() != ".md" or not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        if re.search(r"(?im)^#{1,6}\s+credits\s*$", text):
            problems.append(
                f"{path.relative_to(root)}: Credits section is not used "
                f"in this repository; provenance belongs in NOTICE.md")
        problems.extend(_markdown_language_problems(
            str(path.relative_to(root)), text))
    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=str(
        Path(__file__).resolve().parent.parent))
    parser.add_argument("--no-history", action="store_true",
                        help="skip the git history scan")
    args = parser.parse_args(argv)
    root = Path(args.root).resolve()
    problems = []
    files = working_tree_files(root)
    for path in files:
        if path.is_symlink():
            problems.append(
                f"{path.relative_to(root)}: symlink entries are not "
                f"used in this repository")
            continue
        if not path.is_file():
            continue
        rel = str(path.relative_to(root))
        data = path.read_bytes()
        problems.extend(scan_path(rel))
        problems.extend(scan_bytes(rel, data))
        text = data.decode("utf-8", errors="ignore")
        problems.extend(spdx_problems(rel, text))
    problems.extend(scan_markdown_rules(root, files))
    problems.extend(license_text_problems(root))
    if not args.no_history:
        problems.extend(scan_history(root))
    problems = sorted(set(problems))
    if problems:
        print("Repository hygiene check failed:", file=sys.stderr)
        for problem in problems:
            print(f"  {problem}", file=sys.stderr)
        return 1
    print("Repository hygiene check OK "
          f"({len(files)} files, history "
          f"{'skipped' if args.no_history else 'scanned'})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
