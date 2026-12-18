#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 trollkillerin
# SPDX-License-Identifier: GPL-3.0-only
"""Tests for the repository tooling: checks, build scripts, workflows.

These cover tools/ and .github/ only. Client behavior is covered by
tests/test_identity_client.py. Synthetic secrets below are assembled
from fragments so this file itself passes tools/check_repo.py.
"""
import hashlib
import importlib.util
import os
import json
import re
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))


def load_module(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "tools" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


check_repo = load_module("check_repo")
check_strings = load_module("check_strings")
normalize_zip = load_module("normalize_zip")
align_apk = load_module("align_apk")
validate_release_tag = load_module("validate_release_tag")
release_notes = load_module("release_notes")
generate_sbom = load_module("generate_sbom")


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


class CheckRepoTextTest(unittest.TestCase):
    def problems(self, text):
        return check_repo.scan_text("sample.txt", text)

    def test_dependabot_identity_exact_only(self):
        good = {"author": ["dependabot[bot] <49699333+dependabot[bot]"
                           "@users.noreply.github.com> 1 +0000"]}
        self.assertEqual([], check_repo._identity_problems(
            "commit", "0" * 40, good, ("author",)))
        for bad in ("dependabot[bot] <1+dependabot[bot]"
                    "@users.noreply.github.com> 1 +0000",
                    "dependabot <49699333+dependabot[bot]"
                    "@users.noreply.github.com> 1 +0000"):
            self.assertTrue(check_repo._identity_problems(
                "commit", "0" * 40, {"author": [bad]}, ("author",)))

    def test_private_key_header(self):
        header = "-" * 5 + "BEGIN RSA PRIVATE KEY" + "-" * 5
        self.assertTrue(any("private key" in p
                            for p in self.problems(header)))

    def test_bearer_token(self):
        text = "Bear" + "er " + "a" * 40
        self.assertTrue(any("bearer" in p for p in self.problems(text)))

    def test_secret_assignment_quoted_and_unquoted(self):
        quoted = "pass" + "word = '" + "A" * 20 + "'"
        unquoted = "api_" + "key: " + "B" * 24
        self.assertTrue(any("secret-like" in p
                            for p in self.problems(quoted)))
        self.assertTrue(any("secret-like" in p
                            for p in self.problems(unquoted)))

    def test_secret_assignment_placeholders_pass(self):
        for text in (
                "RELEASE_KEYSTORE_" + "PASSWORD: ${{ secrets.X }}",
                "tok" + "en = os.environ['X']",
                "pass" + "word: PASTE_YOUR_PASSWORD_HERE",
                "sec" + "ret = 'example-value-123456'"):
            self.assertEqual([], self.problems(text), text)

    def test_matched_values_are_never_printed(self):
        secret = "Z" * 24
        problems = self.problems("pass" + "word = '" + secret + "'")
        self.assertTrue(problems)
        self.assertNotIn(secret, " ".join(problems))

    def test_ipv4_allowlist(self):
        self.assertEqual([], self.problems("listen 127.0.0.1 and 100.64.0.0/10"))
        self.assertEqual([], self.problems("docs example 192.0.2.10"))
        real = "10." + "11.12.13"
        self.assertTrue(any("IPv4" in p for p in self.problems(real)))

    def test_ipv6_allowlist(self):
        self.assertEqual([], self.problems("loopback ::1"))
        self.assertEqual([], self.problems(
            "docs " + "2001" + ":" + "db8" + "::" + "1"))
        self.assertEqual([], self.problems("mapped ::ffff:127.0.0.1"))
        self.assertEqual([], self.problems('echo "::error::failed"'))
        real = "2606" + ":" + "4700" + ":" + "4700" + "::" + "1111"
        self.assertTrue(any("IPv6" in p for p in self.problems(real)))

    def test_cidr_network_definitions_pass(self):
        self.assertEqual([], self.problems(
            'networks = ["10.0.0.0/8", "192.168.0.0/16", "fc00::/7"]'))

    def test_long_base64_blob(self):
        blob = "QUJD" * 80
        self.assertTrue(any("base64" in p for p in self.problems(blob)))


class CheckRepoBytesTest(unittest.TestCase):
    def test_forbidden_names_and_types(self):
        for rel in ("key.pem", "cert.key", "store.p12", "store.pfx",
                    "app.keystore", "release.keystore.b64", "prod.env",
                    "config.env", "token", "id_rsa.pub"):
            self.assertIsNotNone(check_repo.forbidden_name(rel), rel)
        for rel in ("client/config.example.env", ".env.example",
                    "docs/assets/icon.svg", "README.md"):
            self.assertIsNone(check_repo.forbidden_name(rel), rel)

    def test_utf16_text_is_scanned_and_flagged(self):
        secret = "pass" + "word = '" + "Q" * 20 + "'"
        data = secret.encode("utf-16")
        problems = check_repo.scan_bytes("notes.txt", data)
        self.assertTrue(any("UTF-16" in p for p in problems))
        self.assertTrue(any("secret-like" in p for p in problems))

    def test_binary_outside_allowlist(self):
        data = b"\x7fELF\x00\x01\x02" + b"\x00" * 64
        problems = check_repo.scan_bytes("tool.bin", data)
        self.assertTrue(any("binary" in p for p in problems))

    def test_allowed_image_asset_with_matching_magic(self):
        gif = b"GIF89a" + b"\x01\x00\x01\x00\x00\x00\x00;"
        self.assertEqual([], check_repo.scan_bytes(
            "docs/assets/demo.gif", gif))
        webp = b"RIFF\x10\x00\x00\x00WEBP" + b"\x00" * 16
        self.assertEqual([], check_repo.scan_bytes(
            "app/src/main/res/drawable/demo.webp", webp))
        # Same bytes in the wrong place or with the wrong extension fail.
        self.assertTrue(check_repo.scan_bytes("demo.gif", gif))
        self.assertTrue(check_repo.scan_bytes(
            "docs/assets/demo.png", gif))

    def test_allowed_image_embedded_text_still_scanned(self):
        payload = b"Comment\x00" + b"tok" + b"en=" + b"ab" * 16
        chunk = (len(payload).to_bytes(4, "big") + b"tEXt" + payload +
                 b"\x00\x00\x00\x00")
        png = b"\x89PNG\r\n\x1a\n" + chunk
        problems = check_repo.scan_bytes(
            "docs/assets/screenshots/demo.png", png)
        self.assertTrue(any("secret-like" in p for p in problems),
                        problems)
        # Compressed pixel bytes must not invent address-like findings.
        noisy = b"\x89PNG\r\n\x1a\n" + bytes(range(256)) * 64
        self.assertEqual([], check_repo.scan_bytes(
            "docs/assets/screenshots/demo.png", noisy))



class CheckRepoSpdxTest(unittest.TestCase):
    GOOD = ("// SPDX-FileCopyrightText: 2026 trollkillerin\n"
            "// SPDX-License-Identifier: GPL-3.0-only\n")

    def test_valid_headers_pass(self):
        self.assertEqual([], check_repo.spdx_problems(
            "app/src/main/java/org/adbagentmonitor/Store.java",
            self.GOOD))
        self.assertEqual([], check_repo.spdx_problems(
            "client/config.example.env",
            "# SPDX-FileCopyrightText: 2026 trollkillerin\n"
            "# SPDX-License-Identifier: GPL-3.0-only\n"))

    def test_missing_copyright_or_license_fails(self):
        only_license = "// SPDX-License-Identifier: GPL-3.0-only\n"
        problems = check_repo.spdx_problems("Main.java", only_license)
        self.assertTrue(any("missing SPDX-FileCopyrightText" in p
                            for p in problems), problems)
        only_copyright = ("// SPDX-FileCopyrightText: "
                          "2026 trollkillerin\n")
        problems = check_repo.spdx_problems("Main.java", only_copyright)
        self.assertTrue(any("missing SPDX-License-Identifier" in p
                            for p in problems), problems)
        problems = check_repo.spdx_problems(
            "client/config.example.env", "# no header\n")
        self.assertEqual(2, len(problems), problems)

    def test_wrong_license_or_holder_fails(self):
        wrong_license = self.GOOD.replace("GPL-3.0-only", "MIT")
        problems = check_repo.spdx_problems("Main.java", wrong_license)
        self.assertTrue(any("expected GPL-3.0-only" in p
                            for p in problems), problems)
        wrong_holder = self.GOOD.replace("2026 trollkillerin",
                                         "Someone Else")
        problems = check_repo.spdx_problems("Main.java", wrong_holder)
        self.assertTrue(any("SPDX-FileCopyrightText is" in p
                            for p in problems), problems)

    def test_third_party_gear_holder_and_license(self):
        rel = "app/src/main/res/drawable/ic_settings_qs.xml"
        good = ("<!-- SPDX-FileCopyrightText: Google LLC\n"
                "     SPDX-License-Identifier: Apache-2.0 -->\n")
        self.assertEqual([], check_repo.spdx_problems(rel, good))
        claimed = good.replace("Google LLC", "2026 trollkillerin")
        problems = check_repo.spdx_problems(rel, claimed)
        self.assertTrue(any("expected 'Google LLC'" in p
                            for p in problems), problems)
        wrong_license = good.replace("Apache-2.0", "GPL-3.0-only")
        problems = check_repo.spdx_problems(rel, wrong_license)
        self.assertTrue(any("expected Apache-2.0" in p
                            for p in problems), problems)

    def test_exempt_and_non_text_files_pass(self):
        self.assertEqual([], check_repo.spdx_problems("LICENSE", ""))
        self.assertEqual([], check_repo.spdx_problems("icon.png", ""))

    def test_real_tree_headers_pass(self):
        java = sorted((ROOT / "app/src/main/java/org/adbagentmonitor")
                      .glob("*.java"))
        self.assertEqual(9, len(java))
        rels = [str(p.relative_to(ROOT)) for p in java]
        rels += ["client/adb-agent-monitor.sh", "client/send.py",
                 "client/config.example.env",
                 "app/src/main/res/drawable/ic_settings_qs.xml"]
        for rel in rels:
            self.assertEqual(
                [], check_repo.spdx_problems(rel, read(rel)), rel)


class CheckRepoHistoryTest(unittest.TestCase):
    def test_deleted_secret_is_found_in_history(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def git(*args):
                subprocess.run(["git", "-C", str(root), *args],
                               check=True, capture_output=True)

            git("init", "-q")
            git("config", "user.email", "test@example.invalid")
            git("config", "user.name", "Test")
            secret = "pass" + "word = '" + "H" * 20 + "'"
            (root / "leak.txt").write_text(secret + "\n")
            git("add", ".")
            git("commit", "-qm", "add file")
            (root / "leak.txt").unlink()
            git("add", "-A")
            git("commit", "-qm", "remove file")
            problems = check_repo.scan_history(root)
            self.assertTrue(any("history:" in p and "secret-like" in p
                                for p in problems), problems)
            self.assertNotIn("H" * 20, " ".join(problems))

    def test_unreachable_object_is_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def git(*args, **kw):
                return subprocess.run(["git", "-C", str(root), *args],
                                      check=True, capture_output=True,
                                      text=True, **kw)

            git("init", "-q")
            git("config", "user.email",
                "adb-agent-monitor@users.noreply.github.com")
            git("config", "user.name", "ADB Agent Monitor contributors")
            (root / "ok.txt").write_text("clean\n")
            git("add", ".")
            git("commit", "-qm", "clean")
            secret = "pass" + "word = '" + "H" * 20 + "'\n"
            git("hash-object", "-w", "--stdin", input=secret)
            problems = check_repo.scan_history(root)
            self.assertEqual([], problems)


def strings_xml(entries):
    body = "\n".join(entries)
    return f'<?xml version="1.0" encoding="utf-8"?>\n<resources>\n{body}\n</resources>\n'


class CheckStringsTest(unittest.TestCase):
    def load_text(self, text):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "strings.xml"
            path.write_text(text, encoding="utf-8")
            return check_strings.load(path)

    def test_duplicate_and_empty(self):
        _, problems = self.load_text(strings_xml([
            '<string name="a">One</string>',
            '<string name="a">Again</string>',
        ]))
        self.assertTrue(any("duplicate" in p for p in problems))
        data, _ = self.load_text(strings_xml([
            '<string name="a">  </string>']))
        problems, warnings = [], []
        check_strings.check_locale(
            "values/strings.xml", "values", data, data, problems, warnings)
        self.assertTrue(any("empty" in p for p in problems))

    def test_identical_to_english_and_placeholders(self):
        base, _ = self.load_text(strings_xml([
            '<string name="hello">Hello %1$s</string>',
            '<string name="app_name">ADB Agent Monitor</string>',
        ]))
        locale, _ = self.load_text(strings_xml([
            '<string name="hello">Hello %1$s</string>',
            '<string name="app_name">ADB Agent Monitor</string>',
        ]))
        problems, warnings = [], []
        check_strings.check_locale(
            "values-es/strings.xml", "values-es", locale, base,
            problems, warnings)
        self.assertTrue(any("identical to English" in p
                            for p in problems), problems)
        self.assertFalse(any("app_name" in p for p in problems))

    def test_plural_quantities_per_locale(self):
        base, _ = self.load_text(strings_xml([
            '<plurals name="items">'
            '<item quantity="one">%1$d item</item>'
            '<item quantity="other">%1$d items</item></plurals>',
        ]))
        arabic, _ = self.load_text(strings_xml([
            '<plurals name="items">'
            '<item quantity="one">%1$d</item>'
            '<item quantity="other">%1$d</item></plurals>',
        ]))
        problems, warnings = [], []
        check_strings.check_locale(
            "values-ar/strings.xml", "values-ar", arabic, base,
            problems, warnings)
        self.assertTrue(any("missing quantities" in p
                            for p in problems), problems)

    def test_docs_count_must_match(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text(
                "Ships with 999 strings each.\n", encoding="utf-8")
            problems = []
            check_strings.check_docs_count(root, 42, problems)
            self.assertTrue(any("999" in p for p in problems))
            (root / "README.md").write_text(
                "Ships with 42 strings each.\n", encoding="utf-8")
            problems = []
            check_strings.check_docs_count(root, 42, problems)
            self.assertEqual([], problems)


class NormalizeZipTest(unittest.TestCase):
    def make_zip(self, path, date_time, order):
        with zipfile.ZipFile(path, "w") as archive:
            for name in order:
                info = zipfile.ZipInfo(name, date_time=date_time)
                info.compress_type = zipfile.ZIP_DEFLATED
                archive.writestr(info, f"content of {name}\n" * 20)

    def test_deterministic_regardless_of_time_and_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            outputs = []
            for index, (date_time, order) in enumerate([
                    ((2020, 1, 1, 0, 0, 0), ["b.txt", "a.txt"]),
                    ((2026, 12, 17, 12, 0, 0), ["a.txt", "b.txt"])]):
                source = tmp / f"in{index}.zip"
                target = tmp / f"out{index}.zip"
                self.make_zip(source, date_time, order)
                normalize_zip.normalize(source, target, epoch=1700000000)
                outputs.append(target.read_bytes())
            self.assertEqual(outputs[0], outputs[1])
            with zipfile.ZipFile(tmp / "out0.zip") as archive:
                self.assertEqual(["a.txt", "b.txt"], archive.namelist())

    def test_cli_ignores_ambient_source_date_epoch(self):
        # Rebuilding from a release tag must give the same bytes as
        # the pre-tag build: neither an ambient SOURCE_DATE_EPOCH
        # (the workflow pins it to the released commit for the SBOM)
        # nor its absence may change the normalized output, and the
        # default timestamp is the fixed documented epoch.
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            source = tmp / "in.zip"
            self.make_zip(source, (2026, 12, 17, 12, 0, 0),
                          ["b.txt", "a.txt"])
            outputs = []
            for index, epoch in enumerate((None, "1700000000",
                                           "1893456000")):
                target = tmp / f"out{index}.zip"
                env = dict(os.environ)
                env.pop("SOURCE_DATE_EPOCH", None)
                if epoch is not None:
                    env["SOURCE_DATE_EPOCH"] = epoch
                result = subprocess.run(
                    [sys.executable,
                     str(ROOT / "tools/normalize_zip.py"),
                     str(source), str(target)],
                    capture_output=True, text=True, env=env)
                self.assertEqual(0, result.returncode, result.stderr)
                outputs.append(target.read_bytes())
            self.assertEqual(outputs[0], outputs[1])
            self.assertEqual(outputs[0], outputs[2])
            self.assertEqual(315532800, normalize_zip.DOS_MIN_EPOCH)
            with zipfile.ZipFile(tmp / "out0.zip") as archive:
                for info in archive.infolist():
                    self.assertEqual((1980, 1, 1, 0, 0, 0),
                                     info.date_time)


    def test_add_exec_entry_mode_is_0755(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            source = tmp / "in.zip"
            self.make_zip(source, (2026, 12, 17, 12, 0, 0), ["a.txt"])
            helper = tmp / "libsockdestroy.so"
            helper.write_bytes(b"\x7fELF fake helper\n")
            target = tmp / "out.zip"
            normalize_zip.normalize(
                source, target, epoch=1700000000,
                additions=[("lib/arm64-v8a/libsockdestroy.so",
                            helper, 0o755)])
            with zipfile.ZipFile(target) as archive:
                modes = {info.filename: info.external_attr >> 16
                         for info in archive.infolist()}
            self.assertEqual(
                0o755, modes["lib/arm64-v8a/libsockdestroy.so"])
            self.assertEqual(0o644, modes["a.txt"])


class AlignApkTest(unittest.TestCase):
    def make_apk(self, path):
        with zipfile.ZipFile(path, "w") as archive:
            info = zipfile.ZipInfo("classes.dex",
                                   date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, b"dex" * 100)
            info = zipfile.ZipInfo("resources.arsc",
                                   date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_STORED
            archive.writestr(info, b"arsc" * 100)

    def test_stored_entry_gets_apksigner_alignment_extra(self):
        # apksigner rewrites zipalign's zero padding into its own
        # 0xd935 alignment extra field when signing; writing that
        # field up front keeps the unsigned APK byte-identical to
        # the signed one apart from the signature, which F-Droid's
        # reproducible-build check requires.
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "in.apk"
            self.make_apk(source)
            aligned = align_apk.align(source.read_bytes())
            # Idempotent: aligning again changes nothing.
            self.assertEqual(aligned, align_apk.align(aligned))
            target = Path(tmp) / "out.apk"
            target.write_bytes(aligned)
            with zipfile.ZipFile(target) as archive:
                self.assertEqual(b"arsc" * 100,
                                 archive.read("resources.arsc"))
                self.assertEqual(b"dex" * 100,
                                 archive.read("classes.dex"))
                info = archive.getinfo("resources.arsc")
            # Local header: data starts 4-byte aligned and the
            # extra field is the apksigner alignment field.
            import struct
            name_len, extra_len = struct.unpack_from(
                "<HH", aligned, info.header_offset + 26)
            extra = aligned[info.header_offset + 30 + name_len:
                            info.header_offset + 30 + name_len
                            + extra_len]
            field_id, size, alignment = struct.unpack_from(
                "<HHH", extra)
            self.assertEqual(0xD935, field_id)
            self.assertEqual(4, alignment)
            self.assertEqual(extra_len, 4 + size)
            data_start = info.header_offset + 30 + name_len + extra_len
            self.assertEqual(0, data_start % 4)


class ReleaseTagTest(unittest.TestCase):
    def manifest(self, tmp, version="1.2.3"):
        path = Path(tmp) / "AndroidManifest.xml"
        path.write_text(
            '<manifest xmlns:android='
            '"http://schemas.android.com/apk/res/android" '
            f'android:versionName="{version}"/>', encoding="utf-8")
        return path

    def test_tag_format(self):
        self.assertEqual("1.2.3",
                         validate_release_tag.tag_version("v1.2.3"))
        for bad in ("1.2.3", "v1.2", "v01.2.3", "v1.2.3-rc1", "v1.2.3.4"):
            self.assertIsNone(validate_release_tag.tag_version(bad), bad)

    def test_manifest_mismatch_and_missing_tag(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = self.manifest(tmp)
            problems, notes = validate_release_tag.validate(
                "v9.9.9", manifest, ROOT)
            self.assertTrue(any("does not match" in p for p in problems))
            problems, notes = validate_release_tag.validate(
                "v1.2.3", manifest, ROOT)
            self.assertEqual([], problems)
            self.assertTrue(any("does not exist yet" in n for n in notes))

    def test_existing_tag_must_point_at_head(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = self.manifest(tmp, version="1.2.3")

            def git(*args):
                subprocess.run(["git", "-C", str(root), *args],
                               check=True, capture_output=True)

            git("init", "-q")
            git("config", "user.email", "test@example.invalid")
            git("config", "user.name", "Test")
            (root / "a.txt").write_text("a\n")
            git("add", ".")
            git("commit", "-qm", "one")
            git("tag", "v1.2.3")
            problems, _ = validate_release_tag.validate(
                "v1.2.3", manifest, root)
            self.assertEqual([], problems)
            (root / "a.txt").write_text("b\n")
            git("add", ".")
            git("commit", "-qm", "two")
            problems, _ = validate_release_tag.validate(
                "v1.2.3", manifest, root)
            self.assertTrue(any("not at HEAD" in p for p in problems))


class ReleaseNotesAndSbomTest(unittest.TestCase):
    def test_notes_carry_both_digests(self):
        apk_digest = "a" * 64
        cert_digest = ":".join(["AB"] * 32)
        notes = release_notes.build_notes(
            "v1.2.3", "app.apk", apk_digest, cert_digest, "app.spdx.json")
        self.assertIn(apk_digest, notes)
        self.assertIn("ab" * 32, notes)
        self.assertIn("app.spdx.json", notes)
        self.assertIn("# ADB Agent Monitor v1.2.3", notes)
        self.assertIn("1.2.3 entry in `CHANGELOG.md`", notes)
        self.assertIn("## Requirements", notes)
        self.assertIn("Allow root features", notes)
        self.assertIn("off by default", notes)
        with self.assertRaises(ValueError):
            release_notes.build_notes("v1.2.3", "app.apk", "nope",
                                      cert_digest)

    def test_notes_embed_changelog_entry(self):
        changelog = (
            "# Changelog\n\n## Unreleased\n\n## 1.2.3\n\n"
            "### Added\n\n- A documented change.\n\n"
            "## 1.2.2\n\n### Fixed\n\n- An older change.\n")
        notes = release_notes.build_notes(
            "v1.2.3", "app.apk", "a" * 64, "b" * 64,
            changelog_text=changelog)
        self.assertIn("### Added", notes)
        self.assertIn("- A documented change.", notes)
        self.assertNotIn("An older change", notes)
        self.assertLess(notes.index("A documented change"),
                        notes.index("## Requirements"))
        # Missing, empty and pending entries fail, never publish
        # notes without the documented changes.
        for bad in ("# Changelog\n\n## Unreleased\n",
                    "## 1.2.3\n\n## 1.2.2\n\n- old\n",
                    "## 1.2.3\n\n- (pending, not yet released)\n"):
            with self.assertRaises(ValueError):
                release_notes.build_notes(
                    "v1.2.3", "app.apk", "a" * 64, "b" * 64,
                    changelog_text=bad)
        # The workflow must actually pass the changelog.
        self.assertIn("--changelog CHANGELOG.md",
                      read(".github/workflows/release.yml"))

    def test_sbom_shape_and_toolchain_sync(self):
        sbom = generate_sbom.build_sbom(
            "app.apk", "b" * 64, "1.2.3", epoch=1700000000)
        json.dumps(sbom)  # must be JSON-serializable
        self.assertEqual("SPDX-2.3", sbom["spdxVersion"])
        common = read("tools/build-common.sh")
        self.assertIn(
            f'BUILD_TOOLS_VERSION="{generate_sbom.BUILD_TOOLS_VERSION}"',
            common)
        self.assertIn(
            f'PLATFORM_VERSION="{generate_sbom.PLATFORM_VERSION}"', common)
        self.assertIn(
            f'NDK_VERSION="{generate_sbom.NDK_VERSION}"', common)
        for workflow in (".github/workflows/ci.yml",
                         ".github/workflows/release.yml"):
            text = read(workflow)
            self.assertIn(
                f"build-tools;{generate_sbom.BUILD_TOOLS_VERSION}", text)
            self.assertIn(
                f"platforms;android-{generate_sbom.PLATFORM_VERSION}",
                text)
            self.assertIn(f"ndk;{generate_sbom.NDK_VERSION}", text)

    def test_sbom_packages_licenses_and_relationships(self):
        digest = "c" * 64
        sbom = generate_sbom.build_sbom(
            "adb-agent-monitor-release.apk", digest, "1.0.0",
            epoch=1700000000)
        self.assertEqual("2023-11-14T22:13:20Z",
                         sbom["creationInfo"]["created"])
        self.assertIn("1.0.0/" + digest, sbom["documentNamespace"])
        packages = {pkg["SPDXID"]: pkg for pkg in sbom["packages"]}
        apk = packages["SPDXRef-Package-APK"]
        self.assertEqual("1.0.0", apk["versionInfo"])
        self.assertEqual("adb-agent-monitor-release.apk",
                         apk["fileName"])
        self.assertEqual(
            [{"algorithm": "SHA256", "checksumValue": digest}],
            apk["checksums"])
        self.assertEqual("GPL-3.0-only AND Apache-2.0",
                         apk["licenseConcluded"])
        self.assertIn("Google LLC", apk["copyrightText"])
        gear = packages["SPDXRef-Package-MaterialSymbolsSettings"]
        self.assertEqual("Apache-2.0", gear["licenseConcluded"])
        self.assertEqual("Copyright Google LLC", gear["copyrightText"])
        self.assertEqual("Organization: Google LLC", gear["supplier"])
        for tool_id in ("SPDXRef-Package-BuildTools",
                        "SPDXRef-Package-NDK",
                        "SPDXRef-Package-JDK",
                        "SPDXRef-Package-Python"):
            self.assertIn(tool_id, packages)
        relationships = {
            (rel["spdxElementId"], rel["relationshipType"],
             rel["relatedSpdxElement"])
            for rel in sbom["relationships"]}
        self.assertIn(("SPDXRef-Package-APK", "CONTAINS",
                       "SPDXRef-Package-MaterialSymbolsSettings"),
                      relationships)
        self.assertIn(("SPDXRef-DOCUMENT", "DESCRIBES",
                       "SPDXRef-Package-APK"), relationships)

    def test_sbom_rejects_invalid_inputs(self):
        for args in (("app.apk", "not-a-digest", "1.0.0", 1700000000),
                     ("app.apk", "d" * 64, "0.1", 1700000000),
                     ("app.apk", "d" * 64, "1.0.0", 0),
                     ("app.apk", "d" * 64, "1.0.0", -1)):
            with self.assertRaises(ValueError, msg=str(args)):
                generate_sbom.build_sbom(*args)

    def test_sbom_cli_refuses_without_source_date_epoch(self):
        result = subprocess.run(
            [sys.executable, str(ROOT / "tools/generate_sbom.py"),
             "--apk", "missing.apk", "--output", "missing.spdx.json"],
            capture_output=True, text=True, env={})
        self.assertEqual(1, result.returncode)
        self.assertIn("SOURCE_DATE_EPOCH", result.stderr)


class WorkflowAndScriptsTest(unittest.TestCase):
    WORKFLOWS = (".github/workflows/ci.yml",
                 ".github/workflows/release.yml")

    def test_actions_pinned_to_full_sha_and_runner_pinned(self):
        for workflow in self.WORKFLOWS:
            text = read(workflow)
            self.assertNotIn("ubuntu-latest", text, workflow)
            self.assertIn("runs-on: ubuntu-24.04", text, workflow)
            uses = re.findall(r"uses:\s*(\S+)", text)
            self.assertTrue(uses, workflow)
            for action in uses:
                self.assertRegex(action, r"^[\w.-]+/[\w.-]+@[0-9a-f]{40}$",
                                 f"{workflow}: {action}")
            checkouts = text.count("actions/checkout@")
            self.assertEqual(
                checkouts, text.count("persist-credentials: false"),
                workflow)

    def test_release_workflow_invariants(self):
        text = read(".github/workflows/release.yml")
        self.assertNotIn("--generate-notes", text)
        self.assertIn("--notes-file", text)
        self.assertIn("tools/validate_release_tag.py", text)
        self.assertIn("tools/release_notes.py", text)
        self.assertIn("tools/generate_sbom.py", text)
        self.assertIn("environment: release", text)
        self.assertIn("refs/heads/main", text)
        self.assertIn("attest-build-provenance@", text)
        self.assertIn("attest-sbom@", text)
        self.assertIn("SOURCE_DATE_EPOCH", text)

    def test_dependabot_covers_actions(self):
        text = read(".github/dependabot.yml")
        self.assertIn('package-ecosystem: "github-actions"', text)

    def test_passwords_never_on_command_line(self):
        for script in ("tools/build-debug.sh", "tools/build-release.sh",
                       "tools/build-common.sh"):
            text = read(script)
            self.assertNotRegex(text, r"(?<![-\w])pass:", script)
            self.assertNotRegex(text, r"-storepass\s+\S", script)
            self.assertNotRegex(text, r"-keypass\s+\S", script)
        release = read("tools/build-release.sh")
        self.assertIn("--ks-pass env:RELEASE_KEYSTORE_PASSWORD", release)
        self.assertIn("--key-pass env:RELEASE_KEY_PASSWORD", release)

    def test_reproducibility_measures_present(self):
        common = read("tools/build-common.sh")
        for marker in ("SOURCE_DATE_EPOCH", "LC_ALL=C", "sort",
                       "normalize_zip.py", "-g:none"):
            self.assertIn(marker, common)

    def test_apk_epoch_is_fixed_not_commit_or_environment(self):
        # A release APK may be built before the final release
        # commit/tag exists; deriving zip timestamps from HEAD, the
        # tag, or an ambient SOURCE_DATE_EPOCH would make a rebuild
        # from the tag hash differently. The epoch is one fixed
        # documented value everywhere it is named.
        common = read("tools/build-common.sh")
        self.assertIn('REPRODUCIBLE_EPOCH="315532800"', common)
        self.assertIn('SOURCE_DATE_EPOCH="$REPRODUCIBLE_EPOCH"',
                      common)
        self.assertNotIn("git log", common)
        self.assertNotIn("${SOURCE_DATE_EPOCH:-", common)
        normalize = read("tools/normalize_zip.py")
        self.assertIn("default=DOS_MIN_EPOCH", normalize)
        self.assertNotIn('os.environ.get("SOURCE_DATE_EPOCH"',
                         normalize)
        self.assertEqual(315532800, normalize_zip.DOS_MIN_EPOCH)
        for rel in ("README.md", "docs/RELEASING.md",
                    "tools/build-release.sh"):
            self.assertIn("315532800", read(rel), rel)
        readme = read("README.md")
        self.assertNotIn("defaulting to the HEAD commit time", readme)

    def test_issue_templates(self):
        config = read(".github/ISSUE_TEMPLATE/config.yml")
        self.assertIn("blank_issues_enabled: false", config)
        self.assertIn("security/advisories/new", config)
        for template in ("bug_report", "feature_request", "translation"):
            text = read(f".github/ISSUE_TEMPLATE/{template}.yml")
            self.assertRegex(text, r"(?m)^labels:", template)

    def test_gitignore(self):
        def ignored(path):
            result = subprocess.run(
                ["git", "-C", str(ROOT), "check-ignore", "-q", path])
            return result.returncode == 0

        for path in ("key.pem", "key.key", "store.p12", "store.pfx",
                     "prod.env", "release.keystore.b64", "capture.gif",
                     "capture.webp"):
            self.assertTrue(ignored(path), path)
        for path in ("client/config.example.env", "docs/assets/demo.gif",
                     "docs/assets/demo.webp", "docs/assets/icon.svg",
                     "app/src/main/res/drawable/demo.png"):
            self.assertFalse(ignored(path), path)


class DocumentationTest(unittest.TestCase):
    def test_readme_badges_are_local_and_count_is_checked(self):
        readme = read("README.md")
        self.assertNotIn("img.shields.io", readme)
        self.assertIn("docs/assets/badges/", readme)
        # Direct latest-release link, in the header badge and in
        # Quick start, so the APK is one click from the README.
        latest = ("https://github.com/trollkillerin/"
                  "adb-agent-monitor/releases/latest")
        self.assertGreaterEqual(readme.count(latest), 2)
        self.assertIn("docs/assets/badges/version.svg", readme)
        self.assertIn("v1.0.5", read("docs/assets/badges/version.svg"))
        self.assertIn("Latest release: v1.0.5", readme)
        manifest = read("app/src/main/AndroidManifest.xml")
        self.assertIn('android:versionCode="105"', manifest)
        self.assertIn('android:versionName="1.0.5"', manifest)
        base, _ = check_strings.load(
            ROOT / "app/src/main/res/values/strings.xml")
        problems = []
        check_strings.check_docs_count(ROOT, len(base["strings"]), problems)
        self.assertEqual([], problems)

    def test_license_is_gpl_3_0_only_everywhere(self):
        for rel in ("README.md", "NOTICE.md", "CONTRIBUTING.md",
                    "CHANGELOG.md"):
            text = read(rel)
            self.assertNotIn("GPL-3.0-or-later", text, rel)
        self.assertIn("GPL-3.0-only", read("README.md"))
        self.assertIn("Copyright (C) 2026 trollkillerin", read("NOTICE.md"))

    def test_notice_records_material_symbols_gear(self):
        notice = read("NOTICE.md")
        self.assertIn("ic_settings_qs.xml", notice)
        self.assertIn("Material Symbols", notice)
        self.assertIn("Apache License", notice)
        self.assertIn("Google LLC", notice)

    def test_switch_margin_and_slider_thumb_geometry(self):
        # Source-level regression guard for the visual fixes: the
        # enabled switch track has no one-state-only stroke ring and
        # its geometry is pixel-snapped; the slider thumb is one
        # fixed-size circle in every state.
        settings = read(
            "app/src/main/java/org/adbagentmonitor/SettingsActivity.java")
        self.assertIn("int trackW=Math.round(52*density)", settings)
        self.assertIn("int inset=Math.round((26f/7f)*density)", settings)
        self.assertIn("if(!isEnabled()){", settings)
        self.assertNotIn("checked?ThemeHelper.accent:"
                         "ThemeHelper.switchStrokeOff", settings)
        self.assertIn("class CircleThumbDrawable", settings)
        self.assertIn("Math.min(b.width(),b.height())", settings)
        self.assertIn("Math.round(24*density)", settings)
        for size in ("oval(ThemeHelper.accent,ThemeHelper.surface,2,28)",
                     "oval(ThemeHelper.surface,ThemeHelper.accent,3,26)",
                     "oval(ThemeHelper.muted,0,0,22)"):
            self.assertNotIn(size, settings)

    def test_block_is_reconnection_gate_not_monitoring_stop(self):
        event_service = read(
            "app/src/main/java/org/adbagentmonitor/EventService.java")
        self.assertNotIn('store.blockedAll && !"allow_connect"',
                         event_service)
        store = read("app/src/main/java/org/adbagentmonitor/Store.java")
        self.assertNotIn("if (!blockedAll) connected = true", store)
        self.assertIn("isRecentLive", store)
        send = read("client/send.py")
        self.assertNotIn('remove_quiet(os.path.join(SPOOL, ".connected"))',
                         send.split("def clear_blocked")[0]
                         .split("def set_blocked")[1])

    def test_quick_start_enables_allow_root_features(self):
        readme = read("README.md")
        quick_start = readme.split("## Quick start", 1)[1] \
            .split("## Agent identity", 1)[0]
        self.assertIn("Allow root features", quick_start)
        self.assertIn("off by default", quick_start)
        self.assertIn("root manager", quick_start)
        # Assisted setup is the documented path, and it must stay
        # free of QR/short-code pairing and argv tokens.
        self.assertIn("python3 client/send.py setup", quick_start)
        self.assertIn("hidden input", quick_start)
        self.assertIn("no QR code", quick_start)
        self.assertIn("no short pairing code", quick_start)
        self.assertNotIn("PASTE_TOKEN_FROM_APP", quick_start)

    def test_blocked_daemon_sends_no_presence_or_identity(self):
        # Server acceptance of flushed command events while blocked
        # must not be documented as the daemon sending presence or
        # identity while blocked: it does neither.
        for rel in ("README.md", "SECURITY.md", "docs/AGENT-SETUP.md",
                    "docs/AGENT-SETUP.md"):
            text = " ".join(read(rel).split())
            self.assertIn("does not send presence", text, rel)
            self.assertIn("identity", text, rel)
        readme = read("README.md")
        self.assertNotIn("command/identity/heartbeat events are "
                         "still accepted", readme)
        setup = read("docs/AGENT-SETUP.md")
        self.assertNotIn("verified presence and identity are", setup)
        security = read("SECURITY.md")
        self.assertNotIn("command/presence/identity/heartbeat",
                         security)

    def test_root_execution_paths_and_watcher_privacy(self):
        for rel in ("README.md", "SECURITY.md"):
            text = " ".join(read(rel).split())
            # Not everything runs in the persistent session.
            self.assertNotIn("Root commands run through one "
                             "persistent", text, rel)
            self.assertIn("separate one-shot `su -c`", text, rel)
            self.assertIn("persistent `su` session", text, rel)
            self.assertIn("Allow root features", text, rel)
            # Watcher: executable + argument count only.
            self.assertIn("executable (first ARGS token", text, rel)
            self.assertIn("argument count", text, rel)
            self.assertNotIn("records the process command line",
                             text, rel)
            self.assertNotIn("(command line, no output)", text, rel)
            # Timeout kill: self-reported shell PID, documented
            # destroyForcibly fallback.
            self.assertIn("self-reported PID", text, rel)
            self.assertIn("destroyForcibly()", text, rel)
            # Persistent-session tree kill and its stated limits.
            self.assertIn("whole process tree", text, rel)
            self.assertIn("SIGSTOP", text, rel)
            self.assertIn("reparented", text, rel)
        main = read("app/src/main/java/org/adbagentmonitor/"
                    "MainActivity.java")
        # No reflection on the hidden Process pid field: the
        # shell reports $$ itself as the first stdout line.
        self.assertNotIn("getDeclaredField", main)
        self.assertIn("ADB_AGENT_MONITOR_PID=", main)
        self.assertIn("destroyForcibly()", main)
        rootshell = read("app/src/main/java/org/adbagentmonitor/"
                         "RootShell.java")
        self.assertNotIn("getDeclaredField", rootshell)
        self.assertIn("ADB_AGENT_MONITOR_PID=", rootshell)
        self.assertIn("kill -STOP", rootshell)
        # No pgrep dependency: one POSIX awk invocation per round
        # over /proc/<pid>/stat, parsed after the last ") ".
        self.assertNotIn("pgrep -P", rootshell)
        self.assertNotIn("pgrep -x", main)
        self.assertIn("/proc/[0-9]*/stat", rootshell)
        self.assertIn("/proc/[0-9]*/stat", main)
        self.assertIn("RootShell.killTreeScript(pid)", main)
        self.assertIn("destroyLockedTree", rootshell)
        # The regression test and its CI step stay wired up.
        self.assertIn("RootShellTimeoutTest",
                      read("tests/java/RootShellTimeoutTest.java"))
        self.assertIn("RootShellTimeoutTest",
                      read(".github/workflows/ci.yml"))

    def test_header_read_is_buffered_same_stream_for_body(self):
        service = read("app/src/main/java/org/adbagentmonitor/"
                       "EventService.java")
        # Headers are scanned from a buffered stream, and the
        # body is read from that same stream so buffered body
        # bytes are never lost; per-byte limit/deadline checks
        # are unchanged.
        self.assertIn("new BufferedInputStream(", service)
        self.assertIn("MAX_HEADER_BYTES", service)
        self.assertIn("in.read(body, off,", service)

    def test_notice_lists_every_badge_asset(self):
        notice = read("NOTICE.md")
        badges = sorted(
            p.name for p in
            (ROOT / "docs/assets/badges").glob("*.svg"))
        self.assertIn("asset.svg", badges)
        for name in badges:
            self.assertIn(f"docs/assets/badges/{name}", notice, name)
        readme = read("README.md")
        for name in re.findall(r"docs/assets/badges/([\w.-]+\.svg)",
                               readme):
            self.assertTrue(
                (ROOT / "docs/assets/badges" / name).is_file(), name)
            self.assertIn(f"docs/assets/badges/{name}", notice, name)

    def test_releasing_describes_api_tag_and_verify_tag(self):
        releasing = read("docs/RELEASING.md")
        self.assertIn("git/refs", releasing)
        self.assertIn("--verify-tag", releasing)
        # The workflow never creates the tag via gh release create.
        self.assertIn("no\n  `--target`", releasing)
        self.assertNotIn("`--target` is set explicitly", releasing)
        workflow = read(".github/workflows/release.yml")
        self.assertNotIn("--target", workflow)
        self.assertIn("--verify-tag", workflow)
        self.assertIn("git/refs", workflow)

    def test_changelog_unreleased_and_finalized_versions(self):
        changelog = read("CHANGELOG.md")
        self.assertIn("## Unreleased", changelog)
        self.assertIn("## 1.0.5\n", changelog)
        self.assertIn("## 1.0.4\n", changelog)
        self.assertIn("## 1.0.3\n", changelog)
        self.assertIn("## 1.0.2\n", changelog)
        self.assertIn("## 1.0.1\n", changelog)
        self.assertIn("## 1.0.0\n", changelog)
        self.assertNotIn("(pending, not yet released)", changelog)
        # Newest finalized entry first, history never rewritten:
        # 1.0.5, then 1.0.4, then 1.0.3, then 1.0.2, then 1.0.1,
        # then the intact 1.0.0.
        self.assertLess(changelog.index("## Unreleased"),
                        changelog.index("## 1.0.5"))
        self.assertLess(changelog.index("## 1.0.5"),
                        changelog.index("## 1.0.4"))
        self.assertLess(changelog.index("## 1.0.4"),
                        changelog.index("## 1.0.3"))
        self.assertLess(changelog.index("## 1.0.3"),
                        changelog.index("## 1.0.2"))
        self.assertLess(changelog.index("## 1.0.2"),
                        changelog.index("## 1.0.1"))
        self.assertLess(changelog.index("## 1.0.1"),
                        changelog.index("## 1.0.0"))
        newest = changelog.split("## 1.0.5", 1)[1] \
            .split("## 1.0.4", 1)[0]
        self.assertIn("### Fixed", newest)
        self.assertIn("align_apk.py", newest)
        self.assertIn("F-Droid", newest)
        recent = changelog.split("## 1.0.4", 1)[1] \
            .split("## 1.0.3", 1)[0]
        self.assertIn("### Added", recent)
        self.assertIn("### Fixed", recent)
        self.assertIn("ignored_opt_out", recent)
        self.assertIn("docs/COMPATIBILITY.md", recent)
        previous = changelog.split("## 1.0.3", 1)[1] \
            .split("## 1.0.2", 1)[0]
        self.assertIn("### Fixed", previous)
        self.assertIn("isDestroyed()", previous)
        entry = changelog.split("## 1.0.2", 1)[1] \
            .split("## 1.0.1", 1)[0]
        self.assertIn("### Added", entry)
        self.assertIn("### Fixed", entry)
        self.assertIn("libsockdestroy.so", entry)
        self.assertIn("pgrep", entry)
        older = changelog.split("## 1.0.1", 1)[1] \
            .split("## 1.0.0", 1)[0]
        self.assertIn("send.py setup", older)
        self.assertIn("RootShell", older)
        first = changelog.split("## 1.0.0", 1)[1]
        self.assertIn("### Added", first)
        self.assertIn("First public release (versionCode 100)", first)
        self.assertNotRegex(changelog, r"(?m)^## 0\.")

    def test_native_sockdestroy_helper_and_fallback(self):
        manifest = read("app/src/main/AndroidManifest.xml")
        self.assertIn('android:extractNativeLibs="true"', manifest)
        c_source = read("app/src/main/cpp/sockdestroy.c")
        self.assertIn("SPDX-License-Identifier: GPL-3.0-only",
                      c_source)
        self.assertIn("SOCK_DESTROY", c_source)
        common = read("tools/build-common.sh")
        for abi in ("arm64-v8a", "armeabi-v7a", "x86_64", "x86"):
            self.assertIn(f"lib/{abi}/libsockdestroy.so", common)
        self.assertIn("--add-exec", common)
        self.assertIn("-Wl,--build-id=none", common)
        self.assertIn("llvm-strip", common)
        main = read("app/src/main/java/org/adbagentmonitor/"
                    "MainActivity.java")
        self.assertIn("nativeLibraryDir", main)
        self.assertIn("libsockdestroy.so", main)
        # Java helper remains the fallback path.
        self.assertIn("app_process", main)
        self.assertIn("org.adbagentmonitor.SockDestroy", main)

    def test_syncdir_and_socket_timeout_guards(self):
        store = read("app/src/main/java/org/adbagentmonitor/"
                     "Store.java")
        self.assertIn("O_DIRECTORY", store)
        self.assertIn("Os.fsync", store)
        self.assertNotIn("new java.io.FileInputStream(dir)", store)
        service = read("app/src/main/java/org/adbagentmonitor/"
                       "EventService.java")
        self.assertEqual(2, service.count("in.available() == 0"))

    def test_single_readme_and_no_credits_section(self):
        readmes = [p for p in ROOT.rglob("README*")
                   if ".git" not in p.parts and "build" not in p.parts]
        self.assertEqual([ROOT / "README.md"], readmes)
        for path in list(ROOT.glob("*.md")) + list((ROOT / "docs").glob("*.md")):
            self.assertNotRegex(
                path.read_text(encoding="utf-8"),
                r"(?im)^#{1,6}\s+credits\s*$", str(path))


if __name__ == "__main__":
    unittest.main(verbosity=2)
