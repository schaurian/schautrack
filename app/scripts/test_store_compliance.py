"""Store-compliance checks that need no device. Run: python3 -m unittest app/scripts/test_store_compliance.py

- the iOS privacy manifest is well formed and declares what the code uses (check_privacy_manifest.py)
- the Play listing makes no claim the release build contradicts
"""

import plistlib
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_privacy_manifest as cpm  # noqa: E402

APP = Path(__file__).resolve().parent.parent
MANIFEST = APP / "iosApp" / "schautrack" / "PrivacyInfo.xcprivacy"
LISTING = APP / "fastlane" / "metadata" / "android"


def load_manifest():
    with MANIFEST.open("rb") as f:
        return plistlib.load(f)


class PrivacyManifestTest(unittest.TestCase):
    def test_manifest_is_well_formed_and_does_not_track(self):
        m = load_manifest()
        self.assertEqual([], cpm.validate(m))
        self.assertIs(False, m["NSPrivacyTracking"])
        self.assertEqual([], m["NSPrivacyTrackingDomains"])
        for entry in m["NSPrivacyCollectedDataTypes"]:
            self.assertIs(False, entry["NSPrivacyCollectedDataTypeTracking"], entry["NSPrivacyCollectedDataType"])

    def test_user_defaults_in_ios_code_is_declared_with_ca92_1(self):
        users = [p for p in (APP / "shared" / "src" / "iosMain").rglob("*.kt") if "NSUserDefaults" in p.read_text()]
        users += [p for p in (APP / "iosApp").rglob("*.swift") if re.search(r"\bUserDefaults\b", p.read_text())]
        self.assertTrue(users, "no NSUserDefaults use found: drop the declaration and this test together")
        reasons = {e["NSPrivacyAccessedAPIType"]: e["NSPrivacyAccessedAPITypeReasons"] for e in load_manifest()["NSPrivacyAccessedAPITypes"]}
        self.assertIn("CA92.1", reasons.get("NSPrivacyAccessedAPICategoryUserDefaults", []),
                      f"NSUserDefaults is used in {[str(p.relative_to(APP)) for p in users]}")

    def test_compose_and_kotlin_native_categories_are_declared(self):
        # Kotlin docs: Compose Multiplatform binaries contain stat/fstat and mach_absolute_time.
        declared = cpm.declared_categories(load_manifest())
        self.assertIn("NSPrivacyAccessedAPICategoryFileTimestamp", declared)
        self.assertIn("NSPrivacyAccessedAPICategorySystemBootTime", declared)

    def test_the_xcodegen_project_ships_it_as_a_resource(self):
        project = (APP / "iosApp" / "project.yml").read_text()
        self.assertRegex(project, r"- path: schautrack/PrivacyInfo\.xcprivacy\n\s+buildPhase: resources")

    def test_binary_scan_finds_imports_and_selectors(self):
        used = cpm.used_categories(
            {"_stat$INODE64", "_mach_absolute_time", "_OBJC_CLASS_$_NSUserDefaults", "_malloc"},
            b"\0init\0activeInputModes\0",
        )
        self.assertEqual({
            "NSPrivacyAccessedAPICategoryFileTimestamp": ["stat"],
            "NSPrivacyAccessedAPICategorySystemBootTime": ["mach_absolute_time"],
            "NSPrivacyAccessedAPICategoryUserDefaults": ["OBJC_CLASS_$_NSUserDefaults"],
            "NSPrivacyAccessedAPICategoryActiveKeyboards": ["activeInputModes"],
        }, used)
        # A selector only counts as a whole string, not inside a longer one.
        self.assertEqual({}, cpm.used_categories(set(), b"\0xsystemUptime\0"))

    def test_debug_dylib_and_frameworks_are_scanned(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            app = Path(d) / "Schautrack.app"
            (app / "Frameworks" / "Lib.framework").mkdir(parents=True)
            with (app / "Info.plist").open("wb") as f:
                plistlib.dump({"CFBundleExecutable": "Schautrack"}, f)
            for name in ("Schautrack", "Schautrack.debug.dylib", "__preview.dylib", "Frameworks/Lib.framework/Lib"):
                (app / name).write_bytes(b"")
            self.assertEqual(
                ["Schautrack", "Schautrack.debug.dylib", "__preview.dylib", "Frameworks/Lib.framework/Lib"],
                [str(p.relative_to(app)) for p in cpm.app_binaries(app)],
            )

    def test_ci_expects_the_scan_to_see_user_defaults(self):
        ci = (APP.parent / ".github" / "workflows" / "app-ci.yml").read_text()
        self.assertIn("--expect NSPrivacyAccessedAPICategoryUserDefaults", ci)

    def test_an_undeclared_category_is_reported(self):
        used = cpm.used_categories({"_statfs"}, b"")
        self.assertEqual({"NSPrivacyAccessedAPICategoryDiskSpace": ["statfs"]}, cpm.undeclared(load_manifest(), used))

    def test_validate_rejects_a_bad_reason_and_an_unknown_type(self):
        m = load_manifest()
        m["NSPrivacyAccessedAPITypes"][0]["NSPrivacyAccessedAPITypeReasons"] = ["CA92"]
        m["NSPrivacyCollectedDataTypes"][0]["NSPrivacyCollectedDataType"] = "NSPrivacyCollectedDataTypeHealthData"
        self.assertEqual(2, len(cpm.validate(m)))


class PlayListingTest(unittest.TestCase):
    """Release builds start with an empty server field (NoProductionServerDefaultTest): the listing
    must not promise a default or public server, and must name every AI provider the server supports."""

    def descriptions(self):
        files = sorted(LISTING.glob("*/full_description.txt"))
        self.assertTrue(files)
        return {f.parent.name: f.read_text() for f in files}

    def test_no_default_or_public_server_claim(self):
        claim = re.compile(r"by default[^.]*connects|connects[^.]*by default|public instance|hosted instance|"
                           r"production\.schautrack\.com|talks to[^.]*schautrack\.com", re.I)
        for locale, text in self.descriptions().items():
            self.assertIsNone(claim.search(text), f"{locale}: {claim.search(text) and claim.search(text).group(0)!r}")

    def test_every_ai_provider_is_named(self):
        # The feature bullet is the list readers scan; the providers are the server's
        # (internal/handler/features.go resolveUserAI).
        for locale, text in self.descriptions().items():
            bullet = next((line for line in text.splitlines() if line.startswith("*") and "(" in line and "OpenAI" in line), "")
            for provider in ("OpenAI", "Claude", "Gemini", "Ollama"):
                self.assertIn(provider, bullet, f"{locale}: the AI provider bullet lacks {provider}")

    def test_fits_plays_limit(self):
        for locale, text in self.descriptions().items():
            self.assertLessEqual(len(text), 4000, locale)


if __name__ == "__main__":
    unittest.main()
