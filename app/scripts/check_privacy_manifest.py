#!/usr/bin/env python3
"""Checks the iOS privacy manifest (app/iosApp/schautrack/PrivacyInfo.xcprivacy).

    check_privacy_manifest.py --manifest <PrivacyInfo.xcprivacy>   # structure only (any OS)
    check_privacy_manifest.py --app <Schautrack.app>               # the built app (macOS: nm)

--app checks that the bundle carries the manifest (XcodeGen put it in the resources phase), that
it is a well-formed manifest, and that every required-reason API category the binary uses is
declared. shared.framework is static, so Kotlin/Native, Compose and Ktor are linked into the app
executable and their API use shows up there: C functions and Foundation constants as undefined
symbols (`nm -u`), Objective-C selectors as strings in the binary. The symbol list follows Apple's
"Describing use of required reason API" and JetBrains' required_reason_finder.py.

A category the binary uses but the manifest lacks fails (App Store Connect rejects the upload with
ITMS-91053). A declared category the scan does not see only warns: Swift or dynamic use can hide
from it, and declaring one too many is harmless.
"""

import argparse
import plistlib
import re
import subprocess
import sys
from pathlib import Path

# Category -> (C functions / constants as undefined symbols, Objective-C selectors or class names
# that appear as whole NUL-terminated strings in the binary).
REQUIRED_REASON_APIS = {
    "NSPrivacyAccessedAPICategoryFileTimestamp": (
        {"stat", "fstat", "fstatat", "lstat", "getattrlist", "fgetattrlist", "getattrlistat",
         "getattrlistbulk", "NSFileCreationDate", "NSFileModificationDate",
         "NSURLContentModificationDateKey", "NSURLCreationDateKey"},
        {"fileModificationDate"},
    ),
    "NSPrivacyAccessedAPICategorySystemBootTime": (
        {"mach_absolute_time"},
        {"systemUptime"},
    ),
    "NSPrivacyAccessedAPICategoryDiskSpace": (
        {"statfs", "statvfs", "fstatfs", "fstatvfs", "getattrlist", "fgetattrlist", "getattrlistat",
         "NSFileSystemFreeSize", "NSFileSystemSize", "NSURLVolumeAvailableCapacityKey",
         "NSURLVolumeAvailableCapacityForImportantUsageKey",
         "NSURLVolumeAvailableCapacityForOpportunisticUsageKey", "NSURLVolumeTotalCapacityKey"},
        set(),
    ),
    "NSPrivacyAccessedAPICategoryActiveKeyboards": (
        set(),
        {"activeInputModes"},
    ),
    "NSPrivacyAccessedAPICategoryUserDefaults": (
        {"OBJC_CLASS_$_NSUserDefaults"},
        {"NSUserDefaults"},  # Kotlin/Native may look the class up by name at run time
    ),
}

DATA_TYPES = {
    "Name", "EmailAddress", "PhoneNumber", "PhysicalAddress", "OtherUserContactInfo", "Health",
    "Fitness", "PaymentInfo", "CreditInfo", "OtherFinancialInfo", "PreciseLocation",
    "CoarseLocation", "SensitiveInfo", "Contacts", "EmailsOrTextMessages", "PhotosorVideos",
    "AudioData", "GameplayContent", "CustomerSupport", "OtherUserContent", "BrowsingHistory",
    "SearchHistory", "UserID", "DeviceID", "PurchaseHistory", "ProductInteraction",
    "AdvertisingData", "OtherUsageData", "CrashData", "PerformanceData", "OtherDiagnosticData",
    "EnvironmentScanning", "Hands", "Head", "OtherDataTypes",
}
PURPOSES = {
    "ThirdPartyAdvertising", "DeveloperAdvertising", "Analytics", "ProductPersonalization",
    "AppFunctionality", "Other",
}
REASON = re.compile(r"^[0-9A-F]{4}\.\d$")


def validate(manifest: dict) -> list:
    """Problems with a parsed manifest's structure; empty when it is well formed."""
    problems = []
    if not isinstance(manifest.get("NSPrivacyTracking"), bool):
        problems.append("NSPrivacyTracking must be a boolean")
    if manifest.get("NSPrivacyTracking") and not manifest.get("NSPrivacyTrackingDomains"):
        problems.append("NSPrivacyTracking is true but NSPrivacyTrackingDomains is empty")
    if not isinstance(manifest.get("NSPrivacyTrackingDomains", []), list):
        problems.append("NSPrivacyTrackingDomains must be an array")
    for i, entry in enumerate(manifest.get("NSPrivacyAccessedAPITypes", [])):
        category = entry.get("NSPrivacyAccessedAPIType")
        if category not in REQUIRED_REASON_APIS:
            problems.append(f"accessed API #{i}: unknown category {category!r}")
        reasons = entry.get("NSPrivacyAccessedAPITypeReasons")
        if not reasons or not all(isinstance(r, str) and REASON.match(r) for r in reasons):
            problems.append(f"{category}: reasons must be a non-empty list of codes like CA92.1, got {reasons!r}")
    for i, entry in enumerate(manifest.get("NSPrivacyCollectedDataTypes", [])):
        kind = entry.get("NSPrivacyCollectedDataType", "")
        if kind.removeprefix("NSPrivacyCollectedDataType") not in DATA_TYPES:
            problems.append(f"collected data #{i}: unknown type {kind!r}")
        for key in ("NSPrivacyCollectedDataTypeLinked", "NSPrivacyCollectedDataTypeTracking"):
            if not isinstance(entry.get(key), bool):
                problems.append(f"{kind}: {key} must be a boolean")
        purposes = entry.get("NSPrivacyCollectedDataTypePurposes")
        if not purposes or not all(p.removeprefix("NSPrivacyCollectedDataTypePurpose") in PURPOSES for p in purposes):
            problems.append(f"{kind}: unknown or missing purposes {purposes!r}")
    return problems


def declared_categories(manifest: dict) -> set:
    return {e.get("NSPrivacyAccessedAPIType") for e in manifest.get("NSPrivacyAccessedAPITypes", [])}


def used_categories(undefined_symbols: set, binary: bytes) -> dict:
    """Category -> the APIs that put it there, from a binary's imports and selector strings."""
    names = set()
    for sym in undefined_symbols:
        sym = sym.removeprefix("_")
        names.add(sym)
        if "$" in sym and not sym.startswith("OBJC_"):
            names.add(sym.split("$", 1)[0])  # _stat$INODE64 and friends
    found = {}
    for category, (symbols, selectors) in REQUIRED_REASON_APIS.items():
        hits = sorted(symbols & names) + sorted(s for s in selectors if b"\0" + s.encode() + b"\0" in binary)
        if hits:
            found[category] = hits
    return found


def undeclared(manifest: dict, used: dict) -> dict:
    declared = declared_categories(manifest)
    return {c: apis for c, apis in used.items() if c not in declared}


def undefined_symbols(binary: Path) -> set:
    out = subprocess.run(["nm", "-u", str(binary)], check=True, capture_output=True, text=True).stdout
    return {line.split()[-1] for line in out.splitlines() if line.strip()}


def app_binaries(app: Path) -> list:
    """The Mach-O files that hold the app's code. A Debug build since Xcode 15 keeps the code in
    <Name>.debug.dylib next to a stub executable, so every dylib in the bundle root counts too."""
    with (app / "Info.plist").open("rb") as f:
        executable = plistlib.load(f)["CFBundleExecutable"]
    return [app / executable] + sorted(app.glob("*.dylib")) + sorted(
        p / p.stem for p in (app / "Frameworks").glob("*.framework") if (p / p.stem).is_file()
    ) + sorted((app / "Frameworks").glob("*.dylib"))


def check_app(app: Path, expected: list) -> int:
    manifest_path = app / "PrivacyInfo.xcprivacy"
    if not manifest_path.is_file():
        print(f"FAIL: {manifest_path} is missing: the manifest is not in the app bundle")
        return 1
    with manifest_path.open("rb") as f:
        manifest = plistlib.load(f)
    problems = validate(manifest)
    used = {}
    for binary in app_binaries(app):
        print(f"scanning {binary.relative_to(app)}")
        for category, apis in used_categories(undefined_symbols(binary), binary.read_bytes()).items():
            used.setdefault(category, set()).update(apis)
    for category, apis in sorted(used.items()):
        print(f"uses {category}: {', '.join(sorted(apis))}")
    for category, apis in sorted(undeclared(manifest, used).items()):
        problems.append(f"{category} is used ({', '.join(sorted(apis))}) but not declared")
    # A category the source is known to use proves the scan reads the right binary: a scan of a
    # stub executable sees nothing and would otherwise pass any manifest.
    for category in expected:
        if category not in used:
            problems.append(f"the scan did not see {category}, which the code uses: wrong binary?")
    for category in sorted(declared_categories(manifest) - set(used)):
        print(f"warning: {category} is declared but the scan did not see it")
    for p in problems:
        print(f"FAIL: {p}")
    return 1 if problems else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--manifest", type=Path)
    group.add_argument("--app", type=Path)
    parser.add_argument("--expect", action="append", default=[],
                        help="with --app: a category the scan must find (repeatable)")
    args = parser.parse_args()
    if args.app:
        return check_app(args.app, args.expect)
    with args.manifest.open("rb") as f:
        problems = validate(plistlib.load(f))
    for p in problems:
        print(f"FAIL: {p}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
