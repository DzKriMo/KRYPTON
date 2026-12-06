"""Writes latest.json for the desktop app's updater from signed bundles.

Usage: update_manifest.py DIST_DIR VERSION

Each update bundle comes with a .sig file made by the Tauri signing key.
Without any, no manifest is written and the release simply has no
updates for the app to find.
"""

import datetime
import json
import pathlib
import sys

REPO = "https://github.com/DzKriMo/KRYPTON"

# Which bundle each platform installs, by file name ending.
PLATFORMS = {
    "linux-x86_64": ".AppImage",
    "windows-x86_64": ".msi",
    "darwin-aarch64": ".app.tar.gz",
    "darwin-x86_64": ".app.tar.gz",
}


def main() -> int:
    dist = pathlib.Path(sys.argv[1])
    version = sys.argv[2]
    platforms = {}
    for platform, ending in PLATFORMS.items():
        for bundle in sorted(dist.glob(f"*{ending}")):
            signature = bundle.with_name(bundle.name + ".sig")
            if not signature.exists():
                continue
            platforms[platform] = {
                "signature": signature.read_text().strip(),
                "url": f"{REPO}/releases/download/v{version}/{bundle.name}",
            }
            break
    if not platforms:
        print("No signed update bundles; not writing latest.json.")
        return 0
    manifest = {
        "version": version,
        "notes": f"See {REPO}/blob/v{version}/CHANGELOG.md",
        "pub_date": datetime.datetime.now(datetime.timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z"),
        "platforms": platforms,
    }
    (dist / "latest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"Wrote latest.json for {', '.join(sorted(platforms))}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
