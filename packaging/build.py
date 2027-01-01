"""Build a standalone application for the current platform.

    python packaging/build.py

macOS: dist/ProbeQuill.app and dist/ProbeQuill-<version>-<arch>.dmg
Windows and Linux: dist/ProbeQuill/ and an archive of it
"""

import platform
import plistlib
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VERSION = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
UNUSED = (
    "tkinter",
    "pytest",
    "mypy",
    "PySide6.QtNetwork",
    "PySide6.QtQml",
    "PySide6.QtQuick",
    "PySide6.QtSql",
    "PySide6.QtOpenGL",
    "pip",
    "setuptools",
)


def run(*command: str) -> None:
    subprocess.run(command, check=True, cwd=ROOT)


def main() -> None:
    mac = sys.platform == "darwin"
    run(sys.executable, "packaging/make_icon.py")
    icon = ROOT / "packaging/ProbeQuill.ico"
    if mac:
        icon = ROOT / "build/ProbeQuill.icns"
        run("iconutil", "-c", "icns", "build/ProbeQuill.iconset", "-o", str(icon))
    data = ROOT / "src/probequill/gui"
    separator = ";" if sys.platform == "win32" else ":"
    command = [
        sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--windowed", "--name", "ProbeQuill",
        "--icon", str(icon), "--paths", "src", "--specpath", "build", "--workpath", "build/pyinstaller",
        "--osx-bundle-identifier", "io.github.probequill.desktop",
    ]  # fmt: skip
    for name in ("icon.png", "check.svg"):
        command += ["--add-data", f"{data / name}{separator}probequill/gui"]
    for module in UNUSED:
        command += ["--exclude-module", module]
    run(*command, "packaging/launch.py")
    label = f"ProbeQuill-{VERSION}-{platform.machine().lower()}"
    if not mac:
        shutil.make_archive(
            str(ROOT / "dist" / label),
            "zip" if sys.platform == "win32" else "gztar",
            ROOT / "dist",
            "ProbeQuill",
        )
        return
    bundle = ROOT / "dist/ProbeQuill.app"
    info = bundle / "Contents/Info.plist"
    values = plistlib.loads(info.read_bytes())
    values |= {
        "CFBundleShortVersionString": VERSION,
        "CFBundleVersion": VERSION,
        "NSHighResolutionCapable": True,
        "LSMinimumSystemVersion": "13.0",
        "NSLocalNetworkUsageDescription": "ProbeQuill contacts devices on your local network only when you start a scan.",
        "NSHumanReadableCopyright": "MIT licence",
        "CFBundleDocumentTypes": [
            {
                "CFBundleTypeName": "Packet capture",
                "CFBundleTypeRole": "Viewer",
                "LSHandlerRank": "Alternate",
                "CFBundleTypeExtensions": ["pcap", "pcapng", "cap"],
            }
        ],
    }
    info.write_bytes(plistlib.dumps(values))
    # Ad-hoc signature: required on Apple Silicon, but not a substitute for notarization.
    run("codesign", "--force", "--deep", "--sign", "-", str(bundle))
    run("codesign", "--verify", "--deep", "--strict", str(bundle))
    stage = ROOT / "build/dmg"
    shutil.rmtree(stage, ignore_errors=True)
    stage.mkdir(parents=True)
    run("ditto", str(bundle), str(stage / bundle.name))
    (stage / "Applications").symlink_to("/Applications")
    image = ROOT / "dist" / f"{label}.dmg"
    image.unlink(missing_ok=True)
    run(
        "hdiutil",
        "create",
        "-quiet",
        "-volname",
        "ProbeQuill",
        "-srcfolder",
        str(stage),
        "-format",
        "UDZO",
        str(image),
    )
    print(f"Built {bundle} and {image}")


if __name__ == "__main__":
    main()
