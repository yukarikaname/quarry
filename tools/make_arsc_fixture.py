#!/usr/bin/env python3
"""Regenerates tests/fixtures/minimal.arsc — a tiny resources.arsc exercising
the Quarry ResTable parser across value types (bool, color, dimen, integer,
string).

It compiles a minimal res/ tree with the Android build-tools `aapt2` against a
platform `android.jar`, then extracts the linked `resources.arsc`. Requires the
Android SDK; the committed fixture is what CI parses, so regeneration is
optional.

    python3 tools/make_arsc_fixture.py \
        --aapt2 ~/Library/Android/sdk/build-tools/36.0.0/aapt2 \
        --android-jar ~/Library/Android/sdk/platforms/android-37.0/android.jar
"""
import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

MANIFEST = """<manifest xmlns:android="http://schemas.android.com/apk/res/android" \
package="com.test.minimal"><application android:label="@string/app_name"/></manifest>"""

RES = {
    "values/strings.xml": """<resources>
    <string name="app_name">Test App</string>
    <string name="greet">Hello, world</string>
</resources>""",
    "values/colors.xml": """<resources>
    <color name="brand">#ff3366</color>
</resources>""",
    "values/other.xml": """<resources>
    <bool name="enabled">true</bool>
    <dimen name="pad">8dp</dimen>
    <integer name="count">42</integer>
</resources>""",
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--aapt2", default=shutil.which("aapt2"))
    ap.add_argument("--android-jar", default=os.environ.get("ANDROID_JAR"))
    args = ap.parse_args()
    if not args.aapt2 or not args.android_jar:
        sys.exit("provide --aapt2 and --android-jar (see docstring)")

    out = Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "minimal.arsc"
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        (tmp / "res").mkdir()
        for rel, content in RES.items():
            path = tmp / "res" / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
        (tmp / "AndroidManifest.xml").write_text(MANIFEST)
        subprocess.run(
            [args.aapt2, "compile", "--dir", str(tmp / "res"), "-o", str(tmp / "res.zip")],
            check=True,
        )
        subprocess.run(
            [
                args.aapt2, "link", "-o", str(tmp / "app.apk"),
                "-I", args.android_jar,
                "--manifest", str(tmp / "AndroidManifest.xml"),
                str(tmp / "res.zip"),
            ],
            check=True,
        )
        with zipfile.ZipFile(tmp / "app.apk") as apk:
            out.write_bytes(apk.read("resources.arsc"))
    print(f"wrote {out} ({out.stat().st_size} bytes)")


if __name__ == "__main__":
    main()