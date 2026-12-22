#!/usr/bin/env python3
"""Regenerates tests/fixtures/manifest.apk and minimal_manifest.axml.

The committed fixtures are the source of truth. To regenerate:

1. Compile the manifest source below with Android build-tools (aapt needs
   the platform jar for framework attributes):

     aapt package -f -I "$ANDROID_HOME/platforms/android-36/android.jar" \
         -M manifest.xml -F minimal-manifest.apk

   then pull AndroidManifest.xml out of minimal-manifest.apk as
   tests/fixtures/minimal_manifest.axml.

2. Zip that manifest together with tests/fixtures/minimal.apk's
   classes.dex into tests/fixtures/manifest.apk.
"""
import sys
import zipfile
from pathlib import Path

MANIFEST_XML = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.minimal">
    <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="34" />
    <uses-permission android:name="android.permission.INTERNET" />
    <uses-permission android:name="android.permission.CAMERA" android:maxSdkVersion="32" />
    <queries>
        <intent>
            <action android:name="android.intent.action.VIEW" />
            <data android:scheme="https" android:host="example.com" />
        </intent>
        <intent>
            <action android:name="android.intent.action.SEND" />
        </intent>
    </queries>
    <application android:label="Minimal" android:debuggable="true">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <action android:name="android.intent.action.VIEW" />
                <category android:name="android.intent.category.LAUNCHER" />
                <data android:scheme="https" android:host="example.com" android:pathPrefix="/app" />
            </intent-filter>
        </activity>
        <service android:name=".BgService" android:exported="false" />
        <provider android:name=".FileProvider" android:authorities="com.example.minimal.files" android:exported="false" android:grantUriPermissions="true" />
        <meta-data android:name="com.example.api_key" android:value="SECRET123" />
    </application>
</manifest>
"""

def main() -> int:
    root = Path(__file__).resolve().parent.parent
    fixtures = root / "tests" / "fixtures"
    axml = fixtures / "minimal_manifest.axml"
    if not axml.exists():
        print(f"missing {axml}; compile MANIFEST_XML with aapt first (see docstring)", file=sys.stderr)
        return 1
    manifest = axml.read_bytes()
    with zipfile.ZipFile(fixtures / "minimal.apk") as source:
        dex = source.read("classes.dex")
    with zipfile.ZipFile(fixtures / "manifest.apk", "w", zipfile.ZIP_DEFLATED) as out:
        out.writestr("classes.dex", dex)
        out.writestr("AndroidManifest.xml", manifest)
    print("wrote", fixtures / "manifest.apk")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
