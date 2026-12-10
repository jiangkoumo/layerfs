#!/bin/bash
# build.sh [buildno] -> out/LayerFSKit.app (ad-hoc signed; no fsmodule entitlement, which AMFI refuses ad-hoc)
set -e
cd "$(dirname "$0")"
NO=${1:-1}
SDK=$(xcrun --show-sdk-path)
rm -rf out; A=out/LayerFSKit.app; E=$A/Contents/Extensions/LayerFSKitExt.appex
mkdir -p $A/Contents/MacOS $E/Contents/MacOS
xcrun swiftc -sdk $SDK -target arm64-apple-macos27.0 -parse-as-library -O -wmo \
  -application-extension -Xlinker -e -Xlinker _NSExtensionMain \
  Ext.swift Nfs.swift -o $E/Contents/MacOS/LayerFSKitExt
xcrun swiftc -sdk $SDK -target arm64-apple-macos27.0 -O Host.swift -o $A/Contents/MacOS/LayerFSKit
sed "s/BUILDNO/$NO/" Ext-Info.plist > $E/Contents/Info.plist
sed "s/BUILDNO/$NO/" App-Info.plist > $A/Contents/Info.plist
# The mem/pass profiling backends read `<source>/.lfskit-config`; the sandbox may read only LFSKIT_SCRATCH.
sed "s#SCRATCH#${LFSKIT_SCRATCH:-/private/tmp/}#" ext.entitlements > out/ext.entitlements
codesign --force -s - --entitlements out/ext.entitlements -o runtime $E
codesign --force -s - $A
echo BUILD_OK
