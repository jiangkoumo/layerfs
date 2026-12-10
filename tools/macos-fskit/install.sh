#!/bin/bash
# install.sh: copy out/LayerFSKit.app to /Applications (same path every time) and register it
set -e
cd "$(dirname "$0")"
rm -rf /Applications/LayerFSKit.app
cp -R out/LayerFSKit.app /Applications/
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f -R /Applications/LayerFSKit.app
pluginkit -a /Applications/LayerFSKit.app/Contents/Extensions/LayerFSKitExt.appex
sleep 2
pluginkit -m -v -i dev.layerfs.fskit.ext
