#!/bin/sh
# Copies the PHP client into the plugin, which WordPress installs as one folder.
set -eu
cd "$(dirname "$0")"
for name in autoload Client Decision Answer Exchange Failure HttpRequest AfterResponse Guard; do
	cp "../php/src/$name.php" "oluso/client/$name.php"
done
