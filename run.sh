#!/bin/sh
# Start GoodEarth EcoTechOps in a Codespace:  sh run.sh
set -eu
cd "$(dirname "$0")"
python3 app.py bootstrap-admin
echo "Open port 8090 from the PORTS tab. Keep its visibility Private."
exec python3 app.py serve
