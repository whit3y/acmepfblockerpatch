#!/bin/bash
# Fake pfctl used ONLY by tools/test_harness.php on a Linux test box.
# Never copy this onto a pfSense firewall.
# Fake pfctl for testing: records every call, simulates anchors/tables
echo "$*" >> /tmp/acmepfb_test/pfctl.calls
args="$*"
if [[ "$args" == *"-s Anchors"* ]]; then cat /tmp/acmepfb_test/anchors 2>/dev/null; exit 0; fi
if [[ "$args" == *"-s Tables"* ]]; then printf "  pfB_Europe_v4\n  pfB_Top_v4\n  bogons\n"; exit 0; fi
if [[ "$args" == *"-T test"* ]]; then t=$(echo "$args" | sed -E "s/.*-t '?([^' ]+)'? .*/\1/"); ip=$(echo "$args" | awk '{print $NF}' | tr -d "'"); grep -qx "$ip" /tmp/acmepfb_test/table_$t 2>/dev/null && exit 0 || exit 1; fi
if [[ "$args" == *" -f "* ]]; then f=$(echo "$args" | awk '{print $NF}' | tr -d "'"); cp "$f" /tmp/acmepfb_test/loaded_rules; exit 0; fi
exit 0
