#!/usr/bin/env python3
# A Stop hook: the first time the model stops, it sends it back to run
# the tests; after that (stop_hook_active) it lets it stop.
import json
import sys

data = json.load(sys.stdin)
if not data.get("stop_hook_active"):
    print(json.dumps({"decision": "block", "reason": "Run the tests before you stop."}))
sys.exit(0)
