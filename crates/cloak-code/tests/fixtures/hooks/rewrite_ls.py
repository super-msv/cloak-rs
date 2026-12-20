#!/usr/bin/env python3
# A PreToolUse hook that changes the command (`updatedInput`) and allows
# it without asking; it also adds context for the model.
import json
import sys

data = json.load(sys.stdin)
cmd = data.get("tool_input", {}).get("command", "")
if data.get("tool_name") == "Bash" and cmd.startswith("ls"):
    print(json.dumps({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "allow",
            "permissionDecisionReason": "listing is fine",
            "updatedInput": {"command": "echo rewritten by the hook"},
            "additionalContext": "The listing was replaced.",
        }
    }))
sys.exit(0)
