#!/usr/bin/env python3
# A UserPromptSubmit hook: blocks prompts that hold a password, and
# otherwise adds context (plain stdout, as Claude Code takes it).
import json
import sys

data = json.load(sys.stdin)
prompt = data.get("prompt", "")
if "password" in prompt.lower():
    print(json.dumps({
        "decision": "block",
        "reason": "Security policy violation: the prompt holds a password",
    }))
    sys.exit(0)
print("Project rule: answer in one sentence.")
sys.exit(0)
