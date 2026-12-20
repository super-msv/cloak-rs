#!/bin/sh
# A PreToolUse hook in Claude Code's style: denies edits to .env files
# with a JSON permission decision, and lets everything else through.
input=$(cat)
file=$(printf '%s' "$input" | jq -r '.tool_input.file_path // empty')
case "$file" in
  *.env|*.env.*|.env)
    jq -n --arg f "$file" '{
      hookSpecificOutput: {
        hookEventName: "PreToolUse",
        permissionDecision: "deny",
        permissionDecisionReason: ("\($f) holds secrets: edit it yourself")
      }
    }'
    ;;
esac
exit 0
