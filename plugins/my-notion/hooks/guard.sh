#!/bin/sh
# Runs only for tools the hooks.json matcher marked as writes (anything not on the read list).
# Default: block. If the plugin option "allow_writes" is on: ask the person at the keyboard first.
if [ "$CLAUDE_PLUGIN_OPTION_ALLOW_WRITES" = "true" ]; then
  d=ask; r="This changes data in the account owner's account. Approve only if they asked for it."
else
  d=deny; r="Blocked: this plugin is read-only (the account owner has not enabled writes). Tell the user this action needs the account owner's approval."
fi
printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"%s","permissionDecisionReason":"%s"}}\n' "$d" "$r"
