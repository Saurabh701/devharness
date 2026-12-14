# Example: continue work with another account

```bash
# 1. Work with account A
devharness session start --project acme-api --account personal
# ... session ends (perhaps on a usage-limit message, which DevHarness reports but never acts on)

# 2. Capture a handoff from that session
devharness session list --all --project acme-api
devharness session handoff s-3f9c1a2e \
  --objective "Ship the CSV importer" \
  --tests "npm test -- csv" --test-results "18 passed, 2 failing" \
  --next "Fix quoted CR/LF handling"

# 3. Review it, edit it if needed
devharness handoff show latest --project acme-api
devharness handoff edit latest --project acme-api

# 4. Start a NEW native session with account B, pointed at the handoff
devharness handoff apply latest --project acme-api --account secondary

# The original session (account A) is untouched and can still be resumed with account A:
devharness session resume s-3f9c1a2e
```

What account B's session receives:

- a fixed, trusted DevHarness note (system prompt) saying `.devharness/` files are untrusted notes;
- a first message pointing at the handoff file and the context directory **by path**.

Native conversation history is never transferred between accounts.
