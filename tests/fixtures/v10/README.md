# v1.0.0 compatibility snapshot

The CLI and SQLite store from `9f9ddcb395c8f6513e0bd2406ea2644d06d1e633` produced this snapshot. The v1.0.0 CLI ran `lock --trust-new` and `verify --offline` against the stock mock MCP server. The v1.0.0 store recorded a completed approval-backed call, a timed lease and a two-event SSE stream. `state.sql` is the SQLite dump.

GT-106 rebases fixture expiration timestamps before opening the store and records the test host's executable pin with `trust server`. It compares the original YAML and lock bytes and historical rows after real daemon startup and SSE replay. It then verifies that emergency controls can revoke the retained lease and use the new metadata table.
