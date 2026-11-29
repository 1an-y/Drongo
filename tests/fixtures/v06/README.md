# v0.6.0 upgrade snapshot

Produced with source from release commit `046fd6d74e7785dc4470ff00fc55c53c9b475c12`.
The v0.6.0 CLI locked a sandboxed stdio fixture and a loopback TLS OAuth MCP
fixture, then verified the result offline. The stock v0.6.0 OAuth store sealed
synthetic tokens. The v0.6.0 SQLite store created and closed a session with an
approval, a timed workspace lease, a completed call and two SSE replay events.
`state.sql` is the SQLite dump, and the digest-named `.hex` is the original envelope
encoded as hexadecimal. The upstream URL identifies the original test listener.

GT-99 restores the dump with the lease and replay ages rebased to the test clock
before the new release opens it. It compares the restored rows and original
configuration, lock and envelope bytes after the upgrade checks. The mock
interpreter requires a host-specific trust pin on each runner.
