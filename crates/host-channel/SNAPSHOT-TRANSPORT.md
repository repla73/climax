# Complete-snapshot transport budget

Host-channel v1 online messages, v2 idle/application messages, and local current-policy
IPC now limit each complete serialized envelope to **16 MiB (16,777,216 bytes)**.
The outer message tags, signatures, policy and other envelope fields all count.
Individual chunks retain their existing 256 KiB limit and empty terminator.

This is a new transport resource budget, not a previously existing policy limit.
Retained policy/history collections have no finite aggregate size derived from their
per-record admission rules. Valid multi-frame messages, including the existing
greater-than-512-KiB regression, remain supported up to the new limit. A retained
history that grows past the budget can make a full policy exchange unavailable.
That case needs an explicit future bounded-transfer/history design; this correction
does not truncate history, compact it, change durable formats, or silently relax checks.

Receivers check overflow-safe cumulative length before reserving, resizing or copying
the next chunk. `snapshot_too_large` rejects the entire exchange before decoding or
returning an application message. Host-channel receive failures permanently poison the
session; local IPC shuts down an over-budget partial stream. Senders return the same
error before their first write and may still send a later valid message.

The shared buffer grows geometrically with allocation requests capped at 16 MiB,
avoiding one reallocation per small chunk. Its largest requested backing buffer is
16 MiB; a final geometric move can temporarily retain the old 8 MiB allocation too.
These figures exclude allocator overhead, TLS/WebSocket buffers, decoded JSON,
canonical reserialization, typed messages and other process state. They do not bound
total process memory. The choice of 16 MiB is an explicit operational budget (64 full
chunks), not a measured upper bound on installed policy size.

## Focused qualification

Run on the exact follow-on commit, preserving earlier qualification results:

```sh
cargo test --locked --offline -p climax-host-channel --lib snapshot::tests -- --test-threads=1
cargo test --locked --offline -p climax-host-channel --lib transport::idle_tests::snapshot_ -- --test-threads=1
cargo test --locked --offline -p climax-host-channel --lib v2_application_keeps_existing_multi_chunk_snapshot_semantics -- --test-threads=1
cargo test --locked --offline -p climax-ipc --lib snapshot_bound_tests -- --ignored --test-threads=1
cargo test --locked --offline -p climax-coordinator --lib complete_policy_chunks_cross_wire_row_limits_without_transferring_host_history -- --test-threads=1
```

The IPC tests require a non-root socket-capable Linux environment; use the existing
approved native qualification setup. Also retain the coordinator regression for a
real retained policy larger than one wire record and its local IPC round trip.
Exact-limit and limit-plus-one tests cover both authenticated protocol versions,
sender rejection before any wire output, receiver session closure, unchanged buffer
allocation/content on rejection, and no local policy lookup for a rejected request.
These source tests do not establish installed CPU, total RSS, or durable crash behavior.
