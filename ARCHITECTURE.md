# Jink architecture

Jink is a single-tenant HTTP cache for small, explicitly managed sets of strings. A static entry has no expiry. A dynamic entry has a fixed deadline. Reads never extend it. The caller decides when to transition. The source of truth for business data remains outside Jink.

```mermaid
flowchart LR
  Client -->|Bearer token| API[Go HTTP API]
  API --> Roles[Reader / writer / auditor]
  Roles --> Engine[Check version and integrity]
  Engine -->|atomic snapshot| Redis[(Redis)]
  Engine -->|compare and commit| Redis
  Redis --> Value[Value with optional TTL]
  Redis --> History[Per-key signed history]
  Auditor -->|saved checkpoint| API
```

## State machine

| Operation | Preconditions | Result |
|---|---|---|
| PUT | Current version, including zero for a new key | Create or replace the value, setting its mode |
| PATCH | Current version and live value | Preserve bytes, set a deadline or remove it |
| DELETE | Current version and live value | Remove the value, retain a signed tombstone |
| Redis expiry | Deadline reached | Cache miss, history and version retained |

A PUT after expiry or deletion must use the last recorded version. An expired value cannot be revived by PATCH. A PATCH to dynamic mode resets the deadline.

## Consistency and integrity

1. A read-only Lua script samples Redis time, value, remaining TTL, list length and the last signed event in one execution. Audit requests read the entire bounded list. Each key uses two Redis keys sharing a hash tag.
2. Go verifies the event signature, version, key, value digest and expiry policy. The digest is an HMAC bound to key and version. Payloads never appear in the audit list. Ordinary reads check the tip. Audit reads additionally recompute every signature and predecessor link.
3. A writer supplies the version it observed. A second Lua script compares the exact tip, list length and live value before applying the change. Concurrent updates or expiry during a transition return conflict. No application lock is needed. The script appends the signed event and changes the value without interleaving. Redis scripts do not roll back runtime errors. Use a dedicated instance with adequate memory and no eviction.
4. Each key stops accepting writes at 10,000 events. This bounds verification cost. Plan archival before reaching the limit. There is no automatic history pruning.

## Trust boundary

The service holds the signing key outside Redis. A party with only Redis access can read values and disrupt availability. Replacing the entire store with a previous valid snapshot or deleting both records is detectable only if an auditor retains an independent checkpoint. Save the version and signature externally and supply both during verification. A compromised application or signing key defeats this scheme. Shared role tokens identify capabilities, not individual people.

Run behind TLS with private Redis networking. Use Redis ACLs, persistent storage and tested backups. Keep secrets stable across restarts. Rotating the signing key requires migration. The service does not implement replication, distributed consensus, automated archival or an external audit sink.

## Roadmap

- First release covers versioned mutations, expiry, signed history, checkpoint checks and deployment examples.
- Next, add per-principal identity, export checkpoints to independent immutable storage, and support signing-key rotation.
- Before scaling, benchmark audit sizes and contention, then design checkpoint-based archival and recovery tests.
