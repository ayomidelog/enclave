# Protocol glossary

| Term | Meaning |
|---|---|
| **Control API** | Versioned HTTP/JSON and framed-stream interface to the daemon |
| **Operation** | Durable record of one mutating request with phases and result |
| **Idempotency key** | Client-chosen token making retries single-effect |
| **Ensure** | Idempotent converge-to-desired-state call with patch semantics |
| **Lease** | Claim on a target whose lifetime is a connection (or TTL) and which drives on-release policy |
| **Template** | Immutable, versioned environment description with optional seed data |
| **Snapshot** | Point-in-time copy of workspace storage |
| **Service** | A running workspace as seen by its sandbox siblings: stable name, bridge IP, published ports |
| **Clone** | New workspace created from another workspace or snapshot |
| **Project** | Namespace and security/quota boundary; dedicated daemons optional |
| **Conformance suite** | Language-neutral fixtures every client must pass |
| **Reconciler** | Daemon loop aligning registry with kernel reality |
| **Frame stream** | Length-prefixed binary channel after the `enclave-stream/1` upgrade |
| **Stream gap** | Typed marker stating the first available event `seq` after buffer eviction |
| **Operation id** | Correlation id on every response, log line, and audit entry |
