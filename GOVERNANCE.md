# Governance

## Protocol ownership

The control protocol (`schemas/v1/`, `crates/enclave-protocol/`) has one owner: the Enclave maintainers. Any pull request that changes generated protocol surface requires a maintainer review, and the protocol changelog (`docs/protocol/CHANGELOG.md`) must name the change before merge.

## RFC process

Additive protocol changes (new optional fields, endpoints, error codes, event types, capability flags) need only the changelog entry and review.

Anything else — a semantic change to an existing field, a new required field, a new transport, or a protocol major — needs an RFC: a short document in `docs/protocol/` describing the problem, the proposed wire shape, the migration path, and the conformance fixtures that will prove it. The RFC merges first; the implementation follows. Experimental surface is flagged in capabilities and may change within a major, but still goes through the RFC so the experiment is on record.

## Maintenance

Only the latest release line is maintained. Issues are fixed forward; there are no backports and no compatibility shims. The upgrade path between releases is `enclave migrate check` plus the breaking-change notes in the changelog.
