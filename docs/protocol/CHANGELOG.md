# Protocol changelog

## v1

- Initial HTTP/1.1 JSON control API over the daemon Unix socket.
- Response envelope with `schema_version`, `operation_id`, `data`, and typed
  `error`.
- Closed error-code set with HTTP status, retryability, and CLI exit mapping.
- Capability discovery document.
- Frame format for future streaming (`0x01`-`0x0A`).
