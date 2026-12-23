# Changelog

## v1.1.0

- `Scope.Operation` names what failed, such as an RPC method, and becomes
  the `operation` tag.
- Reports now group by command, job, operation and the caller's
  `Scope.Group` names besides the default grouping, so different failures
  from one shared capture point no longer merge into one error.

## v1.0.0

- First release: the Better Stack Errors reporter extracted unchanged from
  Go Postal's `internal/errortracking`, so Postal and Track share it.
