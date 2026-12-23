# Changelog

## v1.1.0

- `Scope.Operation` names what failed, such as an RPC method, and becomes
  the `operation` tag.
- `Scope.Group` names a failure, such as a failure code, to group it apart.
- Reports now group by command, job, operation and group besides the default
  grouping, so different failures from one shared capture point no longer
  merge into one error. Every report with a command or job therefore opens
  a new error group after upgrading; the resolved or ignored state and
  linked issues of the old groups do not carry over.

## v1.0.0

- First release: the Better Stack Errors reporter extracted unchanged from
  Go Postal's `internal/errortracking`, so Postal and Track share it.
