# Security policy

## Supported versions

The latest stable v1 release receives security fixes. Older releases and the
`main` branch are unsupported; upgrade before reporting unless the issue is a
regression under active development.

| Version | Supported |
| --- | --- |
| Latest stable v1 release | Yes |
| Older releases | No |
| `main` | No |

## Reporting a vulnerability

Do not disclose a suspected vulnerability in a public issue. Use the
[private vulnerability reporting form](https://github.com/faustbrian/go-error-tracking/security/advisories/new).

Do not include secrets, DSNs, customer data, or raw production error reports
in a public report or initial contact request.

The package sends error reports over HTTPS to one Better Stack Errors
destination named by its DSN. Its threat model is leaking request, user,
credential, email, query-string or database content into a report; the
redaction in `redact.go` and `processor.go` is the security boundary, and its
fuzz test covers hostile messages.
