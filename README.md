# go-error-tracking

Package `errortracking` reports Go service errors to
[Better Stack Errors](https://betterstack.com/docs/errors/) through the Sentry
protocol, with the redaction the legacy Laravel services applied.

- Capture is off unless a Better Stack destination is configured: `New` with
  an empty or non-Better-Stack DSN returns a disabled reporter, and a nil or
  disabled `*Reporter` reports nothing.
- Events carry no request, user, breadcrumb, module or source data. Request
  credentials, email addresses, URL query strings, bearer tokens, named
  secrets and database error messages are removed from messages; only the
  route tags, the queue context and OpenTelemetry trace identifiers survive.
- Delivery never blocks the caller: events go to a bounded buffer and are
  dropped when it is full; `Flush` drains it for at most a bounded time and
  closes the reporter.

```go
reporter, err := errortracking.New(errortracking.Config{
	DSN:         os.Getenv("ERROR_TRACKING_DSN"),
	Environment: "production",
	Release:     version,
	Application: "track",
})
if err != nil {
	return err
}
defer reporter.Flush(time.Second)

reporter.ReportUnhandled(ctx, err, errortracking.Scope{Runtime: errortracking.RuntimeWorker, Job: "poll.v1"})
```

See the package documentation for `Scope`, `Request` and the redaction rules.
