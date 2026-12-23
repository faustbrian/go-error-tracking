// Package errortracking reports errors to Better Stack Errors through the
// Sentry protocol with the redaction legacy Postal applied: events carry no
// request, user or source data, and credentials, email addresses, URL query
// strings and database messages are removed. Capture is off unless a Better
// Stack destination is configured, and delivery never blocks the caller.
//
// The package has no Postal imports so another application can take it over
// unchanged.
package errortracking

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/getsentry/sentry-go"
)

const (
	// bufferedEvents bounds the events waiting for delivery; further events
	// are dropped rather than queued, as legacy Postal's buffer did.
	bufferedEvents = 64
	// deliveryTimeout bounds one event's HTTP delivery.
	deliveryTimeout = time.Second
	// maximumFlush bounds a shutdown flush, as legacy Postal bounded its
	// end-of-lifecycle drain to one second.
	maximumFlush = time.Second
)

// ErrInvalidConfiguration reports a reporter configuration the Sentry client
// rejected.
var ErrInvalidConfiguration = errors.New(
	"error tracking: configuration is invalid",
)

// Runtime names the process role an error happened in.
type Runtime string

// Runtime roles match the runtime_role tag legacy Postal sent.
const (
	RuntimeHTTP      Runtime = "http"
	RuntimeCLI       Runtime = "cli"
	RuntimeWorker    Runtime = "worker"
	RuntimeScheduler Runtime = "scheduler"
)

// Config selects the destination and identity of reported errors.
type Config struct {
	// DSN is the secret Better Stack Errors destination. An empty or
	// non-Better Stack value disables capture.
	DSN         string
	Environment string
	// Release names the build. Callers should set it; when it is empty the
	// SDK derives one from CI variables, build information or git.
	Release string
	// Application becomes the application tag.
	Application string
	// IsDatabaseError reports whether one error in a chain is itself a
	// database driver error; it must not search the error's own chain. The
	// messages of such an error and of its causes are replaced rather than
	// redacted. It is required when a destination is configured.
	IsDatabaseError func(error) bool
	// HTTPTransport, when set, carries delivery instead of the default
	// transport, so tests can observe the delivered envelopes.
	HTTPTransport http.RoundTripper
}

// Scope describes where one reported error happened.
type Scope struct {
	Runtime Runtime
	// Command becomes the command tag when it is a plain command name.
	Command string
	// Job and Attempts become the queue context of a worker error.
	Job      string
	Attempts int
	// Operation names what failed, such as an RPC method, and becomes the
	// operation tag when it is a plain name of at most 128 bytes.
	Operation string
	// Group is a plain name of at most 128 bytes, such as a failure code,
	// that separates this error from others raised at the same capture
	// point. The command, job and operation are part of the grouping too,
	// so errors from one shared wrapper but different commands, jobs or
	// operations group apart.
	//
	// Operation and Group are neither redacted nor bounded in number of
	// distinct values: they MUST come from a fixed list in code, such as
	// registered method names or failure codes, never from request input or
	// identifiers.
	Group string
}

// Reporter sends errors to Better Stack Errors. A nil or disabled Reporter
// reports nothing, so callers need no destination checks.
type Reporter struct {
	client     *sentry.Client
	processor  processor
	flushLimit time.Duration
	closed     atomic.Bool
}

// New builds a reporter for config. It returns a disabled reporter, not an
// error, when config names no Better Stack destination. An enabled reporter
// runs the SDK's delivery goroutines until Flush, which the owner must call
// once at shutdown.
func New(config Config) (*Reporter, error) {
	reporter := &Reporter{
		processor: processor{
			application: config.Application,
			isDatabase:  config.IsDatabaseError,
		},
		flushLimit: maximumFlush,
	}
	dsn, enabled := Destination(config.DSN)
	if !enabled {
		return reporter, nil
	}
	if config.IsDatabaseError == nil {
		return nil, fmt.Errorf(
			"%w: a database error classifier is required",
			ErrInvalidConfiguration,
		)
	}
	transport := sentry.NewHTTPTransport()
	transport.BufferSize = bufferedEvents
	transport.Timeout = deliveryTimeout
	client, err := sentry.NewClient(sentry.ClientOptions{
		Dsn:                    dsn,
		Environment:            config.Environment,
		Release:                config.Release,
		SampleRate:             1,
		AttachStacktrace:       true,
		MaxBreadcrumbs:         -1,
		BeforeSend:             reporter.processor.process,
		BeforeSendTransaction:  dropEvent,
		Integrations:           withoutModules,
		Transport:              transport,
		HTTPTransport:          config.HTTPTransport,
		DisableTelemetryBuffer: true,
		DisableClientReports:   true,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidConfiguration, err)
	}
	reporter.client = client
	return reporter, nil
}

// Enabled reports whether errors are still sent anywhere; it is false
// without a destination and after Flush.
func (reporter *Reporter) Enabled() bool {
	return reporter != nil && reporter.client != nil && !reporter.closed.Load()
}

// ReportUnhandled reports an error that ended a request, job or command.
func (reporter *Reporter) ReportUnhandled(ctx context.Context, err error, scope Scope) {
	reporter.capture(ctx, err, scope, false)
}

// ReportHandled reports an error the caller recovered from, such as a
// provider failure that search fell through.
func (reporter *Reporter) ReportHandled(ctx context.Context, err error, scope Scope) {
	reporter.capture(ctx, err, scope, true)
}

func (reporter *Reporter) capture(
	ctx context.Context,
	err error,
	scope Scope,
	handled bool,
) {
	if !reporter.Enabled() || err == nil {
		return
	}
	// Reporting must never fail the caller: an error whose Error method
	// panics, such as a nil pointer, drops its own report instead.
	defer func() {
		_ = recover()
	}()
	var request *Request
	if ctx != nil {
		request = requestFrom(ctx)
	}
	reporter.client.CaptureException(err, &sentry.EventHint{
		Context:           ctx,
		OriginalException: err,
		Data: capture{
			scope:   scope,
			handled: handled,
			request: request,
		},
	}, nil)
}

// Flush waits at most timeout, and never more than one second, for buffered
// events to leave the buffer, then closes the reporter for good. The first
// call reports whether the buffer drained in time; deliveries Better Stack
// rejected are dropped either way. Later reports are dropped, and a later or
// concurrent Flush returns false at once.
func (reporter *Reporter) Flush(timeout time.Duration) bool {
	if reporter == nil || reporter.client == nil {
		return true
	}
	if reporter.closed.Swap(true) {
		return false
	}
	timeout = max(0, min(timeout, reporter.flushLimit))
	delivered := reporter.client.Flush(timeout)
	reporter.client.Close()
	return delivered
}

func dropEvent(*sentry.Event, *sentry.EventHint) *sentry.Event {
	return nil
}

// withoutModules drops the module list, which describes the build rather
// than the error.
func withoutModules(integrations []sentry.Integration) []sentry.Integration {
	kept := integrations[:0]
	for _, integration := range integrations {
		if integration.Name() != "Modules" {
			kept = append(kept, integration)
		}
	}
	return kept
}

type requestKey struct{}

// WithRequest attaches the request an error report may happen in.
func WithRequest(ctx context.Context, request Request) context.Context {
	return context.WithValue(ctx, requestKey{}, &request)
}

// WithRequestBody attaches body to the request in ctx, so credentials in a
// request item read after the headers are also redacted.
func WithRequestBody(ctx context.Context, body []byte) context.Context {
	request := Request{Body: body}
	if current := requestFrom(ctx); current != nil {
		request = *current
		request.Body = body
	}
	return WithRequest(ctx, request)
}

func requestFrom(ctx context.Context) *Request {
	request, _ := ctx.Value(requestKey{}).(*Request)
	return request
}

// PanicError carries a recovered panic value as an error so it can be
// reported.
type PanicError struct {
	Value any
}

// Error describes the recovered panic value.
func (err PanicError) Error() string {
	return fmt.Sprintf("panic: %v", err.Value)
}

// Unwrap returns the panic value when it is an error, so a database error
// raised as a panic is still recognised and replaced.
func (err PanicError) Unwrap() error {
	cause, _ := err.Value.(error)
	return cause
}
