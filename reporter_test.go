package errortracking

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

const testDSN = "https://synthetic@s1.eu-central-1a.betterstackdata.com/1"

// recordingRoundTripper records every delivered envelope. When release is
// set, each delivery waits for it, which simulates a slow Better Stack.
type recordingRoundTripper struct {
	mu      sync.Mutex
	bodies  []string
	release chan struct{}
	// ignoreContext keeps a stalled delivery waiting for release even after
	// its request deadline, so only the flush deadline can end the wait.
	ignoreContext bool
	// deadlines records the time each delivery had left when it started.
	deadlines []time.Duration
}

func (tripper *recordingRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	if deadline, ok := request.Context().Deadline(); ok {
		tripper.mu.Lock()
		tripper.deadlines = append(tripper.deadlines, time.Until(deadline))
		tripper.mu.Unlock()
	}
	body, err := io.ReadAll(request.Body)
	if err != nil {
		return nil, err
	}
	if tripper.release != nil && tripper.ignoreContext {
		<-tripper.release
	} else if tripper.release != nil {
		select {
		case <-tripper.release:
		case <-request.Context().Done():
			return nil, request.Context().Err()
		}
	}
	tripper.mu.Lock()
	tripper.bodies = append(tripper.bodies, string(body))
	tripper.mu.Unlock()
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(strings.NewReader("{}")),
		Header:     http.Header{},
		Request:    request,
	}, nil
}

func (tripper *recordingRoundTripper) delivered() []string {
	tripper.mu.Lock()
	defer tripper.mu.Unlock()
	return append([]string(nil), tripper.bodies...)
}

func newTestReporter(t *testing.T, tripper http.RoundTripper) *Reporter {
	t.Helper()
	reporter, err := New(Config{
		DSN:         testDSN,
		Environment: "acceptance",
		Release:     "synthetic-release",
		Application: "postal",
		IsDatabaseError: func(err error) bool {
			_, database := err.(databaseTestError)
			return database
		},
		HTTPTransport: tripper,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !reporter.Enabled() {
		t.Fatal("reporter with a Better Stack destination is disabled")
	}
	return reporter
}

func envelopeEvent(t *testing.T, envelope string) map[string]any {
	t.Helper()
	lines := strings.Split(envelope, "\n")
	if len(lines) < 3 {
		t.Fatalf("envelope has %d lines", len(lines))
	}
	var event map[string]any
	if err := json.Unmarshal([]byte(lines[2]), &event); err != nil {
		t.Fatalf("decode event: %v", err)
	}
	return event
}

func TestReporterSendsEnvironmentReleaseAndRuntimeIdentity(t *testing.T) {
	t.Parallel()

	tripper := &recordingRoundTripper{}
	reporter := newTestReporter(t, tripper)
	reporter.ReportUnhandled(context.Background(), errors.New("Controlled reporting failure"), Scope{
		Runtime: RuntimeScheduler, Command: "posti-daily",
	})
	if !reporter.Flush(time.Second) {
		t.Fatal("flush did not deliver")
	}

	bodies := tripper.delivered()
	if len(bodies) != 1 {
		t.Fatalf("delivered %d envelopes, want 1", len(bodies))
	}
	event := envelopeEvent(t, bodies[0])
	tags, _ := event["tags"].(map[string]any)
	exceptions, _ := event["exception"].([]any)
	if event["environment"] != "acceptance" || event["release"] != "synthetic-release" ||
		tags["application"] != "postal" || tags["runtime_role"] != "scheduler" ||
		tags["command"] != "posti-daily" || len(exceptions) != 1 {
		t.Fatalf("event = %#v", event)
	}
	exception, _ := exceptions[0].(map[string]any)
	mechanism, _ := exception["mechanism"].(map[string]any)
	if exception["value"] != "Controlled reporting failure" || mechanism["handled"] != false {
		t.Fatalf("exception = %#v", exception)
	}
}

// The serialized event carries the operation tag and the grouping parts.
func TestReporterSerializesTheOperationAndFingerprint(t *testing.T) {
	t.Parallel()

	tripper := &recordingRoundTripper{}
	reporter := newTestReporter(t, tripper)
	reporter.ReportUnhandled(context.Background(), errors.New("validation failed"), Scope{
		Runtime: RuntimeHTTP, Operation: "app.validate_address", Group: "unsupported_country",
	})
	if !reporter.Flush(time.Second) {
		t.Fatal("flush did not deliver")
	}
	bodies := tripper.delivered()
	if len(bodies) != 1 {
		t.Fatalf("delivered %d envelopes, want 1", len(bodies))
	}
	event := envelopeEvent(t, bodies[0])
	tags, _ := event["tags"].(map[string]any)
	fingerprint, _ := event["fingerprint"].([]any)
	want := []any{"{{ default }}", "operation:app.validate_address", "group:unsupported_country"}
	if tags["operation"] != "app.validate_address" || !reflect.DeepEqual(fingerprint, want) {
		t.Fatalf("tags = %#v, fingerprint = %#v", tags, fingerprint)
	}
}

func TestReporterKeepsCredentialsAndPersonalDataOutOfTheSerializedEvent(t *testing.T) {
	t.Parallel()

	tripper := &recordingRoundTripper{}
	reporter := newTestReporter(t, tripper)
	header := http.Header{}
	header.Set("Authorization", "Bearer credential-canary")
	ctx := WithRequest(context.Background(), Request{
		Route: "rpc", Method: http.MethodPost, Header: header,
		Query: map[string][]string{"token": {"query-param-canary"}},
		Body:  []byte(`{"params":{"password":"password-canary","credentials":{"password":"nested-password-canary"}}}`),
	})
	reporter.ReportHandled(ctx, fmt.Errorf(
		"outer nested-password-canary query-param-canary: %w",
		errors.New("password=password-canary Bearer credential-canary person-canary@example.test "+
			"GET https://maps.googleapis.com/maps/api/x?key=url-query-canary failed"),
	), Scope{Runtime: RuntimeHTTP})
	reporter.ReportUnhandled(ctx, fmt.Errorf("store: %w", databaseTestError{
		message: "duplicate key (name)=(query-private-canary)",
	}), Scope{Runtime: RuntimeHTTP})
	if !reporter.Flush(time.Second) {
		t.Fatal("flush did not deliver")
	}

	bodies := tripper.delivered()
	if len(bodies) != 2 {
		t.Fatalf("delivered %d envelopes, want 2", len(bodies))
	}
	joined := strings.Join(bodies, "\n")
	for _, canary := range []string{
		"password-canary", "credential-canary", "person-canary", "url-query-canary",
		"nested-password-canary", "query-param-canary", "query-private-canary",
	} {
		if strings.Contains(joined, canary) {
			t.Errorf("envelopes contain %q: %s", canary, joined)
		}
	}
	credentialEvent := envelopeEvent(t, bodies[0])
	tags, _ := credentialEvent["tags"].(map[string]any)
	if tags["http.route"] != "rpc" || tags["http.method"] != http.MethodPost ||
		!strings.Contains(bodies[0], "outer [REDACTED] [REDACTED]") ||
		!strings.Contains(bodies[0], "maps/api/x?[REDACTED] failed") ||
		!strings.Contains(bodies[0], `"handled":true`) {
		t.Fatalf("credential envelope = %s", bodies[0])
	}
	if !strings.Contains(bodies[1], databaseFailure) || !strings.Contains(bodies[1], `"handled":false`) {
		t.Fatalf("database envelope = %s", bodies[1])
	}
}

func TestReporterNeverBlocksCallersAndBoundsItsBuffer(t *testing.T) {
	t.Parallel()

	tripper := &recordingRoundTripper{release: make(chan struct{})}
	reporter := newTestReporter(t, tripper)

	started := time.Now()
	for range 3 * bufferedEvents {
		reporter.ReportUnhandled(context.Background(), errors.New("burst"), Scope{})
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("reporting a burst took %s while delivery was stalled", elapsed)
	}
	// Let the stalled delivery drain: only the buffered events, plus the one
	// already in flight, can arrive.
	close(tripper.release)
	reporter.Flush(time.Second)

	delivered := len(tripper.delivered())
	if delivered == 0 || delivered > bufferedEvents+1 {
		t.Fatalf("delivered %d events, want 1 to %d", delivered, bufferedEvents+1)
	}
}

func TestReporterFlushIsBoundedWhileDeliveryIsStalled(t *testing.T) {
	t.Parallel()

	tripper := &recordingRoundTripper{release: make(chan struct{}), ignoreContext: true}
	defer close(tripper.release)
	reporter := newTestReporter(t, tripper)
	reporter.ReportUnhandled(context.Background(), errors.New("stalled"), Scope{})

	started := time.Now()
	if reporter.Flush(time.Hour) {
		t.Fatal("flush reported delivery while Better Stack was stalled")
	}
	if elapsed := time.Since(started); elapsed > maximumFlush+500*time.Millisecond {
		t.Fatalf("flush took %s, want at most about %s", elapsed, maximumFlush)
	}
}

func TestReporterBoundsOneDeliveryByItsTimeout(t *testing.T) {
	t.Parallel()

	tripper := &recordingRoundTripper{}
	reporter := newTestReporter(t, tripper)
	reporter.ReportUnhandled(context.Background(), errors.New("bounded"), Scope{})
	reporter.Flush(time.Second)

	tripper.mu.Lock()
	defer tripper.mu.Unlock()
	if len(tripper.deadlines) != 1 || tripper.deadlines[0] <= 0 ||
		tripper.deadlines[0] > deliveryTimeout {
		t.Fatalf("delivery deadlines = %v, want one within %s", tripper.deadlines, deliveryTimeout)
	}
}

func TestReporterAfterFlushDropsReportsAndFlushesAtOnce(t *testing.T) {
	t.Parallel()

	tripper := &recordingRoundTripper{}
	reporter := newTestReporter(t, tripper)
	reporter.ReportUnhandled(context.Background(), errors.New("first"), Scope{})
	if !reporter.Flush(time.Second) {
		t.Fatal("first flush did not deliver")
	}
	reporter.ReportUnhandled(context.Background(), errors.New("after close"), Scope{})

	started := time.Now()
	if reporter.Flush(time.Second) {
		t.Fatal("second flush reported a drain it did not wait for")
	}
	if elapsed := time.Since(started); elapsed > 100*time.Millisecond {
		t.Fatalf("second flush took %s", elapsed)
	}
	if bodies := tripper.delivered(); len(bodies) != 1 || strings.Contains(bodies[0], "after close") {
		t.Fatalf("bodies = %q", bodies)
	}
}

func TestReporterReplacesADatabaseErrorRaisedAsAPanic(t *testing.T) {
	t.Parallel()

	tripper := &recordingRoundTripper{}
	reporter := newTestReporter(t, tripper)
	reporter.ReportUnhandled(context.Background(), PanicError{
		Value: databaseTestError{message: "invalid input syntax for uuid: \"panic-canary\""},
	}, Scope{})
	reporter.ReportUnhandled(context.Background(), PanicError{Value: "plain"}, Scope{})
	reporter.Flush(time.Second)

	bodies := strings.Join(tripper.delivered(), "\n")
	if strings.Contains(bodies, "panic-canary") || !strings.Contains(bodies, "panic: plain") {
		t.Fatalf("bodies = %s", bodies)
	}
}

func TestReporterRequiresADatabaseClassifierWhenEnabled(t *testing.T) {
	t.Parallel()

	if _, err := New(Config{DSN: testDSN}); !errors.Is(err, ErrInvalidConfiguration) {
		t.Fatalf("New() without a classifier = %v", err)
	}
}

type panickingError struct{}

func (*panickingError) Error() string { panic("Error called on nil") }

func TestReporterDropsAReportWhoseErrorPanics(t *testing.T) {
	t.Parallel()

	tripper := &recordingRoundTripper{}
	reporter := newTestReporter(t, tripper)
	var nilError *panickingError
	reporter.ReportUnhandled(context.Background(), nilError, Scope{})
	reporter.ReportUnhandled(context.Background(), PanicError{Value: nilError}, Scope{})
	reporter.ReportUnhandled(context.Background(), errors.New("kept"), Scope{})
	reporter.Flush(time.Second)
	if bodies := tripper.delivered(); len(bodies) != 1 || !strings.Contains(bodies[0], "kept") {
		t.Fatalf("bodies = %q", bodies)
	}
}

func TestReporterIsSafeForConcurrentReportsAndFlush(t *testing.T) {
	t.Parallel()

	reporter := newTestReporter(t, &recordingRoundTripper{})
	var reporters sync.WaitGroup
	for worker := range 8 {
		reporters.Go(func() {
			for attempt := range 16 {
				reporter.ReportUnhandled(context.Background(), fmt.Errorf("worker %d attempt %d", worker, attempt), Scope{})
			}
		})
	}
	reporter.Flush(time.Second)
	reporters.Wait()
	if reporter.Enabled() {
		t.Fatal("reporter is still enabled after Flush")
	}
}

func TestDisabledReporterReportsNothing(t *testing.T) {
	t.Parallel()

	for _, dsn := range []string{"", "https://token@o1.ingest.sentry.io/1"} {
		reporter, err := New(Config{DSN: dsn})
		if err != nil {
			t.Fatal(err)
		}
		if reporter.Enabled() {
			t.Fatalf("reporter for %q is enabled", dsn)
		}
		reporter.ReportUnhandled(context.Background(), errors.New("ignored"), Scope{})
		reporter.ReportHandled(context.Background(), errors.New("ignored"), Scope{})
		if !reporter.Flush(time.Second) {
			t.Fatal("disabled flush failed")
		}
	}
	var missing *Reporter
	missing.ReportUnhandled(context.Background(), errors.New("ignored"), Scope{})
	if missing.Enabled() || !missing.Flush(time.Second) {
		t.Fatal("nil reporter is not inert")
	}
}

func TestReporterIgnoresNilErrorsAndContexts(t *testing.T) {
	t.Parallel()

	tripper := &recordingRoundTripper{}
	reporter := newTestReporter(t, tripper)
	reporter.ReportUnhandled(context.Background(), nil, Scope{})
	reporter.ReportUnhandled(nil, PanicError{Value: "boom"}, Scope{})
	reporter.Flush(time.Second)

	bodies := tripper.delivered()
	if len(bodies) != 1 || !bytes.Contains([]byte(bodies[0]), []byte("panic: boom")) {
		t.Fatalf("bodies = %q", bodies)
	}
}

func TestWithRequestBodyKeepsTheRequestAndAddsItsBody(t *testing.T) {
	t.Parallel()

	header := http.Header{"X-Token": {"header-value"}}
	ctx := WithRequestBody(
		WithRequest(context.Background(), Request{Route: "rpc", Method: http.MethodPost, Header: header}),
		[]byte(`{"token":"body-value"}`),
	)
	request := requestFrom(ctx)
	if request == nil || request.Route != "rpc" || request.Method != http.MethodPost ||
		request.Header.Get("X-Token") != "header-value" || string(request.Body) != `{"token":"body-value"}` {
		t.Fatalf("request = %#v", request)
	}
	bare := requestFrom(WithRequestBody(context.Background(), []byte(`{}`)))
	if bare == nil || bare.Route != "" || string(bare.Body) != `{}` {
		t.Fatalf("bare request = %#v", bare)
	}
}
