package errortracking

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/getsentry/sentry-go"
	"go.opentelemetry.io/otel/trace"
)

func TestDestinationAcceptsOnlyBetterStackIngestion(t *testing.T) {
	t.Parallel()

	valid := "https://token@s1.eu-central-1a.betterstackdata.com/1"
	for name, test := range map[string]struct {
		dsn  string
		want bool
	}{
		"valid":               {valid, true},
		"explicit port":       {"https://token@s1.eu-central-1a.betterstackdata.com:443/1", true},
		"empty":               {"", false},
		"plain http":          {"http://token@s1.eu-central-1a.betterstackdata.com/1", false},
		"other host":          {"https://token@o1.ingest.sentry.io/1", false},
		"lookalike host":      {"https://token@betterstackdata.com.example.invalid/1", false},
		"no token":            {"https://s1.eu-central-1a.betterstackdata.com/1", false},
		"password":            {"https://token:secret@s1.eu-central-1a.betterstackdata.com/1", false},
		"query":               {valid + "?x=1", false},
		"fragment":            {valid + "#x", false},
		"other port":          {"https://token@s1.eu-central-1a.betterstackdata.com:8443/1", false},
		"non-numeric project": {"https://token@s1.eu-central-1a.betterstackdata.com/project", false},
		"malformed":           {"https://token@%zz/1", false},
	} {
		got, ok := Destination(test.dsn)
		if ok != test.want || (ok && got != test.dsn) || (!ok && got != "") {
			t.Errorf("%s: Destination(%q) = %q, %t", name, test.dsn, got, ok)
		}
	}
}

func TestProcessorSanitizesSensitiveErrorData(t *testing.T) {
	t.Parallel()

	event := &sentry.Event{
		Request:     &sentry.Request{Data: "sentinel-secret"},
		Breadcrumbs: []*sentry.Breadcrumb{{Message: "sentinel-secret"}},
		Tags:        map[string]string{"customer": "sentinel-secret"},
		User:        sentry.User{Email: "sentinel@example.test"},
		Fingerprint: []string{"sentinel-secret"},
		Contexts:    map[string]sentry.Context{"device": {"name": "sentinel-secret"}},
		Message:     "token=sentinel-secret",
		Modules:     map[string]string{"module": "v1"},
		Transaction: "sentinel-secret",
		Exception: []sentry.Exception{{
			Type:  "*errors.errorString",
			Value: "Controlled failure token=sentinel-secret for sentinel@example.test",
			Stacktrace: &sentry.Stacktrace{Frames: []sentry.Frame{{
				Function:    "report",
				Vars:        map[string]any{"body": "sentinel-secret"},
				PreContext:  []string{"sentinel-secret"},
				ContextLine: "sentinel-secret",
				PostContext: []string{"sentinel-secret"},
			}}},
		}},
	}

	processed := processor{application: "postal"}.process(event, nil)

	if processed.Request != nil || processed.Breadcrumbs != nil ||
		!processed.User.IsEmpty() || processed.Modules != nil ||
		processed.Transaction != "" {
		t.Fatalf("request, breadcrumbs, user, modules or transaction kept: %#v", processed)
	}
	if want := map[string]string{"application": "postal", "runtime_role": "cli"}; !reflect.DeepEqual(processed.Tags, want) {
		t.Fatalf("tags = %#v, want %#v", processed.Tags, want)
	}
	if want := []string{"{{ default }}"}; !reflect.DeepEqual(processed.Fingerprint, want) {
		t.Fatalf("fingerprint = %#v", processed.Fingerprint)
	}
	if want := map[string]sentry.Context{"device": {"redacted": true}}; !reflect.DeepEqual(processed.Contexts, want) {
		t.Fatalf("contexts = %#v", processed.Contexts)
	}
	if processed.Message != "token=[REDACTED]" {
		t.Fatalf("message = %q", processed.Message)
	}
	exception := processed.Exception[0]
	if exception.Type != "*errors.errorString" ||
		exception.Value != "Controlled failure token=[REDACTED] for [REDACTED]" {
		t.Fatalf("exception = %#v", exception)
	}
	frame := exception.Stacktrace.Frames[0]
	if frame.Function != "report" || frame.Vars != nil || frame.PreContext != nil ||
		frame.ContextLine != "" || frame.PostContext != nil {
		t.Fatalf("frame = %#v", frame)
	}
	if exception.Mechanism == nil || exception.Mechanism.Handled == nil ||
		*exception.Mechanism.Handled {
		t.Fatalf("mechanism = %#v, want unhandled", exception.Mechanism)
	}
}

func TestProcessorRedactsRequestCredentialsAndSetsRouteTags(t *testing.T) {
	t.Parallel()

	header := http.Header{}
	header.Set("X-Api-Key", "header-canary")
	header.Set("X-Empty-Token", "")
	header.Set("Authorization", "Bearer bearer-canary, Basic basic-canary")
	header.Set("Accept", "accept-value")
	request := &Request{
		Route:  "/rpc",
		Method: http.MethodPost,
		Header: header,
		Body:   []byte(`{"params":{"credentials":{"password":"nested-canary"},"list":[{"token":"list-canary"}],"name":"name-value"}}`),
	}
	event := &sentry.Event{Exception: []sentry.Exception{{
		Value: "Rejected header-canary Basic basic-canary nested-canary list-canary accept-value name-value",
	}}}

	processed := processor{application: "postal"}.process(event, &sentry.EventHint{
		Data: capture{scope: Scope{Runtime: RuntimeHTTP}, request: request},
	})

	if got, want := processed.Exception[0].Value,
		"Rejected [REDACTED] [REDACTED] [REDACTED] [REDACTED] accept-value name-value"; got != want {
		t.Fatalf("value = %q, want %q", got, want)
	}
	if want := map[string]string{
		"application": "postal", "runtime_role": "http",
		"http.route": "/rpc", "http.method": http.MethodPost,
	}; !reflect.DeepEqual(processed.Tags, want) {
		t.Fatalf("tags = %#v", processed.Tags)
	}
}

func TestRedactMessageRemovesQueryStringsTokensAndEmails(t *testing.T) {
	t.Parallel()

	for input, want := range map[string]string{
		"cURL error 28 for https://maps.googleapis.com/maps/api/place/autocomplete/json?key=key-canary&input=search-canary": "cURL error 28 for https://maps.googleapis.com/maps/api/place/autocomplete/json?[REDACTED]",
		"GET http://example.test/path?token=x failed":                 "GET http://example.test/path?[REDACTED] failed",
		"Authorization: Bearer abc.def; next":                         "Authorization: Bearer [REDACTED]; next",
		"password=hunter2&api_key: k1, api-key=k2 signature=s hmac:h": "password=[REDACTED]&api_key: [REDACTED], api-key=[REDACTED] signature=[REDACTED] hmac:[REDACTED]",
		"cart_credential=c secret = s token:t":                        "cart_credential=[REDACTED] secret = [REDACTED] token:[REDACTED]",
		"mail First.Last+tag@Example.CO.uk now":                       "mail [REDACTED] now",
		"plain message without secrets":                               "plain message without secrets",
	} {
		if got := redactMessage(input, nil); got != want {
			t.Errorf("redactMessage(%q) = %q, want %q", input, got, want)
		}
	}
	if got := redactMessage("canary-long canary", []string{"canary-long", "canary"}); got != "[REDACTED] [REDACTED]" {
		t.Fatalf("credential replacement = %q", got)
	}
}

func TestProcessorKeepsOnlyTraceIdentifiersAndQueueContext(t *testing.T) {
	t.Parallel()

	span := trace.NewSpanContext(trace.SpanContextConfig{
		TraceID: trace.TraceID{1, 2, 3},
		SpanID:  trace.SpanID{4, 5, 6},
	})
	ctx := trace.ContextWithSpanContext(context.Background(), span)
	event := &sentry.Event{Contexts: map[string]sentry.Context{
		"trace": {"trace_id": "sdk-trace", "op": "private"},
	}}

	processed := processor{application: "postal"}.process(event, &sentry.EventHint{
		Context: ctx,
		Data: capture{scope: Scope{
			Runtime: RuntimeWorker, Command: "import-dataset", Job: "import-dataset.v1", Attempts: 2,
		}, handled: true},
	})

	want := map[string]sentry.Context{
		"trace": {"trace_id": span.TraceID().String(), "span_id": span.SpanID().String()},
		"queue": {"job": "import-dataset.v1", "attempts": 2},
	}
	if !reflect.DeepEqual(processed.Contexts, want) {
		t.Fatalf("contexts = %#v, want %#v", processed.Contexts, want)
	}
	if processed.Tags["runtime_role"] != "worker" || processed.Tags["command"] != "import-dataset" {
		t.Fatalf("tags = %#v", processed.Tags)
	}

	untraced := processor{}.process(&sentry.Event{Contexts: map[string]sentry.Context{
		"trace": {"trace_id": "sdk-trace"},
	}}, &sentry.EventHint{Context: context.Background()})
	if want := map[string]sentry.Context{"trace": {"redacted": true}}; !reflect.DeepEqual(untraced.Contexts, want) {
		t.Fatalf("untraced contexts = %#v", untraced.Contexts)
	}
}

func TestProcessorDropsInvalidCommandTags(t *testing.T) {
	t.Parallel()

	processed := processor{}.process(&sentry.Event{}, &sentry.EventHint{
		Data: capture{scope: Scope{Command: "import token=secret"}},
	})
	if _, present := processed.Tags["command"]; present {
		t.Fatalf("tags = %#v", processed.Tags)
	}
	if processor := (processor{}); processor.process(nil, nil) != nil {
		t.Fatal("nil event was not dropped")
	}
}

// Errors from one capture point group apart by command, job, operation and
// group; unsafe or oversized names are dropped from tags and fingerprint.
func TestProcessorGroupsByWhatFailed(t *testing.T) {
	t.Parallel()

	fingerprint := func(scope Scope) ([]string, map[string]string) {
		processed := processor{}.process(&sentry.Event{}, &sentry.EventHint{Data: capture{scope: scope}})
		return processed.Fingerprint, processed.Tags
	}
	got, tags := fingerprint(Scope{
		Command:   "operator:import-plan",
		Job:       "import-dataset.v1",
		Operation: "app.validate_address",
		Group:     "provider_timeout",
	})
	want := []string{
		"{{ default }}", "command:operator:import-plan", "job:import-dataset.v1",
		"operation:app.validate_address", "group:provider_timeout",
	}
	if !reflect.DeepEqual(got, want) || tags["operation"] != "app.validate_address" {
		t.Fatalf("fingerprint = %#v, tags = %#v", got, tags)
	}
	longest := strings.Repeat("a", 128)
	if got, _ := fingerprint(Scope{Operation: longest, Group: longest}); len(got) != 3 {
		t.Fatalf("128-byte names were dropped: %#v", got)
	}
	for name, scope := range map[string]Scope{
		"unsafe operation":    {Operation: "app.x token=secret"},
		"oversized operation": {Operation: strings.Repeat("a", 129)},
		"unsafe group":        {Group: "has space"},
		"oversized group":     {Group: strings.Repeat("a", 129)},
		"unsafe command":      {Command: "import token=secret"},
		"unsafe job":          {Job: "job token=secret"},
		"oversized job":       {Job: strings.Repeat("a", 129)},
	} {
		got, tags := fingerprint(scope)
		if len(got) != 1 {
			t.Fatalf("%s: fingerprint = %#v", name, got)
		}
		if _, present := tags["operation"]; present {
			t.Fatalf("%s: operation tag kept", name)
		}
	}
}

type databaseTestError struct{ message string }

func (err databaseTestError) Error() string { return err.message }

func TestProcessorReplacesDatabaseMessagesInTheChain(t *testing.T) {
	t.Parallel()

	database := databaseTestError{message: "ERROR: duplicate key value (name)=(query-private-canary)"}
	reported := fmt.Errorf("store location: %w", database)
	joined := errors.Join(errors.New("other"), reported)
	event := &sentry.Event{Exception: []sentry.Exception{
		{Value: database.Error()},
		{Value: reported.Error()},
		{Value: "outer nested-password-canary"},
	}}
	isDatabase := func(err error) bool {
		var target databaseTestError
		return errors.As(err, &target) && err == error(target)
	}

	processed := processor{isDatabase: isDatabase}.process(event, &sentry.EventHint{
		OriginalException: joined,
		Data: capture{request: &Request{
			Body: []byte(`{"credentials":{"password":"nested-password-canary"}}`),
		}},
	})

	for index, want := range []string{databaseFailure, databaseFailure, "outer [REDACTED]"} {
		if got := processed.Exception[index].Value; got != want {
			t.Errorf("exception %d = %q, want %q", index, got, want)
		}
	}
}

type multiTestError []error

func (err multiTestError) Error() string   { return "multi" }
func (err multiTestError) Unwrap() []error { return err }

func TestProcessorRedactsThreadFramesAndSkipsNilChainMembers(t *testing.T) {
	t.Parallel()

	event := &sentry.Event{Threads: []sentry.Thread{{Stacktrace: &sentry.Stacktrace{
		Frames: []sentry.Frame{{Vars: map[string]any{"secret": "thread-canary"}}},
	}}}, Exception: []sentry.Exception{{Value: "multi"}}}
	// The joined error is a database node, so its nil member inherits the
	// database flag; the walk must skip it rather than describe it.
	processed := processor{isDatabase: func(err error) bool {
		_, joined := err.(multiTestError)
		return joined
	}}.process(event, &sentry.EventHint{
		OriginalException: multiTestError{nil, errors.New("member")},
	})
	if processed.Threads[0].Stacktrace.Frames[0].Vars != nil || processed.Exception[0].Value != databaseFailure {
		t.Fatalf("processed = %#v", processed)
	}
	if dropEvent(&sentry.Event{}, nil) != nil {
		t.Fatal("transaction event was kept")
	}
}

func TestProcessorReplacesTheCausesOfADatabaseError(t *testing.T) {
	t.Parallel()

	cause := errors.New("dial postgres.internal:5432 user=postal-canary")
	database := fmt.Errorf("connect: %w", cause)
	isDatabase := func(err error) bool { return err == database }
	processed := processor{isDatabase: isDatabase}.process(&sentry.Event{Exception: []sentry.Exception{
		{Value: cause.Error()}, {Value: database.Error()}, {Value: "unrelated"},
	}}, &sentry.EventHint{OriginalException: database})

	for index, want := range []string{databaseFailure, databaseFailure, "unrelated"} {
		if got := processed.Exception[index].Value; got != want {
			t.Errorf("exception %d = %q, want %q", index, got, want)
		}
	}
}

func TestProcessorFailsClosedOnAChainLargerThanItsBound(t *testing.T) {
	t.Parallel()

	members := make([]error, maximumChain+8)
	for index := range members {
		members[index] = fmt.Errorf("member %d", index)
	}
	processed := processor{isDatabase: func(error) bool { return false }}.process(
		&sentry.Event{Exception: []sentry.Exception{{Value: "member 3"}}},
		&sentry.EventHint{OriginalException: errors.Join(members...)},
	)
	if got := processed.Exception[0].Value; got != databaseFailure {
		t.Fatalf("value = %q, want %q", got, databaseFailure)
	}
}

func TestRequestCredentialsIncludeCredentialNamedQueryParameters(t *testing.T) {
	t.Parallel()

	credentials := requestCredentials(&Request{Query: map[string][]string{
		"token": {"query-canary"}, "page": {"2"},
	}})
	if len(credentials) != 1 || credentials[0] != "query-canary" {
		t.Fatalf("credentials = %q", credentials)
	}
}

func TestProcessorBoundsValuesAndValidatesTheJobName(t *testing.T) {
	t.Parallel()

	long := "x" + strings.Repeat("é", maximumValueBytes)
	processed := processor{}.process(&sentry.Event{
		Message:   long,
		Exception: []sentry.Exception{{Value: long}},
	}, &sentry.EventHint{Data: capture{scope: Scope{Job: "import token=secret"}}})
	if len(processed.Exception[0].Value) > maximumValueBytes+len("…") ||
		!utf8.ValidString(processed.Exception[0].Value) ||
		len(processed.Message) > maximumValueBytes+len("…") {
		t.Fatalf("value length = %d", len(processed.Exception[0].Value))
	}
	if _, present := processed.Contexts["queue"]; present {
		t.Fatalf("contexts = %#v", processed.Contexts)
	}
}

type causeTestError struct{ cause error }

func (err causeTestError) Error() string { return "wrapped: " + err.cause.Error() }
func (err causeTestError) Cause() error  { return err.cause }

func TestProcessorFollowsCauseChains(t *testing.T) {
	t.Parallel()

	database := databaseTestError{message: "cause-canary"}
	processed := processor{isDatabase: func(err error) bool {
		_, ok := err.(databaseTestError)
		return ok
	}}.process(&sentry.Event{Exception: []sentry.Exception{{Value: "wrapped: cause-canary"}}},
		&sentry.EventHint{OriginalException: causeTestError{cause: database}})
	if got := processed.Exception[0].Value; got != databaseFailure {
		t.Fatalf("value = %q", got)
	}
}

type unwrapAndCauseTestError struct{ unwrapped, cause error }

func (err unwrapAndCauseTestError) Error() string { return "both: " + err.unwrapped.Error() }
func (err unwrapAndCauseTestError) Unwrap() error { return err.unwrapped }
func (err unwrapAndCauseTestError) Cause() error  { return err.cause }

func TestProcessorFollowsUnwrapBeforeCauseAsTheSDKDoes(t *testing.T) {
	t.Parallel()

	database := databaseTestError{message: "unwrap-canary"}
	processed := processor{isDatabase: func(err error) bool {
		_, ok := err.(databaseTestError)
		return ok
	}}.process(&sentry.Event{Exception: []sentry.Exception{{Value: "unwrap-canary"}}},
		&sentry.EventHint{OriginalException: unwrapAndCauseTestError{
			unwrapped: database, cause: errors.New("other"),
		}})
	if got := processed.Exception[0].Value; got != databaseFailure {
		t.Fatalf("value = %q", got)
	}
}
