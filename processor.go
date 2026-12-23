package errortracking

import (
	"strings"
	"unicode/utf8"

	"github.com/getsentry/sentry-go"
	"go.opentelemetry.io/otel/trace"
)

type capture struct {
	scope   Scope
	handled bool
	request *Request
}

type processor struct {
	application string
	isDatabase  func(error) bool
}

// process is the BeforeSend hook. It ports legacy Postal's
// BetterStackErrorEventProcessor: only the application, runtime, command,
// operation and route tags, the queue context and the trace identifiers
// survive, and every message is redacted. The fingerprint is the default
// grouping plus the command, job, operation and group, so failures from one
// shared capture point group apart.
func (processor processor) process(
	event *sentry.Event,
	hint *sentry.EventHint,
) *sentry.Event {
	if event == nil {
		return nil
	}
	var details capture
	if hint != nil {
		details, _ = hint.Data.(capture)
	}
	runtime := details.scope.Runtime
	if runtime == "" {
		runtime = RuntimeCLI
	}

	event.Tags = map[string]string{
		"application":  processor.application,
		"runtime_role": string(runtime),
	}
	fingerprint := []string{"{{ default }}"}
	if validCommand(details.scope.Command) {
		event.Tags["command"] = details.scope.Command
		if len(details.scope.Command) <= maximumGroupName {
			fingerprint = append(fingerprint, "command:"+details.scope.Command)
		}
	}
	job := details.scope.Job
	if !validJob(job) {
		job = ""
	}
	if job != "" && len(job) <= maximumGroupName {
		fingerprint = append(fingerprint, "job:"+job)
	}
	if validGroupName(details.scope.Operation) {
		event.Tags["operation"] = details.scope.Operation
		fingerprint = append(fingerprint, "operation:"+details.scope.Operation)
	}
	if validGroupName(details.scope.Group) {
		fingerprint = append(fingerprint, "group:"+details.scope.Group)
	}
	if details.request != nil && details.request.Route != "" {
		event.Tags["http.route"] = details.request.Route
		event.Tags["http.method"] = details.request.Method
	}

	event.Request = nil
	event.User = sentry.User{}
	event.Breadcrumbs = nil
	event.Attachments = nil
	event.Modules = nil
	event.Transaction = ""
	event.Fingerprint = fingerprint

	contexts := make(map[string]sentry.Context, len(event.Contexts)+2)
	for name := range event.Contexts {
		contexts[name] = sentry.Context{"redacted": true}
	}
	if job != "" || details.scope.Attempts > 0 {
		queue := sentry.Context{}
		if job != "" {
			queue["job"] = job
		}
		if details.scope.Attempts > 0 {
			queue["attempts"] = details.scope.Attempts
		}
		contexts["queue"] = queue
	}
	if hint != nil && hint.Context != nil {
		if span := trace.SpanContextFromContext(hint.Context); span.IsValid() {
			contexts["trace"] = sentry.Context{
				"trace_id": span.TraceID().String(),
				"span_id":  span.SpanID().String(),
			}
		}
	}
	event.Contexts = contexts

	credentials := requestCredentials(details.request)
	databaseMessages, complete := processor.databaseMessages(hint)
	handled := details.handled
	for index := range event.Exception {
		exception := &event.Exception[index]
		value := exception.Value
		if !complete || quotesAny(value, databaseMessages) {
			value = databaseFailure
		}
		exception.Value = truncate(redactMessage(value, credentials))
		redactStacktrace(exception.Stacktrace)
		if exception.Mechanism == nil {
			exception.Mechanism = &sentry.Mechanism{Type: sentry.MechanismTypeGeneric}
		}
		exception.Mechanism.Handled = &handled
	}
	if event.Message != "" {
		event.Message = truncate(redactMessage(event.Message, credentials))
	}
	for index := range event.Threads {
		redactStacktrace(event.Threads[index].Stacktrace)
	}
	return event
}

// databaseMessages returns the message of every database error in the
// reported chain and of every error below one. An exception whose value
// quotes one of them is replaced, which covers the driver error, its causes
// and each wrapper that repeats its text. complete is false when the chain
// was larger than the walk bound, so the caller can replace every value.
func (processor processor) databaseMessages(
	hint *sentry.EventHint,
) (messages []string, complete bool) {
	if processor.isDatabase == nil || hint == nil || hint.OriginalException == nil {
		return nil, true
	}
	type node struct {
		err      error
		database bool
	}
	pending := []node{{err: hint.OriginalException}}
	for visited := 0; len(pending) != 0; visited++ {
		if visited == maximumChain {
			return messages, false
		}
		current := pending[0]
		pending = pending[1:]
		if current.err == nil {
			continue
		}
		database := current.database || processor.isDatabase(current.err)
		if database && current.err.Error() != "" {
			messages = append(messages, current.err.Error())
		}
		// Follow the chain the SDK reports: joined errors, then Unwrap, then
		// the Cause that pkg/errors-style wrappers expose.
		switch wrapped := current.err.(type) {
		case interface{ Unwrap() []error }:
			for _, child := range wrapped.Unwrap() {
				pending = append(pending, node{err: child, database: database})
			}
		case interface{ Unwrap() error }:
			if next := wrapped.Unwrap(); next != nil {
				pending = append(pending, node{err: next, database: database})
			}
		case interface{ Cause() error }:
			if next := wrapped.Cause(); next != nil {
				pending = append(pending, node{err: next, database: database})
			}
		}
	}
	return messages, true
}

// maximumChain bounds the error tree walked for database messages.
const maximumChain = 128

// maximumValueBytes bounds one exception value or message, so an error that
// quotes a large provider response cannot make a report unbounded. Legacy
// Postal instead capped its whole buffer at 1 MiB; here the 64-event buffer,
// the chain bound and this cap bound memory together.
const maximumValueBytes = 8 << 10

func truncate(value string) string {
	if len(value) <= maximumValueBytes {
		return value
	}
	cut := maximumValueBytes
	for cut > 0 && !utf8.RuneStart(value[cut]) {
		cut--
	}
	return value[:cut] + "…"
}

func quotesAny(value string, messages []string) bool {
	for _, message := range messages {
		if strings.Contains(value, message) {
			return true
		}
	}
	return false
}

func redactStacktrace(stacktrace *sentry.Stacktrace) {
	if stacktrace == nil {
		return
	}
	for index := range stacktrace.Frames {
		frame := &stacktrace.Frames[index]
		frame.Vars = nil
		frame.PreContext = nil
		frame.ContextLine = ""
		frame.PostContext = nil
	}
}
