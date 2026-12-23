package errortracking

import (
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

const redacted = "[REDACTED]"

// databaseFailure replaces every exception value that carries a database
// driver message, as legacy Postal replaced QueryException and PDOException
// messages, because they can quote SQL and bound customer values.
const databaseFailure = "Database query failed."

var (
	credentialHeaderName = regexp.MustCompile(
		`(?i)authorization|cookie|key|token|credential|signature|hmac`,
	)
	credentialInputName = regexp.MustCompile(
		`(?i)password|token|secret|key|credential|signature|hmac`,
	)
	// Provider HTTP errors quote the full request URL, and provider APIs such
	// as Google Places take their API key and the customer's search in the
	// query string.
	urlQuery    = regexp.MustCompile(`(?i)(https?://[^\s?#]+)\?\S*`)
	bearerToken = regexp.MustCompile(`(?i)Bearer\s+[^\s,;]+`)
	namedSecret = regexp.MustCompile(
		`(?i)((?:password|token|secret|api[_-]?key|cart[_-]?credential|signature|hmac)\s*[=:]\s*)[^\s,;&]+`,
	)
	emailAddress = regexp.MustCompile(
		`(?i)[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}`,
	)
	commandName = regexp.MustCompile(`^[a-zA-Z0-9:_-]+$`)
	jobName     = regexp.MustCompile(`^[a-zA-Z0-9:._-]+$`)
	projectPath = regexp.MustCompile(`^/[0-9]+$`)
)

// Destination returns dsn when it names a Better Stack Errors ingestion
// endpoint and reports whether it does. Any other value disables capture, as
// legacy Postal's BetterStackEventProcessor::destination did, so tests and
// local development stay silent.
func Destination(dsn string) (string, bool) {
	if dsn == "" {
		return "", false
	}
	parsed, err := url.Parse(dsn)
	if err != nil || parsed.Scheme != "https" ||
		!strings.HasSuffix(parsed.Hostname(), ".betterstackdata.com") ||
		parsed.User == nil || parsed.User.Username() == "" {
		return "", false
	}
	if _, hasPassword := parsed.User.Password(); hasPassword ||
		parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" ||
		(parsed.Port() != "" && parsed.Port() != "443") ||
		!projectPath.MatchString(parsed.Path) {
		return "", false
	}
	return dsn, true
}

// redactMessage removes known credential values, URL query strings, bearer
// tokens, named secrets and email addresses from one message.
func redactMessage(value string, credentials []string) string {
	value = replaceCredentials(value, credentials)
	value = urlQuery.ReplaceAllString(value, "$1?"+redacted)
	value = bearerToken.ReplaceAllString(value, "Bearer "+redacted)
	value = namedSecret.ReplaceAllString(value, "${1}"+redacted)
	return emailAddress.ReplaceAllString(value, redacted)
}

// replaceCredentials replaces each credential value, longest first.
func replaceCredentials(value string, credentials []string) string {
	for _, credential := range credentials {
		value = strings.ReplaceAll(value, credential, redacted)
	}
	return value
}

// requestCredentials collects the credential values a request carried in
// credential-named headers and JSON body members, longest first so a value
// that contains another is replaced whole.
func requestCredentials(request *Request) []string {
	if request == nil {
		return nil
	}
	credentials := make([]string, 0, 4)
	for name, values := range request.Header {
		if !credentialHeaderName.MatchString(name) {
			continue
		}
		for _, value := range values {
			credentials = append(credentials, value)
			for part := range strings.SplitSeq(value, ",") {
				credentials = append(credentials, strings.TrimSpace(part))
			}
		}
	}
	for name, values := range request.Query {
		if credentialInputName.MatchString(name) {
			credentials = append(credentials, values...)
		}
	}
	if len(request.Body) != 0 {
		var input any
		if json.Unmarshal(request.Body, &input) == nil {
			credentials = inputCredentials(input, credentials)
		}
	}
	credentials = slices.DeleteFunc(credentials, func(value string) bool {
		return value == ""
	})
	slices.SortStableFunc(credentials, func(left, right string) int {
		return len(right) - len(left)
	})
	return slices.Compact(credentials)
}

func inputCredentials(value any, credentials []string) []string {
	switch typed := value.(type) {
	case map[string]any:
		for name, member := range typed {
			if text, ok := member.(string); ok {
				if credentialInputName.MatchString(name) {
					credentials = append(credentials, text)
				}
				continue
			}
			credentials = inputCredentials(member, credentials)
		}
	case []any:
		for _, member := range typed {
			credentials = inputCredentials(member, credentials)
		}
	}
	return credentials
}

// Request is the part of an HTTP request that error reports may use: its
// route and method become tags, and the credentials in its headers, query
// and JSON body are removed from every message. Route must be the matched
// route template, never the request path, because it is sent unredacted.
// The header map and body are read, not copied, when an error is reported,
// so callers must not change them while the request can still report.
type Request struct {
	Route  string
	Method string
	Header http.Header
	Query  url.Values
	Body   []byte
}

func validCommand(command string) bool {
	return commandName.MatchString(command)
}

func validJob(job string) bool {
	return jobName.MatchString(job)
}

// maximumGroupName bounds an operation or grouping name, so a caller cannot
// put an unbounded value into tags or the fingerprint.
const maximumGroupName = 128

func validGroupName(name string) bool {
	return len(name) <= maximumGroupName && jobName.MatchString(name)
}
