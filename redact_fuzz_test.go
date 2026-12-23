package errortracking

import (
	"net/http"
	"strings"
	"testing"
)

// FuzzRedactRequestCredentials checks that every credential taken from a
// client-controlled header or JSON body is gone from the redacted message,
// and that extraction and redaction never panic.
func FuzzRedactRequestCredentials(f *testing.F) {
	f.Add("Bearer header-canary, Basic second", `{"params":{"password":"body-canary"}}`, "failed header-canary body-canary")
	f.Add("", `[{"token":"x"},{"key":["y"]}]`, "x y https://example.test/?key=z mail@example.test")
	f.Add(",,,", `{"secret":""}`, "")
	f.Add("a,]b", `{}`, "ab")

	f.Fuzz(func(t *testing.T, header string, body string, message string) {
		request := &Request{Header: http.Header{"X-Api-Key": {header}}, Body: []byte(body)}
		credentials := requestCredentials(request)
		_ = redactMessage(message, credentials)
		// Credential replacement alone must leave no credential behind; the
		// pattern rules that run afterwards may write their own markers.
		// Each marker becomes one NUL byte, so text the marker and its
		// neighbours form cannot be mistaken for a surviving credential.
		replaced := strings.ReplaceAll(replaceCredentials(message, credentials), redacted, "\x00")
		for _, credential := range credentials {
			if credential == "" {
				t.Fatal("empty credential extracted")
			}
			if strings.ContainsRune(credential, 0) || strings.Contains(credential, redacted) {
				continue
			}
			if strings.Contains(replaced, credential) {
				t.Fatalf("credential %q survived replacement: %q", credential, replaced)
			}
		}
	})
}
