package detector

import (
	"testing"
)

func TestTraversalOutcomeUsesResponseEvidence(t *testing.T) {
	const fixture = "root:x:0:0:Fixture:/root:/bin/false\nfixture:x:1000:1000:Fixture:/home/fixture:/bin/false\n"
	exchange := HTTPExchange{Host: "example.test", Method: "GET", RawPath: "/example/etc/passwd", StatusCode: 404}
	for _, test := range []struct {
		name, body, requestBody, coverage string
		truncated, disclosed              bool
	}{
		{name: "default error", body: "Not Found", coverage: "full"},
		{name: "matching response", body: fixture, coverage: "full", disclosed: true},
		{name: "missing", coverage: "missing"},
		{name: "truncated", body: fixture, coverage: "truncated", truncated: true},
		{name: "reflection", body: fixture, requestBody: fixture, coverage: "full"},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := exchange
			input.ResponseBody, input.RequestBody, input.Truncated = test.body, test.requestBody, test.truncated
			event := BuildEvent(input)
			observation := event.TraversalResponse
			if event.AttackRequestID == "" || observation == nil || observation.Coverage != test.coverage || observation.FileDisclosed != test.disclosed {
				t.Fatalf("unexpected traversal observation: %+v", observation)
			}
		})
	}
}
