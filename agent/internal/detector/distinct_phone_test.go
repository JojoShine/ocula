package detector

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestDistinctResponsePhones(t *testing.T) {
	for _, same := range []bool{true, false} {
		rows := make([]string, 20)
		for i := range rows {
			index := i
			if same {
				index = 0
			}
			phone := fmt.Sprintf("199%04d0000", index)
			rows[i] = fmt.Sprintf(`{"userPhone":"%s","visitorPhone":%s}`, phone, phone)
		}
		body := `{"records":[` + strings.Join(rows, ",") + `]}`
		event := BuildEvent(HTTPExchange{Host: "fixture.example", ResponseBody: body})
		encoded, err := json.Marshal(event)
		if err != nil {
			t.Fatal(err)
		}
		var result struct {
			Count *int `json:"responseDistinctPhoneCount"`
		}
		if err := json.Unmarshal(encoded, &result); err != nil {
			t.Fatal(err)
		}
		want := 20
		if same {
			want = 1
		}
		if result.Count == nil || *result.Count != want {
			t.Fatalf("wrong distinct count for same=%t", same)
		}
		if strings.Contains(string(encoded), "19900000000") {
			t.Fatal("distinct-count metadata exposed a raw phone")
		}
	}
}
