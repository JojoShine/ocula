package detector

import (
	"encoding/json"
	"fmt"
	"mime"
	"net/url"
	"sort"
	"strings"

	"ocula/agent/internal/protocol"
)

const maskedRequestValue = "[已遮蔽]"

func previewFieldName(field string, index int) string {
	switch strings.ToLower(field) {
	case "username", "user", "email", "password", "passwd", "pwd", "token", "access_token", "refresh_token",
		"authorization", "cookie", "api_key", "secret", "client_secret", "client_id", "grant_type",
		"rememberme", "remember_me", "data", "payload", "items", "page", "limit", "query", "filter":
		return field
	default:
		return fmt.Sprintf("字段 %d", index+1)
	}
}

func redactRequestShape(value any, depth int) any {
	if depth == 5 {
		return maskedRequestValue
	}
	switch node := value.(type) {
	case map[string]any:
		keys := make([]string, 0, len(node))
		for key := range node {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		out := make(map[string]any, min(len(keys), 20))
		for index, key := range keys[:min(len(keys), 20)] {
			out[previewFieldName(key, index)] = redactRequestShape(node[key], depth+1)
		}
		return out
	case []any:
		out := make([]any, min(len(node), 12))
		for i := range out {
			out[i] = redactRequestShape(node[i], depth+1)
		}
		return out
	default:
		return maskedRequestValue
	}
}

func buildRequestBodyPreview(body, contentType string) *protocol.RequestBodyPreview {
	body = strings.TrimSpace(body)
	if body == "" {
		return &protocol.RequestBodyPreview{Kind: "empty"}
	}
	const maxPreviewBytes = 4096
	preview := &protocol.RequestBodyPreview{Kind: "omitted"}
	if len(body) > 32*1024 {
		return preview
	}
	var value any
	kind := "json"
	mediaType, _, _ := mime.ParseMediaType(contentType)
	if mediaType == "application/x-www-form-urlencoded" {
		form, err := url.ParseQuery(body)
		if err != nil {
			return preview
		}
		fields := make(map[string]any, len(form))
		for name := range form {
			fields[name] = nil
		}
		kind, value = "form", fields
	} else if (body[0] != '{' && body[0] != '[') || json.Unmarshal([]byte(body), &value) != nil {
		return preview
	}
	shape, err := json.Marshal(redactRequestShape(value, 0))
	if err == nil && len(shape) <= maxPreviewBytes {
		preview.Kind, preview.Shape = kind, string(shape)
	}
	return preview
}
