package detector

import (
	"net/url"
	"regexp"
	"strings"

	"ocula/agent/internal/protocol"
)

var traversalAccountTarget = regexp.MustCompile(`(?i)/etc/passwd($|[?&#\s])`)
var accountFileRecord = regexp.MustCompile(`^[a-z_][a-z0-9_.-]*:[x*!]:[0-9]+:[0-9]+:[^:\r\n<>]*:/[^:\s<>]*:/[^:\s<>]+$`)

func assessTraversalResponse(exchange HTTPExchange, path, query string) *protocol.TraversalResponse {
	body := exchange.ResponseBody
	if body == "" {
		return &protocol.TraversalResponse{Coverage: "missing"}
	}
	if exchange.Truncated || len(body) > 32768 || exchange.ResponseBytes > len(body) {
		return &protocol.TraversalResponse{Coverage: "truncated"}
	}
	result := &protocol.TraversalResponse{Coverage: "full"}
	target, err := url.QueryUnescape(path + "?" + query)
	if err != nil {
		target = path + "?" + query
	}
	if !traversalAccountTarget.MatchString(target) {
		return result
	}
	body = strings.TrimSpace(body)
	if strings.Contains(target, body) || strings.Contains(exchange.RequestBody, body) {
		return result
	}
	for _, values := range exchange.RequestHeaders {
		for _, value := range values {
			if strings.Contains(value, body) {
				return result
			}
		}
	}
	root, other := 0, 0
	for _, record := range strings.Split(body, "\n") {
		record = strings.TrimSuffix(record, "\r")
		if !accountFileRecord.MatchString(record) {
			return result
		}
		if strings.HasPrefix(record, "root:x:0:0:") {
			root++
		} else if !strings.HasPrefix(record, "root:") {
			other++
		}
	}
	result.FileDisclosed = root == 1 && other > 0
	return result
}
