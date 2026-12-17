package capture

import (
	"encoding/json"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
)

var headerRules = map[string]*regexp.Regexp{
	"accept":                    regexp.MustCompile(`(?i)^(?:\*/\*|application/(?:json|xml|x-www-form-urlencoded|octet-stream|xhtml\+xml|\*)|text/(?:plain|html|xml|css|javascript|\*)|image/(?:webp|avif|png|jpeg|svg\+xml|\*))(?: *; *q=(?:0(?:\.[0-9]{1,3})?|1(?:\.0{1,3})?))?$`),
	"accept-encoding":           regexp.MustCompile(`(?i)^(?:gzip|br|deflate|zstd|identity|\*)(?: *; *q=(?:0(?:\.[0-9]{1,3})?|1(?:\.0{1,3})?))?$`),
	"accept-language":           regexp.MustCompile(`(?i)^(?:[a-z]{2,3}(?:-[a-z]{2,4}){0,2}|\*)(?: *; *q=(?:0(?:\.[0-9]{1,3})?|1(?:\.0{1,3})?))?$`),
	"cache-control":             regexp.MustCompile(`(?i)^(?:no-cache|no-store|must-revalidate|max-age=[0-9]{1,8})$`),
	"connection":                regexp.MustCompile(`(?i)^(?:close|keep-alive)$`),
	"content-length":            regexp.MustCompile(`(?i)^[0-9]{1,9}$`),
	"content-type":              regexp.MustCompile(`(?i)^(?:\*/\*|application/(?:json|xml|x-www-form-urlencoded|octet-stream|xhtml\+xml|\*)|text/(?:plain|html|xml|css|javascript|\*)|image/(?:webp|avif|png|jpeg|svg\+xml|\*))(?: *; *charset=(?:utf-?8|gbk|gb2312|iso-8859-1))?$`),
	"pragma":                    regexp.MustCompile(`(?i)^no-cache$`),
	"sec-fetch-dest":            regexp.MustCompile(`(?i)^(?:document|empty|image|script|style|font|iframe|worker)$`),
	"sec-fetch-mode":            regexp.MustCompile(`(?i)^(?:cors|no-cors|navigate|same-origin|websocket)$`),
	"sec-fetch-site":            regexp.MustCompile(`(?i)^(?:same-origin|same-site|cross-site|none)$`),
	"sec-fetch-user":            regexp.MustCompile(`(?i)^\?1$`),
	"upgrade-insecure-requests": regexp.MustCompile(`(?i)^1$`),
	"x-requested-with":          regexp.MustCompile(`(?i)^XMLHttpRequest$`),
}

// Match the complete header value. Never store arbitrary parameters, URLs or credentials.
func businessHeaders(headers http.Header) map[string]string {
	out := make(map[string]string)
	for key, rule := range headerRules {
		values := headers.Values(key)
		if len(values) != 1 || len(values[0]) > 256 || strings.ContainsAny(values[0], "\r\n") {
			continue
		}
		parts := []string{values[0]}
		if strings.HasPrefix(key, "accept") || key == "cache-control" {
			parts = strings.Split(values[0], ",")
		}
		if !slices.ContainsFunc(parts, func(part string) bool { return !rule.MatchString(strings.Trim(part, " \t")) }) {
			out[key] = values[0]
		}
	}
	return out
}

var credentialPrefix = regexp.MustCompile(`(?i)^\s*(bearer|basic|digest|token|password|secret|cookie|authorization)\b`)

var businessContainer = regexp.MustCompile(`(?i)^(data|items|payload|params|filter|filters|criteria|searchParams|pageInfo|body|sorters|conditions|result|content|rows|list|records|menuList|meta|pagination|options|order|product|config|response|request)$`)
var businessNumber = regexp.MustCompile(`(?i)^(page|pageNo|pageNum|pageSize|pageIndex|current|currentPage|rowsPerPage|perPage|start|length|draw|sortIndex|position|weight|stock|size|limit|offset|count|total|totalCount|totalPages|quantity|amount|price|sort|level|priority|retryCount)$`)
var businessFlag = regexp.MustCompile(`(?i)^(success|ok|enabled|disabled|active|visible|checked|selected|hasMore|hasNext|hasPrevious|ascending|descending|isAsc|isPassword|passwordEnabled|passwordRequired|isActive|isEnabled|isDeleted|isDefault|isVisible|isValid|isPublic)$`)
var businessEnum = regexp.MustCompile(`(?i)^(status|state|type|action|category|sortBy|sortField|orderBy|orderType|direction|sortOrder|mode|method|language|unit|platform|passwordPolicy)$`)
var businessWord = regexp.MustCompile(`^[a-zA-Z_\p{Han} -]{1,24}$`)
var businessText = regexp.MustCompile(`(?i)^(menuName|productName|categoryName|label|title|displayText|operationName)$`)
var businessDigits = regexp.MustCompile(`^(0|[1-9][0-9]{0,6})(\.[0-9]{1,2})?$`)

func allowedBusinessValue(key string, v any) bool {
	switch v.(type) {
	case string, float64, bool:
	default:
		return false
	}
	s := fmt.Sprint(v)
	if credentialPrefix.MatchString(s) {
		return false
	}
	switch {
	case businessFlag.MatchString(key):
		return s == "0" || s == "1" || s == "true" || s == "false"
	case businessNumber.MatchString(key):
		return businessDigits.MatchString(s)
	case businessEnum.MatchString(key):
		return businessWord.MatchString(s) || len(s) <= 3 && businessDigits.MatchString(s)
	case businessText.MatchString(key):
		return businessWord.MatchString(s)
	case strings.EqualFold(key, "code"):
		return s == "0" || s == "1" || s == "200" || s == "400" || s == "401" || s == "403" || s == "404" || s == "500"
	}
	return false
}

// Project only typed business fields. Never pass arbitrary body text, names,
// query strings, headers, credential containers or malformed data to the sender.
func businessFields(body, contentType string) map[string]any {
	if len(body) == 0 || len(body) > 128*1024 {
		return nil
	}
	media, _, _ := mime.ParseMediaType(contentType)
	var root any
	if media == "application/x-www-form-urlencoded" {
		values, err := url.ParseQuery(body)
		if err != nil {
			return nil
		}
		form := map[string]any{}
		for k, v := range values {
			if len(v) == 1 {
				form[k] = v[0]
			}
		}
		root = form
	} else if json.Unmarshal([]byte(body), &root) != nil {
		return nil
	}
	fields := map[string]any{}
	var walk func(any, string, int)
	walk = func(node any, path string, depth int) {
		if depth > 5 || len(fields) >= 36 {
			return
		}
		switch x := node.(type) {
		case []any:
			for i, child := range x[:min(len(x), 12)] {
				walk(child, fmt.Sprintf("%s[%d]", path, i), depth+1)
			}
		case map[string]any:
			keys := make([]string, 0, len(x))
			for key := range x {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			for _, key := range keys {
				if len(fields) >= 36 {
					return
				}
				full := key
				if path != "" {
					full = path + "." + key
				}
				if businessContainer.MatchString(key) {
					walk(x[key], full, depth+1)
				} else if allowedBusinessValue(key, x[key]) {
					fields[full] = x[key]
				}
			}
		}
	}
	walk(root, "", 0)
	return fields
}
