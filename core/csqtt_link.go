package core

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

const DefaultServerWebPort = 46002

// CsqttLink — разобранная ссылка csqtt:// для импорта сервера (v1 и v2).
type CsqttLink struct {
	Host     string
	Port     int
	Password string
	Hashes   []string
	WebPort  int
}

// PeerAddress возвращает адрес сервера в формате host:port (с [] для IPv6).
func (l CsqttLink) PeerAddress() string {
	return net.JoinHostPort(l.Host, strconv.Itoa(l.Port))
}

// ParseCsqttLink разбирает ссылки csqtt://connect?v=2&..., csqtt://add?v=2&...,
// csqtt://server?v=2&... и legacy-формат csqtt://password@host:port.
func ParseCsqttLink(raw string) (CsqttLink, error) {
	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(strings.ToLower(trimmed), "csqtt://") {
		return CsqttLink{}, fmt.Errorf("ссылка должна начинаться с csqtt://")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return CsqttLink{}, fmt.Errorf("некорректная ссылка csqtt://: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "csqtt") || u.Fragment != "" {
		return CsqttLink{}, fmt.Errorf("некорректная схема или фрагмент ссылки")
	}

	hostLower := strings.ToLower(u.Hostname())
	if hostLower == "connect" || hostLower == "add" || hostLower == "server" {
		return parseCsqttLinkV2(u)
	}

	host := u.Hostname()
	if host == "" {
		return CsqttLink{}, fmt.Errorf("в ссылке не указан адрес сервера")
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 {
		return CsqttLink{}, fmt.Errorf("в ссылке указан некорректный порт")
	}
	if u.User == nil {
		return CsqttLink{}, fmt.Errorf("в ссылке не указан пароль")
	}
	password := u.User.Username()
	if p, hasPass := u.User.Password(); hasPass {
		password = password + ":" + p
	}
	if password == "" {
		return CsqttLink{}, fmt.Errorf("в ссылке не указан пароль")
	}
	return CsqttLink{
		Host:     host,
		Port:     port,
		Password: password,
		WebPort:  DefaultServerWebPort,
	}, nil
}

func parseCsqttLinkV2(u *url.URL) (CsqttLink, error) {
	if u.User != nil || u.Port() != "" || (u.Path != "" && u.Path != "/") {
		return CsqttLink{}, fmt.Errorf("некорректный формат ссылки csqtt v2")
	}
	if u.RawQuery == "" {
		return CsqttLink{}, fmt.Errorf("пустые параметры ссылки csqtt v2")
	}
	params := parseRawCsqttQuery(u.RawQuery)
	if decodeCsqttComponent(params["v"]) != "2" {
		return CsqttLink{}, fmt.Errorf("неподдерживаемая версия ссылки csqtt")
	}
	host := decodeCsqttComponent(params["host"])
	if host == "" || hasWhitespace(host) {
		return CsqttLink{}, fmt.Errorf("некорректный host в ссылке csqtt")
	}
	port, err := strconv.Atoi(decodeCsqttComponent(params["peer"]))
	if err != nil || port < 1 || port > 65535 {
		return CsqttLink{}, fmt.Errorf("некорректный peer-порт в ссылке csqtt")
	}
	password := decodeCsqttComponent(params["password"])
	if password == "" || hasWhitespace(password) {
		return CsqttLink{}, fmt.Errorf("некорректный пароль в ссылке csqtt")
	}

	var hashes []string
	if rawHashes, exists := params["hashes"]; exists {
		hashes, err = parseCsqttLinkHashes(rawHashes)
		if err != nil {
			return CsqttLink{}, err
		}
	}

	webPort := DefaultServerWebPort
	if rawWeb, exists := params["web"]; exists && rawWeb != "" {
		parsedWeb, err := strconv.Atoi(decodeCsqttComponent(rawWeb))
		if err != nil || parsedWeb < 1 || parsedWeb > 65535 {
			return CsqttLink{}, fmt.Errorf("некорректный web-порт в ссылке csqtt")
		}
		webPort = parsedWeb
	}

	return CsqttLink{
		Host:     strings.Trim(host, "[]"),
		Port:     port,
		Password: password,
		Hashes:   hashes,
		WebPort:  webPort,
	}, nil
}

func parseRawCsqttQuery(rawQuery string) map[string]string {
	sanitized := strings.ReplaceAll(rawQuery, "&amp;", "&")
	res := make(map[string]string)
	for _, part := range strings.FieldsFunc(sanitized, func(r rune) bool { return r == '&' || r == ';' }) {
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		if !ok || k == "" {
			continue
		}
		key := strings.ToLower(decodeCsqttComponent(k))
		if key != "" {
			res[key] = v
		}
	}
	return res
}

func parseCsqttLinkHashes(rawHashes string) ([]string, error) {
	if rawHashes == "" {
		return nil, fmt.Errorf("пустой список VK-хешей в ссылке")
	}
	parts := strings.Split(rawHashes, "+")
	if len(parts) < 1 || len(parts) > 6 {
		return nil, fmt.Errorf("недопустимое число VK-хешей в ссылке: %d", len(parts))
	}
	seen := make(map[string]struct{}, len(parts))
	hashes := make([]string, 0, len(parts))
	for _, part := range parts {
		if part == "" {
			return nil, fmt.Errorf("пустой VK-хеш в ссылке")
		}
		h := stripVKCallPrefix(decodeCsqttComponent(part))
		if len(h) < 16 || hasWhitespace(h) {
			return nil, fmt.Errorf("некорректный VK-хеш в ссылке")
		}
		if _, dup := seen[h]; dup {
			return nil, fmt.Errorf("дублирующийся VK-хеш в ссылке")
		}
		seen[h] = struct{}{}
		hashes = append(hashes, h)
	}
	return hashes, nil
}

func decodeCsqttComponent(v string) string {
	decoded, err := url.QueryUnescape(strings.ReplaceAll(v, "+", "%2B"))
	if err != nil {
		return ""
	}
	return decoded
}

func stripVKCallPrefix(input string) string {
	s := strings.TrimSpace(input)
	lower := strings.ToLower(s)
	prefixes := []string{
		"https://vk.com/call/join/",
		"http://vk.com/call/join/",
		"https://m.vk.com/call/join/",
		"http://m.vk.com/call/join/",
		"m.vk.com/call/join/",
		"vk.com/call/join/",
		"https://vk.ru/call/join/",
		"http://vk.ru/call/join/",
		"https://m.vk.ru/call/join/",
		"http://m.vk.ru/call/join/",
		"m.vk.ru/call/join/",
		"vk.ru/call/join/",
	}
	for _, p := range prefixes {
		if strings.HasPrefix(lower, p) {
			s = s[len(p):]
			break
		}
	}
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i]
	}
	return strings.TrimRight(s, "/")
}

func hasWhitespace(s string) bool {
	return strings.IndexFunc(s, unicode.IsSpace) >= 0
}
