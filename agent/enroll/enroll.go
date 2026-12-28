// Package enroll handles the same offline installation code on all collectors.
package enroll

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

const Prefix = "ocula_join_"
const ProfilePrefix = "ocula_ca_"
const MaxCode = 32768

type Trust struct {
	Server string   `json:"server"`
	Certs  []string `json:"certs"`
	SHA256 string   `json:"sha256"`
}

type Code struct {
	Server   string
	Platform string
	Mode     string
	Expires  int64
	Key      string
	Trust    *Trust
}

func validURL(server string) bool {
	u, err := url.Parse(server)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && !strings.HasSuffix(server, "/") && !strings.ContainsAny(server, "?#\\")
}

func (t *Trust) pool(server string) (*x509.CertPool, error) {
	if t == nil {
		return nil, nil
	}
	if !validURL(server) || t.Server != server || len(t.Certs) == 0 || len(t.Certs) > 4 {
		return nil, errors.New("证书配置与控制台不匹配")
	}
	u, _ := url.Parse(server)
	hash := sha256.New()
	pool := x509.NewCertPool()
	for _, s := range t.Certs {
		if len(s) > 16000 {
			return nil, errors.New("证书过长")
		}
		der, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			return nil, errors.New("证书编码无效")
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil || (!cert.IsCA && cert.VerifyHostname(u.Hostname()) != nil) {
			return nil, errors.New("证书或控制台地址无效")
		}
		hash.Write(der)
		pool.AddCert(cert)
	}
	if hex.EncodeToString(hash.Sum(nil)) != t.SHA256 {
		return nil, errors.New("证书指纹不匹配")
	}
	return pool, nil
}

func decode(raw, prefix string, out any) error {
	if !strings.HasPrefix(raw, prefix) || len(raw) > MaxCode {
		return errors.New("安装码或证书配置格式错误")
	}
	b, err := base64.RawURLEncoding.DecodeString(raw[len(prefix):])
	if err != nil || json.Unmarshal(b, out) != nil {
		return errors.New("无法读取安装码或证书配置")
	}
	return nil
}

func Profile(raw, server string) (*Trust, error) {
	var t Trust
	if err := decode(strings.TrimSpace(raw), ProfilePrefix, &t); err != nil {
		return nil, err
	}
	if _, err := t.pool(server); err != nil {
		return nil, err
	}
	return &t, nil
}

var keyPattern = regexp.MustCompile("^[A-Za-z0-9_-]{43}$")
var tokenPattern = regexp.MustCompile("^ocula_agt_[a-f0-9]{48}$")

func Parse(raw string) (Code, error) {
	var c Code
	if err := decode(strings.TrimSpace(raw), Prefix, &c); err != nil {
		return c, err
	}
	if !validURL(c.Server) || !keyPattern.MatchString(c.Key) {
		return c, errors.New("安装码中的地址或凭据无效")
	}
	if time.Now().UnixMilli() >= c.Expires {
		return c, errors.New("安装码已过期，请重新生成")
	}
	if c.Platform != runtime.GOOS {
		return c, errors.New("请选择与当前操作系统匹配的安装码")
	}
	switch c.Mode {
	case "unified":
		if runtime.GOOS == "darwin" {
			return c, errors.New("macOS 不支持统一模式")
		}
	case "proxy", "mirror", "logs", "sniff":
		if runtime.GOOS == "windows" || c.Mode == "sniff" && runtime.GOOS != "linux" {
			return c, errors.New("安装码采集模式不兼容")
		}
	default:
		return c, errors.New("无效采集模式")
	}
	_, err := c.Trust.pool(c.Server)
	return c, err
}

func Exchange(ctx context.Context, raw string) (Code, string, error) {
	raw = strings.TrimSpace(raw)
	c, err := Parse(raw)
	if err != nil {
		return c, "", err
	}
	client, err := Client(c.Server, c.Trust, "", 20*time.Second)
	if err != nil {
		return c, "", err
	}
	defer client.CloseIdleConnections()
	body, err := json.Marshal(map[string]string{"code": raw, "platform": c.Platform, "mode": c.Mode})
	if err != nil {
		return c, "", err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", c.Server+"/api/v1/agents/enrollment/exchange", bytes.NewReader(body))
	if err != nil {
		return c, "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return c, "", fmt.Errorf("注册失败，请检查控制台网络和证书：%w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == 401 {
		return c, "", errors.New("安装码已过期、已使用或已撤销，请重新生成")
	}
	if resp.StatusCode != 200 {
		return c, "", fmt.Errorf("注册被拒绝，HTTP %d", resp.StatusCode)
	}
	var result struct {
		OK    bool
		Token string
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&result) != nil || !result.OK || !tokenPattern.MatchString(result.Token) {
		return c, "", errors.New("控制台注册响应无效")
	}
	return c, result.Token, nil
}

// Enrolled collectors keep the private trust bundle local to this HTTPS origin.
type transport struct {
	mu      sync.RWMutex
	current *http.Transport
	trust   Trust
	state   string
}

func (t *transport) CloseIdleConnections() {
	t.mu.RLock()
	defer t.mu.RUnlock()
	t.current.CloseIdleConnections()
}

func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	t.mu.RLock()
	tr, profile := t.current, t.trust
	t.mu.RUnlock()
	if !strings.HasPrefix(req.URL.String(), profile.Server+"/api/v1/") {
		return nil, errors.New("控制台地址不匹配")
	}
	if t.state != "" && req.URL.String() == profile.Server+"/api/v1/agents/heartbeat" {
		req = req.Clone(req.Context())
		req.Header.Set("X-Ocula-Trust", profile.SHA256)
	}
	return tr.RoundTrip(req)
}

func Client(server string, trust *Trust, state string, timeout time.Duration) (*http.Client, error) {
	if !validURL(server) {
		return nil, errors.New("安装码要求有效的 HTTPS 地址")
	}
	if state != "" && trust != nil {
		raw, err := os.ReadFile(state)
		if err == nil {
			var next Trust
			if len(raw) > MaxCode || json.Unmarshal(raw, &next) != nil {
				return nil, errors.New("本地证书配置无效")
			}
			trust = &next
		} else if !os.IsNotExist(err) {
			return nil, err
		}
	}
	pool, err := trust.pool(server)
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}, IdleConnTimeout: 60 * time.Second}
	client := &http.Client{Transport: tr, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if trust != nil {
		client.Transport = &transport{current: tr, trust: *trust, state: state}
	}
	return client, nil
}

// A new bundle must still authenticate the live TLS peer, including during overlap.
func Rotate(client *http.Client, resp *http.Response, next *Trust) error {
	t, ok := client.Transport.(*transport)
	if !ok || next == nil || t.state == "" {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.trust.Server == next.Server && t.trust.SHA256 == next.SHA256 {
		return nil
	}
	roots, err := next.pool(t.trust.Server)
	if err != nil {
		return err
	}
	if resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 || len(resp.TLS.PeerCertificates) == 0 {
		return errors.New("缺少已验证的 HTTPS 连接")
	}
	intermediates := x509.NewCertPool()
	for _, c := range resp.TLS.PeerCertificates[1:] {
		intermediates.AddCert(c)
	}
	u, _ := url.Parse(t.trust.Server)
	if _, err := resp.TLS.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, DNSName: u.Hostname()}); err != nil {
		return errors.New("新证书无法验证当前服务，保留已有信任")
	}
	raw, err := json.Marshal(next)
	if err != nil || len(raw) > MaxCode {
		return errors.New("证书配置无效")
	}
	f, err := os.CreateTemp(filepath.Dir(t.state), ".trust-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(raw)
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), t.state); err != nil {
		return err
	}
	old := t.current
	t.current = old.Clone()
	t.current.TLSClientConfig.RootCAs = roots
	t.trust = *next
	old.CloseIdleConnections()
	return nil
}
