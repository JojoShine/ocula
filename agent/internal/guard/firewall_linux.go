package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

var (
	errBinary = errors.New("nft executable unavailable")
	errCheck  = errors.New("nftables compatibility check failed")
	errApply  = errors.New("nftables update failed")
)

type update struct {
	CheckOnly bool   `json:"checkOnly"`
	Profile   string `json:"profile"`
	Policy    policy `json:"policy"`
}

func applyFirewall(ctx context.Context, profile string, data policy, checkOnly bool) error {
	var d net.Dialer
	d.Timeout = time.Second
	conn, err := d.DialContext(ctx, "unix", "/run/ocula-guard-nft.sock")
	if err != nil {
		return err
	}
	defer conn.Close()
	if err = conn.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		return err
	}
	if err = json.NewEncoder(conn).Encode(update{Profile: profile, Policy: data, CheckOnly: checkOnly}); err != nil {
		return err
	}
	if err = conn.(*net.UnixConn).CloseWrite(); err != nil {
		return err
	}
	var reply [2]byte
	if _, err = io.ReadFull(conn, reply[:]); err != nil {
		return err
	}
	switch string(reply[:]) {
	case "OK":
		return nil
	case "NF":
		return errBinary
	case "CK":
		return errCheck
	case "AP":
		return errApply
	default:
		return invalid
	}
}

// ServeFirewall handles one root-only systemd socket connection. The privileged
// process reconstructs the batch from typed input, never from command text.
func ServeFirewall(in io.Reader, out io.Writer) error {
	var u update
	if err := readJSON(in, maxPolicy+1024, &u); err != nil {
		return err
	}
	cfg, err := load(u.Profile)
	if err != nil || !cfg.Firewall {
		return invalid
	}
	p, err := cfg.prepare(u.Policy, time.Now().Unix())
	if err != nil {
		return err
	}
	batch, err := p.batch(u.Profile)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	result := p.execute(ctx, u.Profile, batch, u.CheckOnly)
	_, err = io.WriteString(out, result)
	return err
}

// Never resolve a privileged executable from the caller's PATH.
func nftPath() string {
	for _, path := range []string{"/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft", "/bin/nft"} {
		info, err := os.Stat(path)
		if err == nil && info.Mode().IsRegular() && info.Sys().(*syscall.Stat_t).Uid == 0 && info.Mode().Perm()&0022 == 0 && info.Mode().Perm()&0111 != 0 {
			return path
		}
	}
	return ""
}

func dropsFrom(chain []byte, name string) bool {
	for _, line := range bytes.Split(chain, []byte("\n")) {
		if bytes.Contains(line, []byte("saddr @"+name+" ")) && bytes.HasSuffix(bytes.TrimSpace(line), []byte(" drop")) {
			return true
		}
	}
	return false
}

func (p plan) execute(ctx context.Context, profile, batch string, checkOnly bool) string {
	path := nftPath()
	if path == "" {
		return "NF"
	}
	// Check the actual site chain and both timed sets without installing the test addresses.
	probe := plan{sets: [2][]string{{"192.0.2.1 timeout 1s"}, {"2001:db8::1 timeout 1s"}}}
	sample, err := probe.batch(profile)
	if err != nil {
		return "CK"
	}
	check := exec.CommandContext(ctx, path, "-c", "-f", "-")
	check.Env = []string{"LANG=C"}
	check.Stdin = strings.NewReader("list chain inet ocula_" + profile + " ingress\n" + sample)
	chain, err := check.Output()
	if err != nil || !bytes.Contains(chain, []byte("hook input")) {
		return "CK"
	}
	v4, v6 := dropsFrom(chain, "deny4"), dropsFrom(chain, "deny6")
	if (!v4 && !v6) || (!v4 && len(p.sets[0]) > 0) || (!v6 && len(p.sets[1]) > 0) {
		return "CK"
	}
	if !checkOnly {
		cmd := exec.CommandContext(ctx, path, "-f", "-")
		cmd.Env = []string{"LANG=C"}
		cmd.Stdin = strings.NewReader(batch)
		if cmd.Run() != nil {
			return "AP"
		}
	}
	return "OK"
}
