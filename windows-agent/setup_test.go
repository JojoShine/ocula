package main

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSetupConfig(t *testing.T) {
	dir := t.TempDir()
	cfg, err := setupConfig(" https://console.test/ocula/ ", " "+token+" ", "", false, dir)
	if err != nil || cfg.Server != "https://console.test/ocula" || cfg.Token != token || cfg.Events || len(cfg.IIS) != 0 {
		t.Fatal("incorrect defaults", err)
	}
	cfg, err = setupConfig("https://console.test", token, dir, true, dir)
	if err != nil || cfg.IIS["site1"] != dir || !cfg.Events {
		t.Fatal("missing optional settings", err)
	}
	for _, bad := range []string{"", "http://console.test", "https://u:p@console.test", "https://console.test/ocula/api/v1/", "https://console.example.com/ocula", "https://console.test/?a=b"} {
		if _, err := setupConfig(bad, token, "", false, dir); err == nil {
			t.Error("accepted invalid console address", bad)
		}
	}
	for _, bad := range []string{"", "short", token + " extra"} {
		if _, err := setupConfig("https://console.test", bad, "", false, dir); err == nil || strings.Contains(err.Error(), token) {
			t.Error("invalid token accepted or exposed")
		}
	}
	if _, err := setupConfig("https://console.test", token, "relative", false, dir); err == nil {
		t.Fatal("accepted relative IIS path")
	}
}

func TestSetupPayload(t *testing.T) {
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, name := range []string{"ocula-windows.exe", "LICENSE-Go.txt", "LICENSE-x-sys.txt", "README.md", "install.ps1", "config.json"} {
		f, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cfg := config{Server: "https://console.test", Token: token}
	if err := writeSetupFiles(dir, buf.Bytes(), cfg, nil); err != nil {
		t.Fatal(err)
	}
	got, err := readConfig(filepath.Join(dir, "config.json"))
	if err != nil || got.Token != token || got.Server != cfg.Server {
		t.Fatal("incorrect config", err)
	}
	for _, name := range []string{"ocula-windows.exe", "LICENSE-Go.txt", "LICENSE-x-sys.txt", "README.md"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || string(data) != name {
			t.Fatal("missing payload", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "install.ps1")); !os.IsNotExist(err) {
		t.Fatal("unexpected script")
	}
	if err := writeSetupFiles(t.TempDir(), []byte("bad zip"), cfg, nil); err == nil {
		t.Fatal("accepted bad payload")
	}
}

func TestReplaceProgram(t *testing.T) {
	for _, fail := range []bool{false, true} {
		dir := t.TempDir()
		exe, next := filepath.Join(dir, "ocula-windows.exe"), filepath.Join(dir, "new.exe")
		for name, body := range map[string]string{exe: "old", next: "new", filepath.Join(dir, "config.json"): "unchanged"} {
			if err := os.WriteFile(name, []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
		}
		read := func(name string) string {
			b, err := os.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			return string(b)
		}
		restarted := false
		err := replaceProgram(exe, next, func() error { return nil }, func() error {
			if read(exe) != "new" {
				t.Fatal("wrong binary")
			}
			if fail {
				return errNoPolicy
			}
			return nil
		}, func() error { restarted = true; return nil })
		if fail && (err == nil || !restarted || read(exe) != "old") {
			t.Fatal("rollback failed", err)
		}
		if !fail && (err != nil || restarted || read(exe) != "new") {
			t.Fatal("upgrade failed", err)
		}
		if read(filepath.Join(dir, "config.json")) != "unchanged" {
			t.Fatal("config changed")
		}
		if _, err := os.Stat(exe + ".previous"); !os.IsNotExist(err) {
			t.Fatal("unexpected backup", err)
		}
	}
}
