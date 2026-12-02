//go:build (darwin || linux || dragonfly || freebsd || netbsd || openbsd) && !noserver

package cmd

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// waitForReloadLog polls the captured log buffer until it contains needle, or fails the test.
func waitForReloadLog(t *testing.T, buf *syncBuffer, needle string) {
	t.Helper()
	require.Eventually(t, func() bool {
		return strings.Contains(buf.String(), needle)
	}, 5*time.Second, 50*time.Millisecond, "log never contained %q; got: %s", needle, buf.String())
}

// waitForHealth polls the health endpoint until the server answers.
func waitForHealth(t *testing.T, port int) {
	t.Helper()
	url := fmt.Sprintf("http://127.0.0.1:%d/v1/health", port)
	require.Eventually(t, func() bool {
		resp, err := http.Get(url)
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}, 10*time.Second, 50*time.Millisecond)
}

// startServeWithConfig starts "ntfy serve" in a goroutine with the given extra args and returns
// the channel carrying its exit error.
func startServeWithConfig(t *testing.T, configFile string, extraArgs ...string) chan error {
	t.Helper()
	app, _, _, _ := newTestApp()
	args := append([]string{"ntfy", "serve", "--config=" + configFile}, extraArgs...)
	done := make(chan error, 1)
	go func() {
		done <- app.Run(args)
	}()
	return done
}

// TestCLI_Serve_SIGHUPUnknownKeyWarningKeepsLastConfig: a typo introduced after startup only
// produces a warning on hot reload, and the previously loaded (valid) configuration stays in
// effect. The server keeps running and answers requests.
func TestCLI_Serve_SIGHUPUnknownKeyWarningKeepsLastConfig(t *testing.T) {
	buf := withWarnLogging(t)
	port := 20000 + int(time.Now().UnixNano()%10000)
	configFile := filepath.Join(t.TempDir(), "server.yml")
	require.Nil(t, os.WriteFile(configFile, []byte("log-level: INFO\n"), 0600))

	done := startServeWithConfig(t, configFile,
		fmt.Sprintf("--listen-http=127.0.0.1:%d", port),
		"--cache-file="+filepath.Join(t.TempDir(), "cache.db"))
	waitForHealth(t, port)

	// Reload with a typo: warning only, process and the last good config stay alive
	require.Nil(t, os.WriteFile(configFile, []byte("log-level: INFO\ncache-duraton: 30m\n"), 0600))
	require.Nil(t, syscall.Kill(syscall.Getpid(), syscall.SIGHUP))
	waitForReloadLog(t, buf, `unknown config key "cache-duraton"`)
	require.Contains(t, buf.String(), `did you mean "cache-duration"?`)
	require.Contains(t, buf.String(), "ignoring it and using the default value")

	// Server still serves traffic with the pre-reload configuration
	waitForHealth(t, port)

	// A corrected file reloads cleanly
	buf.Reset()
	require.Nil(t, os.WriteFile(configFile, []byte("log-level: DEBUG\ncache-duration: 1h\n"), 0600))
	require.Nil(t, syscall.Kill(syscall.Getpid(), syscall.SIGHUP))
	waitForReloadLog(t, buf, "Log level is DEBUG")

	require.Nil(t, syscall.Kill(syscall.Getpid(), syscall.SIGTERM))
	select {
	case err := <-done:
		require.Nil(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not exit after SIGTERM")
	}
}

// TestCLI_Serve_SIGHUPStrictRejectsBadReloadAndKeepsLastConfig: in strict mode a broken reload
// must fail entirely and never partially overwrite the last successfully loaded configuration.
func TestCLI_Serve_SIGHUPStrictRejectsBadReloadAndKeepsLastConfig(t *testing.T) {
	buf := withWarnLogging(t)
	port := 30000 + int(time.Now().UnixNano()%10000)
	configFile := filepath.Join(t.TempDir(), "server.yml")
	require.Nil(t, os.WriteFile(configFile, []byte("log-level: INFO\n"), 0600))

	done := startServeWithConfig(t, configFile, "--strict-config",
		fmt.Sprintf("--listen-http=127.0.0.1:%d", port),
		"--cache-file="+filepath.Join(t.TempDir(), "cache.db"))
	waitForHealth(t, port)

	// Bad reload in strict mode: rejected as a whole, before any value is applied, and with no
	// value leakage (the misspelled key's value must never show up in the logs)
	require.Nil(t, os.WriteFile(configFile, []byte("log-level: DEBUG\ncache-duraton: 30m\n"), 0600))
	require.Nil(t, syscall.Kill(syscall.Getpid(), syscall.SIGHUP))
	waitForReloadLog(t, buf, "Hot reload failed")
	require.Contains(t, buf.String(), `unknown config key "cache-duraton"`)
	require.Contains(t, buf.String(), `did you mean "cache-duration"?`)
	require.NotContains(t, buf.String(), "30m")
	require.NotContains(t, buf.String(), "Log level is DEBUG") // reloadLogLevel never ran

	// The server is still up with the last good config
	waitForHealth(t, port)

	// A corrected file reloads successfully even in strict mode
	buf.Reset()
	require.Nil(t, os.WriteFile(configFile, []byte("log-level: DEBUG\ncache-duration: 1h\n"), 0600))
	require.Nil(t, syscall.Kill(syscall.Getpid(), syscall.SIGHUP))
	waitForReloadLog(t, buf, "Log level is DEBUG")

	require.Nil(t, syscall.Kill(syscall.Getpid(), syscall.SIGTERM))
	select {
	case err := <-done:
		require.Nil(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not exit after SIGTERM")
	}
}
