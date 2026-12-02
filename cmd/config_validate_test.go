package cmd

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"heckel.io/ntfy/v2/log"
)

func writeConfig(t *testing.T, contents string) string {
	t.Helper()
	filename := filepath.Join(t.TempDir(), "server.yml")
	require.Nil(t, os.WriteFile(filename, []byte(contents), 0600))
	return filename
}

// runInSubprocess re-executes the current test binary with the given helper name. The helper
// is a TestStrictConfigHelper case selected via NTFY_TEST_HELPER. It keeps global cli flag
// state (urfave/cli v2 mutates the shared flag structs in place) and environment variables
// isolated from the rest of the test suite.
func runInSubprocess(t *testing.T, helper string, env ...string) (string, error) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=TestStrictConfigHelper", "-test.v")
	cmd.Env = append(os.Environ(), "NTFY_TEST_HELPER="+helper)
	cmd.Env = append(cmd.Env, env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// withWarnLogging temporarily enables WARN-level logging (the suite defaults to ERROR) so
// warnings emitted by the loader can be captured.
func withWarnLogging(t *testing.T) *syncBuffer {
	t.Helper()
	buf := &syncBuffer{}
	log.SetLevel(log.WarnLevel)
	log.SetOutput(buf)
	t.Cleanup(func() {
		log.SetLevel(log.ErrorLevel)
		log.SetOutput(os.Stderr)
	})
	return buf
}

// TestLoadYamlConfig_TypoReportsPositionAndSuggestion covers the incident that motivated this
// feature: "cache-duraton" used to be silently ignored, so the server ran with the default
// cache duration. It must now be reported with file, line and column, and suggest the valid key.
func TestLoadYamlConfig_TypoReportsPositionAndSuggestion(t *testing.T) {
	configFile := writeConfig(t, `
base-url: https://ntfy.example.com
cache-duraton: 30m
listen-http: ":8080"
`)
	_, issues, err := loadYamlConfig(configFile, flagsServe, false)
	require.Nil(t, err)
	require.Len(t, issues, 1)
	issue := issues[0]
	require.Equal(t, "cache-duraton", issue.Key)
	require.Equal(t, 3, issue.Line)   // Line of the typo key in the file
	require.Equal(t, 1, issue.Column) // First column
	require.Equal(t, "cache-duration", issue.Suggest)

	msg := formatUnknownKeyIssue(configFile, issue)
	require.Contains(t, msg, configFile)
	require.Contains(t, msg, ":3:1")
	require.Contains(t, msg, `unknown config key "cache-duraton"`)
	require.Contains(t, msg, `did you mean "cache-duration"?`)
}

// TestLoadYamlConfig_DefaultModeWarnsAndPreservesStartup: without strict mode a typo only
// produces a warning; the input source is still returned and the other keys keep working.
func TestLoadYamlConfig_DefaultModeWarnsAndPreservesStartup(t *testing.T) {
	buf := withWarnLogging(t)

	configFile := writeConfig(t, "cache-duraton: 30m\nlisten-https: ':10443'\n")
	ctx, err := newYamlSourceFromFile(configFile, flagsServe, false)
	require.Nil(t, err)

	listenHTTPS, err := ctx.String("listen-https")
	require.Nil(t, err)
	require.Equal(t, ":10443", listenHTTPS)

	warnings := buf.String()
	require.Contains(t, warnings, "unknown config key")
	require.Contains(t, warnings, "cache-duraton")
	require.Contains(t, warnings, "cache-duration")
}

// TestLoadYamlConfig_StrictModeRejectsTypo: in strict mode the typo is a hard error and no
// input source is returned.
func TestLoadYamlConfig_StrictModeRejectsTypo(t *testing.T) {
	configFile := writeConfig(t, "cache-duraton: 30m\n")
	ctx, _, err := loadYamlConfig(configFile, flagsServe, true)
	require.Nil(t, ctx)
	require.Error(t, err)
	require.Contains(t, err.Error(), `unknown config key "cache-duraton"`)
	require.Contains(t, err.Error(), `did you mean "cache-duration"?`)
	require.Contains(t, err.Error(), configFile)
	require.Contains(t, err.Error(), ":1:1")
}

// TestLoadYamlConfig_StrictModeViaYamlKey: the strict switch may itself live in the YAML file.
// It must not be treated as an unknown key even though it is not an altsrc-wrapped flag.
func TestLoadYamlConfig_StrictModeViaYamlKey(t *testing.T) {
	configFile := writeConfig(t, "strict-config: true\ncache-duraton: 30m\n")
	_, _, err := loadYamlConfig(configFile, flagsServe, false) // strict comes from the file
	require.Error(t, err)
	require.Contains(t, err.Error(), `unknown config key "cache-duraton"`)

	// Strict file without typos loads cleanly, and strict-config itself is not flagged
	cleanFile := writeConfig(t, "strict-config: true\nlisten-http: ':8080'\n")
	_, issues, err := loadYamlConfig(cleanFile, flagsServe, false)
	require.Nil(t, err)
	require.Empty(t, issues)

	// The underscore variant of the strict switch is accepted as well
	underscoreFile := writeConfig(t, "strict_config: true\ncache-duraton: 30m\n")
	_, _, err = loadYamlConfig(underscoreFile, flagsServe, false)
	require.Error(t, err)
	require.Contains(t, err.Error(), `unknown config key "cache-duraton"`)
}

// TestLoadYamlConfig_StrictModeEnvVarAndFlag drives strict mode through NTFY_STRICT_CONFIG and
// the --strict-config CLI flag inside subprocesses, because urfave/cli mutates the shared flag
// structs in place, which would otherwise leak into other tests in the package.
func TestLoadYamlConfig_StrictModeEnvVarAndFlag(t *testing.T) {
	// NTFY_STRICT_CONFIG turns warnings into a startup failure
	out, err := runInSubprocess(t, helperStrictEnv)
	require.Error(t, err, "subprocess should exit non-zero: %s", out)
	require.Contains(t, out, `unknown config key "cache-duraton"`)
	require.NotContains(t, out, "30m") // Values never leak into output

	// --strict-config on the command line does the same
	out, err = runInSubprocess(t, helperStrictFlag)
	require.Error(t, err, "subprocess should exit non-zero: %s", out)
	require.Contains(t, out, `unknown config key "cache-duraton"`)

	// The same config without strict mode starts (it fails later on an unrelated validation
	// error, proving the unknown key only produced a warning and did not block startup)
	out, err = runInSubprocess(t, helperDefaultMode)
	require.Error(t, err, "subprocess should exit non-zero on the unrelated error: %s", out)
	require.Contains(t, out, "auth-default-access")
	require.Contains(t, out, "WARN") // The typo is downgraded to a warning in the default mode
}

// TestLoadYamlConfig_LegalAliasesAndShortNamesMustNotBeFlagged: underscore variants, short
// option names ("K", "b", ...) and YAML keys matching any registered alias are all legal.
func TestLoadYamlConfig_LegalAliasesAndShortNamesMustNotBeFlagged(t *testing.T) {
	configFile := writeConfig(t, `
listen_https: ":10443"   # Underscore alias
listen_http: ":1080"     # Underscore alias
K: /some/file.pem        # Short option for key-file
b: 30m                   # Short option for cache-duration
cache_duration: 1h       # Underscore variant of a long option
strict_config: false     # Underscore variant of the strict switch
`)
	_, issues, err := loadYamlConfig(configFile, flagsServe, false)
	require.Nil(t, err)
	require.Empty(t, issues)

	// And the alias mapping still works as before
	ctx, err := newYamlSourceFromFile(configFile, flagsServe, false)
	require.Nil(t, err)
	keyFile, err := ctx.String("key-file")
	require.Nil(t, err)
	require.Equal(t, "/some/file.pem", keyFile)
}

// TestLoadYamlConfig_SubcommandSpecificFlags: a key only known to "serve" must be flagged for
// the "user" subcommand and vice versa. Validation is scoped to each subcommand's own flags.
func TestLoadYamlConfig_SubcommandSpecificFlags(t *testing.T) {
	// "cache-duration" is a serve-only flag: user/token/access/tier must flag it
	userConfig := writeConfig(t, "cache-duration: 30m\n")
	_, issues, err := loadYamlConfig(userConfig, flagsUser, false)
	require.Nil(t, err)
	require.Len(t, issues, 1)
	require.Equal(t, "cache-duration", issues[0].Key)

	// Strict mode rejects it for user
	_, _, err = loadYamlConfig(userConfig, flagsUser, true)
	require.Error(t, err)
	require.Contains(t, err.Error(), `unknown config key "cache-duration"`)

	// "auth-file" is shared by serve and user and must be accepted by both
	sharedConfig := writeConfig(t, "auth-file: /var/lib/ntfy/user.db\n")
	_, serveIssues, err := loadYamlConfig(sharedConfig, flagsServe, false)
	require.Nil(t, err)
	require.Empty(t, serveIssues)
	_, userIssues, err := loadYamlConfig(sharedConfig, flagsUser, false)
	require.Nil(t, err)
	require.Empty(t, userIssues)

	// Cluster only knows its cluster keys plus the shared defaults
	clusterConfig := writeConfig(t, "experimental-cluster-secret: s3cret\ncache-duration: 30m\n")
	_, clusterIssues, err := loadYamlConfig(clusterConfig, flagsCluster, false)
	require.Nil(t, err)
	require.Len(t, clusterIssues, 1)
	require.Equal(t, "cache-duration", clusterIssues[0].Key)
}

// TestLoadYamlConfig_SecretsAreNeverEchoed: passwords and tokens appear as values in the file,
// but neither warnings nor strict errors may include the values.
func TestLoadYamlConfig_SecretsAreNeverEchoed(t *testing.T) {
	secret := "supersecret-password-value-tk_1234567890"
	configFile := writeConfig(t,
		"smtp-sender-pass: "+secret+"\n"+
			"upstream-access-token: "+secret+"\n"+
			"stripe-secret-key: "+secret+"\n"+
			"twilio-auth-token: "+secret+"\n"+
			"smtp-sender-passs: "+secret+"\n") // One-character typo of a sensitive key

	// Strict error names only the misspelled key, never any value
	_, _, err := loadYamlConfig(configFile, flagsServe, true)
	require.Error(t, err)
	require.NotContains(t, err.Error(), secret)
	require.Contains(t, err.Error(), `unknown config key "smtp-sender-passs"`)
	require.Contains(t, err.Error(), `did you mean "smtp-sender-pass"?`)

	// Warnings likewise contain no secret material
	buf := withWarnLogging(t)
	_, _, err = loadYamlConfig(configFile, flagsServe, false)
	require.Nil(t, err)
	require.NotContains(t, buf.String(), secret)
}

// TestLoadYamlConfig_MultipleUnknownKeysAreAllReported: every typo is reported, each with its
// own position; the strict-mode error lists them all.
func TestLoadYamlConfig_MultipleUnknownKeysAreAllReported(t *testing.T) {
	configFile := writeConfig(t, "cache-duraton: 1h\nlisten_htp: ':80'\ntotally-unrelated-key: x\n")
	_, issues, err := loadYamlConfig(configFile, flagsServe, false)
	require.Nil(t, err)
	require.Len(t, issues, 3)
	require.Equal(t, 1, issues[0].Line)
	require.Equal(t, 2, issues[1].Line)
	require.Equal(t, 3, issues[2].Line)
	require.Equal(t, "cache-duration", issues[0].Suggest)
	require.Equal(t, "listen-http", issues[1].Suggest)
	require.Empty(t, issues[2].Suggest) // Nothing close enough: no misleading suggestion

	_, _, err = loadYamlConfig(configFile, flagsServe, true)
	require.Error(t, err)
	require.Contains(t, err.Error(), "cache-duraton")
	require.Contains(t, err.Error(), "listen_htp")
	require.Contains(t, err.Error(), "totally-unrelated-key")
}

// TestLoadYamlConfig_EmptyAndValidFiles: empty files and files using only known keys produce
// no issues and a working input source.
func TestLoadYamlConfig_EmptyAndValidFiles(t *testing.T) {
	emptyFile := writeConfig(t, "")
	ctx, issues, err := loadYamlConfig(emptyFile, flagsServe, false)
	require.Nil(t, err)
	require.Empty(t, issues)
	require.NotNil(t, ctx)

	validFile := writeConfig(t, "listen-http: ':9090'\ncache-duration: 1h\n")
	ctx, issues, err = loadYamlConfig(validFile, flagsServe, true) // Strict must accept it
	require.Nil(t, err)
	require.Empty(t, issues)
	listenHTTP, err := ctx.String("listen-http")
	require.Nil(t, err)
	require.Equal(t, ":9090", listenHTTP)
}

// TestLoadYamlConfig_SyntaxErrorStillFails: malformed YAML remains a hard error in both modes.
func TestLoadYamlConfig_SyntaxErrorStillFails(t *testing.T) {
	configFile := writeConfig(t, "listen-http: ':9090'\n  bad: [unclosed\n")
	_, _, err := loadYamlConfig(configFile, flagsServe, false)
	require.Error(t, err)
	_, _, err = loadYamlConfig(configFile, flagsServe, true)
	require.Error(t, err)
}

// TestLoadYamlConfig_NonMappingDocument: a YAML document that is not a key/value mapping is
// rejected rather than silently accepted.
func TestLoadYamlConfig_NonMappingDocument(t *testing.T) {
	configFile := writeConfig(t, "- just\n- a\n- list\n")
	_, _, err := loadYamlConfig(configFile, flagsServe, false)
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "mapping")
}

// TestLoadYamlConfig_NestedAndSpecialKeys: only top-level keys are validated. Nested content
// is a value of a known key (validated by the flag parsers), comments and YAML anchors/aliases
// must not produce false positives.
func TestLoadYamlConfig_NestedAndSpecialKeys(t *testing.T) {
	configFile := writeConfig(t, `
# A comment with cache-duraton in it: must not be flagged
log-level-overrides:
  some_field:
    - "this is a nested value, not a top-level key"
disallowed-topics:
  - docs
  - stats
`)
	_, issues, err := loadYamlConfig(configFile, flagsServe, true) // Strict mode: anything unknown would fail
	require.Nil(t, err)
	require.Empty(t, issues)
}

// TestLoadYamlConfig_AcceptanceTwoSubcommandsStrictFlag drives the full Before/Action pipeline
// of two subcommands against the same typo-containing file. Each validates against its own flag
// set: "serve" knows cache-duration (so the typo gets a targeted suggestion), while "cluster"
// does not know it at all. Both reject it under --strict-config.
func TestLoadYamlConfig_AcceptanceTwoSubcommandsStrictFlag(t *testing.T) {
	typoConfig := writeConfig(t, "cache-duraton: 30m\n")

	// serve + strict: rejected with suggestion
	app, _, _, _ := newTestApp()
	err := app.Run([]string{"ntfy", "serve", "--config=" + typoConfig, "--strict-config"})
	require.Error(t, err)
	require.Contains(t, err.Error(), `unknown config key "cache-duraton"`)
	require.Contains(t, err.Error(), `did you mean "cache-duration"?`)

	// cluster + strict: the same serve-only key is unknown to cluster
	app, _, _, _ = newTestApp()
	err = app.Run([]string{"ntfy", "cluster", "--config=" + typoConfig, "--strict-config", "status"})
	require.Error(t, err)
	require.Contains(t, err.Error(), `unknown config key "cache-duraton"`)

	// cluster accepts its own known key in strict mode (it fails later on the connection, not
	// on config validation)
	clusterOK := writeConfig(t, "experimental-cluster-secret: s3cret\n")
	app, _, _, _ = newTestApp()
	err = app.Run([]string{"ntfy", "cluster", "--config=" + clusterOK, "--strict-config", "status"})
	require.Error(t, err)
	require.NotContains(t, err.Error(), "unknown config key")
}

// TestSuggestConfigKey checks the typo heuristic directly, including case and underscore
// insensitivity and the distance cutoff.
func TestSuggestConfigKey(t *testing.T) {
	known := knownConfigKeys(flagsServe)
	cases := []struct {
		typo     string
		expected string
	}{
		{"cache-duraton", "cache-duration"},
		{"cache_duraton", "cache-duration"},
		{"CACHE-DURATON", "cache-duration"},
		{"listen-htp", "listen-http"},
		{"baseurl", "base-url"},
		{"smtp-sender-passs", "smtp-sender-pass"},
		{"smtp-sender-pass-typo", "smtp-sender-pass"},
	}
	for _, tc := range cases {
		suggestion := suggestConfigKey(tc.typo, known)
		require.Equal(t, tc.expected, suggestion, "suggestion for %q", tc.typo)
	}

	// Something far away from every key must not produce a confident suggestion
	suggestion := suggestConfigKey("xyz-completely-different-zzz", known)
	require.Empty(t, suggestion)
}

// TestNormalizeConfigKey pins the dash/underscore/case equivalence.
func TestNormalizeConfigKey(t *testing.T) {
	require.Equal(t, "cache-duration", normalizeConfigKey("cache_duration"))
	require.Equal(t, "cache-duration", normalizeConfigKey("CACHE-DURATION"))
	require.Equal(t, "cache-duration", normalizeConfigKey(" cache_duration "))
}

// Subprocess helper cases for TestLoadYamlConfig_StrictModeEnvVarAndFlag
const (
	helperStrictEnv   = "strict-env"
	helperStrictFlag  = "strict-flag"
	helperDefaultMode = "default-mode"
)

// TestStrictConfigHelper is re-executed in a subprocess. It must not be run directly: without
// NTFY_TEST_HELPER it skips.
func TestStrictConfigHelper(t *testing.T) {
	helper := os.Getenv("NTFY_TEST_HELPER")
	if helper == "" {
		t.Skip("subprocess helper only")
	}
	app := New()
	switch helper {
	case helperStrictEnv:
		require.Nil(t, os.Setenv("NTFY_STRICT_CONFIG", "true"))
		configFile := writeConfig(t, "cache-duraton: 30m\n")
		if err := app.Run([]string{"ntfy", "serve", "--config=" + configFile}); err != nil {
			t.Fatal(err)
		}
	case helperStrictFlag:
		configFile := writeConfig(t, "cache-duraton: 30m\n")
		if err := app.Run([]string{"ntfy", "serve", "--config=" + configFile, "--strict-config"}); err != nil {
			t.Fatal(err)
		}
	case helperDefaultMode:
		// The typo must only warn; the deliberately invalid auth-default-access proves startup
		// proceeded past config loading in the default mode
		configFile := writeConfig(t, "cache-duraton: 30m\nauth-default-access: invalid\n")
		if err := app.Run([]string{"ntfy", "serve", "--config=" + configFile}); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatalf("unknown helper %q", helper)
	}
}
