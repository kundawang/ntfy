package cmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/urfave/cli/v2"
	"heckel.io/ntfy/v2/log"
	"heckel.io/ntfy/v2/user"
)

// The three fixed fixtures these tests are based on (see testdata/):
//
//   - server-security-typo.yml: "auth-default-acess" typo, must block startup
//   - server-wrong-level.yml:   valid "auth-default-access" key nested at the wrong level
//   - server-valid.yml:         valid config with aliases, must load without any diagnostics
const (
	fixtureSecurityTypo = "testdata/server-security-typo.yml"
	fixtureWrongLevel   = "testdata/server-wrong-level.yml"
	fixtureValid        = "testdata/server-valid.yml"
)

func writeConfig(t *testing.T, contents string) string {
	t.Helper()
	filename := filepath.Join(t.TempDir(), "server.yml")
	require.Nil(t, os.WriteFile(filename, []byte(contents), 0600))
	return filename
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

// runServeConfigProbe runs the "serve" command's config-loading pipeline (the Before hook
// that reads and validates the YAML file) with a pristine flag set and a stub action, and
// returns the effective auth-default-access value and whether the action ran. A pristine
// flag set is required because urfave/cli mutates the shared flag structs in place.
func runServeConfigProbe(t *testing.T, args ...string) (authDefaultAccess string, actionRan bool, err error) {
	t.Helper()
	flags := serveFlags()
	app := cli.NewApp()
	app.Commands = []*cli.Command{{
		Name:   "serve",
		Flags:  flags,
		Before: initConfigFileInputSourceFunc("config", flags, nil),
		Action: func(c *cli.Context) error {
			actionRan = true
			authDefaultAccess = c.String("auth-default-access")
			return nil
		},
	}}
	err = app.Run(append([]string{"ntfy", "serve"}, args...))
	return authDefaultAccess, actionRan, err
}

// TestConfigFixtureSecurityTypoBlocksStartup covers the incident that motivated this feature:
// "auth-default-acess" (typo of "auth-default-access") used to be silently ignored, so the
// server started with the compiled-in default permission "read-write" and the admin never
// noticed. Loading the fixture must now fail with file, line, column and a suggestion, and
// the serve action must never run.
func TestConfigFixtureSecurityTypoBlocksStartup(t *testing.T) {
	// Through the full serve pipeline: the action must not run
	_, actionRan, err := runServeConfigProbe(t, "--config="+fixtureSecurityTypo)
	require.Error(t, err)
	require.False(t, actionRan, "serve action must not run when a security-sensitive key is misspelled")
	require.Contains(t, err.Error(), "refusing to start")
	require.Contains(t, err.Error(), fixtureSecurityTypo+":7:1") // Line 7, column 1 in the fixture
	require.Contains(t, err.Error(), `unknown config key "auth-default-acess"`)
	require.Contains(t, err.Error(), `did you mean "auth-default-access"?`)
	require.Contains(t, err.Error(), "read-write") // The dangerous fallback is explained

	// The same diagnosis is available at the loader level, with exact positions
	_, issues, err := loadYamlConfig(fixtureSecurityTypo, serveFlags())
	require.Error(t, err)
	require.Len(t, issues, 1)
	require.Equal(t, "auth-default-acess", issues[0].key)
	require.Equal(t, 7, issues[0].line)
	require.Equal(t, 1, issues[0].column)
	require.Equal(t, "auth-default-access", issues[0].suggest)
	require.True(t, issues[0].fatal)
	require.False(t, issues[0].misplaced)
}

// TestConfigFixtureWrongLevelKeyBlocksStartup: "auth-default-access" is a valid key, but in
// the fixture it is nested under "advanced", where it has no effect. A valid key at the wrong
// nesting level must not be silently ignored either; for a security-sensitive key, startup
// is blocked.
func TestConfigFixtureWrongLevelKeyBlocksStartup(t *testing.T) {
	_, actionRan, err := runServeConfigProbe(t, "--config="+fixtureWrongLevel)
	require.Error(t, err)
	require.False(t, actionRan)
	require.Contains(t, err.Error(), fixtureWrongLevel+":8:3") // The nested key, line 8, column 3
	require.Contains(t, err.Error(), `config key "auth-default-access" is a valid key, but it must be a top-level key, not nested under "advanced"`)
	require.Contains(t, err.Error(), fixtureWrongLevel+`:7:1: unknown config key "advanced"`) // The unknown parent key is reported too

	// Loader level: two issues, the misplaced one is fatal
	_, issues, err := loadYamlConfig(fixtureWrongLevel, serveFlags())
	require.Error(t, err)
	require.Len(t, issues, 2)
	require.Equal(t, "advanced", issues[0].key)
	require.False(t, issues[0].fatal) // Unknown, but not close to a security-sensitive key
	require.Equal(t, "auth-default-access", issues[1].key)
	require.Equal(t, 8, issues[1].line)
	require.Equal(t, 3, issues[1].column)
	require.True(t, issues[1].misplaced)
	require.Equal(t, "advanced", issues[1].parent)
	require.True(t, issues[1].fatal)
}

// TestConfigFixtureValidFileNoFalsePositivesAndFinalPermission: the valid fixture loads
// without a single diagnostic (no false positives), the configured default permission takes
// effect, and the CLI/environment override priority is unchanged: CLI flag > environment
// variable > YAML file > built-in default.
func TestConfigFixtureValidFileNoFalsePositivesAndFinalPermission(t *testing.T) {
	// No false positives from the validator
	_, issues, err := loadYamlConfig(fixtureValid, serveFlags())
	require.Nil(t, err)
	require.Empty(t, issues)

	// YAML file alone: the configured deny-all wins over the built-in read-write default
	value, actionRan, err := runServeConfigProbe(t, "--config="+fixtureValid)
	require.Nil(t, err)
	require.True(t, actionRan)
	require.Equal(t, "deny-all", value)
	permission, err := user.ParsePermission(value)
	require.Nil(t, err)
	require.Equal(t, user.PermissionDenyAll, permission)

	// The environment variable overrides the YAML file
	t.Setenv("NTFY_AUTH_DEFAULT_ACCESS", "write-only")
	value, _, err = runServeConfigProbe(t, "--config="+fixtureValid)
	require.Nil(t, err)
	require.Equal(t, "write-only", value)
	permission, err = user.ParsePermission(value)
	require.Nil(t, err)
	require.Equal(t, user.PermissionWrite, permission)

	// The CLI flag overrides both the environment variable and the YAML file
	value, _, err = runServeConfigProbe(t, "--config="+fixtureValid, "--auth-default-access=read-only")
	require.Nil(t, err)
	require.Equal(t, "read-only", value)
	permission, err = user.ParsePermission(value)
	require.Nil(t, err)
	require.Equal(t, user.PermissionRead, permission)
}

// TestLoadYamlConfigSecuritySensitiveTyposAreFatal pins which keys are security-sensitive:
// a typo of any of them blocks startup, while typos of ordinary keys only warn.
func TestLoadYamlConfigSecuritySensitiveTyposAreFatal(t *testing.T) {
	fatal := []struct {
		typo     string
		expected string
	}{
		{"auth-default-acess", "auth-default-access"}, // The incident from the field
		{"auth_default_acess", "auth-default-access"}, // Underscore variant of the same typo
		{"auth-fille", "auth-file"},
		{"auth-userss", "auth-users"},
		{"auth-acess", "auth-access"},
		{"auth-tokkens", "auth-tokens"},
		{"enable-signupp", "enable-signup"},
		{"enable-logn", "enable-login"},
		{"require-logn", "require-login"},
		{"behind-proxi", "behind-proxy"},
		{"experimental-listen-admin-uni", "experimental-listen-admin-unix"},
		{"experimental-cluster-secrett", "experimental-cluster-secret"},
	}
	for _, tc := range fatal {
		configFile := writeConfig(t, tc.typo+": x\n")
		_, issues, err := loadYamlConfig(configFile, serveFlags())
		require.Error(t, err, "typo %q must block startup", tc.typo)
		require.Contains(t, err.Error(), "refusing to start")
		require.Contains(t, err.Error(), `"`+tc.typo+`"`)
		require.Contains(t, err.Error(), `did you mean "`+tc.expected+`"?`)
		require.Len(t, issues, 1)
		require.True(t, issues[0].fatal, "typo %q must be fatal", tc.typo)
	}

	// Typos of ordinary keys are warnings only: loading succeeds, the rest of the file works
	nonFatal := []string{"cache-duraton", "listen-htp", "smtp-sender-passs", "keepalive-interva"}
	for _, typo := range nonFatal {
		configFile := writeConfig(t, typo+": x\nlisten-http: ':8080'\n")
		ctx, issues, err := loadYamlConfig(configFile, serveFlags())
		require.Nil(t, err, "typo %q must only warn", typo)
		require.Len(t, issues, 1)
		require.False(t, issues[0].fatal)
		listenHTTP, err := ctx.String("listen-http")
		require.Nil(t, err)
		require.Equal(t, ":8080", listenHTTP)
	}
}

// TestLoadYamlConfigNonSecurityTypoWarnsAndContinues: without a security-sensitive key
// involved, a typo produces a warning with position and suggestion, and startup continues
// with the default value, exactly as it did historically.
func TestLoadYamlConfigNonSecurityTypoWarnsAndContinues(t *testing.T) {
	buf := withWarnLogging(t)
	configFile := writeConfig(t, "cache-duraton: 30m\nlisten-https: ':10443'\n")
	ctx, err := newYamlSourceFromFile(configFile, serveFlags())
	require.Nil(t, err)

	listenHTTPS, err := ctx.String("listen-https")
	require.Nil(t, err)
	require.Equal(t, ":10443", listenHTTPS)

	warnings := buf.String()
	require.Contains(t, warnings, configFile+":1:1")
	require.Contains(t, warnings, `unknown config key "cache-duraton"`)
	require.Contains(t, warnings, `did you mean "cache-duration"?`)
	require.Contains(t, warnings, "using the default value")
}

// TestLoadYamlConfigMisplacedKeys: valid keys nested below the top level are diagnosed with
// their position and parent key. Security-sensitive ones are fatal, ordinary ones warn.
func TestLoadYamlConfigMisplacedKeys(t *testing.T) {
	// Ordinary misplaced key: warning only
	buf := withWarnLogging(t)
	configFile := writeConfig(t, "listen-http: ':8080'\nmisc:\n  cache-duration: 6h\n")
	_, err := newYamlSourceFromFile(configFile, serveFlags())
	require.Nil(t, err)
	require.Contains(t, buf.String(), `must be a top-level key, not nested under "misc"`)

	_, issues, err := loadYamlConfig(configFile, serveFlags())
	require.Nil(t, err)
	require.Len(t, issues, 2) // "misc" is unknown, "cache-duration" is misplaced
	require.Equal(t, "misc", issues[0].key)
	require.Equal(t, "cache-duration", issues[1].key)
	require.Equal(t, 3, issues[1].line)
	require.Equal(t, 3, issues[1].column)
	require.True(t, issues[1].misplaced)
	require.Equal(t, "misc", issues[1].parent)
	require.False(t, issues[1].fatal)

	// Security-sensitive misplaced key (underscore alias, deeply nested): fatal
	configFile = writeConfig(t, "server:\n  auth:\n    auth_default_access: deny-all\n")
	_, issues, err = loadYamlConfig(configFile, serveFlags())
	require.Error(t, err)
	require.Contains(t, err.Error(), "refusing to start")
	require.Contains(t, err.Error(), `:3:5: config key "auth_default_access" is a valid key, but it must be a top-level key, not nested under "auth"`)
	require.Len(t, issues, 2) // "server" unknown (nested "auth" is not a config key) + misplaced key
	require.True(t, issues[1].fatal)
	require.Equal(t, "auth-default-access", issues[1].canonical)
}

// TestLoadYamlConfigLegalAliasesAndShortNamesNotFlagged: underscore variants, short option
// names ("K", "b", ...) and YAML keys matching any registered alias are all legal, and the
// alias mapping keeps working exactly as before.
func TestLoadYamlConfigLegalAliasesAndShortNamesNotFlagged(t *testing.T) {
	configFile := writeConfig(t, `
listen_https: ":10443"   # Underscore alias
listen_http: ":1080"     # Underscore alias
K: /some/file.pem        # Short option for key-file
b: 30m                   # Short option for cache-duration
auth_default_access: deny-all
`)
	_, issues, err := loadYamlConfig(configFile, serveFlags())
	require.Nil(t, err)
	require.Empty(t, issues)

	// And the alias mapping still works as before
	ctx, err := newYamlSourceFromFile(configFile, serveFlags())
	require.Nil(t, err)
	keyFile, err := ctx.String("key-file")
	require.Nil(t, err)
	require.Equal(t, "/some/file.pem", keyFile)
	authDefaultAccess, err := ctx.String("auth-default-access")
	require.Nil(t, err)
	require.Equal(t, "deny-all", authDefaultAccess)
}

// TestLoadYamlConfigSubcommandSpecificFlags: validation is scoped to each subcommand's own
// flag set. A serve-only key is unknown to "user" (but only warns there), while the
// security-sensitive "auth-default-access" is known to both and must not be flagged.
func TestLoadYamlConfigSubcommandSpecificFlags(t *testing.T) {
	configFile := writeConfig(t, "cache-duration: 30m\n")
	_, issues, err := loadYamlConfig(configFile, flagsUser)
	require.Nil(t, err)
	require.Len(t, issues, 1)
	require.Equal(t, "cache-duration", issues[0].key)
	require.False(t, issues[0].fatal)

	authConfig := writeConfig(t, "auth-default-access: deny-all\n")
	_, serveIssues, err := loadYamlConfig(authConfig, serveFlags())
	require.Nil(t, err)
	require.Empty(t, serveIssues)
	_, userIssues, err := loadYamlConfig(authConfig, flagsUser)
	require.Nil(t, err)
	require.Empty(t, userIssues)
}

// TestLoadYamlConfigSecretsNeverEchoed: neither warnings nor fatal errors may include
// config values, only key names.
func TestLoadYamlConfigSecretsNeverEchoed(t *testing.T) {
	secret := "supersecret-password-value-tk_1234567890"

	// Fatal error (typo of a security-sensitive key with a secret-looking value)
	configFile := writeConfig(t, "auth-tokkens: "+secret+"\n")
	_, _, err := loadYamlConfig(configFile, serveFlags())
	require.Error(t, err)
	require.NotContains(t, err.Error(), secret)
	require.Contains(t, err.Error(), `unknown config key "auth-tokkens"`)

	// Warning (typo of an ordinary key holding a secret value)
	buf := withWarnLogging(t)
	configFile = writeConfig(t, "smtp-sender-passs: "+secret+"\nupstream-access-token: "+secret+"\n")
	_, err = newYamlSourceFromFile(configFile, serveFlags())
	require.Nil(t, err)
	require.Contains(t, buf.String(), `unknown config key "smtp-sender-passs"`)
	require.NotContains(t, buf.String(), secret)
}

// TestLoadYamlConfigMergeKeysAndAnchorsNotFlagged: YAML merge keys ("<<") are resolved by
// the YAML decoder itself; neither the merge key nor the keys inside a merge source may be
// reported as unknown or misplaced.
func TestLoadYamlConfigMergeKeysAndAnchorsNotFlagged(t *testing.T) {
	configFile := writeConfig(t, `
defaults: &defaults
  listen-http: ":8080"
  cache-duration: 6h
<<: *defaults
auth-default-access: deny-all
`)
	_, issues, err := loadYamlConfig(configFile, serveFlags())
	require.Nil(t, err)
	// "defaults" is not a config key and is reported (as a harmless warning), but the merge
	// key itself and the keys inside the merge source must not be
	for _, issue := range issues {
		require.Equal(t, "defaults", issue.key)
		require.False(t, issue.fatal)
	}

	// And the merged values are actually applied
	ctx, err := newYamlSourceFromFile(configFile, serveFlags())
	require.Nil(t, err)
	listenHTTP, err := ctx.String("listen-http")
	require.Nil(t, err)
	require.Equal(t, ":8080", listenHTTP)
}

// TestLoadYamlConfigNestedContentNotMisflagged: nested unknown keys are values of their
// parent key and left alone; comments and nested sequences must not produce false positives.
func TestLoadYamlConfigNestedContentNotMisflagged(t *testing.T) {
	configFile := writeConfig(t, `
# A comment mentioning auth-default-acess: must not be flagged
log-level-overrides:
  - "some_field=debug -> DEBUG"
disallowed-topics:
  - docs
  - stats
custom-section:
  some-unknown-nested-key: true
  another: [1, 2, 3]
`)
	_, issues, err := loadYamlConfig(configFile, serveFlags())
	require.Nil(t, err)
	require.Len(t, issues, 1) // Only the unknown top-level "custom-section"
	require.Equal(t, "custom-section", issues[0].key)
	require.False(t, issues[0].fatal)
}

// TestLoadYamlConfigEmptyValidAndBrokenFiles: empty files and files using only known keys
// produce no issues; malformed YAML and non-mapping documents remain hard errors.
func TestLoadYamlConfigEmptyValidAndBrokenFiles(t *testing.T) {
	emptyFile := writeConfig(t, "")
	ctx, issues, err := loadYamlConfig(emptyFile, serveFlags())
	require.Nil(t, err)
	require.Empty(t, issues)
	require.NotNil(t, ctx)

	validFile := writeConfig(t, "listen-http: ':9090'\ncache-duration: 1h\n")
	ctx, issues, err = loadYamlConfig(validFile, serveFlags())
	require.Nil(t, err)
	require.Empty(t, issues)
	listenHTTP, err := ctx.String("listen-http")
	require.Nil(t, err)
	require.Equal(t, ":9090", listenHTTP)

	syntaxError := writeConfig(t, "listen-http: ':9090'\n  bad: [unclosed\n")
	_, _, err = loadYamlConfig(syntaxError, serveFlags())
	require.Error(t, err)

	notAMapping := writeConfig(t, "- just\n- a\n- list\n")
	_, _, err = loadYamlConfig(notAMapping, serveFlags())
	require.Error(t, err)
	require.Contains(t, err.Error(), "mapping")
}

// TestLoadYamlConfigMultipleUnknownKeysAllReported: every typo is reported, each with its
// own position; keys with no close match get no misleading suggestion.
func TestLoadYamlConfigMultipleUnknownKeysAllReported(t *testing.T) {
	configFile := writeConfig(t, "cache-duraton: 1h\nlisten_htp: ':80'\ntotally-unrelated-key: x\n")
	_, issues, err := loadYamlConfig(configFile, serveFlags())
	require.Nil(t, err)
	require.Len(t, issues, 3)
	require.Equal(t, 1, issues[0].line)
	require.Equal(t, 2, issues[1].line)
	require.Equal(t, 3, issues[2].line)
	require.Equal(t, "cache-duration", issues[0].suggest)
	require.Equal(t, "listen-http", issues[1].suggest)
	require.Empty(t, issues[2].suggest)
}

// TestSuggestConfigKey checks the typo heuristic directly, including case and underscore
// insensitivity and the distance cutoff.
func TestSuggestConfigKey(t *testing.T) {
	known := knownConfigKeys(serveFlags())
	cases := []struct {
		typo     string
		expected string
	}{
		{"auth-default-acess", "auth-default-access"},
		{"auth_default_acess", "auth-default-access"},
		{"AUTH-DEFAULT-ACESS", "auth-default-access"},
		{"cache-duraton", "cache-duration"},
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
	require.Equal(t, "auth-default-access", normalizeConfigKey("auth_default_access"))
	require.Equal(t, "auth-default-access", normalizeConfigKey("AUTH-DEFAULT-ACCESS"))
	require.Equal(t, "auth-default-access", normalizeConfigKey(" auth_default_access "))
}
