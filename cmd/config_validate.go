package cmd

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/urfave/cli/v2"
	"github.com/urfave/cli/v2/altsrc"
	"gopkg.in/yaml.v3"
	"heckel.io/ntfy/v2/log"
)

// securitySensitiveConfigKeys lists the canonical config keys whose silent loss would weaken
// the server's security posture, along with the reason why. The motivating incident is
// "auth-default-acess" (typo of "auth-default-access"): the misspelled key used to be ignored
// without a word, so the server came up with the compiled-in default permission "read-write"
// and every topic was world-readable/writable while the admin believed it was locked down.
//
// An unknown key that looks like a typo of one of these keys, or one of these keys appearing
// at the wrong nesting level, is therefore fatal: ntfy refuses to start instead of falling
// back to a less secure configuration than the one the admin asked for.
var securitySensitiveConfigKeys = map[string]string{
	"auth-file":                      "without it, all configured users and access control entries are silently ignored",
	"auth-default-access":            "the default permission silently falls back to read-write, giving everyone read and write access to all topics",
	"auth-users":                     "provisioned users would be silently ignored",
	"auth-access":                    "provisioned access control entries would be silently ignored",
	"auth-tokens":                    "provisioned access tokens would be silently ignored",
	"enable-signup":                  "the account creation policy would silently change",
	"enable-login":                   "the login policy would silently change",
	"require-login":                  "the web app would silently stop requiring a login",
	"behind-proxy":                   "visitor IP addresses could be spoofed, silently defeating rate limiting and IP bans",
	"proxy-forwarded-header":         "visitor IP addresses could be spoofed, silently defeating rate limiting and IP bans",
	"proxy-trusted-hosts":            "visitor IP addresses could be spoofed, silently defeating rate limiting and IP bans",
	"experimental-listen-admin-unix": "the credential-less local admin socket would silently be enabled or disabled",
	"experimental-cluster-secret":    "cluster nodes would silently fail to authenticate to each other",
}

// configKeyIssue describes a problematic key in a YAML config file: either an unknown
// top-level key (usually a typo), or a valid key nested below the top level, where it has
// no effect. Line and column point at the key in the config file.
type configKeyIssue struct {
	key       string // Key as written in the file
	line      int
	column    int
	canonical string // Canonical flag name the key refers to (suggestion for unknown keys)
	suggest   string // Closest valid key, if the typo is close enough to be worth suggesting
	misplaced bool   // True: valid key, but nested below the top level of the file
	parent    string // Nearest enclosing key, for misplaced keys only
	fatal     bool   // True for security-sensitive keys: startup must not continue
}

// loadYamlConfig reads and validates a YAML config file against the flags of the invoking
// subcommand, and returns it as an altsrc input source.
//
// Two classes of problems are reported with file, line and column (plus a "did you mean"
// suggestion for close typos), and never silently ignored:
//
//   - unknown top-level keys: logged as warnings; startup continues with the default value,
//     preserving the historical behavior. If the unknown key looks like a typo of a
//     security-sensitive key (see securitySensitiveConfigKeys), loading fails instead:
//     starting up with the compiled-in default would be less secure than the config the
//     admin actually wrote.
//   - valid keys at the wrong nesting level: a key is only honored at the top level, so a
//     nested "auth-default-access:" has no effect. These are diagnosed the same way
//     (warning, or fatal for security-sensitive keys).
//
// Error and warning messages contain key names only, never their (potentially secret) values.
func loadYamlConfig(file string, flags []cli.Flag) (altsrc.InputSourceContext, []*configKeyIssue, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, nil, err
	}
	root, err := parseYamlNode(b)
	if err != nil {
		return nil, nil, err
	}
	issues, err := findConfigKeyIssues(root, flags)
	if err != nil {
		return nil, nil, err
	}
	if hasFatalConfigKeyIssue(issues) {
		return nil, issues, fmt.Errorf("config file %s contains security-sensitive key errors, refusing to start:\n%s", file, joinConfigKeyIssues(file, issues))
	}
	rawConfig, err := decodeYamlMap(b)
	if err != nil {
		return nil, nil, err
	}
	return newMapInputSourceWithAliases(file, rawConfig, flags), issues, nil
}

// parseYamlNode parses the YAML document into a node tree that retains source positions.
// An empty document yields a nil node without an error.
func parseYamlNode(b []byte) (*yaml.Node, error) {
	var node yaml.Node
	if err := yaml.Unmarshal(b, &node); err != nil {
		return nil, err
	}
	if node.Kind == 0 {
		return nil, nil
	}
	return &node, nil
}

// decodeYamlMap decodes the YAML document the same way the historical loader did: into a
// loose map[any]any. yaml.v3 decodes mapping keys as interface{} (typically strings), which
// altsrc's MapInputSource accepts just as it did yaml.v2's map[any]any.
func decodeYamlMap(b []byte) (map[any]any, error) {
	var rawConfig map[any]any
	if err := yaml.Unmarshal(b, &rawConfig); err != nil {
		return nil, err
	}
	if rawConfig == nil {
		rawConfig = make(map[any]any)
	}
	return rawConfig, nil
}

// newMapInputSourceWithAliases mirrors the historical loader: short flags, underscore-style
// names and any other aliases declared on a flag are accepted as config keys by copying their
// values onto the canonical flag name.
func newMapInputSourceWithAliases(file string, rawConfig map[any]any, flags []cli.Flag) altsrc.InputSourceContext {
	for _, f := range flags {
		flagName := f.Names()[0]
		for _, flagAlias := range f.Names()[1:] {
			if value, ok := rawConfig[flagAlias]; ok {
				rawConfig[flagName] = value
			}
		}
	}
	return altsrc.NewMapInputSource(file, rawConfig)
}

// findConfigKeyIssues validates the parsed YAML document against the known keys: every
// unknown top-level key is reported, and every known key found below the top level is
// reported as misplaced. Nested keys that are not known config keys are values of their
// parent key and left to the flag parsers.
func findConfigKeyIssues(root *yaml.Node, flags []cli.Flag) ([]*configKeyIssue, error) {
	if root == nil {
		return nil, nil
	}
	doc := root
	if root.Kind == yaml.DocumentNode {
		if len(root.Content) == 0 {
			return nil, nil
		}
		doc = root.Content[0]
	}
	if doc.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("config file must contain a YAML mapping of key/value pairs")
	}
	known := knownConfigKeys(flags)
	issues := make([]*configKeyIssue, 0)
	for i := 0; i+1 < len(doc.Content); i += 2 {
		keyNode := doc.Content[i]
		key := keyNode.Value
		if key == "<<" {
			continue // YAML merge key, resolved by the YAML decoder itself
		}
		if _, ok := known[normalizeConfigKey(key)]; ok {
			continue
		}
		suggest := suggestConfigKey(key, known)
		issues = append(issues, &configKeyIssue{
			key:       key,
			line:      keyNode.Line,
			column:    keyNode.Column,
			canonical: suggest,
			suggest:   suggest,
			fatal:     isSecuritySensitiveConfigKey(suggest),
		})
	}
	// Valid keys below the top level have no effect and must not be silently ignored
	mergeSources := collectMergeSources(doc)
	visited := make(map[*yaml.Node]bool)
	for i := 0; i+1 < len(doc.Content); i += 2 {
		findMisplacedConfigKeys(doc.Content[i+1], doc.Content[i].Value, known, mergeSources, visited, &issues)
	}
	return issues, nil
}

// findMisplacedConfigKeys walks a value subtree and reports every known config key found in
// it: ntfy's config is a flat key/value file, so a known key at a deeper level is always a
// nesting mistake. Merge-key sources (see collectMergeSources) are exempt, and visited nodes
// guard against alias cycles.
func findMisplacedConfigKeys(node *yaml.Node, parent string, known map[string]string, mergeSources map[*yaml.Node]bool, visited map[*yaml.Node]bool, issues *[]*configKeyIssue) {
	if node == nil || visited[node] || mergeSources[node] {
		return
	}
	visited[node] = true
	switch node.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			keyNode := node.Content[i]
			if keyNode.Value == "<<" {
				continue
			}
			if canonical, ok := known[normalizeConfigKey(keyNode.Value)]; ok {
				*issues = append(*issues, &configKeyIssue{
					key:       keyNode.Value,
					line:      keyNode.Line,
					column:    keyNode.Column,
					canonical: canonical,
					misplaced: true,
					parent:    parent,
					fatal:     isSecuritySensitiveConfigKey(canonical),
				})
			}
			findMisplacedConfigKeys(node.Content[i+1], keyNode.Value, known, mergeSources, visited, issues)
		}
	case yaml.SequenceNode:
		for _, item := range node.Content {
			findMisplacedConfigKeys(item, parent, known, mergeSources, visited, issues)
		}
	case yaml.AliasNode:
		findMisplacedConfigKeys(node.Alias, parent, known, mergeSources, visited, issues)
	}
}

// collectMergeSources returns the anchor targets referenced via YAML merge keys ("<<: *x").
// Their contents are deliberately nested (they are merged into the top level by the YAML
// decoder), so keys inside them are not misplaced.
func collectMergeSources(doc *yaml.Node) map[*yaml.Node]bool {
	sources := make(map[*yaml.Node]bool)
	for i := 0; i+1 < len(doc.Content); i += 2 {
		if doc.Content[i].Value != "<<" {
			continue
		}
		value := doc.Content[i+1]
		if value.Kind == yaml.AliasNode && value.Alias != nil {
			sources[value.Alias] = true
		} else if value.Kind == yaml.SequenceNode {
			for _, item := range value.Content {
				if item.Kind == yaml.AliasNode && item.Alias != nil {
					sources[item.Alias] = true
				}
			}
		}
	}
	return sources
}

// knownConfigKeys builds the set of accepted top-level YAML keys for the given subcommand:
// the canonical flag name plus every alias, all normalized to lowercase dashes.
func knownConfigKeys(flags []cli.Flag) map[string]string {
	known := make(map[string]string)
	for _, f := range flags {
		names := f.Names()
		if len(names) == 0 {
			continue
		}
		canonical := names[0]
		for _, name := range names {
			known[normalizeConfigKey(name)] = canonical
		}
	}
	return known
}

// normalizeConfigKey lowercases a key and treats underscores and dashes as equivalent,
// matching the historical behavior where e.g. "auth_default_access" and "auth-default-access"
// are the same key.
func normalizeConfigKey(key string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(key), "_", "-"))
}

// isSecuritySensitiveConfigKey reports whether the canonical key is one whose silent loss
// would weaken security (see securitySensitiveConfigKeys).
func isSecuritySensitiveConfigKey(canonical string) bool {
	_, ok := securitySensitiveConfigKeys[canonical]
	return ok
}

// suggestConfigKey returns the canonical name of the closest valid key for a misspelled key,
// or an empty string when no valid key is close enough.
func suggestConfigKey(key string, known map[string]string) string {
	normalized := normalizeConfigKey(key)
	best := ""
	bestDistance := 0
	bestCanonical := ""
	for normalizedKnown, canonical := range known {
		d := levenshtein(normalized, normalizedKnown)
		if !closeEnough(normalized, normalizedKnown, d) {
			continue
		}
		if best == "" || d < bestDistance || (d == bestDistance && normalizedKnown < best) {
			best = normalizedKnown
			bestDistance = d
			bestCanonical = canonical
		}
	}
	return bestCanonical
}

// closeEnough decides whether a typo is near enough to a valid key to suggest it. Besides a
// length-scaled edit-distance limit, it accepts truncated keys sharing a long common prefix
// (e.g. "auth-default-access-typo" still points at "auth-default-access"), which pure edit
// distance would miss because it prices every extra character.
func closeEnough(typo, known string, distance int) bool {
	if distance <= suggestionThreshold(known) {
		return true
	}
	longer, shorter := known, typo
	if len(typo) > len(known) {
		longer, shorter = typo, known
	}
	return len(shorter) >= 8 && strings.HasPrefix(longer, shorter)
}

// suggestionThreshold scales with key length: one typo for short keys, up to two for long ones.
func suggestionThreshold(key string) int {
	switch {
	case len(key) <= 4:
		return 1
	case len(key) >= 12:
		return 2
	default:
		return 1
	}
}

// levenshtein computes the edit distance between two strings. Keys are short, so the classic
// dynamic-programming implementation is plenty fast.
func levenshtein(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	if len(ra) == 0 {
		return len(rb)
	} else if len(rb) == 0 {
		return len(ra)
	}
	prev := make([]int, len(rb)+1)
	curr := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		curr[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			curr[j] = minInt(prev[j]+1, curr[j-1]+1, prev[j-1]+cost)
		}
		prev, curr = curr, prev
	}
	return prev[len(rb)]
}

func minInt(values ...int) int {
	m := values[0]
	for _, v := range values[1:] {
		if v < m {
			m = v
		}
	}
	return m
}

// hasFatalConfigKeyIssue reports whether any issue involves a security-sensitive key.
func hasFatalConfigKeyIssue(issues []*configKeyIssue) bool {
	for _, issue := range issues {
		if issue.fatal {
			return true
		}
	}
	return false
}

// formatConfigKeyIssue renders one issue as "file:line:column: ...". Only the key name is
// ever printed, never its value, so that passwords and tokens in the same document cannot
// leak into logs or error output.
func formatConfigKeyIssue(file string, issue *configKeyIssue) string {
	var msg string
	if issue.misplaced {
		msg = fmt.Sprintf("%s:%d:%d: config key %q is a valid key, but it must be a top-level key, not nested under %q", file, issue.line, issue.column, issue.key, issue.parent)
	} else {
		msg = fmt.Sprintf("%s:%d:%d: unknown config key %q", file, issue.line, issue.column, issue.key)
		if issue.suggest != "" {
			msg += fmt.Sprintf("; did you mean %q?", issue.suggest)
		}
	}
	if issue.fatal {
		msg += fmt.Sprintf(" (security-sensitive: %s)", securitySensitiveConfigKeys[issue.canonical])
	}
	return msg
}

func joinConfigKeyIssues(file string, issues []*configKeyIssue) string {
	lines := make([]string, 0, len(issues))
	for _, issue := range issues {
		lines = append(lines, formatConfigKeyIssue(file, issue))
	}
	sort.Strings(lines) // Stable, deterministic error output
	return strings.Join(lines, "\n")
}

// warnConfigKeyIssues logs one warning per non-fatal issue. Startup continues unchanged
// afterwards, so a typo only loses the intended override and falls back to the default value,
// exactly as it did before unknown-key reporting existed.
func warnConfigKeyIssues(file string, issues []*configKeyIssue) {
	for _, issue := range issues {
		if issue.misplaced {
			log.Warn("%s; ignoring it", formatConfigKeyIssue(file, issue))
		} else {
			log.Warn("%s; ignoring it and using the default value", formatConfigKeyIssue(file, issue))
		}
	}
}
