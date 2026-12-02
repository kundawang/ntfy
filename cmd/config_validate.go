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

// strictConfigFlag is the name of the flag that turns unknown config keys into fatal errors
// instead of warnings. It is evaluated against the raw YAML document and the CLI/environment,
// so it can itself be set in the config file without being treated as an unknown key.
const strictConfigFlag = "strict-config"

// unknownKeyIssue describes a top-level key in a YAML config file that no flag of the
// invoking subcommand knows about. Line and column point at the key in the config file.
type unknownKeyIssue struct {
	Key     string
	Line    int
	Column  int
	Suggest string // Closest valid key, if the typo is close enough to be worth suggesting
}

// loadYamlConfig reads and validates a YAML config file against the flags of the invoking
// subcommand, and returns it as an altsrc input source.
//
// Unknown top-level keys are never silently ignored: in the default mode a warning with file,
// line and column (plus a "did you mean" suggestion for close typos) is logged and startup
// continues with the default value, preserving the historical behavior. In strict mode
// (--strict-config, NTFY_STRICT_CONFIG or "strict-config: true" in the YAML file) unknown
// keys are returned as an error, which aborts startup or a hot reload. Error messages contain
// key names only, never their (potentially secret) values.
func loadYamlConfig(file string, flags []cli.Flag, strict bool) (altsrc.InputSourceContext, []*unknownKeyIssue, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, nil, err
	}
	root, err := parseYamlNode(b)
	if err != nil {
		return nil, nil, err
	}
	issues, err := findUnknownKeys(root, flags)
	if err != nil {
		return nil, nil, err
	}
	if (strict || yamlNodeBool(root, strictConfigFlag)) && len(issues) > 0 {
		return nil, issues, fmt.Errorf("%s", joinUnknownKeyIssues(file, issues))
	}
	rawConfig, err := decodeYamlMap(b)
	if err != nil {
		return nil, nil, err
	}
	inputSource, err := newMapInputSourceWithAliases(file, rawConfig, flags)
	if err != nil {
		return nil, nil, err
	}
	return inputSource, issues, nil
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
func newMapInputSourceWithAliases(file string, rawConfig map[any]any, flags []cli.Flag) (altsrc.InputSourceContext, error) {
	for _, f := range flags {
		flagName := f.Names()[0]
		for _, flagAlias := range f.Names()[1:] {
			if value, ok := rawConfig[flagAlias]; ok {
				rawConfig[flagName] = value
			}
		}
	}
	return altsrc.NewMapInputSource(file, rawConfig), nil
}

// findUnknownKeys walks the top-level mapping of the parsed YAML document and reports every
// key that is not a canonical flag name, an alias (short name or underscore variant), or the
// strict-mode switch itself. Only top-level keys are checked: nested structures are values of
// known keys and validated by their respective flag parsers.
func findUnknownKeys(root *yaml.Node, flags []cli.Flag) ([]*unknownKeyIssue, error) {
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
	issues := make([]*unknownKeyIssue, 0)
	for i := 0; i+1 < len(doc.Content); i += 2 {
		keyNode := doc.Content[i]
		key := keyNode.Value
		normalized := normalizeConfigKey(key)
		if _, ok := known[normalized]; ok || normalized == strictConfigFlag {
			continue
		}
		issues = append(issues, &unknownKeyIssue{
			Key:     key,
			Line:    keyNode.Line,
			Column:  keyNode.Column,
			Suggest: suggestConfigKey(key, known),
		})
	}
	return issues, nil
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
// matching the historical behavior where e.g. "cache_duration" and "cache-duration" are equal.
func normalizeConfigKey(key string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(key), "_", "-"))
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
// (e.g. "smtp-sender-pass-typo" still points at "smtp-sender-pass"), which pure edit distance
// would miss because it prices every extra character.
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

// yamlNodeBool reports whether the given top-level boolean key is set to true in the document.
func yamlNodeBool(root *yaml.Node, key string) bool {
	if root == nil {
		return false
	}
	doc := root
	if root.Kind == yaml.DocumentNode {
		if len(root.Content) == 0 {
			return false
		}
		doc = root.Content[0]
	}
	if doc.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i+1 < len(doc.Content); i += 2 {
		if normalizeConfigKey(doc.Content[i].Value) != key {
			continue
		}
		var v bool
		return doc.Content[i+1].Decode(&v) == nil && v
	}
	return false
}

// formatUnknownKeyIssue renders one issue as "file:line:column: unknown config key ...".
// Only the key name is ever printed, never its value, so that passwords and tokens in the
// same document cannot leak into logs or error output.
func formatUnknownKeyIssue(file string, issue *unknownKeyIssue) string {
	msg := fmt.Sprintf("%s:%d:%d: unknown config key %q", file, issue.Line, issue.Column, issue.Key)
	if issue.Suggest != "" {
		msg += fmt.Sprintf("; did you mean %q?", issue.Suggest)
	}
	return msg
}

func joinUnknownKeyIssues(file string, issues []*unknownKeyIssue) string {
	lines := make([]string, 0, len(issues))
	for _, issue := range issues {
		lines = append(lines, formatUnknownKeyIssue(file, issue))
	}
	sort.Strings(lines) // Stable, deterministic error output
	return strings.Join(lines, "\n")
}

// warnUnknownKeys logs one warning per unknown key in the default (non-strict) mode. Startup
// continues unchanged afterwards, so a typo only loses the intended override and falls back to
// the default value, exactly as it did before unknown-key reporting existed.
func warnUnknownKeys(file string, issues []*unknownKeyIssue) {
	for _, issue := range issues {
		log.Warn("%s; ignoring it and using the default value", formatUnknownKeyIssue(file, issue))
	}
}
