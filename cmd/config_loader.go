package cmd

import (
	"fmt"

	"github.com/urfave/cli/v2"
	"github.com/urfave/cli/v2/altsrc"
	"heckel.io/ntfy/v2/util"
)

// initConfigFileInputSourceFunc is like altsrc.InitInputSourceWithContext and altsrc.NewYamlSourceFromFlagFunc, but checks
// if the config flag is exists and only loads it if it does. If the flag is set and the file exists, it fails.
//
// In addition, unknown keys in the YAML config are reported with their file, line and column:
// by default they are logged as warnings and startup continues with the default values as
// before; with --strict-config (or NTFY_STRICT_CONFIG / "strict-config: true") they abort
// startup instead.
func initConfigFileInputSourceFunc(configFlag string, flags []cli.Flag, next cli.BeforeFunc) cli.BeforeFunc {
	return func(context *cli.Context) error {
		configFile := context.String(configFlag)
		if context.IsSet(configFlag) && !util.FileExists(configFile) {
			return fmt.Errorf("config file %s does not exist", configFile)
		} else if !context.IsSet(configFlag) && !util.FileExists(configFile) {
			return nil
		}
		inputSource, issues, err := loadYamlConfig(configFile, flags, strictConfigEnabled(context))
		if err != nil {
			return err
		}
		warnUnknownKeys(configFile, issues)
		if err := altsrc.ApplyInputSourceValues(context, inputSource, flags); err != nil {
			return err
		}
		if next != nil {
			if err := next(context); err != nil {
				return err
			}
		}
		return nil
	}
}

// newYamlSourceFromFile creates a new Yaml InputSourceContext from a filepath.
//
// This function also maps aliases, so a .yml file can contain short options, or options with underscores
// instead of dashes. See https://github.com/binwiederhier/ntfy/issues/255. It additionally validates the
// keys against the given flags and reports unknown keys (with "did you mean" suggestions for typos).
func newYamlSourceFromFile(file string, flags []cli.Flag, strict bool) (altsrc.InputSourceContext, error) {
	inputSource, issues, err := loadYamlConfig(file, flags, strict)
	if err != nil {
		return nil, err
	}
	warnUnknownKeys(file, issues)
	return inputSource, nil
}

// strictConfigEnabled reports whether strict config mode was requested on the command line
// or via the NTFY_STRICT_CONFIG environment variable. The YAML file itself is checked
// separately in loadYamlConfig, since the file has not been parsed at this point.
func strictConfigEnabled(context *cli.Context) bool {
	return context.Bool(strictConfigFlag)
}
