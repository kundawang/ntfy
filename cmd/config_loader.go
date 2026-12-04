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
// In addition, the YAML config is validated (see loadYamlConfig): unknown keys and valid keys
// at the wrong nesting level are reported with file, line and column. Typos of
// security-sensitive keys abort startup; everything else is logged as a warning and startup
// continues with the default values as before.
func initConfigFileInputSourceFunc(configFlag string, flags []cli.Flag, next cli.BeforeFunc) cli.BeforeFunc {
	return func(context *cli.Context) error {
		configFile := context.String(configFlag)
		if context.IsSet(configFlag) && !util.FileExists(configFile) {
			return fmt.Errorf("config file %s does not exist", configFile)
		} else if !context.IsSet(configFlag) && !util.FileExists(configFile) {
			return nil
		}
		inputSource, issues, err := loadYamlConfig(configFile, flags)
		if err != nil {
			return err
		}
		warnConfigKeyIssues(configFile, issues)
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
// keys against the given flags (see loadYamlConfig): unknown keys and misplaced keys are reported, and
// security-sensitive key problems are returned as an error.
func newYamlSourceFromFile(file string, flags []cli.Flag) (altsrc.InputSourceContext, error) {
	inputSource, issues, err := loadYamlConfig(file, flags)
	if err != nil {
		return nil, err
	}
	warnConfigKeyIssues(file, issues)
	return inputSource, nil
}
