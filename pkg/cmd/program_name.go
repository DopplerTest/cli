/*
Copyright © 2026 Doppler <support@doppler.com>

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

	http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/
package cmd

import (
	"regexp"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// nameProgram gives the command tree under root the program name name. The usage lines
// and completion scripts follow the root command's name. The help text of the commands
// is written with "doppler" for the command, so each place it names a command to run,
// such as "doppler secrets set", takes the new name. A "doppler" that is not followed by
// one of root's commands is the product or a folder, as in "doppler token" or
// "~/.doppler", and stays. Execute calls this once, before the command line is parsed.
// Renaming here, and not in each command's source, keeps that source the same as the
// upstream CLI's.
func nameProgram(root *cobra.Command, name string) {
	previous := root.Name()
	if name == "" || name == previous {
		return
	}
	commands := map[string]bool{}
	for _, c := range root.Commands() {
		commands[c.Name()] = true
		for _, alias := range c.Aliases {
			commands[alias] = true
		}
	}
	mention := regexp.MustCompile(`(^|[^\w./~-])` + regexp.QuoteMeta(previous) + ` ([a-z][a-z-]*)`)
	rename := func(text string) string {
		return mention.ReplaceAllStringFunc(text, func(match string) string {
			parts := mention.FindStringSubmatch(match)
			if !commands[parts[2]] {
				return match
			}
			return parts[1] + name + " " + parts[2]
		})
	}
	root.Use = name + strings.TrimPrefix(root.Use, previous)
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		c.Short, c.Long, c.Example = rename(c.Short), rename(c.Long), rename(c.Example)
		renameUsage := func(f *pflag.Flag) { f.Usage = rename(f.Usage) }
		c.Flags().VisitAll(renameUsage)
		c.PersistentFlags().VisitAll(renameUsage)
		for _, c := range c.Commands() {
			walk(c)
		}
	}
	walk(root)
}
