package main

import (
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/EfeSipahi/ids-system/internal/config"
	"github.com/EfeSipahi/ids-system/internal/upgrade"
)

// upgradeReport prints what another version of the policy's rule set would
// change (Q6 of docs/engine/development-plan-config-format.md). It changes
// nothing; the version is changed in the policy by hand or in the
// dashboard, after the report.
func upgradeReport(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("upgrade", flag.ContinueOnError)
	to := flags.String("to", "", "the `version` to compare with, such as 4.31.0")
	path, ok := oneFile("upgrade", args, stderr, flags)
	if !ok {
		return 2
	}
	cur, err := config.Load(path)
	if err != nil {
		fmt.Fprintf(stderr, "ids-config upgrade: %v\n", err)
		return 1
	}
	if cur.RuleSet == nil {
		fmt.Fprintf(stderr, "ids-config upgrade: %s is of format 0, which names its rule files one by one; convert it first (ids-config convert)\n", path)
		return 1
	}
	if *to == "" {
		fmt.Fprintf(stdout, "%s uses %s %s. Versions on this machine: %s.\nGive one with -to to see what it would change.\n",
			path, cur.RuleSet.Name, cur.RuleSet.Version, strings.Join(cur.RuleSetVersions(), ", "))
		return 0
	}
	r, err := upgrade.Make(cur, *to)
	if err != nil {
		fmt.Fprintf(stderr, "ids-config upgrade: %v\n", err)
		return 1
	}
	r.WriteText(stdout, path)
	return 0
}
