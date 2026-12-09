// Command ids-alerts sends the IDS's alerts and its health to other
// systems, such as a SIEM by syslog or a chat channel by webhook
// (docs/alerts/development-plan-alerts-out.md). It follows the record
// files ids-live writes and sends each alert of a live run to every
// destination of the machine file's alerts section; the event's form is
// docs/alerts/alerts-format.md.
//
//	ids-alerts -config /etc/ids/configs/ids.machine.json
//
// Each destination keeps its place in the record files, in the state
// folder: after a stop, a restart or an outage, what was written meanwhile
// is sent, up to an age limit (AO7). The settings and the secrets file are
// read again every 3 seconds; a change that doesn't load is told once and
// the old settings stay. With no destination it waits quietly.
//
//	ids-alerts -check -config FILE         checks the settings and the secrets
//	ids-alerts -test NAME -config FILE     sends one test event to NAME
//
// It never prints a secret. SIGTERM or SIGINT stops it.
//
// Exit status: 0 after a stop or a check or test that worked, 1 when a
// check or test failed, 2 when it cannot start.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"
	"time"

	"github.com/EfeSipahi/ids-system/internal/alerts"
	"github.com/EfeSipahi/ids-system/internal/version"
)

// memoryLimit is the heap's soft limit, unless GOMEMLIMIT gives another:
// near it the collector works harder. Without it the heap of destinations
// catching up grows to twice what they hold; with it ids-alerts stayed
// under the plan's 30 MB (section 15, check 8; stage 9, note 6).
const memoryLimit = 20 << 20

func main() {
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(memoryLimit)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("ids-alerts", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "/etc/ids/configs/ids.machine.json", "the machine `file`, with records and alerts sections")
	secretsPath := flags.String("secrets", "", "the secrets `file`, in place of the one the machine file names")
	stateDir := flags.String("state", "/var/lib/ids/alerts", "the `directory` of the state file: each destination's place in the records")
	check := flags.Bool("check", false, "check the settings and the secrets, say what would be sent where, and exit")
	test := flags.String("test", "", "send one test event to the destination `NAME`, say what came back, and exit")
	showVersion := flags.Bool("version", false, "print the version and exit")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		fmt.Fprintln(stdout, "ids-alerts", version.String())
		return 0
	}
	if flags.NArg() > 0 {
		fmt.Fprintf(stderr, "ids-alerts: unexpected argument %q\n", flags.Arg(0))
		return 2
	}
	if *check || *test != "" {
		return checkOrTest(*configPath, *secretsPath, *test, stdout, stderr)
	}

	logger := log.New(stderr, "", 0)
	svc, err := alerts.NewService(alerts.Options{
		Machine:  *configPath,
		Secrets:  *secretsPath,
		StateDir: *stateDir,
		Log:      logger.Printf,
	})
	if err != nil {
		fmt.Fprintf(stderr, "ids-alerts: %v\n", err)
		return 2
	}
	logger.Printf("ids-alerts %s: following the records of %s", version.String(), *configPath)
	if err := svc.Run(ctx); err != nil {
		fmt.Fprintf(stderr, "ids-alerts: %v\n", err)
		return 2
	}
	return 0
}

// checkOrTest reads the settings and the secrets, as the service would,
// and checks them; with a name, it sends a test event there.
func checkOrTest(configPath, secretsPath, name string, stdout, stderr io.Writer) int {
	fail := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "ids-alerts: "+format+"\n", a...)
		return 1
	}
	raw, err := os.ReadFile(configPath)
	if err != nil {
		return fail("%v", err)
	}
	m, err := alerts.ReadMachine(configPath, raw)
	if err != nil {
		return fail("%v", err)
	}
	if m.RecordsDir == "" {
		return fail("%s has no records folder (records.dir)", configPath)
	}
	cfg := m.Alerts
	if cfg == nil {
		cfg = &alerts.Config{}
	}
	if secretsPath == "" {
		secretsPath = cfg.SecretsPath()
	}
	sec, err := alerts.ReadSecrets(secretsPath)
	if err != nil {
		return fail("%v", err)
	}
	if name != "" {
		res, err := alerts.SendTest(cfg, sec, name, time.Now())
		if err != nil {
			return fail("%s: %v", name, err)
		}
		fmt.Fprintf(stdout, "%s: %s\n", name, res.Describe())
		if res.Outcome != alerts.Sent {
			return 1
		}
		return 0
	}
	w := func(label, format string, a ...any) {
		fmt.Fprintf(stdout, "%-16s %s\n", label+":", fmt.Sprintf(format, a...))
	}
	w("Machine file", "%s", configPath)
	w("Records", "%s", m.RecordsDir)
	w("Secrets", "%s", secretsPath)
	w("Sent as host", "%s", cfg.Source().Host)
	if len(cfg.Destinations) == 0 {
		w("Destinations", "none; ids-alerts waits for one")
	}
	bad := 0
	for _, d := range cfg.Destinations {
		w("Destination", "%s", alerts.Describe(d))
		if err := alerts.CheckDestination(cfg, sec, d.Name); err != nil {
			fmt.Fprintf(stdout, "  not ready: %v\n", err)
			bad++
		}
	}
	if bad > 0 {
		return 1
	}
	return 0
}
