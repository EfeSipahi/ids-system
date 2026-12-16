// Command ids-mcp is the IDS's MCP server
// (docs/mcp/development-plan-mcp.md). An AI client, such as Claude Code,
// starts it and talks to it over its standard input and output. It answers
// every tool through the dashboard's API with an access token, and touches
// no file of the IDS: the assistant reads the IDS's state and proposes
// changes, and a person applies them in the dashboard.
//
//	ids-mcp -fingerprint D8:5C:… -token-file ~/.config/ids-mcp/token
//
// The token is made on the dashboard's Account page. It is read from
// -token-file, which only its owner may read, or else from the environment
// variable IDS_MCP_TOKEN. The dashboard's certificate is checked against
// -fingerprint, the SHA-256 fingerprint ids-dashboard prints at start, or
// against the authorities of -ca; never not at all.
//
//	ids-mcp -check …    says whether the dashboard and the token work, and exits
//
// -tools names the groups of tools to serve, such as -tools read,change:
// read, change, sandbox, analyse and admin
// (docs/mcp/development-plan-mcp-2.md, MA9). By default ids-mcp serves
// every group the token's role allows.
//
// Standard output carries only the protocol; ids-mcp's own messages go to
// standard error. It stops when the client closes its standard input, or
// on SIGTERM or SIGINT.
//
// Exit status: 0 after a stop or a check that worked, 1 when the token or
// the dashboard does not work, 2 when the flags are wrong.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/EfeSipahi/ids-system/internal/mcpserver"
	"github.com/EfeSipahi/ids-system/internal/version"
)

// tokenEnv is the environment variable that holds the token when no
// -token-file is given.
const tokenEnv = "IDS_MCP_TOKEN"

// startTimeout bounds asking the dashboard about the token at start.
const startTimeout = 30 * time.Second

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Getenv, os.Stdin, os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("ids-mcp", flag.ContinueOnError)
	flags.SetOutput(stderr)
	dashboardURL := flags.String("dashboard", mcpserver.DefaultURL, "the dashboard's `address`")
	fingerprint := flags.String("fingerprint", "", "the SHA-256 `fingerprint` of the dashboard's certificate, as ids-dashboard prints it at start")
	caFile := flags.String("ca", "", "a `file` of PEM certificates of the authorities that sign the dashboard's certificate, in place of -fingerprint")
	tokenFile := flags.String("token-file", "", "the `file` that holds the access token; else the environment variable "+tokenEnv)
	check := flags.Bool("check", false, "say whether the dashboard and the token work, and exit")
	toolGroups := flags.String("tools", "", "the `groups` of tools to serve, separated by commas: "+strings.Join(mcpserver.Groups, ", ")+"; every group the token's role allows by default")
	showVersion := flags.Bool("version", false, "print the version and exit")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		fmt.Fprintln(stdout, "ids-mcp", version.String())
		return 0
	}
	if flags.NArg() > 0 {
		fmt.Fprintf(stderr, "ids-mcp: unexpected argument %q\n", flags.Arg(0))
		return 2
	}
	fail := func(code int, err error) int {
		fmt.Fprintf(stderr, "ids-mcp: %v\n", err)
		return code
	}
	var groups []string
	if *toolGroups != "" {
		for _, g := range strings.Split(*toolGroups, ",") {
			if g = strings.TrimSpace(g); g != "" && !slices.Contains(groups, g) {
				groups = append(groups, g)
			}
		}
		// The names first; whether the role allows them once the token
		// is known.
		if err := mcpserver.CheckGroups(groups, mcpserver.RoleAdmin); err != nil {
			return fail(2, err)
		}
	}

	var token string
	switch {
	case *tokenFile != "":
		t, err := mcpserver.ReadToken(*tokenFile)
		if err != nil {
			return fail(1, err)
		}
		token = t
	case getenv(tokenEnv) != "":
		token = strings.TrimSpace(getenv(tokenEnv))
		if err := mcpserver.CheckToken(token); err != nil {
			return fail(1, fmt.Errorf("%s: %w", tokenEnv, err))
		}
	default:
		return fail(2, errors.New("give the access token: -token-file FILE, or the environment variable "+tokenEnv))
	}
	d, err := mcpserver.NewDashboard(mcpserver.Options{
		URL:         *dashboardURL,
		Fingerprint: *fingerprint,
		CAFile:      *caFile,
		Token:       token,
	})
	if err != nil {
		return fail(2, err)
	}
	start, cancel := context.WithTimeout(ctx, startTimeout)
	who, err := d.Who(start)
	cancel()
	if err != nil {
		return fail(1, err)
	}
	if err := mcpserver.CheckGroups(groups, who.Role); err != nil {
		return fail(2, err)
	}
	srv := mcpserver.New(d, who, groups...)
	if *check {
		report(stdout, d, who, groups, srv.Tools())
		return 0
	}

	logger := log.New(stderr, "", 0)
	logger.Printf("ids-mcp %s: the token %q (%s) of %s, through %s", version.String(), who.Name, who.Role, who.Owner, d.URL())
	err = srv.MCP().Run(ctx, &mcp.IOTransport{Reader: io.NopCloser(stdin), Writer: nopCloser{stdout}})
	if err != nil && ctx.Err() == nil && !errors.Is(err, io.EOF) {
		return fail(1, err)
	}
	return 0
}

// report is what -check prints: the dashboard, the token and the tools.
func report(w io.Writer, d *mcpserver.Dashboard, who mcpserver.TokenInfo, groups, tools []string) {
	line := func(label, format string, a ...any) {
		fmt.Fprintf(w, "%-13s %s\n", label+":", fmt.Sprintf(format, a...))
	}
	v := who.Version
	if v == "" {
		v = "not given"
	}
	line("Dashboard", "%s, version %s", d.URL(), v)
	line("Certificate", "%s", d.Checked)
	line("Token", "%q of %s, %s", who.Name, who.Owner, who.Role)
	if who.Expires.IsZero() {
		line("Expires", "never")
	} else {
		days := int(time.Until(who.Expires).Hours() / 24)
		line("Expires", "%s (in %d days)", who.Expires.Local().Format("2 January 2006 15:04"), days)
	}
	if who.Addresses {
		line("Addresses", "shown")
	} else {
		line("Addresses", "pseudonyms in place of clients' addresses")
	}
	if len(groups) == 0 {
		line("Groups", "%s (all the role allows)", strings.Join(mcpserver.GroupsFor(who.Role), ", "))
	} else {
		line("Groups", "%s (-tools)", strings.Join(groups, ", "))
	}
	if len(tools) == 0 {
		line("Tools", "none")
	} else {
		line("Tools", "%d: %s", len(tools), strings.Join(tools, ", "))
	}
}

// nopCloser keeps the transport from closing standard output.
type nopCloser struct{ io.Writer }

func (nopCloser) Close() error { return nil }
