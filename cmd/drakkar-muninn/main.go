// Command drakkar-muninn reads Muninn, the reasoning record mcp-drakkar writes: a web UI
// and a JSON API on a loopback address, and the same exports on the command
// line. It opens the file read-only and never writes to it.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/sebdraven/mcp-drakkar/internal/muninn"
	"github.com/sebdraven/mcp-drakkar/internal/version"
)

const defaultAddr = "127.0.0.1:8765"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "export":
			return exportCmd("export", args[1:], stdout, stderr)
		case "annotations":
			return exportCmd("annotations", args[1:], stdout, stderr)
		case "sessions":
			return sessionsCmd(args[1:], stdout, stderr)
		}
	}
	return serveCmd(args, stdout, stderr)
}

func dbFlag(fs *flag.FlagSet) *string {
	return fs.String("db", "", "absolute path of the Muninn SQLite file mcp-drakkar writes (default $"+muninn.EnvVar+")")
}

func openStore(db string) (*muninn.Store, error) {
	if db == "" {
		db = strings.TrimSpace(os.Getenv(muninn.EnvVar))
	}
	if db == "" {
		return nil, fmt.Errorf("-db is required, or set %s", muninn.EnvVar)
	}
	if !filepath.IsAbs(db) {
		return nil, fmt.Errorf("-db must be an absolute path, got %q", db)
	}
	return muninn.OpenReadOnly(db)
}

func printVersion(w io.Writer) {
	// Same lines as mcp-drakkar -version: the two binaries ship from one release.
	fmt.Fprintf(w, "drakkar-muninn %s\n", version.Version)
	fmt.Fprintf(w, "commit:         %s\n", version.Commit)
	fmt.Fprintf(w, "target:         %s/%s\n", runtime.GOOS, runtime.GOARCH)
	fmt.Fprintf(w, "go:             %s\n", runtime.Version())
}

func serveCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("drakkar-muninn", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintf(stderr, "usage:\n  drakkar-muninn [-db path] [-addr host:port]\n  drakkar-muninn export -db path -session id [-o file]\n  drakkar-muninn annotations -db path -session id [-o file]\n  drakkar-muninn sessions -db path\n  drakkar-muninn -version\n\n")
		fs.PrintDefaults()
	}
	db := dbFlag(fs)
	addr := fs.String("addr", defaultAddr, "loopback address to serve the UI and the API on: 127.0.0.1, ::1 or localhost")
	showVer := fs.Bool("version", false, "print the version and exit")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unknown subcommand %q: expected export, annotations or sessions\n", fs.Arg(0))
		return 2
	}
	if *showVer {
		printVersion(stdout)
		return 0
	}
	if err := checkLoopback(*addr); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	store, err := openStore(*db)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer store.Close()

	ln, err := listenLoopback(*addr)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	logger := log.New(stderr, "", log.LstdFlags)
	srv := &http.Server{
		Handler:           newHandler(store),
		ReadHeaderTimeout: 10 * time.Second,
		ErrorLog:          logger,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()

	logger.Printf("drakkar-muninn %s: %s read-only, on http://%s/", version.Version, store.Path(), ln.Addr())
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Print(err)
		return 1
	}
	return 0
}

func exportCmd(name string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("drakkar-muninn "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	db := dbFlag(fs)
	session := fs.String("session", "", "id of the session to export (required)")
	out := fs.String("o", "", "write to this file instead of stdout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *session == "" || fs.NArg() > 0 {
		fs.Usage()
		return 2
	}
	store, err := openStore(*db)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer store.Close()

	ctx := context.Background()
	var v any
	if name == "annotations" {
		v, err = store.Annotations(ctx, *session, muninn.ExporterViewer)
	} else {
		v, err = store.Export(ctx, *session, muninn.ExporterViewer)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if *out != "" {
		err = muninn.WriteJSON(*out, v)
	} else {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		err = enc.Encode(v)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func sessionsCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("drakkar-muninn sessions", flag.ContinueOnError)
	fs.SetOutput(stderr)
	db := dbFlag(fs)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return 2
	}
	store, err := openStore(*db)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer store.Close()

	list, err := store.Sessions(context.Background())
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tTITLE\tCREATED_AT\tCLOSED_AT\tOWNER\tOBSERVATIONS\tCLAIMS\tANCHORS\tTRIPLES")
	for _, s := range list {
		closed := s.ClosedAt
		if closed == "" {
			closed = "(active)"
		}
		owner := oneLine(s.OwnerLabel)
		if owner == "" {
			owner = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\t%d\t%d\t%d\n", s.ID, oneLine(s.Title), s.CreatedAt, closed, owner,
			s.Counts.Observations, s.Counts.Claims, s.Counts.Anchors, s.Counts.Triples)
	}
	if err := tw.Flush(); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}
