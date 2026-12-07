// Command resptime measures the time the response rules add to the
// analysis of one copy (docs/engine/development-plan-response-rules.md,
// choice 12): a request alone, then the same request with a response of
// each size and encoding, each many times, at the median and the 99th
// percentile. It runs the engine as ids-live does, one copy at a time on
// one goroutine, so the times are those of one worker.
//
//	go run ./lab/resptime -config configs/crs-first-engine.json -n 400
package main

import (
	"bytes"
	"compress/gzip"
	"flag"
	"fmt"
	"log"
	"os"
	"runtime/pprof"
	"slices"
	"strings"
	"time"

	"github.com/EfeSipahi/ids-system/internal/config"
	"github.com/EfeSipahi/ids-system/internal/engine"
	"github.com/EfeSipahi/ids-system/internal/httpmodel"
)

func main() {
	path := flag.String("config", "configs/crs-first-engine.json", "the policy or machine `file`")
	n := flag.Int("n", 400, "how many times each case runs")
	level := flag.Int("paranoia-level", 0, "the CRS `level`, or 0 for the configuration's")
	profile := flag.String("cpuprofile", "", "write a CPU profile of the runs to this `file`")
	perRule := flag.Int("per-rule", 0, "also list the `n` response rules that cost most on a page of 512 KB, each run alone")
	flag.Parse()
	if *profile != "" {
		f, err := os.Create(*profile)
		if err != nil {
			log.Fatal(err)
		}
		pprof.StartCPUProfile(f)
		defer pprof.StopCPUProfile()
	}
	cfg, err := config.Load(*path)
	if err != nil {
		log.Fatal(err)
	}
	if *level != 0 {
		cfg.ParanoiaLevel = *level
	}
	rules, err := engine.Load(cfg.Config)
	if err != nil {
		log.Fatal(err)
	}

	page := func(kb int) []byte {
		row := "<tr><td>a row of the shop's catalogue</td><td class=\"price\">12.50</td></tr>\n"
		return []byte("<!doctype html><html><head><title>Catalogue</title></head><body><table>\n" +
			strings.Repeat(row, kb*1024/len(row)) + "</table></body></html>\n")
	}
	gzipped := func(b []byte) []byte {
		var buf bytes.Buffer
		w := gzip.NewWriter(&buf)
		w.Write(b)
		w.Close()
		return buf.Bytes()
	}
	html := []httpmodel.Header{{Name: "Content-Type", Value: "text/html; charset=utf-8"}}
	gz := append(slices.Clone(html), httpmodel.Header{Name: "Content-Encoding", Value: "gzip"})
	cases := []struct {
		name    string
		headers []httpmodel.Header
		body    []byte
	}{
		{"no response (the request alone)", nil, nil},
		{"a page of 2 KB", html, page(2)},
		{"a page of 50 KB", html, page(50)},
		{"a page of 512 KB, the copier's limit", html, page(512)},
		{"a page of 512 KB, gzip", gz, gzipped(page(512))},
		{"a page of 50 KB with an SQL error", html, append(page(50), "<p>ORA-00933: SQL command not properly ended</p>"...)},
	}
	request := httpmodel.Received{Method: "GET", Target: "/catalogue?page=2&sort=price", Version: "HTTP/1.1", Headers: []httpmodel.Header{
		{Name: "Host", Value: "shop.example.com"}, {Name: "User-Agent", Value: "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"},
		{Name: "Accept", Value: "text/html"}, {Name: "Accept-Encoding", Value: "gzip, deflate, br, zstd"}}}

	fmt.Printf("%s, %d rules at level %d, %d runs a case\n", cfg.Signature, len(rules.Statuses()), rules.ParanoiaLevel(), *n)
	fmt.Printf("%-40s %10s %10s %10s\n", "case", "median", "99th", "added")
	var base time.Duration
	for i, c := range cases {
		times := make([]time.Duration, *n)
		for k := range times {
			start := time.Now()
			// What ids-live does for a copy: read the request and the
			// response, then run the rules.
			req := httpmodel.New(request)
			if c.headers != nil {
				req.Response = httpmodel.NewResponse(httpmodel.ReceivedResponse{Status: 200, Protocol: "HTTP/1.1", Headers: c.headers, Body: c.body}, httpmodel.ResponseOptions{})
			}
			rules.Evaluate(req)
			times[k] = time.Since(start)
		}
		slices.Sort(times)
		median, p99 := times[len(times)/2], times[len(times)*99/100]
		if i == 0 {
			base = median
		}
		fmt.Printf("%-40s %10s %10s %10s\n", c.name, ms(median), ms(p99), ms(median-base))
	}
	if *perRule > 0 {
		rulesAlone(rules, request, html, page(512), *perRule)
	}
}

// rulesAlone lists the response detection rules that cost most on body,
// each run with every other one switched off, as the best of five runs
// less the time with all of them off.
func rulesAlone(rules *engine.RuleSet, request httpmodel.Received, headers []httpmodel.Header, body []byte, n int) {
	var detection []int
	for _, st := range rules.Statuses() {
		if f := engine.FileNumber(st.Pos.File); f >= 950 && f <= 956 && st.Active && st.ParanoiaLevel > 0 {
			detection = append(detection, st.ID)
		}
	}
	run := func(only int) time.Duration {
		var off []int
		for _, id := range detection {
			if id != only {
				off = append(off, id)
			}
		}
		tuning, _, err := rules.NewTuning(engine.TuningSpec{Off: off})
		if err != nil {
			log.Fatal(err)
		}
		best := time.Hour
		for range 5 {
			req := httpmodel.New(request)
			req.Response = httpmodel.NewResponse(httpmodel.ReceivedResponse{Status: 200, Protocol: "HTTP/1.1", Headers: headers, Body: body}, httpmodel.ResponseOptions{})
			start := time.Now()
			rules.EvaluateWith(req, tuning)
			best = min(best, time.Since(start))
		}
		return best
	}
	base := run(0)
	type cost struct {
		id int
		d  time.Duration
	}
	var costs []cost
	var sum time.Duration
	for _, id := range detection {
		d := run(id) - base
		sum += d
		costs = append(costs, cost{id, d})
	}
	slices.SortFunc(costs, func(a, b cost) int { return int(b.d - a.d) })
	fmt.Printf("\nEach of the %d response detection rules alone, on a page of %d KB: %s in all, over %s with none\n", len(detection), len(body)/1024, ms(sum), ms(base))
	for _, c := range costs[:min(n, len(costs))] {
		fmt.Printf("  %d %10s\n", c.id, ms(c.d))
	}
}

func ms(d time.Duration) string {
	return fmt.Sprintf("%.3f ms", float64(d.Microseconds())/1000)
}
