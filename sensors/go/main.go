// NETRA endpoint sensor -- Go build.
//
//	netra-sensor --once                          one report as JSON on stdout
//	netra-sensor --orchestrator 127.0.0.1:8000   stream reports to the mesh
//
// The Python build under netra/agents/endpoint.py is the reference. This build
// emits the identical report shape and is held to the same conformance suite.

package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

const reportPath = "/api/sensor/report"

func main() {
	once := flag.Bool("once", false, "emit a single report as JSON on stdout and exit")
	orchestrator := flag.String("orchestrator", "", "orchestrator host:port to stream reports to")
	interval := flag.Duration("interval", time.Second, "reporting interval")
	timeout := flag.Duration("timeout", 3*time.Second, "per-report HTTP timeout")
	flag.Parse()

	collector := NewCollector()

	if *once {
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(collector.Collect()); err != nil {
			log.Fatalf("encoding report: %v", err)
		}
		return
	}

	if *orchestrator == "" {
		fmt.Fprintln(os.Stderr, "one of --once or --orchestrator is required")
		flag.Usage()
		os.Exit(2)
	}

	url := "http://" + *orchestrator + reportPath
	client := &http.Client{Timeout: *timeout}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)

	ticker := time.NewTicker(*interval)
	defer ticker.Stop()

	log.Printf("netra sensor (go, contract %s) reporting to %s every %s",
		ContractVersion, url, *interval)

	for {
		select {
		case <-stop:
			log.Println("stopping")
			return
		case <-ticker.C:
			// A failed post is logged and dropped. Buffering stale host truth
			// would be worse than the gap: the correlation agent treats
			// silence as a tamper signal, which is the honest reading.
			if err := post(client, url, collector.Collect()); err != nil {
				log.Printf("report failed: %v", err)
			}
		}
	}
}

func post(client *http.Client, url string, report EndpointReport) error {
	body, err := json.Marshal(report)
	if err != nil {
		return err
	}
	resp, err := client.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("orchestrator returned %s", resp.Status)
	}
	return nil
}
