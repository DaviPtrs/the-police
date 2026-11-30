// Command chatter is the demo workload. It serves HTTP and calls each target once a second, logging
// whom it reached and who reached it, so an isolation shows up in its log.
package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

func main() {
	self := os.Getenv("SELF")
	if self == "" {
		log.Fatal("SELF is not set")
	}
	var targets []string
	if list := os.Getenv("TARGETS"); list != "" {
		targets = strings.Split(list, ",")
	}
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	// A new connection per call makes a call between isolated workloads fail at once. KEEPALIVE=true
	// reuses connections instead, which shows that an isolation does not cut a connection already open.
	client := &http.Client{
		Timeout:   2 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: os.Getenv("KEEPALIVE") != "true"},
	}
	go callForever(client, self, targets)

	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// Quoting escapes line breaks, so a caller cannot forge log lines through the header.
		log.Print("<- " + strconv.Quote(r.Header.Get("X-From")))
		if _, err := fmt.Fprintln(w, self); err != nil {
			log.Printf("writing the response: %v", err)
		}
	})
	server := &http.Server{Addr: ":" + port, ReadHeaderTimeout: 5 * time.Second}
	log.Fatal(server.ListenAndServe())
}

// callForever calls every target once a second. X-From names the caller; anyone can set it, which
// is fine for a demo.
func callForever(client *http.Client, self string, targets []string) {
	for {
		for _, target := range targets {
			log.Print(call(client, self, target))
		}
		time.Sleep(time.Second)
	}
}

func call(client *http.Client, self, target string) string {
	req, err := http.NewRequest(http.MethodGet, "http://"+target, nil) //nolint:gosec // G704: targets come from the TARGETS env var of the Deployment, not from a request.
	if err != nil {
		return fmt.Sprintf("-> %s FAIL: %v", target, err)
	}
	req.Header.Set("X-From", self)

	resp, err := client.Do(req) //nolint:gosec // G704: same targets as above.
	if err != nil {
		return fmt.Sprintf("-> %s FAIL: %v", target, err)
	}
	// Reading the body to the end lets a kept-alive connection be reused.
	_, readErr := io.Copy(io.Discard, resp.Body)
	if err := errors.Join(readErr, resp.Body.Close()); err != nil {
		return fmt.Sprintf("-> %s FAIL: %v", target, err)
	}
	return fmt.Sprintf("-> %s OK", target)
}
