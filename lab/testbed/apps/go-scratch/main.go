// PYRE testbed app: a static Go binary on scratch. Lab-only; deliberately simple.
//
// The /vuln/* endpoints are the testbed's mock vulnerability API (the same in every testbed
// app). They exist only in the `vulnerable` variant; `patched` answers 403. They are
// deliberately unsafe and must never be reachable outside the lab network.
// scratch has no `id` or `uname`: the fixed commands re-run this binary as a child process.
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

func main() {
	if len(os.Args) > 1 { // child mode for /vuln/exec
		switch os.Args[1] {
		case "-id":
			fmt.Printf("uid=%d gid=%d\n", os.Getuid(), os.Getgid())
		case "-uname":
			fmt.Printf("%s %s\n", runtime.GOOS, runtime.GOARCH)
		}
		return
	}
	variant := os.Getenv("PYRE_VARIANT")
	if variant == "" {
		variant = "vulnerable"
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"app": "go-scratch", "variant": variant})
	})
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	})
	vuln := http.NewServeMux()
	vuln.HandleFunc("GET /vuln/read", func(w http.ResponseWriter, r *http.Request) {
		data, err := os.ReadFile(r.URL.Query().Get("path"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		_, _ = w.Write(data)
	})
	vuln.HandleFunc("GET /vuln/exec", func(w http.ResponseWriter, r *http.Request) {
		cmd := r.URL.Query().Get("cmd")
		if cmd == "" {
			cmd = "id"
		}
		if cmd != "id" && cmd != "uname" {
			http.Error(w, "unknown command", http.StatusBadRequest)
			return
		}
		out, _ := exec.Command(os.Args[0], "-"+cmd).Output()
		_, _ = w.Write(out)
	})
	vuln.HandleFunc("GET /vuln/write", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if err := os.WriteFile(q.Get("path"), []byte(q.Get("content")), 0o644); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte("written\n"))
	})
	vuln.HandleFunc("GET /vuln/connect", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(q.Get("host"), q.Get("port")), 3*time.Second)
		if err != nil {
			http.Error(w, "connect failed: "+err.Error(), http.StatusBadGateway)
			return
		}
		defer conn.Close()
		if data := q.Get("data"); data != "" {
			_, _ = conn.Write([]byte(data + "\n"))
		}
		_, _ = w.Write([]byte("connected\n"))
	})
	vuln.HandleFunc("GET /vuln/dns", func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		addrs, err := net.LookupHost(name)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"name": name, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"name": name, "addr": strings.Join(addrs, ",")})
	})
	vuln.HandleFunc("GET /vuln/crash", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("crashing\n"))
		go func() { time.Sleep(100 * time.Millisecond); os.Exit(1) }() // PID 1: container exits
	})
	mux.HandleFunc("/vuln/", func(w http.ResponseWriter, r *http.Request) {
		if variant != "vulnerable" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		vuln.ServeHTTP(w, r)
	})
	log.Fatal(http.ListenAndServe("0.0.0.0:8080", mux))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
