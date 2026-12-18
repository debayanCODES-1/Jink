package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"syscall"
	"time"

	"github.com/redis/go-redis/v9"
)

var keyRE = regexp.MustCompile("^[a-zA-Z0-9._-]{1,96}$")
var names = []string{"JINK_READER", "JINK_WRITER", "JINK_AUDITOR", "JINK_SIGNING_KEY"}

type api struct {
	store
	tokens [3]string
}

func reply(w http.ResponseWriter, status int, v any) {
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, err error) {
	code := 503
	msg := "storage unavailable"
	switch {
	case errors.Is(err, conflict):
		code = 409
		msg = conflict.Error()
	case errors.Is(err, missing):
		code = 404
		msg = missing.Error()
	case errors.Is(err, corrupt):
		code = 409
		msg = corrupt.Error()
	case errors.Is(err, full):
		code = 507
		msg = full.Error()
	}
	reply(w, code, map[string]string{"error": msg})
}

func (c change) valid(op string) bool {
	if c.Version == nil || *c.Version < 0 {
		return false
	}
	if op == "DELETE" {
		return c.Value == nil && c.Mode == "" && c.TTL == 0
	}
	if (op == "PUT") != (c.Value != nil) {
		return false
	}
	return (c.Mode == "static" && c.TTL == 0) || (c.Mode == "dynamic" && c.TTL >= 1 && c.TTL <= 2592000)
}

func (a api) handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if a.db.Ping(r.Context()).Err() != nil {
			w.WriteHeader(503)
			return
		}
		w.WriteHeader(204)
	})
	for _, method := range []string{"GET", "PUT", "PATCH", "DELETE"} {
		m.HandleFunc(method+" /v1/cache/{key}", a.serve)
	}
	m.HandleFunc("GET /v1/audit/{key}", a.serve)
	return m
}

func (a api) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	role := -1
	for i, t := range a.tokens {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+t)) == 1 {
			role = i
		}
	}
	if role < 0 {
		w.Header().Set("WWW-Authenticate", "Bearer")
		reply(w, 401, "unauthorized")
		return
	}
	audit := r.Pattern == "GET /v1/audit/{key}"
	read := r.Method == "GET" || r.Method == "HEAD"
	if audit != (role == 2) || (!read && role != 1) {
		reply(w, 403, "forbidden")
		return
	}
	k := r.PathValue("key")
	if !keyRE.MatchString(k) {
		reply(w, 400, "invalid key")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if !read {
		var c change
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536))
		dec.DisallowUnknownFields()
		if dec.Decode(&c) != nil || dec.Decode(new(any)) != io.EOF || !c.valid(r.Method) {
			reply(w, 400, "invalid change")
			return
		}
		e, err := a.write(ctx, k, r.Method, c)
		if err != nil {
			fail(w, err)
			return
		}
		reply(w, 200, e)
		return
	}
	x, err := a.read(ctx, k, audit)
	if err != nil {
		fail(w, err)
		return
	}
	if audit {
		q := r.URL.Query()
		if q.Has("version") || q.Has("signature") {
			n, err := strconv.ParseInt(q.Get("version"), 10, 64)
			if err != nil || n < 1 || len(q.Get("signature")) != 64 {
				reply(w, 400, "invalid checkpoint")
				return
			}
			if n > x.tip.Version || x.events[n-1].Signature != q.Get("signature") {
				fail(w, corrupt)
				return
			}
		}
		if x.tip.Version == 0 {
			fail(w, missing)
			return
		}
		reply(w, 200, map[string]any{"verified": true, "live": x.live, "events": x.events})
		return
	}
	if !x.live {
		reply(w, 404, map[string]any{"error": "entry missing", "version": x.tip.Version})
		return
	}
	reply(w, 200, map[string]any{"value": x.value, "mode": x.tip.Mode, "version": x.tip.Version, "expires_ms": x.tip.Until})
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "init" {
		for _, n := range append(names, "REDIS_PASSWORD") {
			var b [32]byte
			if _, err := rand.Read(b[:]); err != nil {
				log.Fatal(err)
			}
			fmt.Printf("%s=%x\n", n, b)
		}
		return
	}
	var a api
	seen := map[string]bool{}
	for i, n := range names {
		t := os.Getenv(n)
		b, err := hex.DecodeString(t)
		if err != nil || len(b) != 32 || seen[string(b)] {
			log.Fatal("set distinct 32-byte hex secrets using jink init")
		}
		seen[string(b)] = true
		if i == 3 {
			a.secret = b
		} else {
			a.tokens[i] = t
		}
	}
	opt, err := redis.ParseURL(os.Getenv("REDIS_URL"))
	if err != nil {
		log.Fatal("invalid REDIS_URL")
	}
	opt.MaxRetries = -1
	a.db = redis.NewClient(opt)
	defer a.db.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if a.db.Ping(ctx).Err() != nil {
		log.Fatal("Redis unavailable")
	}
	addr := os.Getenv("JINK_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8080"
	}
	srv := http.Server{Addr: addr, Handler: a.handler(), ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 8 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384}
	done := make(chan struct{})
	go func() {
		<-ctx.Done()
		timeout, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		srv.Shutdown(timeout)
		close(done)
	}()
	log.Print("Jink listening on ", addr)
	if err := srv.ListenAndServe(); err != http.ErrServerClosed {
		log.Fatal(err)
	}
	<-done
}
