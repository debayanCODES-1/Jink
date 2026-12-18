package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

func request(h http.Handler, method, path, role, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+role)
	h.ServeHTTP(w, r)
	return w
}

func expect(t *testing.T, h http.Handler, method, path, role, body string, status int) string {
	t.Helper()
	w := request(h, method, path, role, body)
	if w.Code != status {
		t.Fatalf("%s %s: got %d %s, want %d", method, path, w.Code, w.Body.String(), status)
	}
	return w.Body.String()
}

func TestPermissionsAndValidation(t *testing.T) {
	h := api{tokens: [3]string{"r", "w", "a"}}.handler()
	p := "/v1/cache/test"
	expect(t, h, "GET", p, "bad", "", 401)
	expect(t, h, "GET", p, "a", "", 403)
	expect(t, h, "GET", "/v1/audit/test", "w", "", 403)
	expect(t, h, "PUT", p, "r", "", 403)
	expect(t, h, "GET", "/v1/cache/a:b", "r", "", 400)
	for _, b := range []string{`{}`, `{"version":0,"mode":"dynamic","value":"x","ttl_seconds":0}`, `{"version":0,"value":"x","mode":"static","ttl_seconds":2}`, `{"version":0,"value":"x","mode":"static","extra":true}`, `{"version":0,"value":"x","mode":"static"}{}`, strings.Repeat("x", 70000)} {
		expect(t, h, "PUT", p, "w", b, 400)
	}
}

func database(t *testing.T) (api, string) {
	t.Helper()
	url := os.Getenv("JINK_TEST_REDIS_URL")
	if url == "" {
		t.Skip("set JINK_TEST_REDIS_URL to an isolated Redis instance")
	}
	opt, err := redis.ParseURL(url)
	if err != nil {
		t.Fatal("bad test URL")
	}
	db := redis.NewClient(opt)
	k := fmt.Sprintf("test-%d", time.Now().UnixNano())
	t.Cleanup(func() { db.Del(context.Background(), keys(k)...); db.Close() })
	return api{store{db, []byte("test-key")}, [3]string{"r", "w", "a"}}, k
}

const create = `{"version":0,"mode":"static","value":"private-payload"}`

func TestLifecycle(t *testing.T) {
	a, k := database(t)
	h := a.handler()
	p := "/v1/cache/" + k
	audit := "/v1/audit/" + k
	expect(t, h, "GET", "/healthz", "", "", 204)
	expect(t, h, "GET", p, "r", "", 404)
	first := expect(t, h, "PUT", p, "w", create, 200)
	expect(t, h, "PUT", p, "w", create, 409)
	expect(t, h, "PATCH", p, "w", `{"version":1,"mode":"dynamic","ttl_seconds":30}`, 200)
	if !strings.Contains(expect(t, h, "GET", p, "r", "", 200), "private-payload") {
		t.Fatal("transition lost data")
	}
	expect(t, h, "PATCH", p, "w", `{"version":2,"mode":"static"}`, 200)
	if a.db.PTTL(t.Context(), keys(k)[0]).Val() != -1 {
		t.Fatal("TTL was not cleared")
	}
	expect(t, h, "PATCH", p, "w", `{"version":3,"mode":"dynamic","ttl_seconds":1}`, 200)
	time.Sleep(1100 * time.Millisecond)
	if !strings.Contains(expect(t, h, "GET", p, "r", "", 404), `"version":4`) {
		t.Fatal("missing expired version")
	}
	expect(t, h, "PATCH", p, "w", `{"version":4,"mode":"static"}`, 404)
	expect(t, h, "PUT", p, "w", `{"version":4,"mode":"static","value":""}`, 200)
	expect(t, h, "DELETE", p, "w", `{"version":5}`, 200)
	expect(t, h, "GET", p, "r", "", 404)
	var e event
	json.Unmarshal([]byte(first), &e)
	checkpoint := audit + "?version=1&signature=" + e.Signature
	history := expect(t, h, "GET", checkpoint, "a", "", 200)
	if strings.Contains(history, "private-payload") || strings.Count(history, `"operation"`) != 6 {
		t.Fatal("unexpected audit history")
	}
	expect(t, h, "GET", audit+"?version=1&signature="+strings.Repeat("0", 64), "a", "", 409)
	a.db.Del(t.Context(), keys(k)...)
	expect(t, h, "GET", checkpoint, "a", "", 409)
}

func TestConcurrentWriters(t *testing.T) {
	a, k := database(t)
	h := a.handler()
	p := "/v1/cache/" + k
	codes := make(chan int, 16)
	for range 16 {
		go func() { codes <- request(h, "PUT", p, "w", create).Code }()
	}
	counts := map[int]int{}
	for range 16 {
		counts[<-codes]++
	}
	if counts[200] != 1 || counts[409] != 15 {
		t.Fatalf("unexpected outcomes %v", counts)
	}
}

func TestCrossCheck(t *testing.T) {
	a, k := database(t)
	h := a.handler()
	p := "/v1/cache/" + k
	ctx := t.Context()
	expect(t, h, "PUT", p, "w", create, 200)
	a.db.Expire(ctx, keys(k)[0], time.Minute)
	expect(t, h, "GET", p, "r", "", 409)
	a.db.Set(ctx, keys(k)[0], "changed", 0)
	expect(t, h, "GET", p, "r", "", 409)
	a.db.Set(ctx, keys(k)[0], "private-payload", 0)
	expect(t, h, "PATCH", p, "w", `{"version":1,"mode":"dynamic","ttl_seconds":60}`, 200)
	a.db.LSet(ctx, keys(k)[1], 0, "{}")
	expect(t, h, "GET", "/v1/audit/"+k, "a", "", 409)
	a.db.LSet(ctx, keys(k)[1], 1, "{}")
	expect(t, h, "GET", p, "r", "", 409)
}
