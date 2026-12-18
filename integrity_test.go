package main

import (
	"encoding/json"
	"fmt"
	"testing"
)

// A restored snapshot is internally consistent. Only a checkpoint held
// outside Redis distinguishes it from the genuine latest state.
func TestRollbackToValidSnapshot(t *testing.T) {
	a, k := database(t)
	h := a.handler()
	path := "/v1/cache/" + k
	audit := "/v1/audit/" + k
	expect(t, h, "PUT", path, "w", create, 200)
	body := expect(t, h, "PUT", path, "w", `{"version":1,"mode":"static","value":"new"}`, 200)
	var checkpoint event
	if err := json.Unmarshal([]byte(body), &checkpoint); err != nil {
		t.Fatal(err)
	}
	url := fmt.Sprintf("%s?version=%d&signature=%s", audit, checkpoint.Version, checkpoint.Signature)
	expect(t, h, "GET", url, "a", "", 200)

	ctx := t.Context()
	if err := a.db.RPop(ctx, keys(k)[1]).Err(); err != nil {
		t.Fatal(err)
	}
	if err := a.db.Set(ctx, keys(k)[0], "private-payload", 0).Err(); err != nil {
		t.Fatal(err)
	}
	expect(t, h, "GET", audit, "a", "", 200)
	expect(t, h, "GET", url, "a", "", 409)
}

// Force expiration between the service's read and commit without sleeping.
func TestExpiryDuringTransition(t *testing.T) {
	a, k := database(t)
	h := a.handler()
	path := "/v1/cache/" + k
	expect(t, h, "PUT", path, "w", `{"version":0,"value":"temporary","mode":"dynamic","ttl_seconds":60}`, 200)
	ctx := t.Context()
	x, err := a.read(ctx, k, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.db.PExpire(ctx, keys(k)[0], 0).Err(); err != nil {
		t.Fatal(err)
	}
	ok, err := writeScript.Run(ctx, a.db, keys(k), x.tip.Version, x.raw, x.live, x.value, "unexpected", "PATCH", x.value, 0).Int()
	if err != nil || ok != 0 {
		t.Fatalf("stale transition returned %d, %v", ok, err)
	}
	if n, err := a.db.LLen(ctx, keys(k)[1]).Result(); err != nil || n != 1 {
		t.Fatalf("history length %d, %v", n, err)
	}
	if n, err := a.db.Exists(ctx, keys(k)[0]).Result(); err != nil || n != 0 {
		t.Fatalf("expired key exists: %d, %v", n, err)
	}
}

func TestAuditCannotBeTransplanted(t *testing.T) {
	a, k := database(t)
	h := a.handler()
	expect(t, h, "PUT", "/v1/cache/"+k, "w", create, 200)
	target := k + "-other"
	other := keys(target)
	t.Cleanup(func() { a.db.Del(t.Context(), other...) })
	ctx := t.Context()
	raw, err := a.db.LIndex(ctx, keys(k)[1], 0).Result()
	if err != nil {
		t.Fatal(err)
	}
	if err := a.db.RPush(ctx, other[1], raw).Err(); err != nil {
		t.Fatal(err)
	}
	if err := a.db.Set(ctx, other[0], "private-payload", 0).Err(); err != nil {
		t.Fatal(err)
	}
	expect(t, h, "GET", "/v1/audit/"+target, "a", "", 409)
	expect(t, h, "GET", "/v1/cache/"+target, "r", "", 409)
}
