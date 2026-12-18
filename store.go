package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"github.com/redis/go-redis/v9"
)

var (
	conflict = errors.New("version conflict")
	corrupt  = errors.New("integrity check failed")
	missing  = errors.New("entry missing")
	full     = errors.New("audit capacity reached")
)

const limit = 10000

type store struct {
	db     *redis.Client
	secret []byte
}
type event struct {
	Key       string `json:"key"`
	Version   int64  `json:"version"`
	Operation string `json:"operation"`
	Mode      string `json:"mode"`
	At        int64  `json:"at_ms"`
	Until     int64  `json:"expires_ms,omitempty"`
	Digest    string `json:"digest,omitempty"`
	Previous  string `json:"previous,omitempty"`
	Signature string `json:"signature"`
}
type snapshot struct {
	tip        event
	raw, value string
	live       bool
	now        int64
	events     []event
}

func keys(k string) []string {
	p := "jink:{" + k + "}:"
	return []string{p + "value", p + "audit"}
}

func (s store) mac(domain string, v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	h := hmac.New(sha256.New, s.secret)
	h.Write([]byte(domain))
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

func (s store) sign(e event) string { e.Signature = ""; return s.mac("event/v1", e) }

func (s store) digest(e event, v string) string {
	return s.mac("value/v1", []any{e.Key, e.Version, []byte(v)})
}

var readScript = redis.NewScript(`
local n=redis.call('LLEN',KEYS[2])
if n>tonumber(ARGV[2]) or redis.call('PTTL',KEYS[2])>=0 then return {} end
local t=redis.call('TIME')
local start=-1
if ARGV[1]=='all' then start=0 end
return {n,t[1],t[2],redis.call('GET',KEYS[1]) or '',redis.call('PTTL',KEYS[1]),redis.call('LRANGE',KEYS[2],start,-1)}
`)

func (s store) read(ctx context.Context, k string, all bool) (snapshot, error) {
	var x snapshot
	scope := "tip"
	if all {
		scope = "all"
	}
	r, err := readScript.Run(ctx, s.db, keys(k), scope, limit).Slice()
	if err != nil {
		return x, err
	}
	if len(r) != 6 {
		return x, corrupt
	}
	n := r[0].(int64)
	sec, _ := strconv.ParseInt(r[1].(string), 10, 64)
	us, _ := strconv.ParseInt(r[2].(string), 10, 64)
	x.now = sec*1000 + us/1000
	x.value = r[3].(string)
	ttl := r[4].(int64)
	x.live = ttl != -2
	rows := r[5].([]any)
	for i, row := range rows {
		var e event
		x.raw = row.(string)
		if json.Unmarshal([]byte(x.raw), &e) != nil || e.Key != k || e.Version != n-int64(len(rows)-1-i) || !hmac.Equal([]byte(e.Signature), []byte(s.sign(e))) {
			return x, corrupt
		}
		canonical, _ := json.Marshal(e)
		if string(canonical) != x.raw || (all && e.Previous != x.tip.Signature) {
			return x, corrupt
		}
		x.tip = e
		if all {
			x.events = append(x.events, e)
		}
	}
	e := x.tip
	if e.Version != n {
		return x, corrupt
	}
	if n == 0 || e.Operation == "DELETE" {
		if x.live {
			return x, corrupt
		}
		return x, nil
	}
	if !x.live {
		if e.Mode != "dynamic" || e.Until > x.now {
			return x, corrupt
		}
		return x, nil
	}
	if !hmac.Equal([]byte(e.Digest), []byte(s.digest(e, x.value))) {
		return x, corrupt
	}
	if e.Mode == "static" {
		if ttl != -1 {
			return x, corrupt
		}
	} else {
		drift := x.now + ttl - e.Until
		if ttl < 0 || drift < -10 || drift > 10 {
			return x, corrupt
		}
		if x.now >= e.Until {
			x.live = false
		}
	}
	return x, nil
}

// Compare the same snapshot that Go authenticated before changing either key.
var writeScript = redis.NewScript(`
if redis.call('LLEN',KEYS[2])~=tonumber(ARGV[1]) or (redis.call('LINDEX',KEYS[2],-1) or '')~=ARGV[2] then return 0 end
local old=redis.call('GET',KEYS[1])
if (ARGV[3]=='1' and old~=ARGV[4]) or (ARGV[3]=='0' and old) then return 0 end
redis.call('RPUSH',KEYS[2],ARGV[5])
if ARGV[6]=='DELETE' then redis.call('DEL',KEYS[1])
else
 redis.call('SET',KEYS[1],ARGV[7])
 if ARGV[8]~='0' then redis.call('PEXPIREAT',KEYS[1],ARGV[8]) end
end
return 1
`)

type change struct {
	Version *int64  `json:"version"`
	Value   *string `json:"value"`
	Mode    string  `json:"mode"`
	TTL     int64   `json:"ttl_seconds"`
}

func (s store) write(ctx context.Context, k, op string, c change) (event, error) {
	x, err := s.read(ctx, k, false)
	if err != nil {
		return event{}, err
	}
	if *c.Version != x.tip.Version {
		return event{}, conflict
	}
	if op != "PUT" && !x.live {
		return event{}, missing
	}
	if x.tip.Version >= limit {
		return event{}, full
	}
	e := event{Key: k, Version: x.tip.Version + 1, Operation: op, Mode: c.Mode, At: x.now, Previous: x.tip.Signature}
	v := x.value
	if op == "PUT" {
		v = *c.Value
	}
	if op != "DELETE" {
		e.Digest = s.digest(e, v)
	}
	if c.Mode == "dynamic" {
		e.Until = x.now + c.TTL*1000
	}
	e.Signature = s.sign(e)
	raw, _ := json.Marshal(e)
	ok, err := writeScript.Run(ctx, s.db, keys(k), x.tip.Version, x.raw, x.live, x.value, raw, op, v, e.Until).Int()
	if err != nil {
		return event{}, fmt.Errorf("commit: %w", err)
	}
	if ok != 1 {
		return event{}, conflict
	}
	return e, nil
}
