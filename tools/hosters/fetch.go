package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"
)

var client = &http.Client{Timeout: time.Minute}

// tooMany is a 429 with the wait the server asked for.
type tooMany struct {
	url  string
	wait time.Duration
}

func (e tooMany) Error() string { return e.url + ": 429 Too Many Requests" }

// request is one call to a public API; pace, when set, holds each attempt to the API's rate, and token, when set, goes
// as a bearer token.
type request struct {
	method string
	url    string
	body   any
	pace   func(context.Context) error
	token  string
}

// do decodes the answer into v, trying three times: the sources are public services that stall now and then, and a
// 429 is waited out for as long as the server asks.
func (r request) do(ctx context.Context, v any) error {
	var err error
	for attempt := range 3 {
		wait := 5 * time.Second
		var limited tooMany
		if errors.As(err, &limited) && limited.wait > 0 {
			wait = limited.wait
		}
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
			}
		}
		if r.pace != nil {
			if err = r.pace(ctx); err != nil {
				return err
			}
		}
		if err = r.once(ctx, v); err == nil {
			return nil
		}
	}
	return err
}

func (r request) once(ctx context.Context, v any) error {
	var body io.Reader
	if r.body != nil {
		data, err := json.Marshal(r.body)
		if err != nil {
			return err
		}
		body = bytes.NewReader(data)
	}
	method := r.method
	if method == "" {
		method = http.MethodGet
	}
	req, err := http.NewRequestWithContext(ctx, method, r.url, body)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if r.token != "" {
		req.Header.Set("Authorization", "Bearer "+r.token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusTooManyRequests:
		seconds, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
		return tooMany{url: r.url, wait: time.Duration(seconds) * time.Second}
	case resp.StatusCode >= 300:
		return fmt.Errorf("%s: %s", r.url, resp.Status)
	}
	// A list or a CSV is read as it is.
	if raw, ok := v.(*[]byte); ok {
		*raw, err = io.ReadAll(resp.Body)
		return err
	}
	return json.NewDecoder(resp.Body).Decode(v)
}

func get(ctx context.Context, url string, v any) error {
	return request{url: url}.do(ctx, v)
}
