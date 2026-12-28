package main

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync/atomic"
	"testing"
	"time"
)

// TestHTTPSOnlyUsesOnlyTLS verifies real loopback connections without tsnet,
// remote accounts, DNS, external services or Tailscale dependencies.
func TestHTTPSOnlyUsesOnlyTLS(t *testing.T) {
	var requested []string
	listen := func(network, address string) (net.Listener, error) {
		requested = append(requested, network+" "+address)
		return net.Listen("tcp", "127.0.0.1:0")
	}
	// Port zero must not accidentally become an ephemeral plaintext port.
	listeners, err := openTailnetListeners(listen, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	defer listeners.Close()
	if !reflect.DeepEqual(requested, []string{"tcp :443"}) || listeners.Plain != nil || listeners.Redirect != nil {
		t.Fatalf("HTTPS-only opened plaintext listeners: %v", requested)
	}
	var hits atomic.Int32
	fixture := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		io.WriteString(w, "TLS fixture")
	}))
	fixture.Listener.Close()
	fixture.Listener = listeners.HTTPS
	fixture.StartTLS()
	defer fixture.Close()
	client := &http.Client{Timeout: time.Second}
	response, plainErr := client.Get("http://" + listeners.HTTPS.Addr().String())
	if plainErr == nil {
		response.Body.Close()
		if response.StatusCode < 400 {
			t.Fatalf("plaintext HTTP was accepted: %d", response.StatusCode)
		}
	}
	if hits.Load() != 0 {
		t.Fatal("plaintext request reached the application handler")
	}
	response, err = fixture.Client().Get(fixture.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || hits.Load() != 1 {
		t.Fatal("valid TLS no longer reaches the application handler")
	}
}

// TestDefaultListenerCompatibility retains the original CLI port behavior.
func TestDefaultListenerCompatibility(t *testing.T) {
	var requested []string
	listen := func(network, address string) (net.Listener, error) {
		requested = append(requested, network+" "+address)
		return net.Listen("tcp", "127.0.0.1:0")
	}
	listeners, err := openTailnetListeners(listen, 44321, false)
	if err != nil {
		t.Fatal(err)
	}
	defer listeners.Close()
	if !reflect.DeepEqual(requested, []string{"tcp :443", "tcp :44321", "tcp :80"}) {
		t.Fatalf("default listener behavior changed: %v", requested)
	}
	if listeners.HTTPS == nil || listeners.Plain == nil || listeners.Redirect == nil {
		t.Fatal("default listener missing")
	}
}

// TestListenerFailureClosesPriorPorts prevents partial startup from leaving an
// unexpected listener running when the requested transport cannot start.
func TestListenerFailureClosesPriorPorts(t *testing.T) {
	first, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	calls := 0
	want := errors.New("synthetic listen failure")
	listen := func(network, address string) (net.Listener, error) {
		calls++
		if calls == 1 {
			return first, nil
		}
		return nil, want
	}
	if _, err := openTailnetListeners(listen, 44321, false); !errors.Is(err, want) {
		t.Fatalf("got %v, want the listen failure", err)
	}
	if _, err := first.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("partial startup listener remains open: %v", err)
	}
}
