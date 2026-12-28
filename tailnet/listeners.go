package main

import (
	"errors"
	"net"
	"strconv"
)

// tailnetListeners holds the listener set selected by the operator's policy.
// HTTPS is wrapped in TLS before serving; Plain and Redirect may be absent.
type tailnetListeners struct {
	HTTPS    net.Listener
	Plain    net.Listener
	Redirect net.Listener
}

// Close releases every listener that was successfully opened.
func (l tailnetListeners) Close() error {
	var failures []error
	for _, ln := range []net.Listener{l.HTTPS, l.Plain, l.Redirect} {
		if ln != nil {
			failures = append(failures, ln.Close())
		}
	}
	return errors.Join(failures...)
}

// openTailnetListeners never opens a plaintext or redirect port in HTTPS-only
// mode. The default preserves the helper's original three-listener CLI.
func openTailnetListeners(listen func(string, string) (net.Listener, error), plainPort int, httpsOnly bool) (tailnetListeners, error) {
	var out tailnetListeners
	var err error
	out.HTTPS, err = listen("tcp", ":443")
	if err != nil {
		return tailnetListeners{}, err
	}
	if httpsOnly {
		return out, nil
	}
	out.Plain, err = listen("tcp", ":"+strconv.Itoa(plainPort))
	if err != nil {
		out.Close()
		return tailnetListeners{}, err
	}
	out.Redirect, err = listen("tcp", ":80")
	if err != nil {
		out.Close()
		return tailnetListeners{}, err
	}
	return out, nil
}
