package main

import (
	"fmt"
	"net"
	"strings"
)

// The API has no authentication, so it is only ever reachable from this host.
var loopbackHosts = map[string]bool{"127.0.0.1": true, "::1": true, "localhost": true}

func checkLoopback(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("-addr %q: %v", addr, err)
	}
	if !loopbackHosts[host] {
		return fmt.Errorf("-addr %q is not a loopback address: drakkar-muninn serves the Muninn database without authentication, so it only listens on 127.0.0.1, ::1 or localhost", addr)
	}
	if port == "" {
		return fmt.Errorf("-addr %q has no port", addr)
	}
	return nil
}

// listenLoopback also checks what localhost actually resolved to.
func listenLoopback(addr string) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	if ta, ok := ln.Addr().(*net.TCPAddr); !ok || !ta.IP.IsLoopback() {
		_ = ln.Close()
		return nil, fmt.Errorf("-addr %q resolved to %s, which is not a loopback address", addr, ln.Addr())
	}
	return ln, nil
}

// loopbackHost checks a request's Host header, which a page from another
// origin cannot set to these names: it refuses DNS-rebinding requests.
func loopbackHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	return loopbackHosts[strings.Trim(host, "[]")]
}
