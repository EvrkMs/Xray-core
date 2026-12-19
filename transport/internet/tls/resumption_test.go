package tls

import (
	std "crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"
	"weak"
)

func TestResumptionCacheLifetime(t *testing.T) {
	key := func() weak.Pointer[Config] {
		owner := &Config{EnableSessionResumption: true}
		var wg sync.WaitGroup
		var caches [32]any
		for i := range caches {
			wg.Go(func() { caches[i] = sessionCacheFor(owner) })
		}
		wg.Wait()
		for _, cache := range caches {
			if cache != caches[0] {
				t.Fatal("concurrent dials created different caches")
			}
		}
		return weak.Make(owner)
	}()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		runtime.GC()
		if _, ok := sessionCaches.Load(key); !ok {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("cache still registered after its owner was collected")
}

func TestUTLSResumption(t *testing.T) {
	fixture := httptest.NewTLSServer(nil)
	defer fixture.Close()
	roots := x509.NewCertPool()
	roots.AddCert(fixture.Certificate())
	for _, enabled := range []bool{false, true} {
		t.Run(fmt.Sprintf("enabled=%t", enabled), func(t *testing.T) {
			c := &Config{ServerName: "example.com", Fingerprint: "chrome", NextProtocol: []string{"h2"}, EnableSessionResumption: enabled}
			fresh := func(owner *Config) *std.Config { cfg := owner.GetTLSConfig(); cfg.RootCAs = roots; return cfg }
			cfg := fresh(c)
			other := &Config{ServerName: c.ServerName, Fingerprint: c.Fingerprint, NextProtocol: c.NextProtocol, EnableSessionResumption: enabled}
			server := &std.Config{Certificates: fixture.TLS.Certificates, MinVersion: std.VersionTLS13, NextProtos: []string{"h2"}}
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			for i, client := range []*std.Config{cfg, fresh(c), fresh(other), cfg.Clone(), fresh(c)} {
				if i == 3 {
					// A rotated server key must trigger a full handshake and a new ticket.
					server.SetSessionTicketKeys([][32]byte{{1}})
				}
				var offered, issued, resumed bool
				server.GetConfigForClient = func(hello *std.ClientHelloInfo) (*std.Config, error) {
					offered = slices.Contains(hello.Extensions, uint16(41))
					return nil, nil
				}
				server.WrapSession = func(cs std.ConnectionState, s *std.SessionState) ([]byte, error) {
					issued = true
					return server.EncryptTicket(cs, s)
				}
				done := make(chan error, 1)
				go func() {
					raw, e := ln.Accept()
					if e != nil {
						done <- e
						return
					}
					defer raw.Close()
					raw.SetDeadline(time.Now().Add(5 * time.Second))
					conn := std.Server(raw, server)
					_, e = conn.Write([]byte{1})
					resumed = conn.ConnectionState().DidResume
					done <- e
				}()
				raw, e := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
				if e != nil {
					t.Fatal(e)
				}
				raw.SetDeadline(time.Now().Add(5 * time.Second))
				conn := UClient(raw, client, GetFingerprint(c.Fingerprint)).(*UConn)
				_, e = io.ReadFull(conn, make([]byte, 1))
				raw.Close()
				se := <-done
				if e != nil || se != nil {
					t.Fatalf("client %v server %v", e, se)
				}
				state := conn.ConnectionState()
				wantOffer := enabled && (i == 1 || i == 3 || i == 4)
				want := wantOffer && i != 3
				t.Logf("connection=%d ticket=%t PSK=%t resumed=%t ALPN=%s", i+1, issued, offered, resumed, state.NegotiatedProtocol)
				if offered != wantOffer || resumed != want || state.DidResume != want || state.NegotiatedProtocol != "h2" || (!issued && enabled && i == 0) {
					t.Fatal("unexpected session state")
				}
			}
		})
	}
}
