package conf

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/tls"
	"google.golang.org/protobuf/proto"
)

func TestResumptionIsolation(t *testing.T) {
	for _, network := range []string{"xhttp", "raw", "grpc"} {
		var ref proto.Message
		for _, security := range []string{"reality", "tls"} {
			for _, flags := range []string{"", `,"enableSessionResumption":true`} {
				var c StreamConfig
				data := fmt.Sprintf(`{"network":%q,"security":%q,"tlsSettings":{"fingerprint":"chrome","alpn":["h2"]%s},"realitySettings":{"serverName":"example.com","fingerprint":"chrome","password":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"%s}}`, network, security, flags, flags)
				if err := json.Unmarshal([]byte(data), &c); err != nil {
					t.Fatal(err)
				}
				s, err := c.Build()
				if err != nil {
					t.Fatal(network, security, err)
				}
				if len(s.SecuritySettings) != 1 {
					t.Fatal("expected exactly one security config")
				}
				m, err := s.SecuritySettings[0].GetInstance()
				if err != nil {
					t.Fatal(err)
				}
				if security == "reality" {
					r := m.(*reality.Config)
					if flags == "" {
						ref = r
					} else if !proto.Equal(ref, r) {
						t.Fatal("TLS flags changed REALITY", network)
					}
				} else {
					cfg := m.(*tls.Config)
					if cfg.EnableSessionResumption != (flags != "") {
						t.Fatal("unexpected TLS flags")
					}
				}
			}
		}
	}
}
