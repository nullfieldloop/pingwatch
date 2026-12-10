package main

import (
	"testing"

	"gitlab.com/nullfieldloop/pingwatch/internal/config"
)

func TestHealthcheckURL(t *testing.T) {
	cases := []struct {
		in   config.Listeners
		want string
		err  bool
	}{
		{config.Listeners{ListenAddr: ":8080", TLSEnabled: true, TLSListenAddr: ":8443"}, "http://127.0.0.1:8080/healthz", false},
		{config.Listeners{ListenAddr: "0.0.0.0:9090"}, "http://127.0.0.1:9090/healthz", false},
		{config.Listeners{ListenAddr: "[::]:8080"}, "http://127.0.0.1:8080/healthz", false},
		{config.Listeners{ListenAddr: "10.0.0.5:8080"}, "http://10.0.0.5:8080/healthz", false},
		{config.Listeners{TLSEnabled: true, TLSListenAddr: ":8443"}, "https://127.0.0.1:8443/healthz", false},
		{config.Listeners{}, "", true},
		{config.Listeners{ListenAddr: "bogus"}, "", true},
	}
	for _, c := range cases {
		got, err := healthcheckURL(c.in)
		if (err != nil) != c.err || got != c.want {
			t.Errorf("healthcheckURL(%+v) = %q, %v; want %q (err=%v)", c.in, got, err, c.want, c.err)
		}
	}
}
