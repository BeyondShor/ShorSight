package main

import (
	"crypto/mlkem"
	"crypto/tls"
	"net/http"
)

func server() *http.Server {
	return &http.Server{TLSConfig: &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP384},
		CipherSuites:     []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384},
	}}
}

func newKey() (*mlkem.DecapsulationKey768, error) { return mlkem.GenerateKey768() }
