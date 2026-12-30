package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io/ioutil"
	"time"
	"github.com/quic-go/quic-go"
)

var QUIC_ALPN = []string{"h3"}

const (
	// Packet size limits of quic-go
	QUIC_MIN_PACKET_SIZE = 1200
	QUIC_MAX_PACKET_SIZE = 1452
	// Upper bound for QUIC header, AEAD tag, DATAGRAM frame header,
	// HTTP datagram stream ID and RFC 9484 context ID
	QUIC_OVERHEAD = 48
)

func get_quic_config() *quic.Config {
	// Packets which dont fit into the current QUIC packet size cant be sent. Path MTU
	// discovery only runs while other packets are sent, so if we rely on it a
	// connection with only full sized packets would stall. Start with a packet size
	// which fits the tunnel MTU instead.
	size := cfg.mtu + QUIC_OVERHEAD
	if size > QUIC_MAX_PACKET_SIZE {
		log_warn("MTU %d is too large, packets with more than %d bytes might be dropped",
			cfg.mtu, QUIC_MAX_PACKET_SIZE - QUIC_OVERHEAD)
		size = QUIC_MAX_PACKET_SIZE
	}
	if size < QUIC_MIN_PACKET_SIZE { size = QUIC_MIN_PACKET_SIZE }

	return &quic.Config {
		EnableDatagrams: true,
		KeepAlivePeriod: 20 * time.Second,
		InitialPacketSize: uint16(size),
	}
}

func generateTLSConfig(server bool) *tls.Config {
	tls_config := tls.Config { NextProtos: QUIC_ALPN }

	if (cfg.tls_cert != "" || cfg.tls_key != "") {
		if cfg.tls_cert == "" {
			log_fatal("TLS certificate not configured")
		}
		if cfg.tls_key == "" {
			cfg.tls_key = cfg.tls_cert
		}
		cert, err := tls.LoadX509KeyPair(cfg.tls_cert, cfg.tls_key)
		if err != nil {
			log_fatal("Failed to load TLS certificates: %s", err.Error())
		}
		tls_config.Certificates = []tls.Certificate{cert}
	}

	if cfg.tls_ca == "ignore" {
		tls_config.InsecureSkipVerify = true
	} else if cfg.tls_ca != "" {
		ca_pem, err := ioutil.ReadFile(cfg.tls_ca)
		if err != nil {
			log_fatal("Failed to load CA certificate: %s", err.Error())
		}
		ca_der, _ := pem.Decode(ca_pem)
		ca_cert, err := x509.ParseCertificate(ca_der.Bytes)
		if err != nil {
			log_fatal("Failed to parse CA certificate: %s", err.Error())
		}
		ca_pool := x509.NewCertPool()
		ca_pool.AddCert(ca_cert)
		tls_config.RootCAs = ca_pool
	}

	if cfg.client_auth {
		tls_config.ClientAuth = tls.RequireAndVerifyClientCert
		if tls_config.RootCAs == nil {
			log_fatal("CA must be configured for mutual TLS")
		}
		tls_config.ClientCAs = tls_config.RootCAs
	}

	return &tls_config
}

func GetTLSUser(state *tls.ConnectionState) string {
	if (state == nil || len(state.PeerCertificates) == 0) {
		return ""
	}

	cert := state.PeerCertificates[0]
	if len(cert.EmailAddresses) == 0 {
		return ""
	}
	return cert.EmailAddresses[0]
}
