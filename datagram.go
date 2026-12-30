package main

import (
	"context"

	"github.com/quic-go/quic-go/quicvarint"
)

/*
RFC 9484 HTTP Datagram Payload {
  Context ID (i),
  Payload (..),
}
*/

// Context ID for full IP packets, all others must be negotiated by extensions
const CONTEXT_ID_IP = 0

// ip_datagrammer transports IP packets as RFC 9484 datagrams over an HTTP/3
// stream (*http3.Stream or *http3.RequestStream)
type ip_datagrammer struct {
	str Datagrammer
	unknown_logged bool
}

func (d *ip_datagrammer) SendDatagram(pkt []byte) error {
	data := make([]byte, 0, quicvarint.Len(CONTEXT_ID_IP) + len(pkt))
	data = quicvarint.Append(data, CONTEXT_ID_IP)
	data = append(data, pkt...)
	return d.str.SendDatagram(data)
}

func (d *ip_datagrammer) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	for {
		data, err := d.str.ReceiveDatagram(ctx)
		if err != nil { return nil, err }

		context_id, n, err := quicvarint.Parse(data)
		if err != nil {
			log_debug("Dropping datagram without valid context ID: %s", err.Error())
			continue
		}
		if context_id != CONTEXT_ID_IP {
			// Peers without context ID support send the plain IP packet, which ends up here
			if !d.unknown_logged {
				log_warn("Dropping datagrams with unknown context ID %d, peer might be outdated", context_id)
				d.unknown_logged = true
			}
			continue
		}
		return data[n:], nil
	}
}
