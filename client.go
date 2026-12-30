//go:build client
package main

import (
	"bytes"
	"context"
	"strconv"
	"net"
	"net/netip"
	"net/http"
	"net/url"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

var BUILD_TYPE = "client"

func main() {
	get_client_config()

	if cfg.hostname == "" {
		cfg.hostname = read_stdin("Hostname")
	}
	if cfg.username == "" {
		cfg.username = read_stdin("Username")
	}
	if cfg.password == "" {
		cfg.password = read_stdin("Password")
	}

	if cfg.benchmark {
		go benchmark_server(cfg.netns)
	}

	log_info("Connecting to %s:%d", cfg.hostname, cfg.port);
	Client(cfg.hostname, cfg.port)

	log_info("Waiting for all threads to stop")
	wg.Wait()
	log_info("Exiting")
}

func Client(hostname string, port int) {
	dev := create_tun()

	ctx := context.Background()
	addr := net.JoinHostPort(hostname, strconv.Itoa(port))

	qconn, err := quic.DialAddr(ctx, addr, generateTLSConfig(true), get_quic_config())
	if err != nil { log_fatal("Cant connect: %s", err.Error()) }

	rt := &http3.Transport{ EnableDatagrams: true }
	conn := rt.NewClientConn(qconn)

	reqHdr := http.Header{}
	reqHdr.Set(http3.CapsuleProtocolHeader, "?1")
	req := http.Request{
		Method: http.MethodConnect,
		Header: reqHdr,
		Proto: "connect-ip",
		URL: &url.URL{
			Host: addr,
			Scheme: "https",
			Path: MASQUE_PATH,
		},
	}

	req.SetBasicAuth(cfg.username, cfg.password)

	// Use the request stream directly, as it gives access to HTTP datagrams
	str, err := conn.OpenRequestStream(ctx)
	if err != nil { log_fatal("Cant open request stream: %s", err.Error()) }

	// This waits for the server settings, as required for extended CONNECT
	err = str.SendRequestHeader(&req)
	if err != nil { log_fatal("Failed to send request: %s", err.Error()) }
	if !conn.Settings().EnableDatagrams { log_fatal("Server does not support HTTP datagrams") }

	rsp, err := str.ReadResponse()
	if err != nil { log_fatal("Failed to connect: %s", err.Error()) }

	dump_response(rsp)
	if rsp.StatusCode != http.StatusOK {
		log_err("Failed HTTP request: %d %s", rsp.StatusCode, http.StatusText(rsp.StatusCode))
		qconn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
		return
	}

	wg.Add(1)
	go setup_tunnel(str, dev, qconn.LocalAddr().(*net.UDPAddr).Port)

	<-cfg.done
	qconn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
	dev.Close()
}

func setup_tunnel(str *http3.RequestStream, local Datagrammer, port int) {
	defer wg.Done()
	log_info("Setting up VPN tunnel over stream %d from port %d", str.StreamID(), port)
	var request_id = 1
	var conn *Connection

	log_info("Requesting IP address with id %d", request_id)
	var buf bytes.Buffer
	err := RequestAddress(&buf, request_id, netip.MustParseAddr(cfg.iprequest))
	if err != nil { panic(err) }
	str.Write(buf.Bytes())

	parser := http3.NewCapsuleParser(str)
	for {
		capsule, err := parse_ip_capsule(parser)
		if err != nil { break }
		if capsule == nil { continue }

		switch capsule.typ {
		case ADDRESS_ASSIGN:
			AddConnection(local, capsule.address.Addr(), "")
			conn = AddConnection(&ip_datagrammer{ str: str }, DEFAULT_IP, "")
			conn.port = port
			setup_ip(capsule.address)

		case ROUTE_ADVERTISEMENT:
			if conn == nil {
				log_err("Ignoring route advertisement without address assignment")
				continue;
			}
			conn.routes = append(conn.routes, capsule.address)
			setup_route("add", capsule.address, port)

		default:
			log_warn("Ignoring unsupported capsule %d", capsule.typ)
		}
	}

	if conn != nil {
		log_info("Shutting down VPN connection with rx %s / tx %s",
			get_byte_unit(conn.rx_bytes, 0), get_byte_unit(conn.tx_bytes, 0))
	}
}

