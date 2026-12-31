// Cross-implementation wire interoperability suite exercising `velumd` against three independent
// stacks over loopback `127.0.0.1` ephemeral ports:
//
//  1. Authoritative Rust Shadowsocks server (`velum-interop-ssserver`, built on official
//     `shadowsocks-service` 1.25): serves all 6 supported ciphers (`aes-128-gcm`, `aes-256-gcm`,
//     `chacha20-ietf-poly1305`, `2022-blake3-aes-128-gcm` + SIP023 EIH, `2022-blake3-aes-256-gcm`
//     + SIP023 EIH, and `2022-blake3-chacha20-poly1305`) with `mode: "tcp_and_udp"`. `velumd`
//     relays HTTP/1.1 echo, TCP echo with FIN half-close, and multi-size UDP echo end-to-end.
//  2. Go `sing-box` cross-language server and upstream client: serves secondary SS-2022 + EIH
//     inbounds (including the `route-options` port-443 loopback DC redirect), and drives `velumd`'s
//     `http-listen` and `socks5-listen` via `sing-box`'s `http` and `socks` (SOCKS5) outbounds for
//     TCP, HTTP/1.1, and UDP traffic.
//  3. Independent third-party Go Telegram MTProto client (`github.com/gotd/td` `dcs.MTProxy`):
//     exercises all three MTProto secret modes (`Standard` 16B, `PaddedDd` `dd`, and `FakeTlsEe`
//     `ee` with uTLS Chrome ClientHello and `ServerHello.random` HMAC verification) end-to-end
//     through `velumd` -> `sing-box` SS-2022 -> loopback mock Telegram DC speaking `gotd/td`'s
//     `codec.PaddedIntermediate`, alongside raw Fake-TLS replay and wrong-SNI rejection checks.
package singbox

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/gotd/td/bin"
	"github.com/gotd/td/proto/codec"
	"github.com/gotd/td/telegram/dcs"
)

const (
	// Compiled `velumd` binary under test. Defaults to `../../../target/debug/velumd`.
	envVelumdBinary = "VELUMD_BINARY"

	// Compiled standalone official Rust `velum-interop-ssserver` binary. Defaults to
	// `../ssserver/target/debug/velum-interop-ssserver` and auto-builds if absent.
	envSSServerBinary = "VELUM_SSSERVER_BINARY"

	// Pinned sing-box main package built from this module's go.mod and go.sum.
	singBoxPackage = "github.com/sagernet/sing-box/cmd/sing-box"

	// Cover domain embedded in the test Telegram MTProto `ee` Fake-TLS secret (RFC 2606).
	mtprotoCoverDomain = "example.com"

	// Domain explicitly mapped to `REJECT` in the generated Velum profile (RFC 2606).
	rejectedDomain = "blocked.example.test"

	// Bound on any single loopback network exchange.
	exchangeTimeout = 10 * time.Second

	// Bound on process startup and listener readiness.
	startTimeout = 30 * time.Second
)

// cipherSpec describes one Shadowsocks server instance (hosted either by official Rust
// `velum-interop-ssserver` or by Go `sing-box`) and the matching `[Proxy]` entry in `velumd`.
type cipherSpec struct {
	name       string
	backend    string // "ssserver-rust" or "sing-box"
	method     string
	password   string // Server password (or server iPSK when eihUserPSK != "").
	eihUserPSK string // Non-empty for SS-2022 multi-user EIH (`velumd` receives `iPSK:uPSK`).
	tag        byte   // Per-cipher echo tag byte distinguishing replies.
	port       int
	tcpTarget  *net.TCPAddr
	httpTarget *net.TCPAddr
	udpTarget  *net.UDPAddr
}

func (c cipherSpec) velumPassword() string {
	if c.eihUserPSK != "" {
		return c.password + ":" + c.eihUserPSK
	}
	return c.password
}

// managedProc tracks a subprocess started by the fixture together with its combined log output.
type managedProc struct {
	name   string
	cmd    *exec.Cmd
	log    *syncBuffer
	exited chan struct{}
}

func (p *managedProc) stop() {
	if p == nil || p.cmd == nil || p.cmd.Process == nil {
		return
	}
	_ = p.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-p.exited:
	case <-time.After(5 * time.Second):
		_ = p.cmd.Process.Kill()
		<-p.exited
	}
}

// interopFixture holds the long-lived loopback servers, official Rust `velum-interop-ssserver`,
// Go `sing-box` server, primary `velumd`, and upstream `sing-box` client shared across tests.
type interopFixture struct {
	work             string
	velumdBin        string
	ciphers          []cipherSpec
	cipherByName     map[string]cipherSpec
	velumHTTPAddr    string
	velumSOCKS5Addr  string
	velumMTProtoAddr string
	sbClientHTTPAddr string
	sbClientSocks5   string
	mtprotoKey       [16]byte
	mtprotoEeRaw     []byte
	mockDCAddr       *net.TCPAddr

	ssServer *managedProc
	sbServer *managedProc
	velumd   *managedProc
	sbClient *managedProc

	closers []io.Closer
}

func (f *interopFixture) shutdown(dumpLogs bool) {
	if f == nil {
		return
	}
	f.sbClient.stop()
	f.velumd.stop()
	f.sbServer.stop()
	f.ssServer.stop()
	for _, c := range f.closers {
		_ = c.Close()
	}
	if dumpLogs {
		for _, proc := range []*managedProc{f.ssServer, f.sbServer, f.velumd, f.sbClient} {
			if proc != nil {
				fmt.Fprintf(os.Stderr, "--- %s log ---\n%s--- end of %s log ---\n",
					proc.name, proc.log.String(), proc.name)
			}
		}
	}
	_ = os.RemoveAll(f.work)
}

var (
	setupOnce sync.Once
	sharedFix *interopFixture
	setupErr  error
)

// TestMain tears down all subprocesses after the suite finishes and prints their logs when any
// test failed.
func TestMain(m *testing.M) {
	code := m.Run()
	if sharedFix != nil {
		sharedFix.shutdown(code != 0)
	}
	os.Exit(code)
}

// getFixture builds `sing-box` (and `velum-interop-ssserver` if not prebuilt) and launches all
// shared loopback fixtures once for the package.
func getFixture(t *testing.T) *interopFixture {
	t.Helper()
	setupOnce.Do(func() {
		sharedFix, setupErr = startFixture()
	})
	if setupErr != nil {
		t.Fatalf("starting interop fixture: %v", setupErr)
	}
	return sharedFix
}

// --- fixture bootstrap -------------------------------------------------------

func resolveVelumdBinary() (string, error) {
	binPath := os.Getenv(envVelumdBinary)
	if binPath == "" {
		binPath = filepath.Join("..", "..", "..", "target", "debug", "velumd")
	}
	abs, err := filepath.Abs(binPath)
	if err != nil {
		return "", fmt.Errorf("resolving %s=%q: %w", envVelumdBinary, binPath, err)
	}
	info, err := os.Stat(abs)
	if err != nil {
		return "", fmt.Errorf("velumd binary not found at %s (set %s or run `cargo build --bin velumd`): %w",
			abs, envVelumdBinary, err)
	}
	if info.IsDir() {
		return "", fmt.Errorf("velumd binary path %s is a directory", abs)
	}
	return abs, nil
}

func resolveOrBuildSSServerBinary() (string, error) {
	if envPath := os.Getenv(envSSServerBinary); envPath != "" {
		abs, err := filepath.Abs(envPath)
		if err != nil {
			return "", fmt.Errorf("resolving %s=%q: %w", envSSServerBinary, envPath, err)
		}
		info, err := os.Stat(abs)
		if err != nil || info.IsDir() {
			return "", fmt.Errorf("%s=%q is not an executable file: %v", envSSServerBinary, abs, err)
		}
		return abs, nil
	}

	defaultBin, err := filepath.Abs(filepath.Join("..", "ssserver", "target", "debug", "velum-interop-ssserver"))
	if err != nil {
		return "", err
	}
	if info, statErr := os.Stat(defaultBin); statErr == nil && !info.IsDir() {
		return defaultBin, nil
	}

	manifest, err := filepath.Abs(filepath.Join("..", "ssserver", "Cargo.toml"))
	if err != nil {
		return "", err
	}
	build := exec.Command("cargo", "build", "--locked", "--manifest-path", manifest)
	if out, buildErr := build.CombinedOutput(); buildErr != nil {
		return "", fmt.Errorf("cargo build %s: %v\n%s", manifest, buildErr, out)
	}
	return defaultBin, nil
}

func randomBase64Key(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(buf), nil
}

// freePort finds an unprivileged loopback port free on both TCP and UDP.
func freePort() (int, error) {
	for range 64 {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return 0, err
		}
		port := ln.Addr().(*net.TCPAddr).Port
		pc, err := net.ListenPacket("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		_ = ln.Close()
		if err == nil {
			_ = pc.Close()
			return port, nil
		}
	}
	return 0, errors.New("no loopback port free for both TCP and UDP")
}

func startProcess(name, binary string, args ...string) (*managedProc, error) {
	p := &managedProc{
		name:   name,
		cmd:    exec.Command(binary, args...),
		log:    &syncBuffer{},
		exited: make(chan struct{}),
	}
	p.cmd.Stdout = p.log
	p.cmd.Stderr = p.log
	if err := p.cmd.Start(); err != nil {
		return nil, fmt.Errorf("starting %s: %w", name, err)
	}
	go func() {
		_ = p.cmd.Wait()
		close(p.exited)
	}()
	return p, nil
}

func waitTCPListeners(proc *managedProc, addrs ...string) error {
	deadline := time.Now().Add(startTimeout)
	for _, addr := range addrs {
		for {
			conn, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
			if err == nil {
				_ = conn.Close()
				break
			}
			select {
			case <-proc.exited:
				return fmt.Errorf("%s exited while waiting for %s:\n%s", proc.name, addr, proc.log.String())
			default:
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("%s did not open %s within %s:\n%s", proc.name, addr, startTimeout, proc.log.String())
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	return nil
}

func startFixture() (_ *interopFixture, err error) {
	velumdBin, err := resolveVelumdBinary()
	if err != nil {
		return nil, err
	}
	ssServerBin, err := resolveOrBuildSSServerBinary()
	if err != nil {
		return nil, err
	}

	work, err := os.MkdirTemp("", "velum-singbox-interop-")
	if err != nil {
		return nil, err
	}
	f := &interopFixture{
		work:         work,
		velumdBin:    velumdBin,
		cipherByName: make(map[string]cipherSpec),
	}
	defer func() {
		if err != nil {
			f.shutdown(false)
		}
	}()

	singBoxBin := filepath.Join(work, "sing-box")
	build := exec.Command("go", "build", "-o", singBoxBin, singBoxPackage)
	if out, buildErr := build.CombinedOutput(); buildErr != nil {
		return nil, fmt.Errorf("go build %s: %v\n%s", singBoxPackage, buildErr, out)
	}

	// Generate fresh random keys for every SS-2022 cipher and the Telegram MTProto `ee` secret.
	rustIPSK16, err := randomBase64Key(16)
	if err != nil {
		return nil, err
	}
	rustUPSK16, err := randomBase64Key(16)
	if err != nil {
		return nil, err
	}
	rustIPSK32, err := randomBase64Key(32)
	if err != nil {
		return nil, err
	}
	rustUPSK32, err := randomBase64Key(32)
	if err != nil {
		return nil, err
	}
	rustChaCha32, err := randomBase64Key(32)
	if err != nil {
		return nil, err
	}
	sbIPSK16, err := randomBase64Key(16)
	if err != nil {
		return nil, err
	}
	sbUPSK16, err := randomBase64Key(16)
	if err != nil {
		return nil, err
	}
	sbAes32, err := randomBase64Key(32)
	if err != nil {
		return nil, err
	}
	if _, err = rand.Read(f.mtprotoKey[:]); err != nil {
		return nil, err
	}
	f.mtprotoEeRaw = append([]byte{0xee}, f.mtprotoKey[:]...)
	f.mtprotoEeRaw = append(f.mtprotoEeRaw, []byte(mtprotoCoverDomain)...)

	specs := []cipherSpec{
		// Primary authoritative official Rust `shadowsocks-service` server covering all 6 ciphers.
		{
			name:     "ssrust-aead-aes128",
			backend:  "ssserver-rust",
			method:   "aes-128-gcm",
			password: "velum-interop-rust-aes128-password",
			tag:      0xA1,
		},
		{
			name:     "ssrust-aead-aes256",
			backend:  "ssserver-rust",
			method:   "aes-256-gcm",
			password: "velum-interop-rust-aes256-password",
			tag:      0xA2,
		},
		{
			name:     "ssrust-aead-chacha20",
			backend:  "ssserver-rust",
			method:   "chacha20-ietf-poly1305",
			password: "velum-interop-rust-chacha20-password",
			tag:      0xA3,
		},
		{
			name:       "ssrust-2022-aes128-eih",
			backend:    "ssserver-rust",
			method:     "2022-blake3-aes-128-gcm",
			password:   rustIPSK16,
			eihUserPSK: rustUPSK16,
			tag:        0xA4,
		},
		{
			name:       "ssrust-2022-aes256-eih",
			backend:    "ssserver-rust",
			method:     "2022-blake3-aes-256-gcm",
			password:   rustIPSK32,
			eihUserPSK: rustUPSK32,
			tag:        0xA5,
		},
		{
			name:     "ssrust-2022-chacha20",
			backend:  "ssserver-rust",
			method:   "2022-blake3-chacha20-poly1305",
			password: rustChaCha32,
			tag:      0xA6,
		},
		// Secondary cross-language Go `sing-box` SS-2022 servers (including DC route override).
		{
			name:       "singbox-2022-aes128-eih",
			backend:    "sing-box",
			method:     "2022-blake3-aes-128-gcm",
			password:   sbIPSK16,
			eihUserPSK: sbUPSK16,
			tag:        0xB1,
		},
		{
			name:     "singbox-2022-aes256",
			backend:  "sing-box",
			method:   "2022-blake3-aes-256-gcm",
			password: sbAes32,
			tag:      0xB2,
		},
	}

	// Start dedicated loopback TCP, HTTP, and UDP echo targets per Shadowsocks server entry so
	// Velum `DEST-PORT` rules route every cipher cleanly inside a single `velumd` instance.
	for i := range specs {
		p, portErr := freePort()
		if portErr != nil {
			return nil, portErr
		}
		specs[i].port = p

		tcpAddr, tcpCloser, tcpErr := startTCPEchoTarget(specs[i].tag, []byte("velum-eof-ack"))
		if tcpErr != nil {
			return nil, tcpErr
		}
		f.closers = append(f.closers, tcpCloser)
		specs[i].tcpTarget = tcpAddr

		httpAddr, httpCloser, httpErr := startHTTPEchoTarget(specs[i].name)
		if httpErr != nil {
			return nil, httpErr
		}
		f.closers = append(f.closers, httpCloser)
		specs[i].httpTarget = httpAddr

		udpAddr, udpCloser, udpErr := startUDPEchoTarget(specs[i].tag)
		if udpErr != nil {
			return nil, udpErr
		}
		f.closers = append(f.closers, udpCloser)
		specs[i].udpTarget = udpAddr

		f.cipherByName[specs[i].name] = specs[i]
	}
	f.ciphers = specs

	// Start the loopback mock Telegram DC speaking `gotd/td` `PaddedIntermediate` over outbound
	// `obfuscated2` AES-256-CTR.
	mockDCAddr, mockDCCloser, err := startMockTelegramDC(1)
	if err != nil {
		return nil, err
	}
	f.closers = append(f.closers, mockDCCloser)
	f.mockDCAddr = mockDCAddr

	// 1. Start the official Rust `velum-interop-ssserver` hosting all 6 Shadowsocks ciphers.
	var ssRustServers []map[string]any
	var ssRustAddrs []string
	for _, spec := range f.ciphers {
		if spec.backend != "ssserver-rust" {
			continue
		}
		entry := map[string]any{
			"server":      "127.0.0.1",
			"server_port": spec.port,
			"method":      spec.method,
			"password":    spec.password,
			"mode":        "tcp_and_udp",
		}
		if spec.eihUserPSK != "" {
			entry["users"] = []map[string]any{
				{"name": "velum-user", "password": spec.eihUserPSK},
			}
		}
		ssRustServers = append(ssRustServers, entry)
		ssRustAddrs = append(ssRustAddrs, net.JoinHostPort("127.0.0.1", strconv.Itoa(spec.port)))
	}
	ssRustCfgPath := filepath.Join(work, "ssserver-rust.json")
	if err = writeJSONFile(ssRustCfgPath, map[string]any{"servers": ssRustServers}); err != nil {
		return nil, err
	}
	f.ssServer, err = startProcess("velum-interop-ssserver", ssServerBin, ssRustCfgPath)
	if err != nil {
		return nil, err
	}
	if err = waitTCPListeners(f.ssServer, ssRustAddrs...); err != nil {
		return nil, err
	}

	// 2. Start `sing-box` in secondary SS-2022 server role + Telegram DC port-443 loopback override.
	var sbServerInbounds []map[string]any
	var sbServerAddrs []string
	for _, spec := range f.ciphers {
		if spec.backend != "sing-box" {
			continue
		}
		inb := map[string]any{
			"type":        "shadowsocks",
			"tag":         spec.name,
			"listen":      "127.0.0.1",
			"listen_port": spec.port,
			"method":      spec.method,
			"password":    spec.password,
		}
		if spec.eihUserPSK != "" {
			inb["users"] = []map[string]any{
				{"name": "velum-user", "password": spec.eihUserPSK},
			}
		}
		sbServerInbounds = append(sbServerInbounds, inb)
		sbServerAddrs = append(sbServerAddrs, net.JoinHostPort("127.0.0.1", strconv.Itoa(spec.port)))
	}
	sbServerCfg := map[string]any{
		"log":      map[string]any{"level": "debug", "timestamp": true},
		"inbounds": sbServerInbounds,
		"outbounds": []map[string]any{
			{"type": "direct", "tag": "direct"},
		},
		"route": map[string]any{
			"rules": []map[string]any{
				{
					// Redirect Telegram DC port 443 traffic arriving over `singbox-2022-aes256`
					// to our loopback mock Telegram DC so no external IP is ever dialed.
					"inbound":          []string{"singbox-2022-aes256"},
					"port":             []int{443},
					"action":           "route-options",
					"override_address": "127.0.0.1",
					"override_port":    f.mockDCAddr.Port,
				},
			},
			"final": "direct",
		},
	}
	sbServerCfgPath := filepath.Join(work, "singbox-server.json")
	if err = writeJSONFile(sbServerCfgPath, sbServerCfg); err != nil {
		return nil, err
	}
	f.sbServer, err = startProcess("sing-box-server", singBoxBin, "run", "-c", sbServerCfgPath)
	if err != nil {
		return nil, err
	}
	if err = waitTCPListeners(f.sbServer, sbServerAddrs...); err != nil {
		return nil, err
	}

	// 3. Write and start primary `velumd` pointing at all 8 Shadowsocks backends (6 Rust + 2 Go).
	velumHTTPPort, err := freePort()
	if err != nil {
		return nil, err
	}
	velumSOCKS5Port, err := freePort()
	if err != nil {
		return nil, err
	}
	velumMTProtoPort, err := freePort()
	if err != nil {
		return nil, err
	}
	f.velumHTTPAddr = net.JoinHostPort("127.0.0.1", strconv.Itoa(velumHTTPPort))
	f.velumSOCKS5Addr = net.JoinHostPort("127.0.0.1", strconv.Itoa(velumSOCKS5Port))
	f.velumMTProtoAddr = net.JoinHostPort("127.0.0.1", strconv.Itoa(velumMTProtoPort))

	var conf strings.Builder
	conf.WriteString("[General]\n")
	fmt.Fprintf(&conf, "http-listen = %s\n", f.velumHTTPAddr)
	fmt.Fprintf(&conf, "socks5-listen = %s\n", f.velumSOCKS5Addr)
	fmt.Fprintf(&conf, "mtproto-listen = %s\n", f.velumMTProtoAddr)
	fmt.Fprintf(&conf, "mtproto-secret = %s\n", hex.EncodeToString(f.mtprotoEeRaw))
	conf.WriteString("vif-lockdown = false\n")
	conf.WriteString("\n[Proxy]\n")
	for _, spec := range f.ciphers {
		fmt.Fprintf(&conf, "%s = ss, 127.0.0.1, %d, encrypt-method=%s, password=%s, udp-relay=true\n",
			spec.name, spec.port, spec.method, spec.velumPassword())
	}
	conf.WriteString("\n[Rule]\n")
	for _, spec := range f.ciphers {
		fmt.Fprintf(&conf, "DEST-PORT, %d, %s\n", spec.tcpTarget.Port, spec.name)
		fmt.Fprintf(&conf, "DEST-PORT, %d, %s\n", spec.httpTarget.Port, spec.name)
		fmt.Fprintf(&conf, "DEST-PORT, %d, %s\n", spec.udpTarget.Port, spec.name)
	}
	fmt.Fprintf(&conf, "DOMAIN, %s, REJECT\n", rejectedDomain)
	conf.WriteString("FINAL, singbox-2022-aes256\n")

	velumConfPath := filepath.Join(work, "velum.conf")
	if err = os.WriteFile(velumConfPath, []byte(conf.String()), 0o600); err != nil {
		return nil, err
	}
	stateDir := filepath.Join(work, "state")
	if err = os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, err
	}
	controlSock := filepath.Join(work, "velumd.sock")

	f.velumd, err = startProcess(
		"velumd",
		velumdBin,
		"--config", velumConfPath,
		"--control-socket", controlSock,
		"--state-dir", stateDir,
	)
	if err != nil {
		return nil, err
	}
	if err = waitTCPListeners(f.velumd, f.velumHTTPAddr, f.velumSOCKS5Addr, f.velumMTProtoAddr); err != nil {
		return nil, err
	}

	// 4. Start `sing-box` in upstream client role targeting `velumd` HTTP and SOCKS5 inbounds.
	sbClientHTTPPort, err := freePort()
	if err != nil {
		return nil, err
	}
	sbClientSocksPort, err := freePort()
	if err != nil {
		return nil, err
	}
	f.sbClientHTTPAddr = net.JoinHostPort("127.0.0.1", strconv.Itoa(sbClientHTTPPort))
	f.sbClientSocks5 = net.JoinHostPort("127.0.0.1", strconv.Itoa(sbClientSocksPort))

	sbClientCfg := map[string]any{
		"log": map[string]any{"level": "debug", "timestamp": true},
		"inbounds": []map[string]any{
			{
				"type":        "socks",
				"tag":         "in-velum-http",
				"listen":      "127.0.0.1",
				"listen_port": sbClientHTTPPort,
			},
			{
				"type":        "socks",
				"tag":         "in-velum-socks5",
				"listen":      "127.0.0.1",
				"listen_port": sbClientSocksPort,
			},
		},
		"outbounds": []map[string]any{
			{
				"type":        "http",
				"tag":         "out-velum-http",
				"server":      "127.0.0.1",
				"server_port": velumHTTPPort,
			},
			{
				"type":        "socks",
				"tag":         "out-velum-socks5",
				"server":      "127.0.0.1",
				"server_port": velumSOCKS5Port,
				"version":     "5",
			},
		},
		"route": map[string]any{
			"rules": []map[string]any{
				{"inbound": []string{"in-velum-http"}, "outbound": "out-velum-http"},
				{"inbound": []string{"in-velum-socks5"}, "outbound": "out-velum-socks5"},
			},
			"final": "out-velum-socks5",
		},
	}
	sbClientCfgPath := filepath.Join(work, "singbox-client.json")
	if err = writeJSONFile(sbClientCfgPath, sbClientCfg); err != nil {
		return nil, err
	}
	f.sbClient, err = startProcess("sing-box-client", singBoxBin, "run", "-c", sbClientCfgPath)
	if err != nil {
		return nil, err
	}
	if err = waitTCPListeners(f.sbClient, f.sbClientHTTPAddr, f.sbClientSocks5); err != nil {
		return nil, err
	}

	return f, nil
}

// startTemporaryMtProtoVelumd spawns an isolated short-lived `velumd` instance with `secretHex`
// routing `FINAL` through the shared `singbox-2022-aes256` backend so `Standard` and `PaddedDd`
// MTProto secret modes are tested end-to-end alongside the shared `FakeTlsEe` instance.
func (f *interopFixture) startTemporaryMtProtoVelumd(t *testing.T, label, secretHex string) string {
	t.Helper()
	port, err := freePort()
	if err != nil {
		t.Fatalf("allocating port for %s velumd: %v", label, err)
	}
	mtprotoAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	sbSpec := f.cipherByName["singbox-2022-aes256"]

	// Use `/tmp` directly so the `AF_UNIX` control socket path always stays well below Darwin's
	// 104-byte `SUN_LEN` ceiling regardless of `TMPDIR` or long subtest names.
	dir, err := os.MkdirTemp("/tmp", "velum-mt-"+label+"-")
	if err != nil {
		t.Fatalf("creating short temp dir for %s velumd: %v", label, err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	conf := fmt.Sprintf(`[General]
mtproto-listen = %s
mtproto-secret = %s
vif-lockdown = false

[Proxy]
%s = ss, 127.0.0.1, %d, encrypt-method=%s, password=%s, udp-relay=true

[Rule]
FINAL, %s
`, mtprotoAddr, secretHex, sbSpec.name, sbSpec.port, sbSpec.method, sbSpec.velumPassword(), sbSpec.name)

	confPath := filepath.Join(dir, "velum.conf")
	if err := os.WriteFile(confPath, []byte(conf), 0o600); err != nil {
		t.Fatalf("writing %s velumd config: %v", label, err)
	}
	stateDir := filepath.Join(dir, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatalf("creating %s state dir: %v", label, err)
	}
	sockPath := filepath.Join(dir, "velumd.sock")

	proc, err := startProcess(
		"velumd-"+label,
		f.velumdBin,
		"--config", confPath,
		"--control-socket", sockPath,
		"--state-dir", stateDir,
	)
	if err != nil {
		t.Fatalf("starting %s velumd: %v", label, err)
	}
	t.Cleanup(func() {
		proc.stop()
		if t.Failed() {
			t.Logf("--- %s log ---\n%s--- end of %s log ---", proc.name, proc.log.String(), proc.name)
		}
	})
	if err := waitTCPListeners(proc, mtprotoAddr); err != nil {
		t.Fatalf("waiting for %s velumd: %v", label, err)
	}
	return mtprotoAddr
}

func writeJSONFile(path string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o600)
}

// --- loopback targets --------------------------------------------------------

func startTCPEchoTarget(tag byte, afterEOF []byte) (*net.TCPAddr, io.Closer, error) {
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, nil, err
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				buf := make([]byte, 32*1024)
				for {
					n, rerr := conn.Read(buf)
					if n > 0 {
						if _, werr := conn.Write(append([]byte{tag}, buf[:n]...)); werr != nil {
							return
						}
					}
					if errors.Is(rerr, io.EOF) {
						if len(afterEOF) > 0 {
							_, _ = conn.Write(append([]byte{tag}, afterEOF...))
						}
						return
					}
					if rerr != nil {
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr), ln, nil
}

func startHTTPEchoTarget(label string) (*net.TCPAddr, io.Closer, error) {
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, nil, err
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = fmt.Fprintf(w, "echo:%s:%s", label, r.URL.Path)
		}),
	}
	go func() {
		_ = srv.Serve(ln)
	}()
	return ln.Addr().(*net.TCPAddr), srv, nil
}

func startUDPEchoTarget(tag byte) (*net.UDPAddr, io.Closer, error) {
	sock, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, nil, err
	}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := sock.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if _, err := sock.WriteToUDP(append([]byte{tag}, buf[:n]...), from); err != nil {
				return
			}
		}
	}()
	return sock.LocalAddr().(*net.UDPAddr), sock, nil
}

// startMockTelegramDC accepts un-secreted outbound `obfuscated2` connections from `velumd`
// (relayed through `sing-box` SS-2022), verifies the signed `dc_id` and negotiated MTProto codec
// tag (`0xdddddddd`, `0xeeeeeeee`, or `0xefefefef`), and echoes MTProto frames using `gotd/td`'s
// matching transport codec with an 8-byte `dc<id>-ack:` prefix.
func startMockTelegramDC(expectedDC int16) (*net.TCPAddr, io.Closer, error) {
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, nil, err
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveMockTelegramDCConn(conn, expectedDC)
		}
	}()
	return ln.Addr().(*net.TCPAddr), ln, nil
}

func serveMockTelegramDCConn(conn net.Conn, expectedDC int16) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(exchangeTimeout))

	var init [64]byte
	if _, err := io.ReadFull(conn, init[:]); err != nil {
		return
	}

	// Outbound proxy->DC `obfuscated2` uses raw keys/IVs without a secret hash.
	decBlock, err := aes.NewCipher(init[8:40])
	if err != nil {
		return
	}
	decStream := cipher.NewCTR(decBlock, init[40:56])

	var rev48 [48]byte
	for i := range 48 {
		rev48[i] = init[55-i]
	}
	encBlock, err := aes.NewCipher(rev48[0:32])
	if err != nil {
		return
	}
	encStream := cipher.NewCTR(encBlock, rev48[32:48])

	// Decrypt all 64 header bytes to advance `decStream` past the init frame.
	var decrypted [64]byte
	decStream.XORKeyStream(decrypted[:], init[:])

	var cdc codec.Codec
	switch {
	case bytes.Equal(decrypted[56:60], codec.PaddedIntermediateClientStart[:]):
		cdc = codec.PaddedIntermediate{}
	case bytes.Equal(decrypted[56:60], codec.IntermediateClientStart[:]):
		cdc = codec.Intermediate{}
	case bytes.Equal(decrypted[56:60], []byte{0xef, 0xef, 0xef, 0xef}):
		cdc = codec.Abridged{}
	default:
		return
	}

	dcID := int16(binary.LittleEndian.Uint16(decrypted[60:62]))
	if dcID != expectedDC {
		return
	}

	reader := cipher.StreamReader{S: decStream, R: conn}
	writer := cipher.StreamWriter{S: encStream, W: conn}

	prefix := []byte(fmt.Sprintf("dc%d-ack:", dcID))
	var inBuf, outBuf bin.Buffer
	for {
		inBuf.Reset()
		if err := cdc.Read(reader, &inBuf); err != nil {
			return
		}
		outBuf.Reset()
		outBuf.Put(prefix)
		outBuf.Put(inBuf.Buf)
		if err := cdc.Write(writer, &outBuf); err != nil {
			return
		}
	}
}

// --- HTTP CONNECT and RFC 1928 SOCKS5 helpers --------------------------------

const socksSucceeded = 0x00

func httpConnect(t *testing.T, proxyAddr, targetHost string, targetPort int) (*net.TCPConn, int) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr, exchangeTimeout)
	if err != nil {
		t.Fatalf("dialing HTTP proxy %s: %v", proxyAddr, err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(exchangeTimeout))

	authority := net.JoinHostPort(targetHost, strconv.Itoa(targetPort))
	req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", authority, authority)
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatalf("writing HTTP CONNECT to %s: %v", proxyAddr, err)
	}
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("reading HTTP CONNECT status from %s: %v", proxyAddr, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("reading HTTP CONNECT headers from %s: %v", proxyAddr, err)
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	fields := strings.Fields(statusLine)
	if len(fields) < 2 {
		t.Fatalf("malformed HTTP CONNECT status line %q", statusLine)
	}
	statusCode, err := strconv.Atoi(fields[1])
	if err != nil {
		t.Fatalf("parsing HTTP CONNECT status %q: %v", statusLine, err)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn.(*net.TCPConn), statusCode
}

func httpGetOverConnect(t *testing.T, proxyAddr string, target *net.TCPAddr, path string) string {
	t.Helper()
	conn, status := httpConnect(t, proxyAddr, target.IP.String(), target.Port)
	if status != http.StatusOK {
		t.Fatalf("HTTP CONNECT to %s via %s returned %d, want 200", target, proxyAddr, status)
	}
	_ = conn.SetDeadline(time.Now().Add(exchangeTimeout))
	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", path, target)
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatalf("writing HTTP GET over tunnel: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("reading HTTP response over tunnel: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("reading HTTP response body: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("HTTP status = %d, want 200 (body=%q)", resp.StatusCode, body)
	}
	return string(body)
}

func socksGreet(t *testing.T, proxyAddr string) *net.TCPConn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr, exchangeTimeout)
	if err != nil {
		t.Fatalf("dialing SOCKS5 proxy %s: %v", proxyAddr, err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(exchangeTimeout))
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("SOCKS5 greeting: %v", err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("SOCKS5 method reply: %v", err)
	}
	if reply[0] != 0x05 || reply[1] != 0x00 {
		t.Fatalf("SOCKS5 method reply = %x, want 0500", reply)
	}
	return conn.(*net.TCPConn)
}

func socksAddress(host string, port int) []byte {
	var out []byte
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			out = append([]byte{0x01}, v4...)
		} else {
			out = append([]byte{0x04}, ip.To16()...)
		}
	} else {
		out = append([]byte{0x03, byte(len(host))}, host...)
	}
	return binary.BigEndian.AppendUint16(out, uint16(port))
}

func readSocksAddress(r io.Reader) (net.IP, int, error) {
	kind := make([]byte, 1)
	if _, err := io.ReadFull(r, kind); err != nil {
		return nil, 0, err
	}
	var length int
	switch kind[0] {
	case 0x01:
		length = 4
	case 0x04:
		length = 16
	case 0x03:
		sz := make([]byte, 1)
		if _, err := io.ReadFull(r, sz); err != nil {
			return nil, 0, err
		}
		length = int(sz[0])
	default:
		return nil, 0, fmt.Errorf("unknown SOCKS5 ATYP %#x", kind[0])
	}
	raw := make([]byte, length+2)
	if _, err := io.ReadFull(r, raw); err != nil {
		return nil, 0, err
	}
	port := int(binary.BigEndian.Uint16(raw[length:]))
	if kind[0] == 0x03 {
		return nil, port, nil
	}
	return net.IP(raw[:length]), port, nil
}

func socksRequest(conn *net.TCPConn, cmd byte, host string, port int) (byte, net.IP, int, error) {
	req := append([]byte{0x05, cmd, 0x00}, socksAddress(host, port)...)
	if _, err := conn.Write(req); err != nil {
		return 0, nil, 0, err
	}
	head := make([]byte, 3)
	if _, err := io.ReadFull(conn, head); err != nil {
		return 0, nil, 0, err
	}
	if head[0] != 0x05 {
		return 0, nil, 0, fmt.Errorf("SOCKS5 reply version %#x", head[0])
	}
	ip, boundPort, err := readSocksAddress(conn)
	return head[1], ip, boundPort, err
}

func dialSOCKS5TCP(t *testing.T, proxyAddr, host string, port int) *net.TCPConn {
	t.Helper()
	conn := socksGreet(t, proxyAddr)
	code, _, _, err := socksRequest(conn, 0x01, host, port)
	if err != nil {
		t.Fatalf("SOCKS5 CONNECT to %s:%d via %s: %v", host, port, proxyAddr, err)
	}
	if code != socksSucceeded {
		t.Fatalf("SOCKS5 CONNECT to %s:%d via %s: reply %#x, want success", host, port, proxyAddr, code)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn
}

type socks5UDPAssoc struct {
	control *net.TCPConn
	socket  *net.UDPConn
	relay   *net.UDPAddr
}

func associateSOCKS5UDP(t *testing.T, proxyAddr string) *socks5UDPAssoc {
	t.Helper()
	control := socksGreet(t, proxyAddr)
	sock, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("binding local UDP socket: %v", err)
	}
	t.Cleanup(func() { _ = sock.Close() })
	local := sock.LocalAddr().(*net.UDPAddr)
	code, ip, port, err := socksRequest(control, 0x03, local.IP.String(), local.Port)
	if err != nil {
		t.Fatalf("SOCKS5 UDP ASSOCIATE via %s: %v", proxyAddr, err)
	}
	if code != socksSucceeded {
		t.Fatalf("SOCKS5 UDP ASSOCIATE via %s: reply %#x, want success", proxyAddr, code)
	}
	if ip == nil || ip.IsUnspecified() {
		host, _, _ := net.SplitHostPort(proxyAddr)
		ip = net.ParseIP(host)
	}
	_ = control.SetDeadline(time.Time{})
	return &socks5UDPAssoc{
		control: control,
		socket:  sock,
		relay:   &net.UDPAddr{IP: ip, Port: port},
	}
}

func (a *socks5UDPAssoc) send(t *testing.T, target *net.UDPAddr, payload []byte) {
	t.Helper()
	pkt := append([]byte{0x00, 0x00, 0x00}, socksAddress(target.IP.String(), target.Port)...)
	pkt = append(pkt, payload...)
	if _, err := a.socket.WriteToUDP(pkt, a.relay); err != nil {
		t.Fatalf("sending %d UDP bytes to %s via %s: %v", len(payload), target, a.relay, err)
	}
}

func (a *socks5UDPAssoc) receiveFrom(t *testing.T) (net.IP, int, []byte) {
	t.Helper()
	_ = a.socket.SetReadDeadline(time.Now().Add(exchangeTimeout))
	buf := make([]byte, 65535)
	n, err := a.socket.Read(buf)
	if err != nil {
		t.Fatalf("reading SOCKS5 UDP reply: %v", err)
	}
	r := bytes.NewReader(buf[:n])
	head := make([]byte, 3)
	if _, err := io.ReadFull(r, head); err != nil || head[2] != 0 {
		t.Fatalf("invalid SOCKS5 UDP header: %x", buf[:n])
	}
	ip, port, err := readSocksAddress(r)
	if err != nil {
		t.Fatalf("unreadable SOCKS5 UDP source address: %v", err)
	}
	payload, _ := io.ReadAll(r)
	return ip, port, payload
}

func roundTripTCP(t *testing.T, conn *net.TCPConn, tag byte, payload []byte) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(exchangeTimeout))
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("writing %q: %v", payload, err)
	}
	want := append([]byte{tag}, payload...)
	got := make([]byte, len(want))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("reading reply to %q: %v", payload, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("reply = %q, want %q", got, want)
	}
}

// --- Raw Fake-TLS ClientHello builder (used for negative replay/SNI tests) ---

func buildFakeTLSClientHello(secretKey [16]byte, sni string, nowUnix uint32) ([]byte, error) {
	sid := make([]byte, 32)
	if _, err := rand.Read(sid); err != nil {
		return nil, err
	}

	sniBytes := []byte(sni)
	serverNameEntryLen := 1 + 2 + len(sniBytes)
	extDataLen := 2 + serverNameEntryLen
	var exts bytes.Buffer
	exts.Write([]byte{0x00, 0x00})
	_ = binary.Write(&exts, binary.BigEndian, uint16(extDataLen))
	_ = binary.Write(&exts, binary.BigEndian, uint16(serverNameEntryLen))
	exts.WriteByte(0x00)
	_ = binary.Write(&exts, binary.BigEndian, uint16(len(sniBytes)))
	exts.Write(sniBytes)

	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03})
	body.Write(make([]byte, 32))
	body.WriteByte(byte(len(sid)))
	body.Write(sid)
	body.Write([]byte{0x00, 0x02})
	body.Write([]byte{0x13, 0x01})
	body.Write([]byte{0x01, 0x00})
	_ = binary.Write(&body, binary.BigEndian, uint16(exts.Len()))
	body.Write(exts.Bytes())

	hsLen := body.Len()
	recLen := 4 + hsLen

	record := make([]byte, 5+recLen)
	record[0] = 0x16
	record[1] = 0x03
	record[2] = 0x01
	binary.BigEndian.PutUint16(record[3:5], uint16(recLen))
	record[5] = 0x01
	record[6] = byte(hsLen >> 16)
	record[7] = byte(hsLen >> 8)
	record[8] = byte(hsLen)
	copy(record[9:], body.Bytes())

	mac := hmac.New(sha256.New, secretKey[:])
	mac.Write(record)
	digest := mac.Sum(nil)

	var tsBytes [4]byte
	binary.LittleEndian.PutUint32(tsBytes[:], nowUnix)
	copy(record[11:39], digest[0:28])
	for i := range 4 {
		record[39+i] = digest[28+i] ^ tsBytes[i]
	}
	return record, nil
}

func readTLSRecord(r io.Reader) (byte, []byte, error) {
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return 0, nil, err
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	payload := make([]byte, recLen)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	return hdr[0], payload, nil
}

// --- Role 1: Official Rust `shadowsocks-service` (all 6 ciphers) + Go `sing-box` SS-2022

func TestShadowsocksCiphersTCPHTTPAndUDP(t *testing.T) {
	f := getFixture(t)

	for _, spec := range f.ciphers {
		t.Run(spec.name, func(t *testing.T) {
			// 1. HTTP/1.1 echo over `velumd` HTTP CONNECT -> Shadowsocks server.
			path := "/interop/" + spec.name
			gotBody := httpGetOverConnect(t, f.velumHTTPAddr, spec.httpTarget, path)
			wantBody := fmt.Sprintf("echo:%s:%s", spec.name, path)
			if gotBody != wantBody {
				t.Fatalf("HTTP echo body = %q, want %q", gotBody, wantBody)
			}

			// 2. Multi-round TCP echo + half-close FIN propagation over `velumd` SOCKS5 -> SS.
			conn := dialSOCKS5TCP(t, f.velumSOCKS5Addr, spec.tcpTarget.IP.String(), spec.tcpTarget.Port)
			for i := range 4 {
				roundTripTCP(t, conn, spec.tag, fmt.Appendf(nil, "%s-tcp-round-%d", spec.name, i))
			}
			if err := conn.CloseWrite(); err != nil {
				t.Fatalf("half-closing TCP tunnel for %s: %v", spec.name, err)
			}
			_ = conn.SetDeadline(time.Now().Add(exchangeTimeout))
			rest, err := io.ReadAll(conn)
			if err != nil {
				t.Fatalf("reading half-close tail for %s: %v", spec.name, err)
			}
			wantTail := append([]byte{spec.tag}, []byte("velum-eof-ack")...)
			if !bytes.Equal(rest, wantTail) {
				t.Fatalf("half-close tail = %q, want %q", rest, wantTail)
			}

			// 3. Multi-size UDP echo round trips over `velumd` SOCKS5 UDP ASSOCIATE -> SS UDP.
			assoc := associateSOCKS5UDP(t, f.velumSOCKS5Addr)
			for i, size := range []int{16, 256, 1024} {
				payload := bytes.Repeat([]byte{byte('a' + i)}, size)
				copy(payload, fmt.Sprintf("%s-udp-%d-", spec.name, i))
				assoc.send(t, spec.udpTarget, payload)
				ip, port, reply := assoc.receiveFrom(t)
				want := append([]byte{spec.tag}, payload...)
				if !bytes.Equal(reply, want) {
					t.Fatalf("UDP round %d (%dB): reply len=%d, want len=%d with tag %#x",
						i, size, len(reply), len(want), spec.tag)
				}
				if !ip.Equal(spec.udpTarget.IP) || port != spec.udpTarget.Port {
					t.Fatalf("UDP round %d source = %s:%d, want %s", i, ip, port, spec.udpTarget)
				}
			}
		})
	}
}

// --- Role 2: Upstream `sing-box` HTTP & SOCKS5 Client -> `velumd` ------------

func TestUpstreamSingBoxHTTPClientThroughVelum(t *testing.T) {
	f := getFixture(t)
	spec := f.cipherByName["ssrust-2022-aes256-eih"]

	// Drive `sing-box` client's `http` outbound -> `velumd` `http-listen` -> Rust SS-2022 EIH.
	conn := dialSOCKS5TCP(t, f.sbClientHTTPAddr, spec.tcpTarget.IP.String(), spec.tcpTarget.Port)
	for i := range 4 {
		roundTripTCP(t, conn, spec.tag, fmt.Appendf(nil, "sb-http-to-velum-%d", i))
	}

	httpConn := dialSOCKS5TCP(t, f.sbClientHTTPAddr, spec.httpTarget.IP.String(), spec.httpTarget.Port)
	_ = httpConn.SetDeadline(time.Now().Add(exchangeTimeout))
	req := fmt.Sprintf("GET /upstream-http HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", spec.httpTarget)
	if _, err := httpConn.Write([]byte(req)); err != nil {
		t.Fatalf("writing HTTP GET via sing-box HTTP outbound: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(httpConn), nil)
	if err != nil {
		t.Fatalf("reading HTTP response via sing-box HTTP outbound: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("reading HTTP response body: %v", err)
	}
	want := fmt.Sprintf("echo:%s:/upstream-http", spec.name)
	if string(body) != want {
		t.Fatalf("chained HTTP echo = %q, want %q", string(body), want)
	}
}

func TestUpstreamSingBoxSOCKS5ClientTCPAndUDPThroughVelum(t *testing.T) {
	f := getFixture(t)
	spec := f.cipherByName["singbox-2022-aes128-eih"]

	// TCP: `sing-box` SOCKS5 outbound -> `velumd` `socks5-listen` -> `sing-box` SS-2022 EIH.
	conn := dialSOCKS5TCP(t, f.sbClientSocks5, spec.tcpTarget.IP.String(), spec.tcpTarget.Port)
	for i := range 4 {
		roundTripTCP(t, conn, spec.tag, fmt.Appendf(nil, "sb-socks5-tcp-to-velum-%d", i))
	}

	// UDP: `sing-box` SOCKS5 outbound UDP ASSOCIATE -> `velumd` `socks5-listen` -> SS-2022 EIH UDP.
	assoc := associateSOCKS5UDP(t, f.sbClientSocks5)
	for i, size := range []int{24, 300, 900} {
		payload := bytes.Repeat([]byte{byte('k' + i)}, size)
		copy(payload, fmt.Sprintf("sb-socks5-udp-%d-", i))
		assoc.send(t, spec.udpTarget, payload)
		ip, port, reply := assoc.receiveFrom(t)
		want := append([]byte{spec.tag}, payload...)
		if !bytes.Equal(reply, want) {
			t.Fatalf("chained UDP round %d (%dB): reply len=%d, want len=%d with tag %#x",
				i, size, len(reply), len(want), spec.tag)
		}
		if !ip.Equal(spec.udpTarget.IP) || port != spec.udpTarget.Port {
			t.Fatalf("chained UDP round %d source = %s:%d, want %s", i, ip, port, spec.udpTarget)
		}
	}
}

func TestDomainRejectRuleEnforced(t *testing.T) {
	f := getFixture(t)

	_, status := httpConnect(t, f.velumHTTPAddr, rejectedDomain, 80)
	if status != http.StatusForbidden {
		t.Fatalf("HTTP CONNECT to %s returned %d, want 403", rejectedDomain, status)
	}

	conn := socksGreet(t, f.velumSOCKS5Addr)
	code, _, _, err := socksRequest(conn, 0x01, rejectedDomain, 80)
	if err == nil && code == socksSucceeded {
		t.Fatalf("SOCKS5 CONNECT to %s succeeded, want rejection", rejectedDomain)
	}
}

// --- Role 3: Independent `github.com/gotd/td` Telegram MTProto Client --------

// exchangeGotdMTProxyFrames dials `mtprotoAddr` with `gotd/td`'s independent `dcs.MTProxy`
// client using `rawSecret`, completes the handshake for DC 1, and verifies multiple bidirectional
// MTProto frames relayed through `velumd` -> `sing-box` SS-2022 -> loopback mock Telegram DC.
func exchangeGotdMTProxyFrames(t *testing.T, modeLabel, mtprotoAddr string, rawSecret []byte) {
	t.Helper()
	resolver, err := dcs.MTProxy(mtprotoAddr, rawSecret, dcs.MTProxyOptions{})
	if err != nil {
		t.Fatalf("dcs.MTProxy(%s): %v", modeLabel, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), exchangeTimeout)
	defer cancel()

	conn, err := resolver.Primary(ctx, 1, dcs.List{})
	if err != nil {
		t.Fatalf("gotd/td Primary DC 1 handshake (%s): %v", modeLabel, err)
	}
	defer conn.Close()

	// Send 3 distinct 4-byte-aligned MTProto payloads (> 4 bytes to avoid protocol error framing).
	for i := range 3 {
		// Pad payload to a 4-byte multiple as required by Telegram MTProto transport codecs.
		raw := fmt.Sprintf("velum-gotd-%s-frame-%02d", modeLabel, i)
		for len(raw)%4 != 0 {
			raw += "_"
		}
		payload := []byte(raw)

		var sendBuf bin.Buffer
		sendBuf.Put(payload)
		if err := conn.Send(ctx, &sendBuf); err != nil {
			t.Fatalf("gotd/td Send frame %d (%s): %v", i, modeLabel, err)
		}

		var recvBuf bin.Buffer
		if err := conn.Recv(ctx, &recvBuf); err != nil {
			t.Fatalf("gotd/td Recv frame %d (%s): %v", i, modeLabel, err)
		}
		want := append([]byte("dc1-ack:"), payload...)
		if !bytes.Equal(recvBuf.Buf, want) {
			t.Fatalf("gotd/td frame %d (%s): got %q, want %q", i, modeLabel, recvBuf.Buf, want)
		}
	}
}

func TestMtProtoGotdAllSecretModes(t *testing.T) {
	f := getFixture(t)

	// 1. Fake-TLS `ee` mode (`0xee` + 16B key + cover domain) via shared `velumd`.
	t.Run("FakeTlsEe", func(t *testing.T) {
		exchangeGotdMTProxyFrames(t, "faketls-ee", f.velumMTProtoAddr, f.mtprotoEeRaw)
	})

	// 2. Padded intermediate `dd` mode (`0xdd` + 16B key).
	t.Run("PaddedDd", func(t *testing.T) {
		var key [16]byte
		if _, err := rand.Read(key[:]); err != nil {
			t.Fatalf("generating dd key: %v", err)
		}
		ddRaw := append([]byte{0xdd}, key[:]...)
		addr := f.startTemporaryMtProtoVelumd(t, "dd", hex.EncodeToString(ddRaw))
		exchangeGotdMTProxyFrames(t, "padded-dd", addr, ddRaw)
	})

	// 3. Standard raw 16-byte mode.
	t.Run("Standard", func(t *testing.T) {
		var key [16]byte
		if _, err := rand.Read(key[:]); err != nil {
			t.Fatalf("generating standard key: %v", err)
		}
		addr := f.startTemporaryMtProtoVelumd(t, "standard", hex.EncodeToString(key[:]))
		exchangeGotdMTProxyFrames(t, "standard", addr, key[:])
	})
}

func TestMtProtoFakeTlsNegativeChecks(t *testing.T) {
	f := getFixture(t)
	nowUnix := uint32(time.Now().Unix())

	// Perform one valid Fake-TLS ClientHello so its `ClientHello.random` enters the replay cache.
	validHello, err := buildFakeTLSClientHello(f.mtprotoKey, mtprotoCoverDomain, nowUnix)
	if err != nil {
		t.Fatalf("building valid Fake-TLS ClientHello: %v", err)
	}
	seedConn, err := net.DialTimeout("tcp", f.velumMTProtoAddr, exchangeTimeout)
	if err != nil {
		t.Fatalf("dialing mtproto-listen to seed replay cache: %v", err)
	}
	_ = seedConn.SetDeadline(time.Now().Add(exchangeTimeout))
	if _, err := seedConn.Write(validHello); err != nil {
		_ = seedConn.Close()
		t.Fatalf("sending seed Fake-TLS ClientHello: %v", err)
	}
	t1, _, err := readTLSRecord(seedConn)
	if err != nil || t1 != 0x16 {
		_ = seedConn.Close()
		t.Fatalf("seed Fake-TLS ServerHello failed: type=%#x err=%v", t1, err)
	}
	_ = seedConn.Close()

	t.Run("replay-rejected", func(t *testing.T) {
		replayConn, err := net.DialTimeout("tcp", f.velumMTProtoAddr, exchangeTimeout)
		if err != nil {
			t.Fatalf("dialing mtproto-listen for replay test: %v", err)
		}
		defer replayConn.Close()
		_ = replayConn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := replayConn.Write(validHello); err != nil {
			t.Fatalf("sending replayed ClientHello: %v", err)
		}
		buf := make([]byte, 64)
		n, err := replayConn.Read(buf)
		if err == nil && n > 0 {
			t.Fatalf("replayed Fake-TLS ClientHello received %d response bytes, want close/reject", n)
		}
	})

	t.Run("wrong-sni-rejected", func(t *testing.T) {
		badHello, err := buildFakeTLSClientHello(f.mtprotoKey, "wrong.example.test", nowUnix+1)
		if err != nil {
			t.Fatalf("building wrong-SNI ClientHello: %v", err)
		}
		badConn, err := net.DialTimeout("tcp", f.velumMTProtoAddr, exchangeTimeout)
		if err != nil {
			t.Fatalf("dialing mtproto-listen for wrong-SNI test: %v", err)
		}
		defer badConn.Close()
		_ = badConn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := badConn.Write(badHello); err != nil {
			t.Fatalf("sending wrong-SNI ClientHello: %v", err)
		}
		buf := make([]byte, 64)
		n, err := badConn.Read(buf)
		if err == nil && n > 0 {
			t.Fatalf("wrong-SNI Fake-TLS ClientHello received %d response bytes, want close/reject", n)
		}
	})
}

// syncBuffer is a goroutine-safe bytes.Buffer capturing subprocess logs.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
