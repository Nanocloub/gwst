package compat

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	tls "github.com/refraction-networking/utls"
	"github.com/zijiren233/gwst/internal/crypto"
	"github.com/zijiren233/gwst/internal/transport"
	"github.com/zijiren233/gwst/internal/utils"
	"golang.org/x/net/websocket"
)

var randomFingerprint tls.ClientHelloID

func init() {
	modernFingerprints := []tls.ClientHelloID{
		tls.HelloChrome_Auto,
		tls.HelloFirefox_Auto,
		tls.HelloEdge_Auto,
		tls.HelloSafari_Auto,
		tls.HelloIOS_Auto,
	}
	randomFingerprint = modernFingerprints[rand.IntN(len(modernFingerprints))]
}

var defaultDialer = &net.Dialer{
	Timeout: time.Second * 5,
}

type ConnectAddrConfig struct {
	Addr          string
	FallbackAddrs []string
}

func (c *ConnectAddrConfig) Clone() *ConnectAddrConfig {
	return &ConnectAddrConfig{
		Addr:          c.Addr,
		FallbackAddrs: slices.Clone(c.FallbackAddrs),
	}
}

type ConnectDialConfig struct {
	Dialer       *net.Dialer
	ListenConfig *net.ListenConfig
	Headers      http.Header
	Host         string
	Path         string
	Target       string
	NamedTarget  string
	ServerName   string
	Key          string
	TLS          bool
	Insecure     bool
	// CACertFile 客户端信任的 CA 证书（PEM，可直接填服务端自签证书）。
	// 设置后无需 Insecure=true 即可验证自签证书。
	CACertFile string
	// CACertPool 内存中的 CA 证书池，优先级高于 CACertFile。
	// 适合将证书内嵌到程序中（如 Android/iOS）或使用 GenerateSelfSignedCert 的场景。
	CACertPool    *x509.CertPool
	UDP           bool
	LoadBalance   bool
	TransportType string // \"websocket\", \"tcp\", or \"quic\"
	// 可选的加密管理器（当配置了 encryption_key 时自动创建）
	CryptoManager utils.CryptoManager
	// QUIC 接收窗口大小（字节），0 表示使用 quic-go 默认值
	QUICInitialStreamReceiveWindow uint64
	QUICMaxStreamReceiveWindow     uint64
	QUICInitialConnReceiveWindow   uint64
	QUICMaxConnReceiveWindow       uint64
	// QUIC 额外配置
	QUICMaxIdleTimeout          time.Duration
	QUICInitialPacketSize       uint16
	QUICDisablePathMTUDiscovery bool
	QUICCongestionType          string
	QUICBBRProfile              string
}

type splitedConnectDialConfig struct {
	*ConnectDialConfig
	splitAddr string
	splitPort string
}

func (c *ConnectDialConfig) Clone() *ConnectDialConfig {
	clone := *c
	clone.Headers = clone.Headers.Clone()
	return &clone
}

type ConnectConfig struct {
	ConnectAddrConfig
	ConnectDialConfig
}

func (c *ConnectConfig) Clone() *ConnectConfig {
	return &ConnectConfig{
		ConnectAddrConfig: *c.ConnectAddrConfig.Clone(),
		ConnectDialConfig: *c.ConnectDialConfig.Clone(),
	}
}

type ConnectOption func(*ConnectConfig)

func WithURL(u *url.URL) ConnectOption {
	return func(c *ConnectConfig) {
		c.Addr = u.Host

		c.Path = u.Path
		switch u.Scheme {
		case "wss", "https":
			c.TLS = true
		default:
			c.TLS = false
		}
	}
}

func WithAddr(addr string) ConnectOption {
	return func(c *ConnectConfig) {
		c.Addr = addr
	}
}

func WithFallbackAddrs(addrs []string) ConnectOption {
	return func(c *ConnectConfig) {
		c.FallbackAddrs = addrs
	}
}

func WithHost(host string) ConnectOption {
	return func(c *ConnectConfig) {
		c.Host = host
	}
}

func WithPath(path string) ConnectOption {
	return func(c *ConnectConfig) {
		c.Path = path
	}
}

func WithTarget(target string) ConnectOption {
	return func(c *ConnectConfig) {
		c.Target = target
	}
}

func WithNamedTarget(namedTarget string) ConnectOption {
	return func(c *ConnectConfig) {
		c.NamedTarget = namedTarget
	}
}

func WithDialTLS(tls bool) ConnectOption {
	return func(c *ConnectConfig) {
		c.TLS = tls
	}
}

func WithDialServerName(serverName string) ConnectOption {
	return func(c *ConnectConfig) {
		c.ServerName = serverName
	}
}

func WithInsecure(insecure bool) ConnectOption {
	return func(c *ConnectConfig) {
		c.Insecure = insecure
	}
}

// WithCACertFile 设置客户端信任的 CA 证书文件路径（PEM 格式）。
// 即使是服务端自签证书，只要在此指定该证书（或签发它的 CA）就可通过证书验证而无需 insecure=true。
func WithCACertFile(caFile string) ConnectOption {
	return func(c *ConnectConfig) {
		c.CACertFile = caFile
	}
}

// WithCACertPool 设置客户端信任的 CA 证书池（内存中的 *x509.CertPool）。
// 适用于第三方自行构建证书池的场景，例如从多个 PEM 合并、或与系统根证书合并：
//
//	pool, _ := transport.LoadCACertPoolFromPEM(caPEM)
//	compat.WithCACertPool(pool)
func WithCACertPool(pool *x509.CertPool) ConnectOption {
	return func(c *ConnectConfig) {
		c.CACertPool = pool
	}
}

// WithCACertPEM 从 PEM 字节设置客户端信任的 CA 证书。
// 适合第三方自行读取文件、从 Android Assets 或嵌入资源加载后传入，无需指定文件路径：
//
//	caPEM, _ := os.ReadFile("/path/to/server.crt")
//	dialer := compat.NewDialer(
//	    compat.WithDialTLS(true),
//	    compat.WithCACertPEM(caPEM),
//	)
//
// 若 PEM 解析失败，连接时将返回错误。
func WithCACertPEM(caPEM []byte) ConnectOption {
	return func(c *ConnectConfig) {
		pool, err := transport.LoadCACertPoolFromPEM(caPEM)
		if err != nil {
			// 标记一个空但非 nil 的 pool，在 connect() 时会因 RootCAs 不含任何证书而握手失败，
			// 避免静默回退到系统根证书。实际错误会在 TLS 握手阶段以 "certificate signed by unknown authority" 形式呈现。
			c.CACertPool = x509.NewCertPool()
			return
		}
		c.CACertPool = pool
	}
}

func WithUDP() ConnectOption {
	return func(c *ConnectConfig) {
		c.UDP = true
	}
}

func WithDialer(dialer *net.Dialer) ConnectOption {
	return func(c *ConnectConfig) {
		c.Dialer = dialer
	}
}

func WithLoadBalance(loadBalance bool) ConnectOption {
	return func(c *ConnectConfig) {
		c.LoadBalance = loadBalance
	}
}

func WithAppendHeaders(headers http.Header) ConnectOption {
	return func(c *ConnectConfig) {
		if c.Headers == nil {
			c.Headers = headers
		} else {
			maps.Copy(c.Headers, headers)
		}
	}
}

func WithHeaders(headers http.Header) ConnectOption {
	return func(c *ConnectConfig) {
		c.Headers = headers
	}
}

// WithEncryptionKey 在连接配置中启用加密（使用 AEGIS-128L）
// key 需至少 16 字节，仅取前 16 字节作为密钥
func WithEncryptionKey(key string) ConnectOption {
	return WithEncryptionKeyAndAlgo(key, crypto.AlgoAEGIS128L)
}

// WithEncryptionKeyAndAlgo 在连接配置中启用加密，并指定 AEGIS 算法变体。
// algo 可为 crypto.AlgoAEGIS128L、crypto.AlgoAEGIS128X2 或 crypto.AlgoAEGIS128X4。
// algo 为空字符串时不启用加密（忽略 key）。
// key 需至少 16 字节，仅取前 16 字节作为密钥。
func WithEncryptionKeyAndAlgo(key string, algo crypto.Algorithm) ConnectOption {
	return func(c *ConnectConfig) {
		if algo == "" {
			// 空算法 = 不加密
			return
		}
		if len(key) < crypto.KeySize {
			// 无效密钥长度：忽略加密设置
			return
		}
		cm, err := crypto.NewManagerWithAlgo([]byte(key[:crypto.KeySize]), algo)
		if err != nil {
			return
		}
		c.CryptoManager = cm
	}
}

func WithKey(key string) ConnectOption {
	return func(c *ConnectConfig) {
		c.Key = key
	}
}

// WithListenConfig sets a custom net.ListenConfig (used for QUIC/UDP Android VPN socket protection)
func WithListenConfig(lc *net.ListenConfig) ConnectOption {
	return func(c *ConnectConfig) {
		c.ListenConfig = lc
	}
}

func WithTransportType(transportType string) ConnectOption {
	return func(c *ConnectConfig) {
		c.TransportType = transportType
	}
}

// WithDialQUICWindowSizes 设置 QUIC 接收窗口大小。
// initialStream/maxStream 控制每条流的接收窗口，initialConn/maxConn 控制整个连接的接收窗口。
// 0 表示保持 quic-go 默认值（stream: 512KB/6MB，conn: 512KB/15MB）。
func WithDialQUICWindowSizes(initialStream, maxStream, initialConn, maxConn uint64) ConnectOption {
	return func(c *ConnectConfig) {
		c.QUICInitialStreamReceiveWindow = initialStream
		c.QUICMaxStreamReceiveWindow = maxStream
		c.QUICInitialConnReceiveWindow = initialConn
		c.QUICMaxConnReceiveWindow = maxConn
	}
}

// WithDialQUICMaxIdleTimeout 设置 QUIC 连接最大空闲超时。0 表示使用默认值（2分钟）。
func WithDialQUICMaxIdleTimeout(d time.Duration) ConnectOption {
	return func(c *ConnectConfig) {
		c.QUICMaxIdleTimeout = d
	}
}

// WithDialQUICInitialPacketSize 设置 QUIC 初始包大小（字节）。取值范围：[1200, 1452]，0 表示使用默认值（1452）。
func WithDialQUICInitialPacketSize(size uint16) ConnectOption {
	return func(c *ConnectConfig) {
		c.QUICInitialPacketSize = size
	}
}

// WithDialQUICDisablePathMTUDiscovery 设置是否禁用 QUIC 路径 MTU 探测。
func WithDialQUICDisablePathMTUDiscovery(v bool) ConnectOption {
	return func(c *ConnectConfig) {
		c.QUICDisablePathMTUDiscovery = v
	}
}

// WithDialQUICCongestionType 设置 QUIC 拥塞控制类型。""/"bbr" 使用 BBR，"reno" 使用 New Reno。
func WithDialQUICCongestionType(t string) ConnectOption {
	return func(c *ConnectConfig) {
		c.QUICCongestionType = t
	}
}

// WithDialQUICBBRProfile 设置 QUIC BBR 拥塞控制预设。可选值："standard"、"conservative"、"aggressive"。
func WithDialQUICBBRProfile(profile string) ConnectOption {
	return func(c *ConnectConfig) {
		c.QUICBBRProfile = profile
	}
}
func Connect(ctx context.Context, opts ...ConnectOption) (net.Conn, error) {
	cfg := ConnectConfig{}
	for _, opt := range opts {
		opt(&cfg)
	}

	return ConnectWithConfig(ctx, cfg)
}

func ConnectWithConfig(ctx context.Context, cfg ConnectConfig) (net.Conn, error) {
	if cfg.TransportType == "" {
		cfg.TransportType = "websocket"
	}

	if cfg.TransportType == "tcp" || cfg.TransportType == "quic" {
		return connectWithTransport(ctx, cfg)
	}

	if cfg.Addr == "" && len(cfg.FallbackAddrs) > 0 {
		cfg.Addr = cfg.FallbackAddrs[0]
		cfg.FallbackAddrs = cfg.FallbackAddrs[1:]
	}

	dialCfg, err := generateDialConfig(cfg.Addr, cfg.ConnectDialConfig)
	if err != nil {
		return nil, err
	}

	if cfg.LoadBalance {
		cfg.Addr, cfg.FallbackAddrs = balanceTargets(cfg.Addr, cfg.FallbackAddrs)
	}

	ws, err := connect(ctx, dialCfg)
	if err == nil {
		ws.PayloadType = websocket.BinaryFrame
		return utils.NewCryptoConn(ws, cfg.CryptoManager, false), nil
	}

	if len(cfg.FallbackAddrs) == 0 {
		return nil, fmt.Errorf("failed to connect to %s, error: %w", cfg.Addr, err)
	}

	var errs []error
	for i := 0; i < len(cfg.FallbackAddrs); i += 3 {
		end := min(i+3, len(cfg.FallbackAddrs))

		batch := cfg.FallbackAddrs[i:end]

		ws, cerr := connectConcurrent(ctx, dialCfg, batch)
		if cerr == nil {
			ws.PayloadType = websocket.BinaryFrame
			return utils.NewCryptoConn(ws, cfg.CryptoManager, false), nil
		}

		errs = append(errs, cerr)
	}

	return nil, errors.Join(errs...)
}

func connectConcurrent(
	ctx context.Context,
	cfg *splitedConnectDialConfig,
	addrs []string,
) (*websocket.Conn, error) {
	type result struct {
		conn *websocket.Conn
		err  error
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	results := make(chan result, len(addrs))

	var wg sync.WaitGroup

	for _, addr := range addrs {
		wg.Add(1)

		go func(addr string) {
			defer wg.Done()

			dialCfgCopy, err := generateDialConfig(addr, *cfg.ConnectDialConfig)
			if err != nil {
				results <- result{nil, err}
				return
			}

			conn, err := connect(ctx, dialCfgCopy)
			results <- result{conn, err}
		}(addr)
	}

	go func() {
		wg.Wait()
		close(results)
	}()

	// Cleanup goroutine to close unused connections after context cancellation
	go func() {
		<-ctx.Done()
		for res := range results {
			if res.conn != nil {
				res.conn.Close()
			}
		}
	}()

	errs := make([]error, 0, len(addrs))
	for res := range results {
		if res.err == nil {
			return res.conn, nil
		}

		errs = append(errs, res.err)
	}

	return nil, errors.Join(errs...)
}

func generateDialConfig(addr string, cfg ConnectDialConfig) (*splitedConnectDialConfig, error) {
	if cfg.Dialer == nil {
		cfg.Dialer = defaultDialer
	}

	addr, port, err := parseAddrAndPort(addr, cfg.TLS)
	if err != nil {
		return nil, err
	}

	splitCfg := splitedConnectDialConfig{
		splitAddr:         addr,
		splitPort:         port,
		ConnectDialConfig: &cfg,
	}

	if cfg.Host == "" {
		if cfg.ServerName != "" {
			cfg.Host = cfg.ServerName
		} else if strings.Contains(addr, ":") {
			// IPv6 literal: wrap in brackets with port for HTTP Host header and WebSocket URL
			cfg.Host = net.JoinHostPort(addr, port)
		} else {
			cfg.Host = addr
		}
	}

	if cfg.ServerName == "" {
		if strings.Contains(addr, ":") {
			// IPv6: TLS SNI requires bare address without brackets or port
			cfg.ServerName = addr
		} else {
			cfg.ServerName = cfg.Host
		}
	}

	cfg.Path = ensureLeadingSlash(cfg.Path)

	return &splitCfg, nil
}

func parseAddrAndPort(addr string, tlsEnabled bool) (string, string, error) {
	domain, port, err := net.SplitHostPort(addr)
	if err != nil {
		if strings.Contains(err.Error(), "missing port in address") {
			// Strip brackets from bare bracketed IPv6 like "[::1]" → "::1".
			// Without this, net.JoinHostPort("[::1]", port) would produce "[[::1]]:port".
			if strings.HasPrefix(addr, "[") && strings.HasSuffix(addr, "]") {
				addr = addr[1 : len(addr)-1]
			}
			return addr, defaultPort(tlsEnabled), nil
		}
		return "", "", fmt.Errorf("failed to split host and port: %w", err)
	}

	return domain, port, nil
}

func defaultPort(tlsEnabled bool) string {
	if tlsEnabled {
		return "443"
	}
	return "80"
}

func ensureLeadingSlash(path string) string {
	if !strings.HasPrefix(path, "/") {
		return "/" + path
	}
	return path
}

func handshakeDeadline(ctx context.Context, fallback time.Duration) time.Time {
	deadline := time.Now().Add(fallback)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		return ctxDeadline
	}
	return deadline
}

func withDeadline(
	ctx context.Context,
	setDeadline func(time.Time) error,
	fallback time.Duration,
	fn func() error,
) error {
	_ = setDeadline(handshakeDeadline(ctx, fallback))
	stopCancel := context.AfterFunc(ctx, func() {
		_ = setDeadline(time.Now())
	})
	err := fn()
	canceled := !stopCancel()
	if err != nil {
		if canceled && ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	if canceled && ctx.Err() != nil {
		return ctx.Err()
	}
	_ = setDeadline(time.Time{})
	return nil
}

// CloseAllTransports closes and evicts all cached client transports (e.g. persistent QUIC).
func CloseAllTransports() {
	transport.GetTransportManager().CloseAllClientTransports()
}

func connect(ctx context.Context, cfg *splitedConnectDialConfig) (*websocket.Conn, error) {
	wsConfig, err := createWebsocketConfig(cfg.ConnectDialConfig)
	if err != nil {
		return nil, err
	}

	dialConn, err := dialWithTimeout(ctx, cfg.Dialer, cfg.splitAddr, cfg.splitPort)
	if err != nil {
		return nil, err
	}

	if cfg.TLS {
		config := &tls.Config{
			InsecureSkipVerify: cfg.Insecure,
			ServerName:         cfg.ServerName,
			MinVersion:         tls.VersionTLS13,
		}
		switch {
		case cfg.CACertPool != nil:
			config.RootCAs = cfg.CACertPool
		case cfg.CACertFile != "":
			pool, err := transport.LoadCACertPool(cfg.CACertFile)
			if err != nil {
				dialConn.Close()
				return nil, err
			}
			config.RootCAs = pool
		}
		var tlsConn *tls.UConn

		tlsConn, err = createTLSClient(dialConn, config)
		if err != nil {
			dialConn.Close()
			return nil, err
		}

		dialConn = tlsConn
	}

	// Bound uTLS handshake + HTTP Upgrade so stalled nodes cannot leak goroutines/sockets.
	var ws *websocket.Conn
	err = withDeadline(ctx, dialConn.SetDeadline, 10*time.Second, func() error {
		var wsErr error
		ws, wsErr = websocket.NewClient(wsConfig, dialConn)
		return wsErr
	})
	if err != nil {
		if ws != nil {
			ws.Close()
		} else {
			dialConn.Close()
		}
		return nil, err
	}

	return ws, nil
}

func createWebsocketConfig(cfg *ConnectDialConfig) (*websocket.Config, error) {
	var server, origin string
	if cfg.TLS {
		server = fmt.Sprintf("wss://%s%s", cfg.Host, cfg.Path)
		origin = fmt.Sprintf("https://%s%s", cfg.Host, cfg.Path)
	} else {
		server = fmt.Sprintf("ws://%s%s", cfg.Host, cfg.Path)
		origin = fmt.Sprintf("http://%s%s", cfg.Host, cfg.Path)
	}

	wsConfig, err := websocket.NewConfig(server, origin)
	if err != nil {
		return nil, fmt.Errorf("failed to create websocket config: %w", err)
	}

	setReqHeader(wsConfig, cfg.UDP, cfg.Target, cfg.NamedTarget, cfg.Headers, cfg.Key)
	wsConfig.Dialer = cfg.Dialer

	return wsConfig, nil
}

func setReqHeader(
	wsConfig *websocket.Config,
	isUDP bool,
	target, namedTarget string,
	headers http.Header,
	key string,
) {
	wsConfig.Header.Set(
		"User-Agent",
		"Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/86.0.4240.198 Safari/537.36",
	)

	if target != "" {
		wsConfig.Header.Set("X-Target", target)
	}

	if namedTarget != "" {
		wsConfig.Header.Set("X-Named-Target", namedTarget)
	}

	if isUDP {
		wsConfig.Header.Set("X-Protocol", "udp")
	}

	maps.Copy(wsConfig.Header, headers)

	if key != "" {
		wsConfig.Header.Set("X-Key", key)
	}
}

func dialWithTimeout(ctx context.Context, dialer *net.Dialer, addr, port string) (net.Conn, error) {
	timeoutCtx, cancel := context.WithTimeout(ctx, time.Second*5)
	defer cancel()
	// net.JoinHostPort correctly handles IPv6 by adding brackets: [::1]:8080
	conn, err := dialer.DialContext(timeoutCtx, "tcp", net.JoinHostPort(addr, port))
	if err != nil {
		return nil, err
	}
	// 启用 OS keepalive：检测 WebSocket 隧道死连接，防止 v2bx goroutine 积压。
	// 必须在 TLS/WebSocket 升级前设置，升级后底层 *net.TCPConn 已被包裹无法断言。
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}
	return conn, nil
}

func createTLSClient(conn net.Conn, config *tls.Config) (*tls.UConn, error) {
	client := tls.UClient(conn, config, tls.HelloCustom)

	spec, err := tls.UTLSIdToSpec(randomFingerprint)
	if err != nil {
		return nil, fmt.Errorf("failed to get utls spec: %w", err)
	}

	hasALPNExtension := false
	for _, ext := range spec.Extensions {
		if alpnExt, ok := ext.(*tls.ALPNExtension); ok {
			alpnExt.AlpnProtocols = []string{"http/1.1"}
			hasALPNExtension = true
		}
	}

	if !hasALPNExtension {
		spec.Extensions = append(
			spec.Extensions,
			&tls.ALPNExtension{AlpnProtocols: []string{"http/1.1"}},
		)
	}

	if err := client.ApplyPreset(&spec); err != nil {
		return nil, fmt.Errorf("failed to apply utls spec: %w", err)
	}

	return client, nil
}

type Dialer struct {
	config      ConnectConfig
	pinMu       sync.RWMutex
	pinnedAddrs map[string]string // port → "ip:port"
}

func NewDialer(options ...ConnectOption) *Dialer {
	wc := &Dialer{}
	for _, option := range options {
		option(&wc.config)
	}

	return wc
}

// getPinnedAddr returns the pinned "ip:port" for the given addr's port, or "".
func (wc *Dialer) getPinnedAddr(addr string) string {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return ""
	}
	wc.pinMu.RLock()
	defer wc.pinMu.RUnlock()
	return wc.pinnedAddrs[port]
}

// setPinnedAddrIfNotSet pins addr for its port only if that port is not yet
// pinned (first-writer-wins semantics, safe for concurrent callers).
func (wc *Dialer) setPinnedAddrIfNotSet(addr string) {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return
	}
	wc.pinMu.Lock()
	defer wc.pinMu.Unlock()
	if wc.pinnedAddrs == nil {
		wc.pinnedAddrs = make(map[string]string)
	}
	if _, exists := wc.pinnedAddrs[port]; !exists {
		wc.pinnedAddrs[port] = addr
	}
}

// clearPinnedAddr removes the pin for addr's port only when the currently
// pinned value equals addr, preventing a racing goroutine from clearing a
// pin that was already updated by the recovery path.
func (wc *Dialer) clearPinnedAddr(addr string) {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return
	}
	wc.pinMu.Lock()
	defer wc.pinMu.Unlock()
	if wc.pinnedAddrs != nil && wc.pinnedAddrs[port] == addr {
		delete(wc.pinnedAddrs, port)
	}
}

func (wc *Dialer) DialContext(
	ctx context.Context,
	network string,
	options ...ConnectOption,
) (net.Conn, error) {
	cfg := wc.config.Clone()

	cfg.UDP = strings.HasPrefix(network, "udp")
	for _, option := range options {
		option(cfg)
	}

	// load_balance intentionally distributes across fallback_addrs; skip pinning.
	if cfg.LoadBalance {
		return ConnectWithConfig(ctx, *cfg)
	}

	originalAddr := cfg.Addr

	// Redirect to the pinned IP when a different IP arrives for the same port.
	if originalAddr != "" {
		if pinned := wc.getPinnedAddr(originalAddr); pinned != "" && pinned != originalAddr {
			cfg.Addr = pinned
		}
	}

	conn, err := ConnectWithConfig(ctx, *cfg)
	if err != nil {
		if cfg.Addr != originalAddr {
			// Pinned IP failed: clear it, retry with the original IP, pin on success.
			wc.clearPinnedAddr(cfg.Addr)
			cfg.Addr = originalAddr
			conn, err = ConnectWithConfig(ctx, *cfg)
			if err == nil {
				wc.setPinnedAddrIfNotSet(cfg.Addr)
			}
			return conn, err
		}
		// Original IP failed too; clear pin so next dial can pick a fresh IP.
		wc.clearPinnedAddr(cfg.Addr)
		return nil, err
	}

	// Success: record this IP as the pin for future dials on the same port.
	wc.setPinnedAddrIfNotSet(cfg.Addr)
	return conn, nil
}

func (wc *Dialer) Dial(network string, options ...ConnectOption) (net.Conn, error) {
	return wc.DialContext(context.Background(), network, options...)
}

func (wc *Dialer) DialUDP(options ...ConnectOption) (net.Conn, error) {
	return wc.Dial("udp", options...)
}

func (wc *Dialer) DialContextUDP(ctx context.Context, options ...ConnectOption) (net.Conn, error) {
	return wc.DialContext(ctx, "udp", options...)
}

func (wc *Dialer) DialTCP(options ...ConnectOption) (net.Conn, error) {
	return wc.Dial("tcp", options...)
}

func (wc *Dialer) DialContextTCP(ctx context.Context, options ...ConnectOption) (net.Conn, error) {
	return wc.DialContext(ctx, "tcp", options...)
}

// CryptoManager 返回在 ConnectOption 中配置的加密管理器（若未配置则为 nil）
func (wc *Dialer) CryptoManager() utils.CryptoManager {
	return wc.config.ConnectDialConfig.CryptoManager
}

// connectWithTransport 使用 transport 包进行连接（TCP 或 QUIC），支持 fallback_addrs
func connectWithTransport(ctx context.Context, cfg ConnectConfig) (net.Conn, error) {
	if cfg.LoadBalance {
		cfg.Addr, cfg.FallbackAddrs = balanceTargets(cfg.Addr, cfg.FallbackAddrs)
	}

	conn, primaryErr := dialTransportConnection(ctx, cfg, cfg.Addr)
	if primaryErr == nil {
		return conn, nil
	}

	if len(cfg.FallbackAddrs) == 0 {
		return nil, fmt.Errorf("failed to connect to %s: %w", cfg.Addr, primaryErr)
	}

	errs := []error{fmt.Errorf("failed to connect to %s: %w", cfg.Addr, primaryErr)}
	for _, fallbackAddr := range cfg.FallbackAddrs {
		conn, err := dialTransportConnection(ctx, cfg, fallbackAddr)
		if err == nil {
			return conn, nil
		}
		errs = append(errs, fmt.Errorf("failed to connect to %s: %w", fallbackAddr, err))
	}
	return nil, errors.Join(errs...)
}

// dialTransportConnection 向单个地址建立 TCP/QUIC 传输连接
func dialTransportConnection(ctx context.Context, cfg ConnectConfig, addr string) (net.Conn, error) {
	// 将 transport 字符串转换为 TransportType
	var transportType transport.TransportType
	switch cfg.TransportType {
	case "tcp":
		transportType = transport.TransportTCP
	case "quic":
		transportType = transport.TransportQUIC
	default:
		return nil, fmt.Errorf("unsupported transport type: %s", cfg.TransportType)
	}

	// 创建传输配置
	transportCfg := transport.TransportClientConfig{
		Type:                           transportType,
		RemoteAddr:                     addr,
		ServerName:                     cfg.ServerName,
		Insecure:                       cfg.Insecure,
		CACertFile:                     cfg.CACertFile,
		CACertPool:                     cfg.CACertPool,
		TLS:                            cfg.TLS,
		Context:                        ctx,
		Logger:                         transport.NewSafeLoggerOrNull(nil),
		Dialer:                         cfg.Dialer,
		ListenConfig:                   cfg.ListenConfig,
		QUICInitialStreamReceiveWindow: cfg.QUICInitialStreamReceiveWindow,
		QUICMaxStreamReceiveWindow:     cfg.QUICMaxStreamReceiveWindow,
		QUICInitialConnReceiveWindow:   cfg.QUICInitialConnReceiveWindow,
		QUICMaxConnReceiveWindow:       cfg.QUICMaxConnReceiveWindow,
		QUICMaxIdleTimeout:             cfg.QUICMaxIdleTimeout,
		QUICInitialPacketSize:          cfg.QUICInitialPacketSize,
		QUICDisablePathMTUDiscovery:    cfg.QUICDisablePathMTUDiscovery,
		QUICCongestionType:             cfg.QUICCongestionType,
		QUICBBRProfile:                 cfg.QUICBBRProfile,
	}

	// 复用全局传输管理器，避免每次拨号都重新分配 map 和工厂对象
	tm := transport.GetTransportManager()

	// 创建客户端传输
	clientTransport, err := tm.CreateClientTransport(transportCfg)
	if err != nil {
		return nil, err
	}

	// 拨号连接
	conn, err := clientTransport.Dial(ctx)
	if err != nil {
		return nil, err
	}

	// 发送协议标识字节：0x01 = TCP, 0x02 = UDP
	protocolByte := byte(0x01)
	if cfg.UDP {
		protocolByte = 0x02
	}
	err = withDeadline(ctx, conn.SetWriteDeadline, 10*time.Second, func() error {
		_, writeErr := conn.Write([]byte{protocolByte})
		return writeErr
	})
	if err != nil {
		conn.Close()
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, err
		}
		return nil, fmt.Errorf("failed to write protocol byte: %w", err)
	}

	// 使用 StreamKeepaliveConn 处理加密、帧封装和应用层心跳（Stream）
	return utils.NewStreamKeepaliveConn(conn, cfg.CryptoManager), nil
}
