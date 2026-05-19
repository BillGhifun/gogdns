package querydns

import (
	"GOGDNS/dnsconfig"
	"GOGDNS/nettools"
	"context"
	"crypto/tls"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
)

// 优化：添加连接池和客户端复用
var (
	// DNS客户端连接池，避免每次查询都创建新连接
	dnsClients = make(map[string]*dns.Client)
	// 用于保护dnsClients的并发访问
	clientsMutex sync.RWMutex

	// DoH\DoH3客户端连接池
	dohClients = make(map[string]*http.Client)
	dohMutex   sync.RWMutex

	// DoT客户端连接池
	dotClients = make(map[string]*dns.Client)
	dotMutex   sync.RWMutex

	// DoQ客户端连接池
	doqClients = make(map[string]*quic.Conn)
	doqMutex   sync.RWMutex
)

func getClient(protocol string, serverAddr string) *dns.Client { // 获取或创建一个DNS客户端，支持连接复用
	key := protocol + "-client-" + serverAddr

	clientsMutex.RLock()
	client, exists := dnsClients[key]
	clientsMutex.RUnlock()

	if exists {
		return client
	}

	// 创建新的客户端
	clientsMutex.Lock()
	defer clientsMutex.Unlock()

	// 双重检查，防止并发创建
	if client, exists = dnsClients[key]; exists {
		return client
	}

	client = &dns.Client{
		//UDPSize: dnsconfig.UDPSize, // UDP请求数据包大小
		Net:     protocol,
		Timeout: time.Duration(dnsconfig.CfgUpstreamDnsTimeout) * time.Millisecond,
	} // 上游请求超时时间 dnsconfig.CfgUpstreamDnsTimeout =500

	dnsClients[key] = client
	return client
}

func getDoHClient(protocol string, tmpUrlRequest *nettools.GetURL, serverAddr string) *http.Client { // 获取或创建一个DoH\DoH3客户端
	// 简化键值，所有DoH使用相同的客户端配置
	var key string
	if strings.ToUpper(protocol) == "HTTP3" {
		key = "doh3-client-" + serverAddr
	} else {
		key = "doh-client-" + serverAddr
	}

	dohMutex.RLock()
	client, exists := dohClients[key]
	dohMutex.RUnlock()

	if exists {
		return client
	}

	dohMutex.Lock()
	defer dohMutex.Unlock()

	// 双重检查
	if client, exists = dohClients[key]; exists {
		return client
	}

	requestClient, err := tmpUrlRequest.CreateUrlRequest()
	if err != nil {
		return client // "", fmt.Errorf("无法创建获取根数据文件的链接")
	}
	dohClients[key] = requestClient
	return requestClient
}

func getDoTClient(serverAddr string) *dns.Client { // 获取或创建一个DoT客户端
	// 使用服务器地址作为键值，为不同服务器维护独立的客户端
	key := "dot-client-" + serverAddr

	dotMutex.RLock()
	client, exists := dotClients[key]
	dotMutex.RUnlock()

	if exists {
		return client
	}

	dotMutex.Lock()
	defer dotMutex.Unlock()

	// 双重检查
	if client, exists := dotClients[key]; exists {
		return client
	}

	tlsConfig := &tls.Config{
		InsecureSkipVerify: false, // 如果服务器证书不受信任，可以跳过验证（生产环境不建议）
	}

	client = &dns.Client{
		Net:       "tcp-tls",
		TLSConfig: tlsConfig,
		Timeout:   time.Duration(dnsconfig.CfgUpstreamDnsTimeout) * time.Millisecond,
	} // 上游请求超时时间 dnsconfig.CfgUpstreamDnsTimeout =500

	//tDoTQuery.TLSConfig = &tls.Config{} // dnsReq.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13}

	dotClients[key] = client
	return client
}

func getDoQClient(serverAddr string) (*quic.Conn, error) { // 获取或创建一个DoQ客户端
	doqMutex.RLock()
	conn, exists := doqClients[serverAddr]
	doqMutex.RUnlock()

	if exists && conn != nil {
		// 检查连接是否仍然有效
		// 可以通过尝试获取一个流来检查连接是否有效
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()

		_, err := conn.OpenStreamSync(ctx)
		if err == nil {
			return conn, nil
		}
		// 如果连接无效，则从连接池中移除
		doqMutex.Lock()
		delete(doqClients, serverAddr)
		doqMutex.Unlock()
	}

	// 创建新的连接
	doqMutex.Lock()
	defer doqMutex.Unlock()

	// 双重检查
	if conn, exists := doqClients[serverAddr]; exists && conn != nil {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()

		_, err := conn.OpenStreamSync(ctx)
		if err == nil {
			return conn, nil
		}
		delete(doqClients, serverAddr)
	}

	// 配置 TLS（跳过证书验证，仅测试用）
	tlsConfig := &tls.Config{
		InsecureSkipVerify: true,            // 生产环境需验证证书！
		NextProtos:         []string{"doq"}, // 指定 ALPN 协议
	}

	// 创建 QUIC 连接   // 上游请求超时时间 dnsconfig.CfgUpstreamDnsTimeout =500
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(dnsconfig.CfgUpstreamDnsTimeout)*time.Millisecond)
	defer cancel()

	newConn, err := quic.DialAddr(ctx, serverAddr, tlsConfig, nil)
	if err != nil {
		return nil, err
	}

	doqClients[serverAddr] = newConn
	return newConn, nil
}
