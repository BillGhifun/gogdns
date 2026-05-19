package dnsinit

import (
	"GOGDNS/dnsconfig"
	"GOGDNS/dnsserver"
	"GOGDNS/system"
	"crypto/tls"
	"fmt"

	"github.com/miekg/dns"
)

//var chanDoT = make(chan error, 1)

// !2025-07-28 当有路由器转发时测试DDNS域名会失效

func InitializationTLSServer(nAddress string) {
	// 加载证书和私钥
	tmpCertFiles, tmpKeyFiles, tmpCertificates := system.LoadCerts(dnsconfig.DoTCertFile, dnsconfig.DoTCertKey)

	var clientDomain string
	// 配置 TLS
	tlsConfig := &tls.Config{
		//Certificates: []tls.Certificate{tmpCert},
		Certificates: tmpCertificates,
		MinVersion:   tls.VersionTLS12, // 推荐最低 TLS 1.2
		MaxVersion:   tls.VersionTLS13,
		CipherSuites: []uint16{
			tls.TLS_AES_256_GCM_SHA384,
			tls.TLS_CHACHA20_POLY1305_SHA256,
			tls.TLS_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		},
		InsecureSkipVerify: false, // 测试环境可用，生产环境应设为 false
		//InsecureSkipVerify: true,            // 测试环境可用，生产环境应设为 false
		NextProtos: []string{"dot"}, // ALPN 协议
		// 捕获 SNI 域名
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			clientDomain = hello.ServerName // 客户端连接的 DoT 域名（如 dot1.example.com）
			//if hello.Conn != nil {
			//	if tcpConn, ok := hello.Conn.(*net.TCPConn); ok {
			//		var LocalAddr *net.TCPAddr
			//		var RemoteAddr *net.TCPAddr
			//		if RemoteAddr, ok = tcpConn.RemoteAddr().(*net.TCPAddr); ok {
			//			fmt.Printf("Client %s connected to %s\n", RemoteAddr.IP, hello.ServerName)
			//		}
			//		if LocalAddr, ok = tcpConn.LocalAddr().(*net.TCPAddr); ok {
			//			fmt.Printf("Server for %s\n", LocalAddr.IP)
			//		}
			//	}
			//}
			return nil, nil // 返回默认配置
		},
		//VerifyConnection: func(cs tls.ConnectionState) error {
		//	system.DNSLog.Info(fmt.Sprintf("TLS connection established. ServerName: %s, Version: %x, CipherSuite: %x", cs.ServerName, cs.Version, cs.CipherSuite))
		//	// 这里可以检查连接状态，如果返回错误则终止连接
		//	return nil
		//},
	}

	// 创建 DoT 服务器
	server := &dns.Server{
		//Addr:      ":853",
		Addr:      nAddress,
		Net:       "tcp-tls",
		TLSConfig: tlsConfig,
		ReuseAddr: true, // 虽然有选项但是库源码中却没有实际用途
		ReusePort: true, // 这是miekg/dns库提供的便捷选项 // 虽然有选项但是库源码中却没有实际用途
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
			sIP, sPort := system.GetAddrPort(w.LocalAddr().String())
			cIP, cPort := system.GetAddrPort(w.RemoteAddr().String())
			dotQuery := dnsserver.AcquireQuerySource()
			dotQuery.Mod = DnsDoT // 3 = DoT
			dotQuery.SourceData = req
			dotQuery.ServerIP = "DoT:" + sIP
			dotQuery.ServerPort = sPort
			dotQuery.ClientID = "DoT:" + clientDomain // DoT中请求的域名作为客户端ID
			dotQuery.ClientIP = cIP
			dotQuery.ClientPort = cPort
			dotQuery.ClientTCPWriter = w
			dotQuery.ServerDNS()
			dnsserver.ReleaseQuerySource(dotQuery)
		}),
	}

	MainDNSServer = append(MainDNSServer, server)
	//go func(chanDoT chan error) {
	//	chanDoT <- server.ListenAndServe()
	//}(chanDoT)

	//go func() {
	//	if err = server.ListenAndServe(); err != nil {
	//		system.DNSLog.Error(fmt.Sprintf("DoT server failed: %s", err))
	//		chanDoT <- err
	//	}
	//}()
	//err = <-chanDoT
	//if err != nil {
	//	system.DNSLog.Error(fmt.Sprintf("DoT 服务启动失败: %s", err))
	//}

	system.DNSLog.Info(fmt.Sprintf("DoT服务运行于: %s 证书: %s 密钥: %s", nAddress, tmpCertFiles, tmpKeyFiles))

	go func() {
		if err := server.ListenAndServe(); err != nil {
			system.DNSLog.Error(fmt.Sprintf("DoT服务启动失败: %s", err))
		}
	}()
}
