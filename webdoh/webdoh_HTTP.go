package webdoh

import (
	"GOGDNS/dnsconfig"
	"GOGDNS/nettools"
	"GOGDNS/system"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/labstack/echo/v4"
	xquic "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func initDnsOverHTTP(mainEcho *echo.Echo, wg *sync.WaitGroup) { // 初始化WEB控制台服务 -1=使用ini文件配置
	defer wg.Done()

	if dnsconfig.SwitchDnsQueryDoH != 1 { // 是否开启DoH [默认0 0=不启用 1=启用]
		return
	}
	startRunTime := time.Now()
	DNSOverHTTPIsStart = false

	dohIP, dohPort, err := nettools.GetListenConfigByAddr(dnsconfig.CfgDoHAddr)
	if err != nil {
		//return
		dohIP = "0.0.0.0"
		dohPort = "80"
		system.DNSLog.Error("DoH-HTTP服务监听地址非法,尝试使用地址: 0.0.0.0:80")
	}

	var tmpDoH string
	tmpDoH = fmt.Sprintf("http://%s:%s%s", dohIP, dohPort, dnsconfig.CfgDohUrl)

	//启动http server, 并监听8080端口，冒号（:）前面为空的意思就是绑定网卡所有Ip地址，本机支持的所有ip地址都可以访问。
	server := &http.Server{
		Addr:     net.JoinHostPort(dohIP, dohPort),
		Handler:  mainEcho,
		ErrorLog: nil, // 禁用HTTP错误日志，包括TLS握手错误
	}

	DNSOverHTTPIsStart = true
	system.DNSLog.Info(fmt.Sprintf("DoH-HTTP服务运行于 IP:[%s] 端口:[%s]", dohIP, dohPort),
		system.DNSLog.PDebug(fmt.Sprintf("...耗时: %s", time.Since(startRunTime))))
	system.DNSLog.Info(fmt.Sprintf("DoH(HTTP): %s", tmpDoH))

	go func() {
		if err := server.ListenAndServe(); err != nil {
			DNSOverHTTPIsStart = false
			if strings.Contains(err.Error(), "Server closed") {
				system.DNSLog.Warning("DoH-HTTP服务已关闭")
			} else {
				system.DNSLog.Error(fmt.Sprintf("DoH-HTTP服务遇到错误! %s", err.Error()))
			}
			return
		}
	}()
}

func initDnsOverHTTPS(mainEcho *echo.Echo, wg *sync.WaitGroup) { // 初始化WEB控制台服务
	defer wg.Done()

	if dnsconfig.SwitchDnsQueryDoH != 1 { // 是否开启DoH [默认0 0=不启用 1=启用]
		return
	}
	startRunTime := time.Now()
	DNSOverHTTPSIsStart = false

	dohHttpsIP, dohHttpsPort, err := nettools.GetListenConfigByAddr(dnsconfig.CfgDoH2Addr)
	if err != nil {
		//return
		dohHttpsIP = "0.0.0.0"
		dohHttpsPort = "443"
		system.DNSLog.Error("DoH-HTTPS服务监听地址非法,尝试使用地址: 0.0.0.0:443")
	}

	var tmpDoH string
	tmpDoH = fmt.Sprintf("http://%s:%s%s", dohHttpsIP, dohHttpsPort, dnsconfig.CfgDohUrl)

	tmpCertFiles, tmpKeyFiles, tmpCertificates := system.LoadCerts(dnsconfig.CfgDoH2CertFile, dnsconfig.CfgDoH2CertKey)
	// 配置TLS
	tlsConfig := &tls.Config{
		Certificates: tmpCertificates,
	}

	//启动http server, 并监听8080端口，冒号（:）前面为空的意思就是绑定网卡所有Ip地址，本机支持的所有ip地址都可以访问。
	server := &http.Server{
		Addr:      net.JoinHostPort(dohHttpsIP, dohHttpsPort),
		Handler:   mainEcho,
		TLSConfig: tlsConfig,
		ErrorLog:  nil, // 禁用HTTP错误日志，包括TLS握手错误
	}

	DNSOverHTTPSIsStart = true
	system.DNSLog.Info(fmt.Sprintf("DoH-HTTPS服务运行于 IP:[%s] 端口:[%s] 证书: %s 密钥: %s", dohHttpsIP, dohHttpsPort, tmpCertFiles, tmpKeyFiles),
		system.DNSLog.PDebug(fmt.Sprintf("...耗时: %s", time.Since(startRunTime))))
	system.DNSLog.Info(fmt.Sprintf("DoH(HTTPS): %s", tmpDoH))

	go func() {
		if err := server.ListenAndServeTLS("", ""); err != nil {
			DNSOverHTTPSIsStart = false
			if strings.Contains(err.Error(), "Server closed") {
				system.DNSLog.Warning("DoH-HTTPS服务已关闭")
				//	system.DNSLog.Warning("DoH-HTTPS未成功启动: 所需证书文件不存在")
			} else {
				system.DNSLog.Error("DoH-HTTPS服务遇到错误", err.Error())
			}
			return
		}
	}()
}

func initDnsOverHTTP3(stdHandler *echo.Echo, wg *sync.WaitGroup) {
	//mux := http.NewServeMux()
	//mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
	//	fmt.Fprintf(w, "Hello from HTTP/3! You requested %s via %s\n", r.URL.Path, r.Proto)
	//})
	//log.Printf("Starting HTTP/3 server at https://localhost%v", addr)
	defer wg.Done()

	if dnsconfig.SwitchDnsQueryDoH3 != 1 { // 是否开启DoH3 [默认0 0=不启用 1=启用]
		return
	}
	startRunTime := time.Now()
	DNSOverHTTP3IsStart = false

	doh3IP, doh3Port, err := nettools.GetListenConfigByAddr(dnsconfig.CfgDoH3Addr)
	if err != nil {
		//return
		// 这里是UDP端口
		doh3IP = "0.0.0.0"
		doh3Port = "443"
		system.DNSLog.Error("DoH3服务监听地址非法,尝试使用地址: 0.0.0.0:443")
	}

	//启动http server, 并监听8080端口，冒号（:）前面为空的意思就是绑定网卡所有Ip地址，本机支持的所有ip地址都可以访问。
	// (图表步骤: 配置并启动HTTP/3服务器)
	// 启动 HTTP/3 服务器 (使用 quic-go/http3)
	// 使用 http3.Server 方式启动，提供更好的错误处理和控制

	tmpCertFiles, tmpKeyFiles, tmpCertificates := system.LoadCerts(dnsconfig.CfgDoH3CertFile, dnsconfig.CfgDoH3CertKey)

	tlsConfig := &tls.Config{
		//Certificates: []tls.Certificate{tmpCert},
		Certificates: tmpCertificates,
		MinVersion:   tls.VersionTLS13, // 推荐最低 TLS 1.2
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
		NextProtos: []string{"h3"}, // 明确指定只支持HTTP/3
	}

	var tmp0RTT bool
	if dnsconfig.CfgDoH30RTT == 0 { // 0RTT开关
		tmp0RTT = false
	} else {
		tmp0RTT = true
	}

	h3Server := http3.Server{
		Addr:      net.JoinHostPort(doh3IP, doh3Port),
		Handler:   stdHandler,
		TLSConfig: tlsConfig,
		QUICConfig: &xquic.Config{
			Allow0RTT:       tmp0RTT, // 是否启用0RTT
			MaxIdleTimeout:  time.Minute * 5,
			KeepAlivePeriod: time.Second * 30,
		},
	}

	var tmpDoH string
	tmpDoH = fmt.Sprintf("https://%s:%s%s", doh3IP, doh3Port, dnsconfig.CfgDohUrl)

	DNSOverHTTP3IsStart = true
	DNSOverHTTP3Port = doh3Port // DoH3端口
	system.DNSLog.Info(fmt.Sprintf("DoH3服务运行于 IP:[%s] 端口:[%s] 证书: %s 密钥: %s", doh3IP, doh3Port, tmpCertFiles, tmpKeyFiles),
		system.DNSLog.PDebug(fmt.Sprintf("...耗时: %s", time.Since(startRunTime))))
	system.DNSLog.Info(fmt.Sprintf("DoH3: %s", tmpDoH))

	go func() {
		// 使用标准HTTP服务器启动HTTP/3服务
		if err = h3Server.ListenAndServe(); err != nil {
			system.DNSLog.Error(fmt.Sprintf("DoH3服务遇到错误: %v", err))
			DNSOverHTTP3IsStart = false
			return
		}
	}()

}
