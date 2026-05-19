package webctlserver

import (
	"GOGDNS/dnsconfig"
	"GOGDNS/nettools"
	"GOGDNS/system"
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/labstack/echo/v4"
	xquic "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

var (
	httpServer  *http.Server
	httpsServer *http.Server
	h3Server    *http3.Server

	// 互斥锁确保停止操作的线程安全
	stopLock sync.Mutex
)

func initGOGWebServerHTTP(mainEcho *echo.Echo, wg *sync.WaitGroup) { // 初始化WEB控制台服务 -1=使用ini文件配置
	defer wg.Done()

	if dnsconfig.SwitchHttpServer != 1 { // 是否开启HTTP [默认0 0=不启用 1=启用]
		return
	}
	startRunTime := time.Now()
	WebHTTPIsStart = false

	var tmpHttpIp string
	var tmpHttpPort string
	tmpHttpIp, tmpHttpPort, err := nettools.GetListenConfigByAddr(dnsconfig.CfgHttpAddr)
	if err != nil {
		//return
		tmpHttpIp = "0.0.0.0"
		tmpHttpPort = "5380"
		system.DNSLog.Error("控制台HTTP监听地址非法,尝试使用回环地址: 0.0.0.0:5380")
	}

	//启动http server, 并监听8080端口，冒号（:）前面为空的意思就是绑定网卡所有Ip地址，本机支持的所有ip地址都可以访问。
	httpServer = &http.Server{
		Addr:     tmpHttpIp + ":" + tmpHttpPort,
		Handler:  mainEcho,
		ErrorLog: nil, // 禁用HTTP错误日志，包括TLS握手错误
	}

	WebHTTPIsStart = true
	system.DNSLog.Info(fmt.Sprintf("控制台HTTP运行于 IP:[%s] 端口:[%s]", tmpHttpIp, tmpHttpPort),
		system.DNSLog.PDebug(fmt.Sprintf("...耗时: %s", time.Since(startRunTime))))

	go func() {
		if err := httpServer.ListenAndServe(); err != nil {
			WebHTTPIsStart = false
			if strings.Contains(err.Error(), "Server closed") {
				system.DNSLog.Info("控制台HTTP已关闭")
			} else {
				system.DNSLog.Error(fmt.Sprintf("控制台HTTP遇到错误! %s", err.Error()))
			}
			return
		}
	}()
}

// 2026-02-20 支持加载多个证书及Key
func initGOGWebServerHTTPS(mainEcho *echo.Echo, wg *sync.WaitGroup) { // 初始化WEB控制台服务
	defer wg.Done()

	if dnsconfig.SwitchHttpsServer != 1 { // 是否开启HTTPS [默认0 0=不启用 1=启用]
		return
	}
	startRunTime := time.Now()
	WebHTTPSIsStart = false
	var tmpHttpsIp string
	var tmpHttpsPort string
	tmpHttpsIp, tmpHttpsPort, err := nettools.GetListenConfigByAddr(dnsconfig.CfgHttpsAddr)
	if err != nil {
		//return
		tmpHttpsIp = "0.0.0.0"
		tmpHttpsPort = "4380"
		system.DNSLog.Error("控制台HTTPS监听地址非法,尝试使用回环地址: 0.0.0.0:4380")
	}

	tmpCertFiles, tmpKeyFiles, tmpCertificates := system.LoadCerts(dnsconfig.CfgCertFile, dnsconfig.CfgCertKey)

	if len(tmpCertFiles) == 0 || len(tmpKeyFiles) == 0 {
		system.DNSLog.Error("控制台HTTPS启动失败: 未找到有效的证书或密钥文件")
		return
	}

	// 配置TLS
	tlsConfig := &tls.Config{
		Certificates: tmpCertificates,
		NextProtos:   []string{"h2", "http/1.1"}, // 支持HTTP/2和HTTP/1.1
	}

	//启动http server, 并监听8080端口，冒号（:）前面为空的意思就是绑定网卡所有Ip地址，本机支持的所有ip地址都可以访问。
	httpsServer = &http.Server{
		Addr:      tmpHttpsIp + ":" + tmpHttpsPort,
		Handler:   mainEcho,
		TLSConfig: tlsConfig,
		ErrorLog:  nil, // 禁用HTTP错误日志，包括TLS握手错误
	}
	WebHTTPSIsStart = true
	system.DNSLog.Info(fmt.Sprintf("控制台HTTPS运行于 IP:[%s] 端口:[%s] 证书: %s 密钥: %s", tmpHttpsIp, tmpHttpsPort, tmpCertFiles, tmpKeyFiles),
		system.DNSLog.PDebug(fmt.Sprintf("...耗时: %s", time.Since(startRunTime))))

	go func() {
		if err := httpsServer.ListenAndServeTLS("", ""); err != nil {
			WebHTTPSIsStart = false
			if strings.Contains(err.Error(), "Server closed") {
				system.DNSLog.Warning("控制台HTTPS已关闭")
				//} else if strings.Contains(err.Error(), "The system cannot find the file specified") {
				//	system.DNSLog.Warning("WEB-HTTPS服务未成功启动: 所需证书文件不存在")
			} else {
				system.DNSLog.Error("控制台HTTPS遇到错误", err.Error())
			}
			return
		}
	}()
}

func initGOGWebServerHTTP3(stdHandler *echo.Echo, wg *sync.WaitGroup) {
	//mux := http.NewServeMux()
	//mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
	//	fmt.Fprintf(w, "Hello from HTTP/3! You requested %s via %s\n", r.URL.Path, r.Proto)
	//})
	//log.Printf("Starting HTTP/3 server at https://localhost%v", addr)
	defer wg.Done()

	if dnsconfig.SwitchHttp3Server != 1 { // 是否开启QUIC [默认0 0=不启用 1=启用]
		return
	}
	startRunTime := time.Now()
	WebH3Start = false

	var tmpQUICIp string
	var tmpQUICPort string
	tmpQUICIp, tmpQUICPort, err := nettools.GetListenConfigByAddr(dnsconfig.CfgHttp3Addr)
	if err != nil {
		//return
		tmpQUICIp = "0.0.0.0"
		tmpQUICPort = "4380"
		system.DNSLog.Error("控制台HTTP3监听地址非法,尝试使用回环地址: 0.0.0.0:4380")
	}

	//启动http server, 并监听8080端口，冒号（:）前面为空的意思就是绑定网卡所有Ip地址，本机支持的所有ip地址都可以访问。
	// (图表步骤: 配置并启动HTTP/3服务器)
	// 启动 HTTP/3 服务器 (使用 quic-go/http3)
	// 使用 http3.Server 方式启动，提供更好的错误处理和控制

	tmpCertFiles, tmpKeyFiles, tmpCertificates := system.LoadCerts(dnsconfig.CfgCertFile, dnsconfig.CfgCertKey)

	if len(tmpCertFiles) == 0 || len(tmpKeyFiles) == 0 {
		system.DNSLog.Error("控制台HTTP3启动失败: 未找到有效的证书或密钥文件")
		return
	}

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
	if dnsconfig.CfgHttp30RTT == 0 {
		tmp0RTT = false
	} else {
		tmp0RTT = true
	}

	h3Server = &http3.Server{
		Addr:      tmpQUICIp + ":" + tmpQUICPort,
		Handler:   stdHandler,
		TLSConfig: tlsConfig,
		QUICConfig: &xquic.Config{
			Allow0RTT:       tmp0RTT, // 是否启用0RTT
			MaxIdleTimeout:  time.Minute * 5,
			KeepAlivePeriod: time.Second * 30,
		},
	}

	WebH3Start = true
	WebH3Port = tmpQUICPort // 设置h3端口
	system.DNSLog.Info(fmt.Sprintf("控制台HTTP3运行于 IP:[%s] 端口:[%s] 证书: %s 密钥: %s", tmpQUICIp, tmpQUICPort, tmpCertFiles, tmpKeyFiles),
		system.DNSLog.PDebug(fmt.Sprintf("...耗时: %s", time.Since(startRunTime))))

	go func() {
		// 使用标准HTTP服务器启动HTTP/3服务
		if err = h3Server.ListenAndServe(); err != nil {
			system.DNSLog.Error(fmt.Sprintf("控制台HTTP3遇到错误: %v", err))
			WebH3Start = false
			return
		}
	}()

}

func StopAllWebServers() {
	stopLock.Lock()
	defer stopLock.Unlock()

	// 设置一个 5 秒的超时 Context，确保停止操作不会永久阻塞
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// 1. 停止 HTTP
	if httpServer != nil {
		system.DNSLog.Info("正在关闭控制台HTTP服务...")
		if err := httpServer.Shutdown(ctx); err != nil {
			system.DNSLog.Error(fmt.Sprintf("强制关闭HTTP服务失败: %v", err))
			//httpServer.Close()
		}
		httpServer = nil
		WebHTTPIsStart = false
	}

	// 2. 停止 HTTPS
	if httpsServer != nil {
		system.DNSLog.Info("正在关闭控制台HTTPS服务...")
		if err := httpsServer.Shutdown(ctx); err != nil {
			system.DNSLog.Error(fmt.Sprintf("强制关闭HTTPS服务失败: %v", err))
			//httpsServer.Close()
		}
		httpsServer = nil
		WebHTTPSIsStart = false
	}

	// 3. 停止 HTTP/3 (QUIC)
	if h3Server != nil {
		system.DNSLog.Info("正在关闭控制台HTTP3服务...")
		// http3.Server 没有 Shutdown(ctx)，只有 Close()
		if err := h3Server.Close(); err != nil {
			// 忽略 "Server closed" 错误，这是正常关闭的预期行为
			if err.Error() != "http: Server closed" {
				system.DNSLog.Error(fmt.Sprintf("关闭HTTP3服务失败: %v", err))
			} else {
				system.DNSLog.Warning("控制台HTTP3已关闭")
			}
		} else {
			system.DNSLog.Warning("控制台HTTP3已关闭")
		}
		h3Server = nil
		WebH3Start = false
	}
}
