package dnsinit

import (
	"GOGDNS/dnsserver"
	"GOGDNS/system"
	"fmt"
	"strings"

	"github.com/miekg/dns"
)

func InitializationTCPServer(nAddress string) {
	system.DNSLog.Info(fmt.Sprintf("DNS-TCP服务运行于: %s", nAddress))
	server := &dns.Server{
		Addr: nAddress, Net: "tcp",
		ReuseAddr: true, // 虽然有选项但是库源码中却没有实际用途
		ReusePort: true, // 虽然有选项但是库源码中却没有实际用途
		Handler:   dns.HandlerFunc(handleTCP),
	}
	MainDNSServer = append(MainDNSServer, server)
	go func() {
		if err := server.ListenAndServe(); err != nil {
			system.DNSLog.Error(fmt.Sprintf("DNS-TCP服务遇到错误,请检查设置或地址和端口是否被占用: %s", err))
		}
	}()
}

func handleTCP(w dns.ResponseWriter, req *dns.Msg) { // TCP 处理
	sIP, sPort := system.GetAddrPort(w.LocalAddr().String())
	cIP, cPort := system.GetAddrPort(w.RemoteAddr().String())
	if idx := strings.IndexByte(cIP, '%'); idx != -1 {
		cIP = cIP[:idx]
	}
	tcpQuery := dnsserver.AcquireQuerySource()
	tcpQuery.Mod = DnsTCP // 1 = TCP
	tcpQuery.SourceData = req
	tcpQuery.ServerIP = "TCP:" + sIP
	tcpQuery.ServerPort = sPort
	tcpQuery.ClientID = cIP // TCP请求时客户端ID为客户端吧IP
	tcpQuery.ClientIP = cIP
	tcpQuery.ClientPort = cPort
	tcpQuery.ClientTCPWriter = w
	tcpQuery.ServerDNS()
	dnsserver.ReleaseQuerySource(tcpQuery)
}
