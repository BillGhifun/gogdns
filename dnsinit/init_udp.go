package dnsinit

import (
	"GOGDNS/dnsserver"
	"GOGDNS/system"
	"fmt"
	"strings"

	"github.com/miekg/dns"
)

func InitializationUDPServer(nAddress string) {
	system.DNSLog.Info(fmt.Sprintf("DNS-UDP服务运行于: %s", nAddress))
	server := &dns.Server{
		Addr: nAddress, Net: "udp",
		Handler: dns.HandlerFunc(handleUDP),
		//UDPSize: 8192, // 增加UDP数据包大小限制
		UDPSize: 4096,
	}
	MainDNSServer = append(MainDNSServer, server)
	go func() {
		if err := server.ListenAndServe(); err != nil {
			system.DNSLog.Error(fmt.Sprintf("DNS-UDP服务遇到错误,请检查设置或地址和端口是否被占用: %s", err))
		}
	}()
}

func handleUDP(w dns.ResponseWriter, req *dns.Msg) { // UDP 处理
	sIP, sPort := system.GetAddrPort(w.LocalAddr().String())
	cIP, cPort := system.GetAddrPort(w.RemoteAddr().String())
	if idx := strings.IndexByte(cIP, '%'); idx != -1 {
		cIP = cIP[:idx]
	}
	udpQuery := dnsserver.AcquireQuerySource()
	udpQuery.Mod = DnsUDP // 0 = UDP
	udpQuery.SourceData = req
	udpQuery.ServerIP = "UDP:" + sIP
	udpQuery.ServerPort = sPort
	udpQuery.ClientID = cIP // UDP请求时ID为IP
	udpQuery.ClientIP = cIP
	udpQuery.ClientPort = cPort
	udpQuery.ClientTCPWriter = w
	udpQuery.ServerDNS()
	dnsserver.ReleaseQuerySource(udpQuery)
}

// github.com\miekg\dns@v1.1.54\server.go 中524行后添加

// github.com\miekg\dns@v1.1.61\server.go 中
//			if netErr, ok := err.(net.Error); ok && netErr.Temporary() {
//				continue
//			}
// 在以上代码后添加
//if strings.Contains(err.Error(),"message sent on a datagram socket was larger than the internal message buffer"){
//continue
//}

//[Error] DNS-UDP服务遇到错误,请检查设置或地址和端口是否被占用:
//read udp [::]:53: wsarecvfrom: A message sent on a datagram socket was larger than the internal
//message buffer or some other network limit, or the buffer used to receive a datagram into was smaller
//than the datagram itself.
