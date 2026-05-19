package dnsinit

import (
	"GOGDNS/dnsconfig"
	"GOGDNS/system"
	"GOGDNS/webdoh"
	"fmt"

	"github.com/miekg/dns"
	//"github.com/miekg/dns"
	"net/netip"
)

//var MainDNSServer []*dns.Server

var MainDNSServer []interface{}

const (
	DnsUnknown = -1
	DnsUDP     = 0
	DnsTCP     = 1
	DnsDoH     = 2
	DnsDoT     = 3
	DnsDoQ     = 4
)

func ServerStart() {
	ServerStop() // 先关闭全部已启动的DNS服务
	//dns.HandleFunc(".", ProgressServe)
	// 允许UDP服务
	InitUDPServer() // 启动DNS-UDP
	// 允许TCP服务
	InitTCPServer() // 启动DNS-TCP
	// 允许DoT服务
	InitTLSServer() // 启动DoT
	// 允许DoQ服务
	InitQUICServer() // 启动DoQ
	// 允许DoH服务
	webdoh.DoHServHandle() // 启动DoH
}

func ServerStop() {
	for _, tmpM := range MainDNSServer { // 停止 tmpM.Addr
		switch tmpServer := tmpM.(type) {
		case *dns.Server:
			err := tmpServer.Shutdown()
			if err != nil {
				system.DNSLog.Warning(fmt.Sprintf("服务重启时发生错误: %s", err.Error()))
				//return false
			}
			tmpM = nil
		case *QUICServer:
			err := tmpServer.Shutdown()
			if err != nil {
				system.DNSLog.Warning(fmt.Sprintf("服务重启时发生错误: %s", err.Error()))
				//return false
			}
			tmpM = nil
			//case *QUICServer_New:
			//	err := tmpServer.Shutdown()
			//	if err != nil {
			//fmt.Println("调试:", "程序重启DoQ时发生错误: %s", err.Error())
			//		system.DNSLog.Warning(fmt.Sprintf("程序重启DoQ_B时发生错误: %s", err.Error()))
			//		//return false
			//	}
			//	tmpM = nil
		}
	}
	MainDNSServer = make([]interface{}, 0)
}

func InitUDPServer() { // 初始化UDP服务器
	dnsconfig.ServerListUDP = nil
	for _, serverAddress := range dnsconfig.CfgUDPAddress {
		tmpAddr, _ := netip.ParseAddrPort(serverAddress)
		if !tmpAddr.Addr().IsValid() {
			system.DNSLog.Error(fmt.Sprintf("设定了错误的UDP服务地址(" + serverAddress + "),请检查IP和端口的合法性"))
			continue
		}
		dnsconfig.ServerListUDP = append(dnsconfig.ServerListUDP, serverAddress)
		InitializationUDPServer(serverAddress) // 启动UDP服务
	}
}

func InitTCPServer() { // 初始化TCP服务器
	dnsconfig.ServerListTCP = nil
	for _, serverAddress := range dnsconfig.CfgTCPAddress {
		tmpAddr, _ := netip.ParseAddrPort(serverAddress)
		if !tmpAddr.Addr().IsValid() {
			system.DNSLog.Error(fmt.Sprintf("设定了错误的TCP服务地址(" + serverAddress + "),请检查IP和端口的合法性"))
			continue
		}
		dnsconfig.ServerListTCP = append(dnsconfig.ServerListTCP, serverAddress)
		InitializationTCPServer(serverAddress) // 启动TCP服务
	}
}

func InitTLSServer() { // 初始化DoT服务器
	dnsconfig.ServerListDoT = nil
	for _, serverAddress := range dnsconfig.CfgDoTAddress {
		tmpAddr, _ := netip.ParseAddrPort(serverAddress)
		if !tmpAddr.Addr().IsValid() {
			system.DNSLog.Error(fmt.Sprintf("设定了错误的DoT服务地址(" + serverAddress + "),请检查IP和端口的合法性"))
			continue
		}
		dnsconfig.ServerListDoT = append(dnsconfig.ServerListDoT, serverAddress)
		InitializationTLSServer(serverAddress) // 启动DoT服务
	}
}

func InitQUICServer() { // 初始化DoQ服务器
	dnsconfig.ServerListDoQ = nil
	for _, serverAddress := range dnsconfig.CfgDoQAddress {
		tmpAddr, _ := netip.ParseAddrPort(serverAddress)
		if !tmpAddr.Addr().IsValid() {
			system.DNSLog.Error(fmt.Sprintf("设定了错误的DoQ服务地址(" + serverAddress + "),请检查IP和端口的合法性"))
			continue
		}
		dnsconfig.ServerListDoQ = append(dnsconfig.ServerListDoQ, serverAddress)
		InitializationQUICServer(serverAddress) // 启动DoQ服务
	}
}
