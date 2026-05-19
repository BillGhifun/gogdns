package dnsserver

import (
	"GOGDNS/dnsconfig"
	"GOGDNS/system"
	"net"

	"github.com/miekg/dns"
)

func (qs *QuerySource) MakeRecorderHTTPS(priority uint16, alpn []string, port uint16, ip []string) {
	h := new(dns.HTTPS)
	h.Hdr = dns.RR_Header{
		Name:   dns.Fqdn(qs.QueryDomain),
		Rrtype: dns.TypeHTTPS,
		Class:  dns.ClassINET,
		//Ttl:    uint32(1800),
	}
	// https://www.nic.ad.jp/ja/materials/iw/2021/proceedings/c2/c2-matsumoto-3.pdf
	// AliasMode のフォーマット (SvcPriority = 0 だと AliasMode)
	// https://cloud.tencent.com/developer/ask/sof/106998117
	// Chromium只支持UDP端口< 1024上的HTTP/3
	//h.Priority = 1 // 服务优先级 [与其他记录相比优先选择较低的值]
	h.Priority = priority // 服务优先级 [与其他记录相比优先选择较低的值]
	h.Target = "."        // 必要

	var kv dns.SVCBKeyValue
	//kv = &dns.SVCBAlpn{Alpn: []string{"h3", "h3-29", "h3-28", "h3-27", "h2", "http/1.1"}} // h2 http/1.1 h3-Q050
	//kv = &dns.SVCBAlpn{Alpn: []string{"h3", "h3-29", "h3-28", "h3-27", "h2", "http/1.1"}} // h2 http/1.1 h3-Q050
	kv = &dns.SVCBAlpn{Alpn: alpn} // h2 http/1.1 h3-Q050
	h.Value = append(h.Value, kv)

	//kv = &dns.SVCBPort{Port: uint16(dnsconfig.SwitchRoamHTTPSPort)} // 默认443
	kv = &dns.SVCBPort{Port: port} // 默认443
	h.Value = append(h.Value, kv)

	//splitCfgStr := sourceQuery.NetBypass(dnsconfig.SrvRoamIp)
	splitCfgStr := ip
	var tmpIpList []string
	var tmpIpv4 []net.IP
	var tmpIpv6 []net.IP
	for _, tmpIPAddress := range splitCfgStr { //设置多个IP
		if system.IsIPv4(tmpIPAddress) {
			tmpIpv4 = append(tmpIpv4, net.ParseIP(tmpIPAddress).To4())
			tmpIpList = append(tmpIpList, tmpIPAddress)
		}
		if system.IsIPv6(tmpIPAddress) {
			tmpIpv6 = append(tmpIpv6, net.ParseIP(tmpIPAddress).To16())
			tmpIpList = append(tmpIpList, tmpIPAddress)
		}
		if tmpIPAddress == "MY4" { // 指定本机动态外网IPv4
			tmpIpv4 = append(tmpIpv6, net.ParseIP(dnsconfig.MainAutoIPv4Abroad).To4())
			tmpIpList = append(tmpIpList, dnsconfig.MainAutoIPv4Abroad) // 漫游本机IPv4地址
		}
		if tmpIPAddress == "MY6" { // 指定本机动态外网IPv6
			tmpIpv6 = append(tmpIpv6, net.ParseIP(dnsconfig.MainAutoIPv6Abroad).To16())
			tmpIpList = append(tmpIpList, dnsconfig.MainAutoIPv6Abroad) // 漫游本机IPv4地址
		}
	}

	if len(tmpIpv4) > 0 {
		kv = &dns.SVCBIPv4Hint{Hint: tmpIpv4}
		h.Value = append(h.Value, kv)
	}
	if len(tmpIpv6) > 0 {
		kv = &dns.SVCBIPv6Hint{Hint: tmpIpv6}
		h.Value = append(h.Value, kv)
	}
	// 2025-12-20 除IPList还应该记录其他值 以后要加上
	qs.Record.RewriteRecord = append(qs.Record.RewriteRecord, h)
}
