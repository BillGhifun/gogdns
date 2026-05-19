package dnsserver

import (
	"GOGDNS/dnsconfig"
	"GOGDNS/nettools"
	"fmt"
	"net"
	"strings"

	"github.com/miekg/dns"
)

//根据DNS标准和实际应用，PTR记录查询主要有以下几种类型：
//标准的反向DNS查询
//这是最常见的PTR查询类型，包括：
//IPv4反向查询：xxx.xxx.xxx.xxx.in-addr.arpa
//IPv6反向查询：x.x.x.x.....x.ip6.arpa
//其他特殊用途的PTR记录
//(1) 服务发现相关
//在某些服务发现机制中，可能会使用PTR记录指向服务信息
//例如：_services._dns-sd._udp.example.com 的PTR记录
//(2) DNS ENUM查询
//用于电话号码到域名的映射
//格式：[反转的电话号码].e164.arpa
//例如：电话号码 +1-555-123-4567 对应 7.6.5.4.3.2.1.5.5.5.1.e164.arpa
//(3) CLASS查询
//不同DNS CLASS的PTR记录（虽然很少使用）
//如 Chaos CLASS (CH) 的 PTR 查询
//(4) 内部网络特殊用途
//某些专有网络或企业内部可能自定义PTR记录用途
//用于内部服务标识或设备管理
//实际情况
//但在实际应用中，绝大多数PTR查询都是标准的IPv4和IPv6反向DNS查询。其他类型的PTR记录使用非常少见，特别是在公共DNS系统中。
//extractIPFromPTR 函数已经覆盖了99%以上的实际使用场景，除非有特殊需求，否则不需要处理其他类型的PTR查询。

//智能 PTR 查询处理策略
//内网 IP（私有地址）：
//本地权威响应（自构造数据包）
//包含 aa（权威应答）标志
//若记录存在返回 PTR，否则返回 NXDOMAIN+SOA
//外网 IP（公网地址）：
//转发到上游 DNS 服务器（如 8.8.8.8）
//不设置 aa 标志
//直接返回上游响应
//特殊处理：
//本地配置的 IP 段（即使公网）优先本地响应
//环回地址（127.0.0.1, ::1）本地处理
//链路本地地址（169.254.0.0/16, fe80::/10）本地处理

// 防止与上游PTR服务器循环查询

// 对于公网地址继续处理
// 其他逻辑
// 对于私有地址和回环地址的处理
// 直接返回NXDOMAIN或特殊处理
// 向设置好的路由器地址查询

func (qs *QuerySource) MakeRecorderPTR() error { // PTR查询逻辑
	var isInternalPTR bool
	//var tmpHasSOA bool
	// 先判被查询的名称断合法性
	tmpPtrIp, err := extractIPFromPTR(dns.Fqdn(qs.QueryDomain)) // 对查询的PTR还原IP并判断内外网
	if err != nil {
		// 还原IP失败! 无效格式返回 NXDOMAIN
		qs.MakeRCodeNXDOMAIN(false) // 返回NXDOMAIN以防止指定的PTR服务器向本服务器进行PTR查询造成查询循环使资源耗尽
		return fmt.Errorf("NXDOMAIN")
	}
	// 判断是否正确设置了上游查询的PTR服务器
	if len(dnsconfig.DnsPTRDNSList) > 0 {
		for _, mPTRServer := range dnsconfig.DnsPTRDNSList { // 回环检测 禁止设置IP为指定的PTR上游服务器自身IP
			if qs.ClientID == mPTRServer || qs.ClientIP == mPTRServer { // 检测到客户端查询冲突 构造NXDOMAIN或错误
				qs.MakeRCodeNXDOMAIN(false) // 返回NXDOMAIN以防止指定的PTR服务器向本服务器进行PTR查询造成查询循环使资源耗尽
				return fmt.Errorf("NXDOMAIN")
			}
		}
		tmpSearchIP := tmpPtrIp.String()
		if nettools.IPIsExtranet(tmpSearchIP) { // 查询的是外网IP 使用普通上游DNS进行查询
			// 外网查询
			isInternalPTR = false
			//tmpHasSOA = true // 需要返回SOA
		} else { // 判断是否为私有地址或回环地址
			// 内网查询
			isInternalPTR = true
			//tmpHasSOA = false // 不需要返回SOA
		}
	} else {
		// 全部使用DnsAbroadList上游DNS分组查询
		// 外网查询
		isInternalPTR = false
		//tmpHasSOA = true // 需要返回SOA
	}
	// 确定PRT分流上游IP
	if isInternalPTR { // 内网查询
		qs.UpstreamDNSList = dnsconfig.DnsPTRDNSList // 指定的路由器地址
	} else {
		qs.UpstreamDNSList = dnsconfig.DnsAbroadList // 无污染组DNS
	}
	return nil
}

func extractIPFromPTR(qname string) (net.IP, error) {
	// IPv4 处理 (in-addr.arpa)
	if strings.HasSuffix(qname, "in-addr.arpa.") {
		// 反转数字顺序: 1.0.168.192 → 192.168.0.1
		parts := strings.Split(strings.TrimSuffix(qname, ".in-addr.arpa."), ".")
		if len(parts) != 4 {
			return nil, fmt.Errorf("invalid IPv4 PTR format")
		}
		// 反转 parts 顺序
		for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
			parts[i], parts[j] = parts[j], parts[i]
		}
		ipStr := strings.Join(parts, ".")
		ip := net.ParseIP(ipStr)
		if ip == nil {
			return nil, fmt.Errorf("failed to parse IPv4 address: %s", ipStr)
		}
		return ip, nil
	}
	// IPv6 处理 (ip6.arpa)
	if strings.HasSuffix(qname, "ip6.arpa.") {
		// 反转并重组:
		// b.a.9.8... → 2001:db8::567:89ab
		parts := strings.Split(strings.TrimSuffix(qname, ".ip6.arpa."), ".")
		if len(parts) != 32 {
			return nil, fmt.Errorf("invalid IPv6 PTR format")
		}
		// 反转 parts 顺序
		for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
			parts[i], parts[j] = parts[j], parts[i]
		}
		// 每4个字符组成一段，用冒号分隔
		var segments []string
		for i := 0; i < len(parts); i += 4 {
			segment := strings.Join(parts[i:i+4], "")
			segments = append(segments, segment)
		}
		ipStr := strings.Join(segments, ":")
		ip := net.ParseIP(ipStr)
		if ip == nil {
			return nil, fmt.Errorf("failed to parse IPv6 address: %s", ipStr)
		}
		return ip, nil
	}
	return nil, fmt.Errorf("unsupported PTR query format: %s", qname)
}
