package dnsserver

import (
	"GOGDNS/dnsconfig"
	"GOGDNS/dnsrecord"
	"GOGDNS/rulefile"
	"GOGDNS/rulefilter"
	"GOGDNS/statistics"
	"GOGDNS/system"
	"fmt"
	"net"
	"strings"

	"github.com/miekg/dns"
)

func (qs *QuerySource) SubControl() (isBlocked bool, hisCode int8) { // 基础总控
	// IP请求控制
	if hasRule, ruleStr := qs.SubIpControl(); hasRule { // "RemoteIP Blocked"阻断(不接受)计数统计
		qs.ChildInfo.RewriteRule = ruleStr
		return true, -20 // hisCode-20=IP黑名单
	}

	// 域名阻断列表 屏蔽列表中域名的请求 不传回数据 [支持通配符]
	if ruleStr, hasRule := qs.SubDomainBlockedCtl(); hasRule { // "Domain Blocked"阻断计数统计
		qs.ChildInfo.RewriteRule = ruleStr
		return true, -21 // hisCode-21=阻断名单
	}

	// IPv4[0001][1]查询开关
	if qs.QueryType == dns.TypeA {
		if dnsconfig.SwitchDnsQueryIpv4 == 0 { // IPv4(1)查询开关 // "IPv6 Query Blocked"阻断(不接受)计数统计
			return true, -22 // hisCode-22=禁止A记录查询
		}
	}

	// IPv6[001C][28]查询开关
	if qs.QueryType == dns.TypeAAAA {
		if dnsconfig.SwitchDnsQueryIpv6 == 0 { // IPv6(28)查询开关 // "IPv6 Query Blocked"阻断(不接受)计数统计
			return true, -23 // hisCode-23=禁止AAAA记录查询
		}
	}

	// HTTPS[0041][65]查询开关
	if qs.QueryType == dns.TypeHTTPS {
		if dnsconfig.SwitchDnsQueryHTTPS == 0 { // HTTPS(65)查询开关 // "HTTPS Query Blocked"阻断(不接受)计数统计
			return true, -24 // hisCode-24=禁止HTTPS记录查询
		}
	}

	// ANY[00FF][255]查询开关
	if qs.QueryType == dns.TypeANY {
		if dnsconfig.SwitchDnsQueryANY == 0 { // ANY(255)查询开关 // "HTTPS Query Blocked"阻断(不接受)计数统计
			return true, -25 // hisCode-25=禁止ANY记录查询
		}
	}

	return false, 0
}

func (qs *QuerySource) SubIpControl() (bool, string) { // IP控制
	// DoT\DoH等ID样式...与CIDR判断
	// 预处理 ClientID，避免重复计算
	clientID := qs.ClientID
	clientIP := qs.ClientIP
	return rulefile.IdControl(clientID, clientIP)
}

func (qs *QuerySource) MakeRecorderNODATA() { // 建立一条NODATA SOA记录 表示无数据
	tmpBackMsg := InternalDNS(qs.QueryDomain, 6, 1, []string{}, InternalOriginClean)
	//qs.ReturnDataOriginal.Ns = tmpBackMsg.Answer
	qs.Record.RewriteRecord = tmpBackMsg.Ns // 添加SOA到Authority部分
	//qs.ReturnDataOriginal.Extra = tmpBackMsg.Extra
}

func (qs *QuerySource) MakeRCodeNXDOMAIN(hasSOA bool) { // 建立一条RCode=NXDOMAIN的响应
	qs.Record.SetRcode = dns.RcodeNameError // 设置响应码为 NXDOMAIN
	if hasSOA {
		tmpBackMsg := InternalDNS(qs.QueryDomain, 6, 1, []string{}, InternalOriginClean)
		qs.Record.RewriteRecord = tmpBackMsg.Ns // 添加SOA到Authority部分
	}
}

func (qs *QuerySource) MakeRCodeSERVFAIL() { // 建立一条RCode=SERVFAIL [SERVFAILRCodeServerFailure]的响应
	// 测试域名: test.dnssec-failed.org
	qs.QueryStatus = -2
	qs.DontRecordHisDB = true
	qs.IsRewritten = true
	// 对于 SERVFAIL，通常不需要返回 SOA 记录。
	qs.Record.SetRcode = dns.RcodeServerFailure // 设置响应码为 SERVFAIL
}

func (qs *QuerySource) MakeRecorderNONEIP() { // 建立一条无IP的记录
	var rr dns.RR
	rHeader := dns.RR_Header{
		Name:   dns.Fqdn(qs.QueryDomain),
		Rrtype: qs.QueryType,
		Class:  qs.QueryClass,
		//Ttl:    uint32(dnsconfig.CfgDnsTtlFixed), // 60
	}
	switch qs.QueryType {
	case 1: // A
		rr = new(dns.A)
		rr.(*dns.A).Hdr = rHeader
	case 28: // AAAA
		rr = new(dns.AAAA)
		rr.(*dns.AAAA).Hdr = rHeader
	case 65:
		rr = new(dns.HTTPS)
		rr.(*dns.HTTPS).Hdr = rHeader
		rr.(*dns.HTTPS).Priority = 1 // 服务优先级 [与其他记录相比优先选择较低的值]
		rr.(*dns.HTTPS).Target = "." // 必要
		rr.(*dns.HTTPS).Value = append(rr.(*dns.HTTPS).Value, &dns.SVCBAlpn{Alpn: []string{"h2", "h3"}})
	}
	//qs.BackOriginalData.Response = true           // QR=1
	//qs.BackOriginalData.RecursionDesired = true   // RD=1 当RD设置为1时，表示客户端希望DNS服务器执行递归查询。
	qs.BackOriginalData.RecursionAvailable = true // RA=1 这个标志位由DNS服务器在响应报文中设置，表明它是否支持递归查询。
	//qs.BackOriginalData.Compress = true           // 启用压缩
	qs.Record.RewriteRecord = append(qs.Record.RewriteRecord, rr)
}

func (qs *QuerySource) MakeRecorderTXT() { //建立一条A记录或AAAA记录
	//var rr dns.RR
	rr := new(dns.TXT)
	rr.Hdr = dns.RR_Header{
		Name:   dns.Fqdn(qs.QueryDomain),
		Rrtype: qs.QueryType,
		Class:  qs.QueryClass,
		//Ttl:    1800,
	}
	var tmpTXT []string
	switch qs.QueryType {
	case 16: // TXT [BETA]   class 1=in 2=cs 3=ch TXT记录
		if qs.QueryClass == 3 {
			switch dns.Fqdn(qs.QueryDomain) {
			case "version.bind.": // DNS服务器的版本
				tmpTXT = []string{"GOGDNS " + system.GetVersion()}
			case "hostname.bind.": // 服务器主机名
				tmpTXT = []string{"GOGDNS Server"}
			case "authors.bind.": // 服务器的开发者/维护者信息 服务器作者列表
				tmpTXT = []string{"BillGhifun"}
			case "id.server.": // 服务器标识 服务器ID 服务器的唯一标识符
				tmpTXT = []string{"GOGDNS BETA"}
			}
			if len(tmpTXT) > 0 {
				rr.Txt = tmpTXT
				qs.Record.RewriteRecord = append(qs.Record.RewriteRecord, rr)
				return
			}
		}
	}
}

func (qs *QuerySource) MakeRecorderBlack() { // 建立一条回环地址 Black专用
	var tmpIP string
	switch qs.QueryType {
	case 1:
		tmpIP = "0.0.0.0" // 黑名单0.0.0.0
	case 28:
		tmpIP = "::" // 黑名单0.0.0.0
	case 65: // HTTPS
		//sourceQuery.MakeRecorderHTTPS( 0, []string{"h2"}, 0, []string{"0.0.0.0", "::"})
		return // 空应答
	}
	tmpSuccess, tmpResource := dnsrecord.AddNewRecord(qs.QueryDomain, tmpIP, qs.QueryType, qs.QueryClass)
	if tmpSuccess {
		qs.Record.RewriteRecord = append(qs.Record.RewriteRecord, tmpResource)
	}
}

func (qs *QuerySource) SubHosts() (bool, string) { // Hosts改写列表 对IP的单独某记录类型的请求控制
	tmpIPs, hasRule := rulefile.DnsListHosts.IsMatchGroup(qs.QueryDomain) // Hosts改写列表
	if hasRule {
		var tmpList []string
		switch qs.QueryType {
		case dns.TypeA, dns.TypeAAAA:
			for _, tmpAddress := range tmpIPs { // 设置多个ip
				tmpSuccess, tmpResource := dnsrecord.AddNewRecord(qs.QueryDomain, tmpAddress, qs.QueryType, qs.QueryClass) //sourceQuery.queryType 1 or 28
				if tmpSuccess {
					qs.Record.RewriteRecord = append(qs.Record.RewriteRecord, tmpResource)
					tmpList = append(tmpList, tmpAddress)
				}
			}
			return true, strings.Join(tmpList, "\n")
		case dns.TypeHTTPS:
			qs.QueryRecordHTTPS(tmpIPs, false, []string{"h2", "http/1.1"}) // 处理HTTPS查询
			return true, strings.Join(tmpIPs, "\n")
		}
	}
	return false, ""
}

func (qs *QuerySource) SubExternalHosts() (hasRule bool, ruleID int, ruleStr string) { // 外部Hosts改写列表
	if dnsconfig.SwitchExternalHosts == 0 { // 外部Hosts改写列表 1=使用 0=不使用 [默认0]
		return false, -1, ""
	}
	// 新添加的AdGuard类过滤规则
	blocked, tmpResult := rulefilter.GlobalHostsFilter.Match(qs.QueryDomain)
	if blocked {
		qs.MakeRecorderBlack()
		return true, tmpResult.FilterID, tmpResult.Rule
	}
	return false, -1, ""
}

//func (qs *QuerySource) CdnRewrite() (isNeedRewrite bool, rewriteIPList []string) { //CDN优选二次重写
//	// 忽略的CDN二次优选域名
//	if hasRule, _ := system.MatchList(qs.QueryDomain, rulefile.DnsListCDNDomainIgnore); hasRule { // 先匹配CDN忽略列表
//		return false, nil // 不需要二次重写
//	}
//	for _, nLst := range qs.BackIPList { // 遍历查询CDN优选IP列表
//		for tmpIPList, tmpGroupOri := range rulefile.DnsListCDNOptimize { // 与CDN改写列表进行通配符匹配
//			if system.MatchIPOrCIDRSingle(nLst, tmpIPList) { // 匹配CIDR
//				for tmpGroupName, tmpOriList := range rulefile.DnsListCDNOptimize { // 查询CDN优选数据有匹配项
//					if tmpGroupName == tmpGroupOri { // 匹配改写数据
//						splitStrCDN := strings.Split(tmpOriList, ",")
//						return true, splitStrCDN // 需要二次重写 查询CDN优选数据结果
//					}
//				}
//			}
//		}
//	}
//	return false, nil // 不需要二次重写
//}

func (qs *QuerySource) SubDomainBlockedCtl() (string, bool) { // 域名查询阻断(不返回数据)
	if dnsconfig.SwitchBlockedDomain == 0 { // 域名查询阻断开关 1=使用 0=不使用 [默认0]
		return "", false
	}
	return rulefile.DnsListBlocked.MatchListWithIgnore(qs.QueryDomain) // 匹配域名阻断列表
	//return false,""
}

func (qs *QuerySource) SubDomainBlackCtl() (bool, string) {
	if dnsconfig.SwitchBlacklist == 0 { // 域名黑名单开关 1=使用 0=不使用 [默认0]
		return false, ""
	}
	// 黑名单列表
	tmpRule, tmpHas := rulefile.DnsListBlackNormal.MatchListWithIgnore(qs.QueryDomain)
	if tmpHas { // 匹配黑名单列表
		return true, tmpRule
	}
	// 阻止服务规则
	blocked, tmpResult := rulefilter.GlobalGroupFilter.Match(qs.QueryDomain)
	if tmpResult != nil {
		return blocked, tmpResult.Rule
	}
	return blocked, ""
}

//func (qs *QuerySource) SubShuntDNS() []string { // 自定义分流查询列表
//	for _, tmpShunt := range rulefile.DnsListShunt {
//		match, _ := filepath.Match(tmpShunt.Domain, qs.QueryDomain)
//		if !match {
//			continue
//		}
//		return strings.Split(tmpShunt.ShuntDNSList, ",")
//	}
//	return []string{}
//}

func (qs *QuerySource) SubShuntDNS() []string { // 自定义分流查询列表
	group, matched := rulefile.DnsListShunt.IsShuntMatched(qs.QueryDomain)
	if matched {
		return strings.Split(group, ",")
	}
	return []string{}
}

func (qs *QuerySource) InRoamList() bool { // 判断是否匹配漫游列表
	ruleStr, hasRule := rulefile.DnsListRoam.MatchListWithIgnore(qs.QueryDomain)
	if hasRule {
		qs.ChildInfo.RewriteRule = ruleStr // 设置匹配规则字符串
		return true
	}
	return false
}

func (qs *QuerySource) SubRoamBypass() bool { // 漫游列表
	// 参数mustRoam是从Hosts改写文件列表中传来的 192.168.1.1:*:aaaa:roam 如果有roam这个标志则必须使用漫游
	if dnsconfig.SwitchRoam == 0 { // 漫游开关 1=使用 0=不使用 [默认0]
		return false
	}
	// 是本机回环地址或是漫游ip
	if dnsconfig.SwitchBypassLoopbackCheck == 1 { // 是否对客户端IP进行本地回环检查 0=不使用 1=使用 [默认1 使用] 本地使用时设为0
		if qs.IsLoopAddr || dnsconfig.IsInIPPoolOptimized(qs.ClientID, dnsconfig.SrvRoamIp) { // 2025-09-14 防止有叫做MY4、MY6的客户端？
			return false
		}
	}

	ruleStr, hasRule := rulefile.DnsListRoam.MatchListWithIgnore(qs.QueryDomain) // 判断是否匹配漫游列表
	if !hasRule {
		return false //没有找到改写数据
	}
	qs.ChildInfo.RewriteRule = ruleStr // 设置匹配规则字符串
	// 2024-11-01 某些代码会影响AAAA查询结果 导致依旧会返回源IPV6数据而非被转发的IP 当未设置漫游的IPV6时则返回空查询
	// 2025-07-12 某些情况下 一些深度定制的Linux难以信任本dns用来域前置的证书 故而只能使用漫游形式来连接被sni阻断的域名
	roamList := qs.NetBypass(dnsconfig.SrvRoamIp)
	switch qs.QueryType {
	case dns.TypeA, dns.TypeAAAA:
		for _, tmpAddress := range roamList { // 设置多个IP
			tmpSuccess, tmpResource := dnsrecord.AddNewRecord(qs.QueryDomain, tmpAddress, qs.QueryType, qs.QueryClass) //sourceQuery.queryType 1 or 28
			if tmpSuccess {
				qs.Record.RewriteRecord = append(qs.Record.RewriteRecord, tmpResource)
			}
		}
	case dns.TypeHTTPS:
		qs.QueryRecordHTTPS(roamList, true, []string{"h2", "http/1.1"}) // 处理HTTPS查询
	}
	return true
}

func (qs *QuerySource) SubSNIBypass() bool { // SNI域前置列表
	if dnsconfig.SwitchSNIBypassList != 1 { // 启用SNIBypass改写列表 0=不启用 1=启用 [默认0 不启用]
		return false
	}
	//是否对客户端IP进行本地回环检查 0=不使用 1=使用 [默认1 使用] 本地使用时设为0
	// 是本机回环地址或是域前置代理ip
	if dnsconfig.SwitchBypassLoopbackCheck == 1 { // 是否对客户端IP进行本地回环检查 0=不使用 1=使用 [默认1 使用] 本地使用时设为0
		if qs.IsLoopAddr || dnsconfig.IsInIPPoolOptimized(qs.ClientID, dnsconfig.SrvSNIAddr) {
			return false
		}
	}

	ruleStr, hasRule := rulefile.SNIBypassList.MatchListWithIgnore(qs.QueryDomain) // 判断是否匹配SNI域前置列表
	if !hasRule {
		return false //没有找到改写数据
	}
	qs.ChildInfo.RewriteRule = ruleStr // 设置匹配规则字符串
	sniList := qs.NetBypass(dnsconfig.SrvSNIAddr)
	switch qs.QueryType {
	case dns.TypeA, dns.TypeAAAA:
		for _, tmpIPAddress := range sniList { // 设置多个IP
			tmpSuccess, tmpResource := dnsrecord.AddNewRecord(qs.QueryDomain, tmpIPAddress, qs.QueryType, qs.QueryClass) //sourceQuery.queryType 1 or 28
			if tmpSuccess {
				qs.Record.RewriteRecord = append(qs.Record.RewriteRecord, tmpResource)
			}
		}
	case dns.TypeHTTPS:
		qs.QueryRecordHTTPS(sniList, true, []string{"http/1.1"}) // 处理HTTPS查询
	}
	return true
}

func (qs *QuerySource) SubHTTPSBypass() bool { // 需要修改ipList传递，因为添加cname的同时也要附加A或AAAA记录

	//if dnsconfig.SwitchSNIBypassList != 1 { // 启用SNIBypass改写列表 0=不启用 1=启用 [默认0 不启用]
	//	return false
	//}
	// 是本机回环地址或是域前置代理ip
	if dnsconfig.SwitchBypassLoopbackCheck == 1 { // 是否对客户端IP进行本地回环检查 0=不使用 1=使用 [默认1 使用] 本地使用时设为0
		if qs.IsLoopAddr || dnsconfig.IsInIPPoolOptimized(qs.ClientID, dnsconfig.SrvSNIAddr) {
			return false
		}
	}
	// 域前置逻辑
	//tmpDomainTest := []string{"www.baidu.com"} // 测试用域名
	//tmpDomainTest := []string{"Test Domain List"}
	var tmpDomainTest []string
	if len(tmpDomainTest) == 0 {
		return false
	}

	if hasRule, _ := system.MatchList(qs.QueryDomain, tmpDomainTest); !hasRule { // 查询列表 包含忽略列表
		return false
	}

	bypassHTTPSList := qs.NetBypass(dnsconfig.SrvRoamIp) // 改为设置的HTTPS使用的透明代理IP
	switch qs.QueryType {
	case dns.TypeA, dns.TypeAAAA:
		for _, tmpAddress := range bypassHTTPSList { // 设置多个IP
			tmpSuccess, tmpResource := dnsrecord.AddNewRecord(qs.QueryDomain, tmpAddress, qs.QueryType, qs.QueryClass) //sourceQuery.queryType 1 or 28
			if tmpSuccess {
				qs.Record.RewriteRecord = append(qs.Record.RewriteRecord, tmpResource)
			}
		}
	case dns.TypeHTTPS:
		qs.QueryRecordHTTPS(bypassHTTPSList, true, []string{"http/1.1"}) // 处理HTTPS查询
	}
	return true

}

func (qs *QuerySource) QueryRecordHTTPS(ipList []string, needHTTPS bool, alpnStr []string) {
	// 使用HTTPS记录实现漫游功能 [实验性]
	// alpn "h3-29", "h3-28", "h3-27",...  []string{"h2","http/1.1"}
	if dnsconfig.SwitchRoamHTTPSRecord == 1 { // HTTPS漫游开关 [实验性]
		hasRule, ruleStr := qs.UseHTTPSRecordRoam()
		qs.ChildInfo.RewriteRule = fmt.Sprintf("实验HTTPS: %s", ruleStr)
		if hasRule { // 通过HTTPS[65]记录的查询来使用指定端口进行漫游的功能
			// 增加一种HTTPS记录形式的漫游历史记录
			// 除此之外也可以清空answer
			qs.MakeRecorderHTTPS(1, alpnStr, uint16(dnsconfig.SwitchRoamHTTPSPort), ipList)
			//return true, true, 3, 14 // 返回改写数据 漫游查询统计 hisCode+14=HTTPS漫游改写
		} else {
			qs.MakeRecorderHTTPS(1, alpnStr, 443, ipList)
		}
	} else {
		// 2025-12-21 视情况添加
		if needHTTPS {
			qs.MakeRecorderHTTPS(1, alpnStr, 443, ipList)
		}
	}
}

func (qs *QuerySource) SubCNAME(backCNAME *string) uint8 { // 需要修改ipList传递，因为添加cname的同时也要附加A或AAAA记录
	var tmpCNAMEList []string
	tmpCtl, hasRule := rulefile.DnsListCNAME.IsShuntMatched(qs.QueryDomain)
	if hasRule { // 找到条目
		tmpCNAMEList = strings.Split(tmpCtl, ",")
	} else {
		return 0 // 不匹配
	}
	targetDomain := tmpCNAMEList[0]
	*backCNAME = targetDomain
	tmpSuccess, tmpResource := dnsrecord.AddNewCNAME(qs.QueryDomain, targetDomain) //sourceQuery.queryType 1 or 28
	if tmpSuccess {
		qs.Record.RewriteRecord = append(qs.Record.RewriteRecord, tmpResource)
	}
	if len(tmpCNAMEList) > 1 { // 还有附带改写的IP地址
		for _, tmpCnameIP := range tmpCNAMEList {
			if net.ParseIP(tmpCnameIP) != nil {
				tmpSuccess, tmpResource = dnsrecord.AddNewRecord(targetDomain, tmpCnameIP, 1, qs.QueryClass) //sourceQuery.queryType 1 or 28
				if tmpSuccess {
					qs.Record.RewriteRecord = append(qs.Record.RewriteRecord, tmpResource)
				}
			}
		}
		return 1 // 正常完整返回
	}
	// 不附带改写IP地址
	return 2 // 需要补全
}

// 2025-12-20 nIpList应增加一个Domain元素

type IPListWithDomain struct {
	Domain string
	IP     string
}

//func (qs *QuerySource) RecorderSortList(nIpList []string, sTTL int64) {
//	// 2025-12-22 暂时废弃 ☆由于修改顺序导致CNAME在A、AAAA、HTTPS等记录的最后，而解析器第一眼看到非查询的域名则返回失败
//	//============================
//	//;; opcode: QUERY, status: NOERROR, id: 50977
//	//;; flags: qr rd ra; QUERY: 1, ANSWER: 3, AUTHORITY: 0, ADDITIONAL: 0
//	//
//	//;; QUESTION SECTION:
//	//;www.baidu.com.	IN	 A
//	//
//	//;; ANSWER SECTION:
//	//www.a.shifen.com.	1014	IN	A	110.242.69.21
//	//www.a.shifen.com.	1014	IN	A	110.242.70.57
//	//www.baidu.com.	1014	IN	CNAME	www.a.shifen.com.
//	// 不应当调整CNAME的顺序，CNAME必须在前面
//
//	// 保存原始的记录
//	// 排序
//	// 先提取数据的A、AAAA、HTTPS?
//	// 对匹配的IP记录按条先进行排序
//	// 再添加先前保存的其余内容组成完整数据
//	var rrList []IPListWithDomain
//	//var sortRR []dns.RR
//	// 创建一个映射来跟踪哪些IP需要排序
//	ipToMatch := make(map[string]bool)
//	for _, ip := range nIpList {
//		ipToMatch[ip] = true
//	}
//
//	var otherRecords []dns.RR
//	for _, tmpRR := range qs.BackOriginalData.Answer {
//		shouldRemove := false
//		//switch record := tmpRR.(type) {
//		switch record := tmpRR.(type) {
//		case *dns.A:
//			if ipToMatch[record.A.String()] {
//				rrList = append(rrList, IPListWithDomain{
//					Domain: tmpRR.Header().Name,
//					IP:     record.A.String(),
//				})
//				shouldRemove = true
//			}
//		case *dns.AAAA:
//			if ipToMatch[record.AAAA.String()] {
//				rrList = append(rrList, IPListWithDomain{
//					Domain: tmpRR.Header().Name,
//					IP:     record.AAAA.String(),
//				})
//				shouldRemove = true
//			}
//		case *dns.HTTPS:
//			// 2025-12-21 对于HTTPS类型以后再构造函数来添加排序后返回的数据
//		default:
//
//		}
//
//		if !shouldRemove {
//			otherRecords = append(otherRecords, tmpRR)
//		}
//	}
//
//	var sRR []dns.RR
//	for _, sortedIP := range nIpList {
//		for _, tmpRRList := range rrList {
//			if tmpRRList.IP == sortedIP {
//				tmpSuccess, tmpResource := dnsrecord.AddNewRecord(tmpRRList.Domain, tmpRRList.IP, sTTL, qs.QueryType, qs.QueryClass)
//				if tmpSuccess {
//					sRR = append(sRR, tmpResource)
//					//qs.Record.WriteIPList = append(qs.Record.WriteIPList , tmpRRList.IP)
//					//qs.Record.RewriteRecord = append(qs.Record.RewriteRecord, tmpResource)
//				}
//				break
//			}
//		}
//	}
//	qs.BackOriginalData.Answer = append(sRR, otherRecords...)
//	return
//}

//func (qs *QuerySource) RecorderSortList(nIpList []string) { // RecorderIpList
//	// 保存原始的CNAME记录
//	var originalCNAME []dns.RR
//	for _, rr := range qs.BackOriginalData.Answer {
//		if rr.Header().Rrtype == dns.TypeCNAME {
//			originalCNAME = append(originalCNAME, rr)
//		}
//	}
//	//var tmpIpList []string
//	// 先清空非CNAME记录，保留CNAME记录
//	var newAnswer []dns.RR
//	newAnswer = append(newAnswer, originalCNAME...)
//	var tmpSuccess bool
//	var tmpResource dns.RR
//
//	// 确定IP记录应该指向的域名
//	targetDomain := qs.QueryDomain
//	if len(originalCNAME) > 0 {
//		// 如果有CNAME记录，IP应该指向CNAME指向的域名
//		if cname, ok := originalCNAME[len(originalCNAME)-1].(*dns.CNAME); ok {
//			targetDomain = system.DelLastPoint(cname.Target)
//		}
//	}
//
//	// 全新的数据没有CNAME数据 以后需要添加
//	for _, getIP := range nIpList { //设置多个IP
//		tmpSuccess, tmpResource = dnsrecord.AddNewRecord(targetDomain, getIP, qs.QueryType, qs.QueryClass)
//		if tmpSuccess {
//			//tmpIpList = append(tmpIpList, getIP)
//			newAnswer = append(newAnswer, tmpResource)
//		}
//	}
//	qs.BackOriginalData.Answer = newAnswer
//}

func (qs *QuerySource) RecorderSortList(nIpList []string) { // RecorderIpList
	fixTTL := qs.fixTTL() // 2026-03-22 修复因IP排序导致TTL为0的问题
	// 保存原始的CNAME记录
	var tmpOriRecord []dns.RR
	var tmpRecord []dns.RR
	var targetDomain string
	var hasRewrite = false
	for _, rr := range qs.BackOriginalData.Answer {
		switch aRec := rr.(type) {
		case *dns.A: // 只对A与HTTPS中的ipv4进行排序
			if !hasRewrite {
				targetDomain = aRec.Header().Name
				for _, getIP := range nIpList { //设置多个IP
					tmpSuccess, tmpResource := dnsrecord.AddNewRecord(targetDomain, getIP, qs.QueryType, qs.QueryClass)
					if tmpSuccess {
						tmpRecord = append(tmpRecord, tmpResource)
					}
				}
				hasRewrite = true
			}
		case *dns.HTTPS:
			if !hasRewrite {
				UpdateHTTPSIPv4Hint(rr, nIpList)
				tmpOriRecord = append(tmpOriRecord, rr)
				hasRewrite = true // 已经对此查询进行了修改
			}
		default:
			tmpOriRecord = append(tmpOriRecord, rr)
		}
	}
	tmpOriRecord = append(tmpOriRecord, tmpRecord...)
	qs.BackOriginalData.Answer = tmpOriRecord

	dnsrecord.SetAllTTL(qs.BackOriginalData, int64(fixTTL)) // 2026-03-22 修复因IP排序导致TTL为0的问题
}

// func UpdateHTTPSIPv4Hint(rr dns.RR, newIPs []net.IP) {
func UpdateHTTPSIPv4Hint(rr dns.RR, newIPs []string) {
	// 确保是 HTTPS 记录
	https, ok := rr.(*dns.HTTPS)
	if !ok {
		return
	}
	var tmpIPs []net.IP
	for _, tIP := range newIPs {
		netIP := net.ParseIP(tIP)
		v4IP := netIP.To4()
		if v4IP != nil {
			tmpIPs = append(tmpIPs, v4IP) // 仅使用IPv4
		}
	}

	// 遍历 HTTPS 记录中的所有 Key-Value 参数
	for _, param := range https.Value {
		// 找到存储 IPv4Hint 的参数
		if hint, ok := param.(*dns.SVCBIPv4Hint); ok {
			// 修改 IP 列表内容
			hint.Hint = tmpIPs
			return // 找到并修改后即可退出
		}
	}

	// 如果原记录没有 ipv4hint，可以手动添加一个
	/*
		https.Value = append(https.Value, &dns.SVCBIPv4Hint{
			Hint: newIPs,
		})
	*/
}

// 2205-12-19 先保存非IP相关的记录，排序后再把保存的记录加上以保持完整性
// 两个函数分开 一个记录所有可返回的可视数据 一个仅对IP列表进行记录以便后续进行IP列表对比来对IP列表进行排序

func (qs *QuerySource) SortIPList() { // 对IP进行Ping排序或地理位置排序
	// 不进行CDN二次重写 当没有CDN改写时 进行Ping测试
	// Ping排序与IP坐标距离排序 仅能使用一个 优先Ping排序 [Ping排序能对IPv4与IPv6 IP坐标距离排序因数据库限制仅能的到IPv4距离]
	if len(qs.BackIPList) == 0 {
		return
	}

	if dnsconfig.SwitchIPSortPing == 1 { // 打开 Ping测速排序功能
		// 列表中含有IP并且列表中IP数大于1才会进行Ping测速并调整列表中IP顺序
		qs.RecorderSortList(statistics.Ping(qs.BackIPList, dnsconfig.CfgPingTimeout))
		return
	}

	if dnsconfig.SwitchIPSortDistance == 0 || statistics.MainDistanceDB == nil { // 打开 IP经纬坐标排序功能
		return
	}
	//dnsconfig.MainLocalLatitude 纬度 39.9042
	//dnsconfig.MainLocalLongitude 经度 116.4074
	if dnsconfig.MainLocalLatitude != 0 && dnsconfig.MainLocalLongitude != 0 { // !如果正常加载了数据库并且已经设置了本地经纬度坐标才进行排序
		// 列表中含有IP并且列表中IP数大于1才会进行Ping测速并调整列表中IP顺序
		qs.RecorderSortList(statistics.Distance(qs.BackIPList))
	}

}
