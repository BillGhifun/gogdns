package dnsrecord

import (
	"GOGDNS/dnsconfig"
	"GOGDNS/nettools"
	"GOGDNS/rulefile"
	"GOGDNS/system"
	"math"
	"net"

	"github.com/miekg/dns"
)

func (sourceQuery *DNSQueryHistory) NetBypass(rewritePool *dnsconfig.OptimizedIPPool) []string { // 判断客户端是内网或外网 并返回漫游地址
	// dnsconfig.SrvRoamIp SNI或dnsconfig.SrvSNIShuntAddress
	var splitCfgStr []string
	// 【性能关键】将循环内的判断提取到循环外！只需计算一次
	isClientExtranet := nettools.IPIsExtranet(sourceQuery.ClientIP)
	isClientInternal := !isClientExtranet

	// 判断是否是外网客户端
	switch sourceQuery.QueryType {
	case 1:
		for tmpRewriteAddr := range rewritePool.IPv4Map {
			// 如果客户端是内网，直接通过；如果是外网，则要求目标也是外网
			if isClientInternal || nettools.IPIsExtranet(tmpRewriteAddr) { // 并且漫游IPv4是外网IP
				splitCfgStr = append(splitCfgStr, tmpRewriteAddr)
			}
		}
		if rewritePool.HasMY4 { // 指定本机动态外网IPv4
			splitCfgStr = append(splitCfgStr, dnsconfig.MainAutoIPv4Abroad) // 漫游本机IPv4地址
		}
	case 28:
		for tmpRewriteAddr := range rewritePool.IPv6Map {
			// 如果客户端是内网，直接通过；如果是外网，则要求目标也是外网
			if isClientInternal || nettools.IPIsExtranet(tmpRewriteAddr) { // 并且漫游IPv6是外网IP
				splitCfgStr = append(splitCfgStr, tmpRewriteAddr)
			}
		}
		if rewritePool.HasMY6 { // 指定本机动态外网IPv6
			splitCfgStr = append(splitCfgStr, dnsconfig.MainAutoIPv6Abroad) // 漫游本机IPv6地址
		}
	case 65:
		for tmpRewriteAddr := range rewritePool.IPv4Map {
			// 如果客户端是内网，直接通过；如果是外网，则要求目标也是外网
			if isClientInternal || nettools.IPIsExtranet(tmpRewriteAddr) { // 并且漫游IPv4是外网IP
				splitCfgStr = append(splitCfgStr, tmpRewriteAddr)
			}
		}
		if rewritePool.HasMY4 { // 指定本机动态外网IPv4
			splitCfgStr = append(splitCfgStr, dnsconfig.MainAutoIPv4Abroad) // 漫游本机IPv4地址
		}
		for tmpRewriteAddr := range rewritePool.IPv6Map {
			// 如果客户端是内网，直接通过；如果是外网，则要求目标也是外网
			if isClientInternal || nettools.IPIsExtranet(tmpRewriteAddr) { // 并且漫游IPv6是外网IP
				splitCfgStr = append(splitCfgStr, tmpRewriteAddr)
			}
		}
		if rewritePool.HasMY6 { // 指定本机动态外网IPv6
			splitCfgStr = append(splitCfgStr, dnsconfig.MainAutoIPv6Abroad) // 漫游本机IPv6地址
		}
	}
	return splitCfgStr
}

func AddNewRecord(queryDomain string, ip string, nType uint16, nClass uint16) (bkSuccess bool, bkMsg dns.RR) { //建立一条A记录或AAAA记录
	var rr dns.RR
	// 如果ip格式与nType相同则继续 不同则取消
	tmpQueryName := dns.Fqdn(queryDomain)
	if ip == "MY4" {
		ip = dnsconfig.MainAutoIPv4Abroad
	}
	if ip == "MY6" {
		ip = dnsconfig.MainAutoIPv6Abroad
	}
	var tmpRecordIp net.IP
	tmpRecordIp = net.ParseIP(ip)
	if tmpRecordIp != nil {
		switch nType {
		case 1: // A记录
			rr = new(dns.A)
			rr.(*dns.A).Hdr = dns.RR_Header{
				Name:   tmpQueryName,
				Rrtype: nType,
				//Class:  dns.ClassINET,
				Class: nClass,
				//Ttl:   uint32(ttl),
			}
			if system.IsIPv4(ip) { // 合法IPv4 包含.可能的IPv4地址
				rr.(*dns.A).A = tmpRecordIp.To4()
				return true, rr
			}
		case 28: // AAAA记录
			rr = new(dns.AAAA)
			rr.(*dns.AAAA).Hdr = dns.RR_Header{
				Name:   tmpQueryName,
				Rrtype: nType,
				//Class:  dns.ClassINET,
				Class: nClass,
				//Ttl:   uint32(ttl),
			}
			if system.IsIPv6(ip) { // 合法IPv6
				rr.(*dns.AAAA).AAAA = tmpRecordIp.To16()
				return true, rr
			}
		default: // 指定的IP非法 设置0.0.0.0
			return false, rr
		}
	}
	return false, rr //, nil
}

func AddNewCNAME(queryDomain string, targetDomain string) (bkSuccess bool, bkMsg dns.RR) {
	var rr dns.RR
	tmpQueryName := dns.Fqdn(queryDomain)
	tmpTargetName := dns.Fqdn(targetDomain)
	if !system.IsValidDomain(tmpTargetName) {
		return false, rr
	}
	if !system.IsValidDomain(tmpQueryName) {
		return false, rr
	}
	// CNAME记录
	rr = new(dns.CNAME)
	rr.(*dns.CNAME).Hdr = dns.RR_Header{
		Name:   tmpQueryName,
		Rrtype: dns.TypeCNAME, // 5=CNAME
		//Class:  nClass,        // dns.ClassINET
		Class: dns.ClassINET, // dns.ClassINET
		//Ttl:   uint32(ttl),
	}
	rr.(*dns.CNAME).Target = tmpTargetName //"www.google.com."
	return true, rr
}

func (sourceQuery *DNSQueryHistory) AutoTTLDynamic(oriIpList []string) { // 动态TTL权重
	// 得到返回的IP列表结束
	// 对比新旧IP列表 sCacheIpList 注!需要判断当没有IP列表返回时的情况
	// 2025-12-19 需要修复 当未开启缓存时oriIpList列表为空
	if dnsconfig.SwitchTTLAutoDynamic == 1 { // 动态权重TTL调整开关
		var tmpSimilar int8   // 0=不调整 1=加1 -1=减1
		if oriIpList == nil { // 如果缓存中此缓存的IP列表为空则设置初始权重值0
			sourceQuery.ChildInfo.Weight = 0 // 设置历史记录中的权重记录
		} else { // 如果缓存中已有数据则进行对比
			tmpSimilar = SimilarStr(sourceQuery.BackIPList, oriIpList) // 新旧IP列表相似度 tmpSimilar
			switch tmpSimilar {
			case -1: // 减小权重
				if sourceQuery.ChildInfo.Weight > -12 { // 权重不得低于 -12
					sourceQuery.ChildInfo.Weight-- // 设置历史记录中的权重记录
				}
			case 1: // 增加权重
				if sourceQuery.ChildInfo.Weight < 12 { // 权重不得超过 +12
					sourceQuery.ChildInfo.Weight++ // 设置历史记录中的权重记录
				}
			default:
			}
		}
	}
}

func SimilarStr(nOldStr []string, nNewStr []string) int8 { // 对比两个字符串数组相似度
	if (nOldStr == nil) && (nNewStr == nil) {
		return 0 // 不调整
	}
	if (nOldStr == nil) != (nNewStr == nil) {
		return 1 // 加1
	}
	for _, tmpOldStr := range nOldStr {
		for _, tmpNewStr := range nNewStr {
			if tmpOldStr == tmpNewStr {
				return 1 // 有相同的则加1
			}
		}
	}
	return -1 // 不同则减1
}

func SetAllTTL(dnsMsg *dns.Msg, ttl int64) { //	设置TTL值
	if ttl <= 0 {
		ttl = 0
	}
	// 添加溢出保护
	if ttl > math.MaxUint32 {
		ttl = math.MaxUint32 // 限制为最大值 4,294,967,295
		//system.DNSLog.Warning("TTL值超出uint32范围，已自动调整为最大值")
	}
	ttl32 := uint32(ttl)
	for _, tmpRR := range dnsMsg.Answer {
		tmpRR.Header().Ttl = ttl32
	}
	for _, tmpRR := range dnsMsg.Ns {
		tmpRR.Header().Ttl = ttl32
	}
	// 2025-08-07 暂时禁用 设置Extra的TTL会导致EDNS中的ECS的flags出现问题
	//for _, tmpRR := range dnsMsg.Extra {
	//	tmpRR.Header().Ttl = uint32(ttl)
	//}
}

// https://r2wind.cn/articles/20221111.html
// 尝试使用HTTPS记录进行漫游功能
// https://yjz.hk/articles/20221111.html

// 实验性HTTPS记录

// RecordHTTPS HTTPS记录结构体
//type RecordHTTPS struct {
//}

func (sourceQuery *DNSQueryHistory) UseHTTPSRecordRoam() (bool, string) { // 增加一条HTTPS内置记录
	// func (sourceQuery *DNSQueryHistory) UseHTTPSRecordRoam(sourceMsg *dns.Msg) bool { // 增加一条HTTPS内置记录
	if sourceQuery.QueryType != 65 {
		return false, ""
	}
	// 是本机回环地址或是漫游ip
	if dnsconfig.SwitchRoamHTTPSAlways == 0 { // CFG_ROAM_HTTPS_ALWAYS=1 在任何情况下都返回HTTPS记录，CFG_ROAM_HTTPS_ENABLE关闭时失效 1=启用 0=不启用 [默认0]
		if dnsconfig.SwitchBypassLoopbackCheck == 1 { // 是否对客户端IP进行本地回环检查 0=不使用 1=使用 [默认1 使用] 本地使用时设为0
			if sourceQuery.IsLoopAddr || dnsconfig.IsInIPPoolOptimized(sourceQuery.ClientID, dnsconfig.SrvRoamIp) { // 检测本地回环 客户端IP与服务器IP不相同时才遍历漫游列表
				return false, ""
			}
		}
	}
	// 漫游逻辑 判断是否存在于漫游改写列表
	ruleStr, hasRule := rulefile.DnsListRoam.MatchListWithIgnore(sourceQuery.QueryDomain)
	return hasRule, ruleStr
}
