package dnsrecord

import (
	"GOGDNS/dnscachedata"
	"GOGDNS/dnsconfig"
	"GOGDNS/dnsfunc"
	"GOGDNS/rulefile"
	"GOGDNS/system"
	"encoding/hex"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type DNSQueryHistory struct { // 自定义历史记录结构体
	//IPIsExternal      bool      // 客户端源IP是否是外部网络
	ServerAddr  string `json:"SR"` // 本地地址
	ClientID    string `json:"CD"` // 客户端ID
	ClientIP    string `json:"CP"` // 客户端IP
	IsLoopAddr  bool   `json:"-"`  // 判断是否是本地回环地址
	QueryMod    uint8  `json:"QM"` // 查询模式 0=常规DNS 1=DoH 2=DoT ...
	QueryID     uint16 `json:"-"`  // 消息ID
	QueryDomain string `json:"QD"` // 域名
	QueryType   uint16 `json:"QT"` // TYPE
	QueryClass  uint16 `json:"QC"` // Class
	QueryStatus int8   `json:"QS"` // 查询状态
	//QueryError        int8      `json:"QE"` // 错误描述-->错误号

	BackInfoList string   `json:"QL"` // 查询结果列表 包含IP\CNAME\TXT\PTR\DNSSEC等等
	BackIPList   []string `json:"-"`  // 查询结果列表 仅包含IP 仅用于两次IP列表比对使用 而返回给History的应是QueryBackInfoList

	ChildInfo dnscachedata.ChildInfo `json:"-"` // 扩展子项 包括roam\sni\pollute delay、上游dns、权重
	QueryTime int64                  `json:"-"` // 请求时间
}

func SeeCache(qDomain string, qType uint16, qClass uint16, qSubNet string) string { // 工具中的缓存查看功能
	var tmpSeeStr string
	tmpSeeStr = "没有找到缓存数据"
	tmpCache := ReadCache(qDomain, qType, qClass, qSubNet)
	if tmpCache == nil { // 没有缓存数据
		return tmpSeeStr
	}
	//needNewData, needBack,cacheTTL := GetCacheTTL(qDomain,tmpCache) // 计算TTL
	needNewData, _, cacheTTL := GetCacheTTL(qDomain, tmpCache) // 计算TTL
	// 读取DNSCache缓存
	// var tmpCache *DNSCache
	var tmpPollute string
	tmpPollute = "NO"
	if tmpCache.ChildInfo.IsPollute == 1 { // 1 = PolluteMust
		tmpPollute = "YES" //解决污染计数
	}
	var tmpIsSNI string
	switch tmpCache.ChildInfo.IsSNI { // 1 = PolluteMust
	case -1:
		tmpIsSNI = "NO"
	case 0:
		tmpIsSNI = "Unknown"
	case 1:
		tmpIsSNI = "YES" //解决污染计数
	}
	tmpSeeStr = "污染状态: " + tmpPollute + "\n"
	tmpSeeStr = tmpSeeStr + "SNI阻断: " + tmpIsSNI + "\n"
	tmpSeeStr = tmpSeeStr + "上游DNS: " + tmpCache.ChildInfo.Upstream + " [来自缓存]\n" // 得到缓存中记录的上游DNS
	tmpSeeStr = tmpSeeStr + "命中: " + strconv.FormatUint(*tmpCache.Hit, 10) + "\n" // 缓存命中次数
	tmpSeeStr = tmpSeeStr + "RCode: " + strconv.Itoa(tmpCache.CacheData.Rcode) + "\n"
	tmpSeeStr = tmpSeeStr + "权重: " + strconv.Itoa(int(tmpCache.ChildInfo.Weight)) + "\n"
	if needNewData == false {
		tmpSeeStr = tmpSeeStr + "缓存未过期 TTL:" + strconv.FormatInt(cacheTTL, 10) + "\n"
		// 缓存TTL
	} else {
		tmpSeeStr = tmpSeeStr + "缓存已过期 TTL:" + strconv.FormatInt(cacheTTL, 10) + "\n"
		// 缓存已过期
	}
	for tmpIndex := range tmpCache.CacheData.Answer {
		tmpCache.CacheData.Answer[tmpIndex].Header().Ttl = uint32(cacheTTL)
	}
	bPack, err := tmpCache.CacheData.Pack() // 解析缓存数据中的IP列表
	if err == nil {
		tmpSeeStr = tmpSeeStr + "IP:\n" + system.ListToString(dnsfunc.GetRecordIP(tmpCache.CacheData.Answer)) + "\n\n"
	} else {
		tmpSeeStr = tmpSeeStr + "IP: NONE\n\n"
	}
	tmpSeeStr = tmpSeeStr + strings.Repeat("=", 25) + "\n\n" + tmpCache.CacheData.String() + strings.Repeat("=", 25) + "\n\n" + hex.Dump(bPack) + "\n" // 重复 "=" 25 次 tmpSeeStr
	//tmpSeeStr = tmpSeeStr + hex.Dump(tmpCache.CacheData)
	return tmpSeeStr
}

func ReadCache(qDomain string, qType uint16, qClass uint16, qSubNet string) *dnscachedata.DNSCache {
	// 尝试从缓存中获取数据
	// 直接构建结构体 Key，不涉及内存分配（Stack Allocation）
	key := dnscachedata.CacheKey{
		Domain: qDomain,
		Type:   qType,
		Class:  qClass,
		SubNet: qSubNet,
	}
	tmpData, bHasCache := dnscachedata.MainCache.Load(key)
	if !bHasCache { // 没有缓存数据
		return nil
	}
	// 类型断言失败
	tmpCache, okType := tmpData.(*dnscachedata.DNSCache)
	if !okType { // 类型不匹配
		return nil
	}
	//// 使用原子操作增加命中，避免并发冲突
	//atomic.AddUint64(tmpCache.Hit, 1)
	// 2025-12-15 被注释掉
	//if tmpCache.CacheData.MsgHdr.Id == 0 { // 2025-12-09 先简单使用ID来判断是否有缓存数据实体
	//	return nil
	//}
	return tmpCache
}

func GetCacheTTL(nDomain string, cacheData *dnscachedata.DNSCache) (cacheEffective bool, needUpdate bool, bTTL int64) {
	oriTTL := time.Now().Unix() - cacheData.QueryTime // 对oriTTL进行检查
	//fmt.Println("调试:", nDomain, cacheData.QueryTime, "TTL:", time.Now().Unix()-cacheData.QueryTime)
	var tmpTTL int64 // 计算缓存剩余时间
	if tmpShuntTTL, needShuntTTL := SubFrequentCacheTTL(nDomain); needShuntTTL {
		tmpTTL = tmpShuntTTL - oriTTL
	} else {
		tmpTTL = calculateTTL(cacheData, oriTTL) // 从缓存中的TTL计算得到当前TTL
	}
	// 根据TTL判断缓存状态
	if tmpTTL > 0 { // 缓存有效
		return true, false, tmpTTL
	}
	if dnsconfig.SwitchCacheOptimize == 1 { // 缓存过期但启用了乐观缓存 缓存有效
		return true, true, 10 // 设置10秒TTL-->需要更新数据-->返回缓存数据
	}
	// tmpTTL小于等于0的时候处理
	// 缓存过期且未启用乐观缓存
	return false, true, tmpTTL // 缓存过期-->需要更新数据-->返回更新数据
}

func calculateTTL(cache *dnscachedata.DNSCache, oriTTL int64) int64 { // 抽取 TTL 计算逻辑，减少重复代码
	// 2025 是否需要判断两者大小?
	//tmpTTL := time.Now().Unix() - cache.QueryTime
	// 是否启用 处理动态TTL
	if dnsconfig.SwitchTTLAutoDynamic == 0 { // 未开启自动TTL
		return dnsconfig.CfgDnsTtlDynamic - oriTTL // 得到剩余时间
	}
	// 2024!动态权重逻辑:
	// 动态权重用来改善向上游查询频率 由于TTL设置太小会导致服务器频繁向上游DNS查询，而TTL过小则可能会导致频繁变动的域名IP无法及时更新
	// 对比前次缓存数据中的IP列表与本次IP列表是否相似，如果有相同项则提高权重有助于减少向上游请求的频率，如果两次不同则减低权重以更快向上游进行请求
	// TTL设置 权重区间 ±12
	tmpWeightsTTL := dnsconfig.CfgDnsTtlDynamic + int64(cache.ChildInfo.Weight)*dnsconfig.SwitchTTLAutoWeightTime // 按1权重=1小时计算
	switch {
	// 应用边界限制		// return 10 - (now - cache.QueryTime)	// 值小于10时
	case tmpWeightsTTL <= 30:
		return 30 - oriTTL // 返回最小不可小于30
	case tmpWeightsTTL >= 86400:
		return 86400 - oriTTL // 返回最大不可大于86400
	default:
		return tmpWeightsTTL - oriTTL // 返回设定的动态TTL值
	}
}

func SubFrequentCacheTTL(sourceDomain string) (int64, bool) { // 频繁缓存TTL [自定义TTL]
	var needReTTL bool
	var tmpFrequent rulefile.FrequentCache
	for _, tmpFrequent = range rulefile.DnsFrequentCacheTTL {
		match, _ := filepath.Match(tmpFrequent.Domain, sourceDomain)
		if match {
			needReTTL = true
			break
		}
	}
	if needReTTL {
		switch {
		// 应用边界限制			// return 10 - (now - cache.QueryTime)	// 值小于10时
		case tmpFrequent.TTL <= 5:
			return 5, true // 返回最小不可小于30
		case tmpFrequent.TTL >= 86400:
			return 86400, true // 返回最大不可大于86400
		default:
			return tmpFrequent.TTL, true // 返回设定的动态TTL值
		}
	}
	return -1, false
}
