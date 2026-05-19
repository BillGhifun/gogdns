package dnsserver

import (
	"GOGDNS/dnsconfig"
	"GOGDNS/dnsfunc"
	"GOGDNS/dnsrecord"
	"GOGDNS/statistics"
	"GOGDNS/system"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

const InternalOriginClean = 0 // 原始清洁
const External = -1           // 外部查询模式
const InternalBypass = 1      // 域前置查询
const InternalIterate = 2     // 迭代查询 从根开始查询

func InternalDNS(tDomain string, tType uint16, tClass uint16, tDNS []string, internalMod int8) *dns.Msg {
	// 只有InternalRecursion的时候才需要tDNS,其他情况下都是自动挑拣DNS列表
	qs := AcquireQuerySource()
	defer ReleaseQuerySource(qs)

	qs.Mod = system.DnsNone // 255 = 内部查询 什么也不做

	// 新建立的数据无ECS
	qs.SourceData = dnsfunc.BuildUpstreamDNSQuery(true, tDomain, tType) // 建立查询数据
	qs.SourceData.Question[0].Qclass = tClass                           // 设置Class
	// 2026-03-19 防御性编程
	if len(qs.SourceData.Question) < 1 { // 如果请求数小于1则认为是畸形数据包 最先抛弃 错误计数
		qs.MakeRCodeSERVFAIL()
		return qs.Assemble()
	}

	qs.NowTime = time.Now()

	// 127.0.0.1 ::1
	//fixedClientIP := "127.0.0.1"
	qs.ClientID = "Internal"
	qs.ClientIP = "127.0.0.255" // 2026-01-21 可能有些许直观调试问题，虽然设置为回环地址范围的最后一个地址，避免被误判为本机地址，但又不应和真正的本机地址冲突

	// 统计面板
	// 每次有新请求进来时执行
	atomic.AddUint64(&statistics.CountQuery, 1) // 同时调用计数
	statistics.AppendIpQueryCount("全部查询")       // 添加一条查询统计 合并到以下功能
	statistics.AppendIpQueryCount(qs.ClientID)  // 添加一条查询统计 合并到以下功能

	qs.InternalMod = internalMod // 设置内部请求模式
	switch qs.InternalMod {
	case InternalOriginClean: // 普通查询
		qs.InternalModName = "Normal" // 普通查询
	case InternalBypass:
		qs.InternalModName = "Bypass" // 内部分流查询与SNI测试
	case InternalIterate:
		qs.InternalModName = "Iterate" // 迭代查询
	default:
		qs.InternalModName = "Unknown"
	}

	qs.InitQuery(qs.InternalModName) // 初始化结构体数据

	/////////////各项改写列表的中间件///////////////
	switch qs.InternalMod {
	case InternalBypass: // 非迭代查询 也非普通查询
		hasMiddleware, hisStatus, hisCode := qs.DnsInternalMiddleware()
		if hasMiddleware {
			qs.IsRewritten = true
			qs.ChildInfo.IsPollute = PolluteNone // 改写的数据设置污染状态为NONE
			qs.QueryStatus = hisStatus
			qs.queryResponseFunc(hisCode) // 返回数据
			return qs.Assemble()
		}
	case InternalIterate:
	// 迭代查询
	case InternalOriginClean: // 内部普通查询必须走DNS去污染组
		qs.ChildInfo.IsPollute = PolluteMust
	}
	////////////////////////////////////////////

	// 缓存提取逻辑
	switch qs.GetCache() {
	case 0: // 返回数据但不需要更新数据
		qs.queryResponseFunc(2) // 返回缓存
		return qs.BackOriginalData
	case 1: // 返回数据并异步更新数据
		qs.queryResponseFunc(2) // 返回缓存
		// 需要更新
		_ = qs.GetNewData(1, tDNS) // 获取新数据
		// 此更新不需要记录历史记录
		//qs.queryResponseFunc(-2, -6) // 返回数据 错误   hisCode-06=因错误返回的临时查询
		return qs.BackOriginalData
	case 2: // 无数据返回 同步更新数据
	}

	// 需要更新
	err := qs.GetNewData(1, tDNS) // 方式只能是递归 获取新数据
	if err != nil {               // 错误MakeRCodeSERVFAIL
		qs.queryResponseFunc(-6) // 返回数据 错误   hisCode-06=因错误返回的临时查询
		return qs.BackOriginalData
	}

	qs.finalRewrite()
	if tmpShuntTTL, needShuntTTL := dnsrecord.SubFrequentCacheTTL(qs.QueryDomain); needShuntTTL { // 频繁缓存
		qs.Record.SetTTL = tmpShuntTTL
	} else {
		qs.Record.SetTTL = dnsconfig.CfgDnsTtlDynamic
	}

	qs.queryResponseFunc(1) // 返回数据 hisCode+01=首次转发
	return qs.BackOriginalData

}
