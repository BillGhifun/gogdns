package dnsserver

import (
	"GOGDNS/dnsconfig"
	"GOGDNS/dnsfunc"
	"strings"
	"sync/atomic"
	"time"
)

func (qs *QuerySource) GetNewData(dnsMethod int, setDNS []string) error { // 拉取新的上游数据
	var cacheIpList []string
	cacheIpList = qs.BackIPList // 先记录缓存中的IP列表
	//if len(qs.BackOriginalData.Answer) > 0 { // 先检查是否有缓存数据 如果有则先提取IP列表
	//	cacheIpList = dnsfunc.GetRecordIP(qs.BackOriginalData.Answer) // 缓存中IP列表
	//}
	tmpUseTime4 := time.Now()
	defer func() {
		//qs.TTMMTest.XTime[4] = uint64(time.Since(tmpUseTime4).Microseconds())
		elapsed := uint64(time.Since(tmpUseTime4).Microseconds())
		// 原子性地存储数据，防止并发冲突
		atomic.StoreUint64(&qs.TTMMTest.XTime[4], elapsed)
	}()

	var err error
	if dnsMethod == 0 { // !DNS运作方式 [0=迭代(从根查询) 1=递归(代理查询) 默认递归]
		////////////////////////////////////////////////////
		// 迭代查询
		qs.BackOriginalData, err = IterateQuery(qs.QueryDomain, qs.QueryType, qs.QueryClass)
		////////////////////////////////////////////////////
	} else {
		/////////////////鉴别污染 和 向上游查询////////////////
		// 递归查询
		qs.UpstreamQueryData = dnsfunc.BuildUpstreamDNSQuery(true, qs.QueryDomain, qs.QueryType) // 先构造一个查询
		var tmpUpstreamDNSList []string
		if len(qs.UpstreamDNSList) > 0 { // 如果已经预置了上游查询所需DNS列表则使用 目前只有PTR查询
			tmpUpstreamDNSList = qs.UpstreamDNSList
		} else {
			//const InternalOriginClean = 0
			//const External = 1 //
			//const InternalBypass = 2
			//const InternalIterate = 3 // 迭代查询
			switch qs.InternalMod {
			case External, InternalOriginClean, InternalBypass: // 外部查询模式
				// -1=External            外部查询模式      添加ECS消息 已使用ProcessEDNS0
				// 0=InternalOriginClean  原始的清洁的数据   不添加ECS
				// 1=InternalBypass       分流数据          不添加ECS
				tmpUpstreamDNSList = qs.selectUpstreamDNS() // !!! 污染鉴别与挑选上游DNS的过程 本次查询需要使用的上游DNS列表
			case InternalIterate: // 迭代查询
				// 2=InternalIterate 迭代查询 从根开始查询 不添加ECS
				tmpUpstreamDNSList = setDNS // 直接使用传来的NS来查询 去污染仅有CTCP与TAIL支持
			}
		}
		err = qs.executeDNSQuery(tmpUpstreamDNSList) // 鉴别污染与向上游请求数据
		////////////////////////////////////////////////////
	}
	if err != nil { // 有错误
		if strings.Contains(err.Error(), "time out") { // 超时
			if dnsconfig.SwitchHisCacheTimeout == 1 { // 设置为1时记录超时的查询(即便已经存在一条缓存提取历史记录)用于调试
				qs.AddHistory(-1, -5) // hisCode-05=超时
			}
		}
		// 2024-06-23 当错误或超时则使用MakeRCodeSERVFAIL返回RCode=SERVFAIL以减少客户端请求频率
		qs.MakeRCodeSERVFAIL() // 建立错误查询返回SERVFAIL消息
		// 错误路径：清理 pendingQueries 防止等待的 goroutine 永久阻塞
		qs.clearPendingQuery()
		return err
	}
	// DNSSEC 验证
	qs.VerifyDNSSEC() // 2025-12-17 需要增加一个增强选项 即便上游返回AuthenticatedData为1也需要使用根数据进行再验证?
	// 2025-12-20 先得到原始数据中的IPList（需要排除非A、AAAA、HTTPS记录的数据，并且要认真对待CNAME时A、AAAA、HTTPS等记录的情况）
	// 2025-12-20 目前尚未完善获取IPList的函数 当没有IPList时将无法使用 动态TTL权重 自动按地理位置、Ping等IP排序功能
	qs.ChildInfo.RCode = qs.BackOriginalData.Rcode                  // 设置ChildInfo中的RCode
	qs.BackIPList = dnsfunc.GetRecordIP(qs.BackOriginalData.Answer) // 得到原始数据的IP列表 仅A、AAAA、HTTPS
	qs.AutoTTLDynamic(cacheIpList)                                  // 自动设置动态权重 对比新旧IP列表 sCacheIpList 注!需要判断当没有IP列表返回时的情况
	qs.SortIPList()
	qs.addCacheDB() // 更新缓存
	return nil
}

// 2025-12-20 清理QueryIpList
