package dnsserver

import (
	"GOGDNS/database"
	"GOGDNS/dnsconfig"
	"GOGDNS/dnsrecord"
	"GOGDNS/statistics"
	"fmt"
	"sync/atomic"
	"time"
)

// 2025-12-22 计划重构SetTTL相关逻辑

func (qs *QuerySource) ServerDNS() {
	//if (nQueryMod.Mod == DnsTCP) || (nQueryMod.Mod == DnsDoT) { // 0=UDP 1=TCP 2=DoH 3=DoT
	//	defer nQueryMod.ClientWriter.Close() // 关闭链接
	//}

	if len(qs.SourceData.Question) == 0 { // 如果请求数小于1则认为是畸形数据包 最先抛弃 错误计数
		// 是否有必要加入错误历史记录 也许需要使用dnsconfig.SwitchDebugQuery打开或关闭功能调试
		return
	}

	qs.NowTime = time.Now()

	tmpUseTime0 := time.Now()

	// 统计面板
	// 每次有新请求进来时执行
	atomic.AddUint64(&statistics.CountQuery, 1) // 同时调用计数
	statistics.AppendIpQueryCount("全部查询")       // 添加一条查询统计 合并到以下功能
	statistics.AppendIpQueryCount(qs.ClientID)  // 添加一条查询统计 合并到以下功能

	qs.InternalMod = External // 外部查询模式

	tmpServerAddr := fmt.Sprintf("%s:%d", qs.ServerIP, qs.ServerPort)

	qs.InitQuery(tmpServerAddr) // 初始化结构体数据

	qs.TTMMTest.XTime[0] = uint64(time.Since(tmpUseTime0).Microseconds())
	tmpUseTime1 := time.Now()
	// 2025-09-04 当程序启动时加载client文件夹中的全部json客户端配置文件到变量
	// 通过匹配map变量key来加载运行配置
	// 需要JSON可配置是否记录客户端历史记录的选项 如果仅此客户端开启而其他客户端关闭选项则系统只记录此客户端的历史记录 有助于调试
	if ClientCfg, hasClientCfg := database.GetClientConfig(qs.ClientID, qs.ClientIP); hasClientCfg {
		qs.HasClientCfg = true
		qs.ClientCfg = ClientCfg
	} else {
		qs.HasClientCfg = false
	}

	qs.TTMMTest.XTime[1] = uint64(time.Since(tmpUseTime1).Microseconds())
	tmpUseTime2 := time.Now()

	/////////////各项改写列表的中间件///////////////
	hasMiddleware, hasBack, hisStatus, hisCode := qs.controlMiddleware()
	if hasMiddleware {
		if hasBack {
			qs.IsRewritten = true
			qs.ChildInfo.IsPollute = PolluteNone // 改写的数据设置污染状态为NONE
			qs.QueryStatus = hisStatus
			qs.queryResponseFunc(hisCode) // 返回数据
		}
		// 断开DoT、DoH链接
		//if (nQueryMod.Mod == DnsTCP) || (nQueryMod.Mod == DnsDoT) { // 0=UDP 1=TCP 2=DoH 3=DoT
		//	defer nQueryMod.ClientWriter.Close() // 关闭链接
		//}
		return
	}
	////////////////////////////////////////////

	qs.TTMMTest.XTime[2] = uint64(time.Since(tmpUseTime2).Microseconds())

	//var oriSubNet = qs.ChildInfo.SubNet	// 以后判断是否需要添加

	if !qs.HasClientCfg || (qs.HasClientCfg && qs.ClientCfg.CacheEnabled) { // 客户端配置文件是否设置了使用缓存
		// 缓存提取逻辑
		switch qs.GetCache() {
		case 0: // 返回数据但不需要更新数据
			qs.queryResponseFunc(2) // 返回缓存
			return
		case 1: // 返回数据并异步更新数据
			qs.queryResponseFunc(2) // 返回缓存
			// 需要更新
			_ = qs.GetNewData(dnsconfig.CfgQueryMethod, []string{}) // 获取新数据
			// 此更新不需要记录历史记录
			//qs.queryResponseFunc(-2, -6) // 返回数据 错误   hisCode-06=因错误返回的临时查询
			return
		case 2: // 无数据返回 同步更新数据
		}
	}

	tmpUseTime5 := time.Now()

	// 需要更新
	err := qs.GetNewData(dnsconfig.CfgQueryMethod, []string{}) // 运作方式 0=迭代 1=递归  获取新数据
	if err != nil {
		qs.queryResponseFunc(-6) // 返回数据 错误   hisCode-06=因错误返回的临时查询
		return
	}

	qs.TTMMTest.XTime[5] = uint64(time.Since(tmpUseTime5).Microseconds())
	tmpUseTime6 := time.Now()

	////////////////////使用协程探测SNI阻断或完全被屏蔽/////////////////////
	isNeedSNI, tmpStatus, tmpCode := qs.SNIBypassTest()
	if isNeedSNI {
		qs.QueryStatus = tmpStatus
		qs.queryResponseFunc(tmpCode)
		return
	}
	////////////////////////////////////////////////////////////////////

	qs.TTMMTest.XTime[6] = uint64(time.Since(tmpUseTime6).Microseconds())

	tmpUseTime7 := time.Now()

	var tmpHisCode int8
	qs.finalRewrite()

	if dnsconfig.CfgQueryMethod == 0 { // hisStatus=8 递归 返回数据 hisCode+03=递归数据
		qs.QueryStatus = 8
		tmpHisCode = 3
	} else { // 返回数据 hisCode+01=首次转发
		tmpHisCode = 1
	}

	qs.TTMMTest.XTime[7] = uint64(time.Since(tmpUseTime7).Microseconds())

	if tmpShuntTTL, needShuntTTL := dnsrecord.SubFrequentCacheTTL(qs.QueryDomain); needShuntTTL { // 频繁缓存
		qs.Record.SetTTL = tmpShuntTTL
	} else {
		qs.Record.SetTTL = dnsconfig.CfgDnsTtlDynamic
	}

	qs.queryResponseFunc(tmpHisCode) // 返回数据 hisCode+01=首次转发

}
