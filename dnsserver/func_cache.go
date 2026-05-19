package dnsserver

import (
	"GOGDNS/dnscachedata"
	"GOGDNS/dnsconfig"
	"GOGDNS/dnsrecord"
	"sync"
	"sync/atomic"
	"time"
)

// pendingQueries 用于缓存击穿防御的全局pending查询映射
// key: dnscachedata.CacheKey (Domain+Type+Class+SubNet四维标识)
// value: chan struct{} (完成信号通道)
var pendingQueries sync.Map

// 2025-09-18 考虑引入LRU缓存淘汰策略，避免缓存无限增长

//func (qs *QuerySource) GetCache() (hasCache bool, needUpdate bool) {
//	// 缓存提取逻辑
//	if dnsconfig.SwitchDnsCache == 1 { // 【启用缓存】如果使用缓存 needUpdate
//
//		tmpSubNet := qs.ChildInfo.SubNet
//		cacheData := dnsrecord.ReadCache(qs.QueryDomain, qs.QueryType, qs.QueryClass, tmpSubNet) // var cacheData *dnsrecord.DNSCache 缓存数据信息结构
//		if cacheData != nil { // 有缓存数据[普通缓存或乐观缓存]
//			//var cacheEffective bool            // 缓存是否有效
//			//var needUpdateData bool            // 是否需要更新缓存数据 数据是否过期
//			//var cacheTTL int64                 // 初始为0
//			atomic.AddUint64(cacheData.Hit, 1) // 自增缓存命中次数
//			cacheEffective, needUpdateData, cacheTTL := dnsrecord.GetCacheTTL(qs.QueryDomain, cacheData)
//
//			if cacheEffective { // 返回缓存数据
//				qs.ChildInfo = cacheData.ChildInfo // 得到子项信息 Roam\SNI\Pollute 得到缓存中记录的上游DNS
//				qs.ChildInfo.SubNet = tmpSubNet
//				qs.QueryStatus = 4                         // 添加一条历史记录 [缓存] 缓存提取计数统计
//				qs.BackOriginalData = &cacheData.CacheData // 原始DNS缓存数据
//				qs.BackIPList = cacheData.ChildInfo.IPList // 得到原始数据的IP列表 仅A、AAAA、HTTPS
//				qs.finalRewrite()                          // 使用内部过程时仅 设定的TTL时长 如果nSetTTL小于0则使用设置的缓存的TTL时长最大值
//				qs.Record.SetTTL = cacheTTL                // 设置TTL
//				// 返回数据
//				// 更新数据
//				//return true, needUpdateData
//				if needUpdateData{
//					return true, true	// 异步更新数据
//				}else{
//					return true, false	// 不需要更新数据
//				}
//			}
//			return false, true // 当缓存过期并且没有开启乐观缓存 同步返回数据
//		}
//		return false, true // 没有缓存数据 同步返回数据
//	}
//	qs.GetCacheChildInfo() // 不使用缓存依旧要从设置的标志数据中提取所需数据
//	return false, true     // 没有开启缓存 同步返回数据
//}

func (qs *QuerySource) GetCache() (updateMod int) {
	// 缓存提取逻辑
	if dnsconfig.SwitchDnsCache == 1 { // 【启用缓存】如果使用缓存 needUpdate

		tmpSubNet := qs.ChildInfo.SubNet

		// 首次尝试读取缓存
		cacheData := dnsrecord.ReadCache(qs.QueryDomain, qs.QueryType, qs.QueryClass, tmpSubNet)

		// 如果无缓存，检查是否有正在进行的相同查询
		if cacheData == nil {
			tmpKey := dnscachedata.CacheKey{
				Domain: qs.QueryDomain,
				Type:   qs.QueryType,
				Class:  qs.QueryClass,
				SubNet: tmpSubNet,
			}

			// 2026-04-07 防止缓存击穿
			if doneChan, exists := pendingQueries.LoadOrStore(tmpKey, make(chan struct{})); exists {
				// 等待查询完成（带超时保护）
				select {
				case <-doneChan.(chan struct{}):
					// 收到信号后重新读取缓存
					cacheData = dnsrecord.ReadCache(qs.QueryDomain, qs.QueryType, qs.QueryClass, tmpSubNet)
				case <-time.After(4 * time.Second):
					pendingQueries.Delete(tmpKey)
					// 超时后继续执行，cacheData仍为nil
				}
			} else {
				// 唯一一个不被阻塞的查询
			}
		}

		if cacheData != nil { // 有缓存数据[普通缓存或乐观缓存]
			//var cacheEffective bool // 缓存是否有效
			//var needUpdateData bool // 是否需要更新缓存数据 数据是否过期
			//var cacheTTL int64      // 初始为0
			atomic.AddUint64(cacheData.Hit, 1) // 自增缓存命中次数
			cacheEffective, needUpdateData, cacheTTL := dnsrecord.GetCacheTTL(qs.QueryDomain, cacheData)

			if cacheEffective { // 返回缓存数据
				qs.ChildInfo = cacheData.ChildInfo // 得到子项信息 Roam\SNI\Pollute 得到缓存中记录的上游DNS
				qs.ChildInfo.SubNet = tmpSubNet
				qs.QueryStatus = 4                         // 添加一条历史记录 [缓存] 缓存提取计数统计
				qs.BackOriginalData = &cacheData.CacheData // 原始DNS缓存数据
				qs.BackIPList = cacheData.ChildInfo.IPList // 得到原始数据的IP列表 仅A、AAAA、HTTPS
				qs.finalRewrite()                          // 使用内部过程时仅 设定的TTL时长 如果nSetTTL小于0则使用设置的缓存的TTL时长最大值
				qs.Record.SetTTL = cacheTTL                // 设置TTL
				// 返回数据
				// 更新数据
				//return true, needUpdateData
				if needUpdateData {
					return 1 // 返回数据并异步更新数据
				}
				return 0 // 返回数据也不需要更新数据
			}
			return 2 // 无数据返回 同步更新数据 (当缓存过期并且没有开启乐观缓存 同步返回数据)
		}
		return 2 // 没有缓存数据 同步返回数据
	}
	qs.GetCacheChildInfo() // 不使用缓存依旧要从设置的标志数据中提取所需数据
	return 2               // 没有开启缓存 同步返回数据
}

func (qs *QuerySource) SettingTTLDynamic() { // 设置动态TTL
	// 如果未找到客户端配置但启用了全局缓存 或 有客户端配置并启用了缓存 其余情况则不修改TTL
	// 更清晰的写法 如果有客户端配置文件并且不使用缓存的情况下无需修改TTL值
	shouldSetTTL := false
	if qs.HasClientCfg {
		// 有客户端配置时，根据客户端配置决定
		shouldSetTTL = qs.ClientCfg.CacheEnabled
	} else {
		// 无客户端配置时，根据全局配置决定	布尔赋值
		shouldSetTTL = dnsconfig.SwitchDnsCache == 1
	}
	if shouldSetTTL {
		if qs.Record.SetTTL <= 0 { // 2025-12-19 如果禁用缓存则TTL使用原始记录数据中的TTL
			qs.Record.SetTTL = dnsconfig.CfgDnsTtlDynamic
		}
		dnsrecord.SetAllTTL(qs.BackOriginalData, qs.Record.SetTTL) // 设置TTL
	}
}

func (qs *QuerySource) GetCacheChildInfo() {
	// 未启用缓存时依旧要从已有的其他标志中读取所需数据
	tmpSubNet := qs.ChildInfo.SubNet
	cacheData := dnsrecord.ReadCache(qs.QueryDomain, qs.QueryType, qs.QueryClass, tmpSubNet) // var cacheData *dnsrecord.DNSCache 缓存数据信息结构
	if cacheData != nil {                                                                    // 有缓存数据[普通缓存或乐观缓存]
		qs.ChildInfo = cacheData.ChildInfo // 得到子项信息 Roam\SNI\Pollute 得到缓存中记录的上游DNS
		qs.ChildInfo.SubNet = tmpSubNet
		// 返回数据
		// 更新数据
		return
	}
	// 没有缓存数据
}
