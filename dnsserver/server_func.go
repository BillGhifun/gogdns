package dnsserver

import (
	"GOGDNS/database"
	"GOGDNS/dnscachedata"
	"GOGDNS/dnsconfig"
	"GOGDNS/dnsfunc"
	"GOGDNS/dnsrecord"
	"GOGDNS/nettools"
	"GOGDNS/querydns"
	"GOGDNS/rulefile"
	"GOGDNS/rulefilter"
	"GOGDNS/statistics"
	"GOGDNS/system"
	"GOGDNS/upstream"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

func (qs *QuerySource) InitQuery(srvAddr string) {
	qs.DontRecordHisDB = false
	qs.BackOriginalData = new(dns.Msg)
	qs.BackOriginalData.SetReply(qs.SourceData)
	// !默认只处理查询记录中的首条查询
	mainQuestion := qs.SourceData.Question[0] // **注:一般大多数情况下DNS查询数据包内仅有1条查询请求
	qs.DNSQueryData = DNSQueryData{
		&dnsrecord.DNSQueryHistory{
			ServerAddr:  srvAddr,                                // 使用的本地服务接管
			ClientID:    qs.ClientID,                            // 客户端ID
			ClientIP:    qs.ClientIP,                            // 客户端IP
			IsLoopAddr:  nettools.IsLoopBackAddr(qs.ClientIP),   // 判断是否是本地回环地址 IsLoopBackAddr(fixedClientIP)
			QueryMod:    qs.Mod,                                 // 请求类型
			QueryID:     qs.SourceData.Id,                       // ID号
			QueryType:   mainQuestion.Qtype,                     // TYPE
			QueryClass:  mainQuestion.Qclass,                    // Class
			QueryDomain: system.DelLastPoint(mainQuestion.Name), // Domain 用于记录日志、数据库和历史记录 请求的Domain[全部小写] Domain转全部小写并且没有最后的"."点
			ChildInfo: dnscachedata.ChildInfo{
				IsRoam:        -1,
				IsSNI:         SNIUnknown,     // SNIUnknown未知状态需要检测
				IsPollute:     PolluteUnknown, // 污染NONE无状态
				IsDNSSECValid: -1,             // DNSSEC未启用
				//Upstream:  "",
				//Weight:    0,
				//Delay:     0,
				SubNet:  "0.0.0.0",
				HisCode: -1, // 规则路径号 hisCode-01=无状态
			},
			QueryTime: qs.NowTime.Unix(), // 请求时间 用于记录历史日志
		},
	}
	qs.ProcessEDNS0()                    // 集中处理 DNS 消息的 EDNS0 (OPT 伪资源记录) 扩展数据。
	if dnsconfig.SwitchDebugQuery == 1 { // 用于显示请求Debug 0=不启用 1=启用 [默认0 不启用] (不写入日志)
		fmt.Println(qs.ClientIP, qs.ClientID, qs.QueryDomain, qs.QueryType, qs.QueryClass)
	}
}

func (qs *QuerySource) Assemble() *dns.Msg { // 最终组装返回的数据

	//	基本标志位
	//	QR (Query/Response): 1位，0表示查询报文，1表示响应报文
	//Opcode: 4位，操作码，表示查询类型（0=标准查询，1=反向查询，2=服务器状态请求等）
	//	AA (Authoritative Answer): 1位，权威回答标志，表示响应是否来自权威服务器
	//	TC (Truncated): 1位，截断标志，表示报文是否因过长而被截断
	//	RD (Recursion Desired): 1位，递归查询期望，客户端请求服务器进行递归查询
	//	RA (Recursion Available): 1位，递归查询可用，服务器告知客户端是否支持递归查询
	//Z: 3位，保留字段，必须为0
	//	AD (Authenticated Data): 1位，认证数据，表示响应中的数据已通过DNSSEC验证
	//	CD (Checking Disabled): 1位，检查禁用，表示客户端不要求服务器进行DNSSEC检查
	//	Rcode (Response Code): 4位，响应码，表示响应的状态（0=无错误，1=格式错误，2=服务器失败，3=名字错误等）
	//	在您提供的代码中可以看到这些标志位的使用：
	//	Response = true 对应 QR 标志
	//	RecursionDesired = true 对应 RD 标志
	//	RecursionAvailable = true 对应 RA 标志
	//	AuthenticatedData = true/false 对应 AD 标志
	//	这些标志位构成了DNS协议中16位的标志字段，用于控制DNS查询和响应的行为。

	BackAssembleData := new(dns.Msg)
	BackAssembleData.Id = qs.QueryID

	//qs.BackAssembleData.SetReply(qs.SourceData)
	BackAssembleData.SetRcode(qs.SourceData, qs.Record.SetRcode) // 设置QR位 响应报文

	qs.ChildInfo.RCode = qs.Record.SetRcode // 设置ChildInfo中的RCode
	// RcodeServerFailure

	BackAssembleData.Compress = true // 启用压缩

	//BackAssembleData.Response = true           // QR=1
	//BackAssembleData.RecursionDesired = true   // RD=1
	BackAssembleData.RecursionAvailable = true // RA=1

	if qs.ChildInfo.IsDNSSECValid == 1 { // 设置AD位 DNSSEC
		BackAssembleData.AuthenticatedData = true
	} else {
		BackAssembleData.AuthenticatedData = false
	}

	BackAssembleData.Answer = qs.Record.RewriteRecord

	// 设定的TTL时长 如果nSetTTL小于0则使用设置的缓存的TTL时长最大值
	// 如果未找到客户端配置但启用了全局缓存 或 有客户端配置并启用了缓存
	// 其余情况则不修改TTL
	// 更清晰的写法
	// 如果有客户端配置文件并且不使用缓存的情况下无需修改TTL值
	// 2025-12-19 CDN二次改写 当使用DNSSEC时视情况添加原始RRSIG等数据?

	if qs.Record.SetTTL <= 0 {
		qs.Record.SetTTL = dnsconfig.CfgDnsTtlFixed // 必须设置固定TTL值 当值为0时浏览器不缓存数据
	}
	dnsrecord.SetAllTTL(BackAssembleData, qs.Record.SetTTL) // 设置TTL

	return BackAssembleData
}

func (qs *QuerySource) addCacheDB() { // 更新数据库中相应缓存
	if qs.HasClientCfg && !qs.ClientCfg.CacheEnabled {
		qs.DontRecordHisDB = true // 用户配置文件中qs.ClientCfg.CacheEnabled明确了不启用缓存
	}
	// 组成的map查询 使用有则改无则加替代
	tmpKey := dnscachedata.CacheKey{
		Domain: qs.QueryDomain,
		Type:   qs.QueryType,
		Class:  qs.QueryClass,
		SubNet: qs.ChildInfo.SubNet,
	}
	if !dnscachedata.UpdateCache(tmpKey, qs.DontRecordHisDB, qs.ChildInfo) {
		// 2026-04-07 删除了go关键字
		dnscachedata.UpsertCacheData(tmpKey, qs.BackOriginalData, qs.ChildInfo, qs.QueryTime)
	}

	// 发送缓存击穿防御完成信号（确保缓存已写入）
	if doneChan, loaded := pendingQueries.LoadAndDelete(tmpKey); loaded {
		close(doneChan.(chan struct{}))
	}
}

func (qs *QuerySource) UpdateIsSNI(newIsSNI int8) { // 修改指定缓存键的 IsSNI 值
	//cacheKey := dnsrecord.MakeCacheKey(qs.QueryDomain, qs.QueryType, qs.QueryClass, qs.ChildInfo.SubNet)
	cacheKey := dnscachedata.CacheKey{
		Domain: qs.QueryDomain,
		Type:   qs.QueryType,
		Class:  qs.QueryClass,
		SubNet: qs.ChildInfo.SubNet,
	}
	// 从缓存中获取现有值
	value, exists := dnscachedata.MainCache.Load(cacheKey)
	if !exists {
		return
	}
	// 类型断言
	cache, ok := value.(*dnscachedata.DNSCache)
	if !ok {
		return
	}

	// 预检：如果缓存中的值已经等于目标值，直接退出，避免无效的内存分配和 Store 锁竞争
	if cache.ChildInfo.IsSNI == newIsSNI {
		return
	}
	// 创建新的 ChildInfo 结构，保留其他字段，只修改 IsSNI
	//newChildInfo := cache.ChildInfo // 复制现有 ChildInfo
	newCache := *cache                  // 复制结构体
	newCache.ChildInfo.IsSNI = newIsSNI // 仅修改目标字段
	//newChildInfo.IsSNI = newIsSNI // 仅修改 IsSNI 字段
	// 更新缓存
	dnscachedata.MainCache.Store(cacheKey, &newCache)
	//dnscachedata.MainCache.Store(cacheKey, &dnscachedata.DNSCache{
	//	ChildInfo: newChildInfo,    // 使用修改后的 ChildInfo
	//	QueryTime: cache.QueryTime, // 保留原 QueryTime
	//	Hit:       cache.Hit,
	//	CacheData: cache.CacheData, // 保留原 CacheData
	//	//IpList:    cache.IpList,    // 保留原 IpList
	//})
}

// clearPendingQuery 清理 pendingQueries 中的条目，防止等待的 goroutine 永久阻塞
func (qs *QuerySource) clearPendingQuery() {
	tmpKey := dnscachedata.CacheKey{
		Domain: qs.QueryDomain,
		Type:   qs.QueryType,
		Class:  qs.QueryClass,
		SubNet: qs.ChildInfo.SubNet,
	}
	if doneChan, loaded := pendingQueries.LoadAndDelete(tmpKey); loaded {
		close(doneChan.(chan struct{}))
	}
}

// 提取通用的 SNI 结果处理逻辑
func (qs *QuerySource) handleSNIResult(sniMod int8) {
	switch sniMod {
	case 0: // 无阻断
		qs.ChildInfo.IsSNI = SNIDont
		qs.UpdateIsSNI(SNIDont)
	case 1: // 阻断
		qs.ChildInfo.IsSNI = SNIMust
		qs.UpdateIsSNI(SNIMust)
	}
}

func (qs *QuerySource) getSNIState(syncTest bool) (isBypass bool, hisStatus int8, hisCode int8) {
	if !syncTest {
		// 异步模式：直接丢进协程处理，立即返回
		go func() {
			// 这里的 HandshakeState 已经自包含了 600ms 的超时控制
			sniMod, _, _, _ := HandshakeState(qs.DNSQueryHistory)
			qs.handleSNIResult(sniMod)
			if sniMod == 1 { // 判断为阻断
				domainToCollectSNI(qs.QueryDomain) // 加入SNI列表收集器
				//if IsCDN(ipList) { // 如果是CDN则写入漫游列表 如果不是CDN才写入域前置列表
				//	fmt.Println("调试:", ipList, "是CDN", "加入漫游列表")
				//	domainToCollectBlocked(qs.QueryDomain) // 判断ip地址如果是cf的cdn则加入漫游列表而非sni域前置列表
				//} else {
				//	// 排除是CDN的情况才加入自动SNI域前置列表
				//	fmt.Println("调试:", ipList, "非CDN", "加入域前置列表")
				//	domainToCollectSNI(qs.QueryDomain) // 加入SNI列表收集器
				//}
			}
		}()
		return false, 0, 0
	}
	// 同步模式
	sniMod, _, _, _ := HandshakeState(qs.DNSQueryHistory)
	//	如果超时 sniMod == 2 时 CollectBlocked 加入自动探测屏蔽列表(漫游自动化)列表收集器
	//	注意：handleSNIResult 内部会处理 sniMod == 0 的缓存更新

	qs.handleSNIResult(sniMod)
	switch sniMod {
	case -1, -2: // 其他错误

	case 0: // 正常握手

	case 1: // 阻断
		// 处理阻断并尝试改写
		// 判断为阻断
		domainToCollectSNI(qs.QueryDomain) // 加入SNI列表收集器
		if qs.SubSNIBypass() {             // 域前置
			qs.IsRewritten = true
			return true, 1, 6 // 返回改写数据 域前置统计 hisCode+06=域前置
		}

	case 2: // 超时

	}

	return false, 0, 0
}

func (qs *QuerySource) selectUpstreamDNS() (upstreamDNSList []string) { // 挑选DNS列表
	// 2024-05-18 如果有指定的DNS分流则使用分流DNS而不是使用指定的无污染服务器
	tmpShuntList := qs.SubShuntDNS() // 自定义分流查询列表 [!自定义分流查询列表优先级小于程序内置优先级]
	if len(tmpShuntList) > 0 {
		return tmpShuntList // 使用自定义的查询分流
	}

	if qs.ChildInfo.IsPollute == PolluteUnknown { // 需要进行污染探测
		// 此两种只在迭代中自动完成 在递归或代理模式中如果想使用CTCP或TAIL 需要手动设置上游DNS为国外DNS并加上协议前缀"ctcp://"或"tail://"
		//// 提前判断是否使用新的污染逻辑 必须使用非国内DNS 原理是等待秒数内获取多个DNS 并等待最后一个返回的DNS数据
		//if dnsconfig.CfgPolluteTailLevel == 1 { // 如果使用Tail去污染逻辑 直接使用固定的上游 DNS 服务器，避免重复创建
		//	return []string{"tail://8.8.8.8", "tail://1.1.1.1", "tail://8.8.4.4"}
		//}
		//if dnsconfig.CfgPolluteCTCPLevel == 1 { // 如果使用CTCP去污染逻辑 直接使用固定的上游 DNS 服务器，避免重复创建
		//	return []string{"ctcp://8.8.8.8", "ctcp://1.1.1.1", "ctcp://8.8.4.4"}
		//}

		polluteState := upstream.TestIsPollute(qs.QueryDomain, qs.QueryType)
		switch polluteState {
		case 0: // 未知状态
			// 污染状态PolluteUnknown 必须走非标准端口DNS服务器查询才可以避免污染
		case 1: // 受到污染
			qs.ChildInfo.IsPollute = PolluteMust // 受到污染
		case 2: // 未受污染
			qs.ChildInfo.IsPollute = PolluteDont // 未受到污染
		}
	}
	// sourceQuery.Pollute == 1 如果曾经有缓存并且确定污染状态为[污染] 则认定域名永久受到污染
	switch qs.ChildInfo.IsPollute { // 污染状态 注:如果不使用污染探测功能则直接视为被污染 直接使用非标准53端口的上游dns服务器来请求数据
	case PolluteUnknown: // 0 = 未知污染状态也需要走无污染分组
		return dnsconfig.DnsAbroadList // 使用去污染列表
	case PolluteMust: // 1 = 被污染 使用非标准端口的上游DNS分组 解决污染计数
		qs.QueryStatus = 7             // 受到污染
		return dnsconfig.DnsAbroadList // 使用去污染列表
	case PolluteDont:
		return dnsconfig.DnsInternalList // 默认使用正常列表
	default:
		return dnsconfig.DnsAbroadList // 默认使用去污染列表
	}
}

type TimeTest struct {
	XTime [35]uint64
}

// 优化后的 DNS 查询函数，直接处理响应逻辑
func (qs *QuerySource) executeDNSQuery(tmpDNSUpstreams []string) error {
	// 避免不必要的对象创建，直接操作结果
	upstreamDNS := upstream.DNSQueryUpstream(qs.UpstreamQueryData, tmpDNSUpstreams)
	qs.ChildInfo.Upstream = upstreamDNS.UpstreamServer
	switch upstreamDNS.Status {
	case querydns.ErrorTimeout: // -1 = 超时 避免不必要的判断
		return errors.New("time out")
	case querydns.ErrorNone: // 0 = 无错误 1 = RCode非0，避免复杂计算
		qs.BackOriginalData = upstreamDNS.DnsData
		return nil
	default: // 其他错误，统一处理
		qs.ChildInfo.Upstream = ""
		return fmt.Errorf("data error: %d", upstreamDNS.Status)
	}
}

func (qs *QuerySource) controlMiddleware() (hasMiddlewareData bool, needBack bool, hisStatus int8, hisCode int8) { // 主控过程

	tmpUseTime15 := time.Now()

	if !qs.HasClientCfg || (qs.HasClientCfg && qs.ClientCfg.Rule.MainGlobalControl) {
		tmpBlocked, tmpHisCode := qs.SubControl()
		if tmpBlocked { // 基础总控 不返回数据
			// IP请求控制
			// 域名阻断列表 屏蔽列表中域名的请求 不传回数据 [支持通配符]
			// IPv4[0001][1]查询开关
			// IPv6[001C][28]查询开关
			// HTTPS[0041][65]查询开关
			// ANY[00FF][255]查询开关
			// :IPV4:FALSE :IPV6:FALSE :HTTPS:FALSE
			qs.AddHistory(-3, tmpHisCode) // 添加一条历史记录 -3=阻断计数统计
			return true, false, -3, tmpHisCode
		}
	}

	qs.TTMMTest.XTime[10] = uint64(time.Since(tmpUseTime15).Microseconds())

	switch qs.QueryType {
	case dns.TypeNS, dns.TypeCNAME, dns.TypeSOA, dns.TypeMX, dns.TypeSRV: // 允许的查询
		return false, true, 0, 0
	case dns.TypeA, dns.TypeAAAA, dns.TypeHTTPS: // HTTPS记录=65

		tmpUseTime17 := time.Now()

		if qs.HasClientCfg && qs.ClientCfg.Rule.OpenCustomRules { // 是否使用客户端自定义规则
			// 新添加的AdGuard类过滤规则
			blocked, _ := rulefilter.GlobalClientFilter.MatchWithIDorIP(qs.ClientID, qs.ClientIP, qs.QueryDomain) // 根据客户端ID查找客户端配置文件改写分组中的匹配项
			if blocked {
				qs.MakeRecorderBlack()
				return true, true, 2, -4 // 添加一条改写历史记录 hisCode+08=外部Hosts列表
			}
		}

		// 类型开关控制
		if qs.HasClientCfg {
			if !qs.ClientCfg.Rule.OpenTypeA {
				if qs.QueryType == dns.TypeA {
					qs.MakeRecorderNONEIP()  // 建立一个空的应答
					return true, true, 1, -3 // 【2025-09-04】 以后要有当ClientCfg存在时的自己的标识 hisCode+07=Hosts改写
				}
			}
			if !qs.ClientCfg.Rule.OpenTypeAAAA {
				if qs.QueryType == dns.TypeAAAA {
					qs.MakeRecorderNONEIP()  // 建立一个空的应答
					return true, true, 1, -3 // 【2025-09-04】 以后要有当ClientCfg存在时的自己的标识 hisCode+07=Hosts改写
				}
			}
			if !qs.ClientCfg.Rule.OpenTypeHTTPS {
				if qs.QueryType == dns.TypeHTTPS {
					qs.MakeRecorderNONEIP()  // 建立一个空的应答
					return true, true, 1, -3 // 【2025-09-04】 以后要有当ClientCfg存在时的自己的标识 hisCode+07=Hosts改写
				}
			}
		}

		qs.TTMMTest.XTime[12] = uint64(time.Since(tmpUseTime17).Microseconds())
		tmpUseTime18 := time.Now()

		if !qs.HasClientCfg || (qs.HasClientCfg && qs.ClientCfg.Rule.MainGlobalBlack) {
			// 域名黑名单 [A/AAAA返回0.0.0.0/::][其他类型返回内容为空]
			hasRule, ruleStr := qs.SubDomainBlackCtl()
			if hasRule {
				qs.ChildInfo.RewriteRule = ruleStr // 设置匹配规则字符串
				qs.MakeRecorderBlack()
				return true, true, 2, -2 // 返回消息 黑名单  hisCode-02=black黑名单列表
			}
		}

		qs.TTMMTest.XTime[13] = uint64(time.Since(tmpUseTime18).Microseconds())
		tmpUseTime19 := time.Now()

		// 实验性CNAME改写
		if dnsconfig.CfgCnameRewrite == 1 {
			var bakCNAME string
			switch qs.SubCNAME(&bakCNAME) {
			//case 0: // 不匹配
			//	return false
			case 1: // 正常完整返回
				return true, true, 1, 25 // 返回改写数据 hisCode+25=实验性cname改写
			case 2: // 需要补全
				// 明确检查 bakCNAME 是否为空，消除IDE警告
				if len(bakCNAME) > 0 {
					tmpMsg := InternalDNS(bakCNAME, qs.QueryType, qs.QueryClass, []string{}, InternalBypass)
					qs.Record.RewriteRecord = append(qs.Record.RewriteRecord, tmpMsg.Answer...)
				}
				return true, true, 1, 25 // 返回改写数据 hisCode+25=实验性cname改写
			}
		}

		qs.TTMMTest.XTime[14] = uint64(time.Since(tmpUseTime19).Microseconds())
		tmpUseTime20 := time.Now()

		if !qs.HasClientCfg || (qs.HasClientCfg && qs.ClientCfg.Rule.MainGlobalBypassRoam) {
			// 漫游
			if qs.SubRoamBypass() {
				return true, true, 3, 5 // 返回改写数据 漫游查询统计 hisCode+05=漫游列表
			}
		}

		qs.TTMMTest.XTime[15] = uint64(time.Since(tmpUseTime20).Microseconds())
		tmpUseTime21 := time.Now()

		if !qs.HasClientCfg || (qs.HasClientCfg && qs.ClientCfg.Rule.MainGlobalBypassSNI) {
			// 域前置
			if qs.SubSNIBypass() {
				return true, true, 1, 6 // 返回改写数据 域前置统计 hisCode+06=域前置
			}
		}

		if !qs.HasClientCfg || (qs.HasClientCfg && qs.ClientCfg.Rule.MainGlobalBypassHTTPS) {
			// HTTPS透传 [HTTPS透明代理]
			if qs.SubHTTPSBypass() {
				return true, true, 1, 11 // 返回改写数据 域前置统计 hisCode+11=HTTPSBypass
			}
		}

		qs.TTMMTest.XTime[16] = uint64(time.Since(tmpUseTime21).Microseconds())
		tmpUseTime22 := time.Now()

		if !qs.HasClientCfg || (qs.HasClientCfg && qs.ClientCfg.Rule.MainGlobalHosts) {
			// Hosts改写 - 全部客户端
			if hasRule, ruleStr := qs.SubHosts(); hasRule {
				qs.ChildInfo.RewriteRule = ruleStr // 设置匹配规则字符串
				return true, true, 1, 7            // 返回改写数据 改写计数统计 hisCode+07=Hosts改写
			}
		}

		if !qs.HasClientCfg || (qs.HasClientCfg && qs.ClientCfg.Rule.MainGlobalExternalHosts) {
			// 外部Hosts改写 - 广告屏蔽等使用自动Hosts列表的情况
			if hasRule, _, ruleStr := qs.SubExternalHosts(); hasRule {
				qs.ChildInfo.RewriteRule = ruleStr // 2026-01-11 设置匹配规则字符串 以后加上ruleID首先需要ID转为名称?
				return true, true, 2, 8            // 添加一条改写历史记录 hisCode+08=外部Hosts列表
			}
		}

		// 2026-02-15 以后调试
		qs.TTMMTest.XTime[17] = uint64(time.Since(tmpUseTime22).Microseconds())

	case dns.TypePTR: // PTR记录改写 [例:1.0.168.192.in-addr.arpa]
		// 8.8.8.8.in-addr.arpa
		// ReverseAddr 返回适合反向 DNS (PTR) 记录查找的 IP 地址的 in-addr.arpa. 或 ip6.arpa. 主机名，如果无法解析 IP 地址则返回错误。
		// 检查是否在本地权威区域中（包括正向和反向）
		// 如果不是本地权威区域，但查询的是反向域名（PTR查询）且是私有IP，则返回NXDOMAIN
		err := qs.MakeRecorderPTR() // 内部已经返回数据
		if err != nil {             // 出错
			return true, true, 10, 15 // 添加一条历史记录 PTR查询 hisCode+15=PTR
		}
		return false, true, 10, 15 // 添加一条历史记录 PTR查询 hisCode+15=PTR
	case 251, 252: // IXFR AXFR 禁止     注:禁止一些危险的查询
		qs.AddHistory(-3, -7) // 添加一条历史记录 阻断 写入日志数据库 来进行数据分析 使用日志数据库来记录非法数据用于数据分析并改进服务器 hisCode-07=被禁用的危险查询
		return true, false, -3, -7
	case dns.TypeTXT: // TXT 一些服务器信息
		if qs.QueryClass == 3 {
			qs.MakeRecorderTXT()
			return true, true, 1, 22 // TXT查询 hisCode+22=TXT
		}
	default: // 不支持的查询类型
		if dnsconfig.SwitchOtherQuery == 0 { // 扩展查询开关
			qs.AddHistory(-3, -8) //添加一条历史记录 阻断 hisCode-08=不支持的查询类型
			return true, false, -3, -8
		}
	}
	return false, true, 0, 0
}

func (qs *QuerySource) finalRewrite() { // 最后的中间件 用来进行二次重写和TTL给值
	if qs.InternalMod != External { // 不为外部查询模式
		return
	}
	var isRewrite bool
	switch qs.QueryType {
	case dns.TypeA, dns.TypeAAAA, dns.TypeHTTPS:
		if !qs.HasClientCfg || (qs.HasClientCfg && qs.ClientCfg.Rule.CDNRewrite) { // 客户端配置文件是否使用了CDN二次改写优选
			isRewrite = qs.SetRewrite()
			if isRewrite { // 要进行CDN二次重写
				qs.IsRewritten = true
				qs.QueryStatus = 5
				return
			}
		}
	}
}

func (qs *QuerySource) SetRewrite() bool {
	if dnsconfig.SwitchCDNOptimized == 0 { // CDN优选开关 1=使用 0=不使用 [默认0]
		return false
	}
	isNeedRewrite, rewriteIpList := rulefile.DnsListCDNOptimize.IsMatchCDNGroup(qs.QueryDomain, qs.BackIPList) // CDN优选二次重写
	if !isNeedRewrite {                                                                                        // 无需二次重写
		return false
	}
	// 2025-08-28 CDN优选可使用CNAME 判断是否有域名如果有则转到CNAME
	// 2025-09-18 指定CNAME时似乎需要增加HTTPS(TYPE65)的支持

	for _, tmpCdnIP := range rewriteIpList {
		if net.ParseIP(tmpCdnIP) == nil {
			if system.IsDomainName(tmpCdnIP) {
				tmpSuccess, tmpResource := dnsrecord.AddNewCNAME(qs.QueryDomain, tmpCdnIP)
				if tmpSuccess {
					qs.Record.RewriteRecord = append(qs.Record.RewriteRecord, tmpResource)
				}
				tmpBackMsg := InternalDNS(tmpCdnIP, qs.QueryType, qs.QueryClass, []string{}, InternalOriginClean)
				qs.Record.RewriteRecord = append(qs.Record.RewriteRecord, tmpBackMsg.Answer...)
				//qs.Assemble() // 2025-12-19 最终数据组装
				return true
			}
		}
	}

	switch qs.QueryType {
	case dns.TypeA, dns.TypeAAAA:
		// 确认需要进行CDN优选二次重写
		for _, tmpAddress := range rewriteIpList { // 设置多个IP
			tmpSuccess, tmpResource := dnsrecord.AddNewRecord(qs.QueryDomain, tmpAddress, qs.QueryType, qs.QueryClass)
			if tmpSuccess {
				qs.Record.RewriteRecord = append(qs.Record.RewriteRecord, tmpResource)
			}
		}
	case dns.TypeHTTPS:
		qs.QueryRecordHTTPS(rewriteIpList, true, []string{"h2", "http/1.1"}) // 处理HTTPS查询
	}
	return true
}

func (qs *QuerySource) AnalyzeDNSResponse() bool { // DNS 响应分析函数 分析报文是肯定响应或否定响应
	// 根据DNS标准（RFC 2308），否定响应必须包含权威区域的SOA记录
	switch qs.BackOriginalData.Rcode {
	case dns.RcodeSuccess:
		if len(qs.BackOriginalData.Answer) == 1 {
			if _, ok := qs.BackOriginalData.Answer[0].(*dns.CNAME); ok {
				return false
			}
		}
		// NOERROR - 需要进一步检查
		if len(qs.BackOriginalData.Answer) > 0 {
			return true // 有答案，是肯定响应
		}
		return false
	case dns.RcodeNameError:
		// NXDOMAIN - 域名不存在
		return false
	default:
		// 其他错误码
		return false
	}
}

func (qs *QuerySource) queryResponseFunc(hisCode int8) { // 返回数据
	tmpUseTime8 := time.Now()

	var tmpSendData *dns.Msg
	//copyMsg := dnsMsgData.Copy()	// 创建副本
	qs.BackOriginalData.Id = qs.QueryID           // 传回ID
	qs.BackOriginalData.Response = true           // QR=1
	qs.BackOriginalData.RecursionDesired = true   // RD=1 当RD设置为1时，表示客户端希望DNS服务器执行递归查询。
	qs.BackOriginalData.RecursionAvailable = true // RA=1 这个标志位由DNS服务器在响应报文中设置，表明它是否支持递归查询。
	qs.BackOriginalData.Compress = true           // 启用压缩

	if qs.IsRewritten == true { // 如果有改写数据则传输修改后的数据
		tmpAssemble := qs.Assemble()
		qs.BackInfoList = dnsfunc.GetRecordInfo(tmpAssemble)
		tmpSendData = tmpAssemble
	} else {
		qs.SettingTTLDynamic() // 设置动态TTL
		qs.BackInfoList = dnsfunc.GetRecordInfo(qs.BackOriginalData)
		tmpSendData = qs.BackOriginalData
	}

	// 判断是否是客户端规则 如果是客户端规则则使用另一套列表来得到确切的 状态码|值
	if qs.HasClientCfg { // 如果有客户端规则
		if hisCode >= 0 {
			hisCode += 64
		} else {
			hisCode -= 64
		}
	}

	qs.TTMMTest.XTime[8] = uint64(time.Since(tmpUseTime8).Microseconds())

	qs.AddHistory(qs.QueryStatus, hisCode) // 添加一条历史记录 改写计数统计

	//defer func() {
	//	if tQueryMod.ClientWriter != nil {
	//		tQueryMod.ClientWriter.Close()
	//	}
	//}()

	switch qs.Mod {
	case system.DnsUDP, system.DnsTCP, system.DnsDoT: // 0 = DnsUDP Normal DNS  1 = DnsTCP 3 = DnsDoT [DNS over TLS]
		if qs.ClientTCPWriter != nil {
			qs.ClientTCPWriter.WriteMsg(tmpSendData)
			//tQueryMod.ClientWriter.Close()
		}
	case system.DnsDoH, system.DnsDoH3: // 2 = DoH 5 = DoH3
		// ????????????????
		backPack, err := createDoH(tmpSendData)
		if err != nil {
			return
		}
		if qs.ClientContext != nil && qs.ClientContext.Response() != nil {
			qs.ClientContext.Response().Header().Set("Cache-Control", "max-age=180") // 缓存3分钟
			qs.ClientContext.Blob(200, "application/dns-message", backPack)
		}
	case system.DnsDoQ: // 4 = DoQ
		tmpSendData.Id = 0 // 根据 RFC9250 要求，DNS消息头中的ID字段必须置零
		tmpBackpack, err := tmpSendData.Pack()
		if err != nil {
			return
		}
		// 添加2字节长度前缀 (大端序)
		frame := make([]byte, 2+len(tmpBackpack))
		binary.BigEndian.PutUint16(frame, uint16(len(tmpBackpack))) // 写入长度
		copy(frame[2:], tmpBackpack)                                // 复制DNS数据

		_, err = qs.ClientQUICWriter.Write(frame)
		if err != nil {
			return
		}
	case system.DnsNone: // 255 = 什么也不做
		// 什么也不做
	default:
	}
}

func (qs *QuerySource) fixNotZeroTTL() {
	// 1. 基础 nil 检查
	if qs.BackOriginalData == nil {
		return
	}

	// 默认 TTL
	var targetTTL uint32 = 60

	// 2. 尝试从第一个 Answer 中提取 TTL
	if len(qs.BackOriginalData.Answer) > 0 {
		firstAns := qs.BackOriginalData.Answer[0]
		if firstAns != nil && firstAns.Header() != nil {
			extractedTTL := firstAns.Header().Ttl
			if extractedTTL > 0 {
				targetTTL = extractedTTL
			}
		}
	}

	// 3. 统一应用到所有记录 (Answer, Ns, Extra)
	// 注意：通常建议同时修改 NS 和 Extra 段，确保整个响应包的一致性
	for _, rr := range qs.BackOriginalData.Answer {
		if rr != nil && rr.Header() != nil {
			rr.Header().Ttl = targetTTL
		}
	}

	//// 同步更新 Record 结构体（如果有需要）
	//if qs.Record != nil {
	//	qs.Record.SetTTL = int64(targetTTL)
	//}
}

// 2026-03-22 修复因IP排序导致TTL为0的问题
func (qs *QuerySource) fixTTL() uint32 {
	// 1. 确保 BackOriginalData 不为 nil
	if qs.BackOriginalData == nil {
		// 处理异常情况，设置默认 TTL 或直接返回
		//qs.Record.SetTTL =
		return 60
	}

	// 2. 确保 Answer 数组至少有一个元素
	if len(qs.BackOriginalData.Answer) > 0 {
		// 3. 确保第一个 Answer 记录不为 nil
		firstAnswer := qs.BackOriginalData.Answer[0]
		if firstAnswer != nil && firstAnswer.Header() != nil {
			// 4. 转换并赋值
			//qs.Record.SetTTL = int64(firstAnswer.Header().Ttl)
			return firstAnswer.Header().Ttl
		}
		// Header 为 nil 的兜底逻辑
		//qs.Record.SetTTL = 60
		return 60
	}
	// 数组为空的兜底逻辑（例如设置一个默认生存时间）
	//qs.Record.SetTTL = 60
	return 60
}

func createDoH(dnsMsgData *dns.Msg) ([]byte, error) {

	// 2025-04-20
	// 根据 RFC 8484（DoH 标准），DoH 服务器必须使用 application/dns-message 作为 Content-Type。
	// Chrome、Firefox 等浏览器在发送 DoH 查询时，会检查该头部，否则可能拒绝响应。
	// tQueryMod.ClientContext.Response().Header().Set("Content-Type", "application/dns-message")
	// [未知] Chrome的安全dns策略不允许内网ip
	// 必须 在 DoH 响应中包含 OPT PSEUDO SECTION（即使空字段）。
	// 推荐 添加 PADDING 以兼容 Chrome 的隐私保护要求。
	// 关键函数：SetEdns0() + EDNS0_PADDING。

	// 动态计算填充长度
	msgLen := dnsMsgData.Len()
	blockSize := 128
	paddingSize := blockSize - (msgLen % blockSize)

	// 确保最小填充128字节（当原始长度正好是blockSize倍数时）
	if paddingSize == 0 {
		paddingSize = blockSize
	} else if paddingSize < 64 { // 当剩余空间不足64字节时填充到下一个块
		paddingSize += blockSize
	}

	// 安全生成随机填充
	paddingBuffer := make([]byte, paddingSize)
	if _, err := rand.Read(paddingBuffer); err != nil {
		return nil, fmt.Errorf("生成随机填充失败: %w", err)
	}

	// EDNS处理（保留现有非Padding选项）
	// 改进后
	opt := dnsMsgData.IsEdns0()
	if opt == nil {
		// 如果不存在EDNS0，创建新的
		dnsMsgData.SetEdns0(1232, false)
		opt = dnsMsgData.IsEdns0()
	} else {
		// 如果存在EDNS0，清理现有的padding选项
		//var keepOptions []dns.EDNS0
		keepOptions := make([]dns.EDNS0, 0, len(opt.Option)) // 预分配容量
		for _, o := range opt.Option {
			if o.Option() != dns.EDNS0PADDING {
				keepOptions = append(keepOptions, o)
			}
		}
		opt.Option = keepOptions
		// 考虑从配置中读取UDP大小而不是硬编码
		opt.SetUDPSize(1232)
		opt.SetDo(false)
	}

	// 检查opt是否为nil，防止潜在的nil解引用
	if opt != nil {
		// 添加新Padding
		opt.Option = append(opt.Option, &dns.EDNS0_PADDING{
			Padding: paddingBuffer,
		})
	}

	//如果需要支持DNSSEC，应该根据实际情况设置DO位：
	//doBit := false
	//if dnsconfig.CfgDnssecLevel > 0 {
	//	doBit = true
	//}
	//opt.SetDo(doBit)

	// 打包响应
	backPack, err := dnsMsgData.Pack()
	if err != nil {
		return nil, fmt.Errorf("消息打包失败: %w", err)
	}

	return backPack, nil
}

func (qs *QuerySource) DnsInternalMiddleware() (hasMiddlewareData bool, hisStatus int8, hisCode int8) {
	switch qs.QueryType {
	case dns.TypeA, dns.TypeAAAA, dns.TypeHTTPS:
		// 域名黑名单 [A/AAAA返回0.0.0.0/::][其他类型返回内容为空]
		hasRule, ruleStr := qs.SubDomainBlackCtl()
		if hasRule {
			qs.ChildInfo.RewriteRule = ruleStr // 设置匹配规则字符串
			qs.MakeRecorderBlack()
			return true, 2, -2 // 返回消息 黑名单  hisCode-02=black黑名单列表
		}
		// Hosts改写 - 全部客户端
		if hasRule, ruleStr = qs.SubHosts(); hasRule {
			qs.ChildInfo.RewriteRule = ruleStr // 设置匹配规则字符串
			return true, 1, 7                  // 返回改写数据 改写计数统计 hisCode+07=Hosts改写
		}
		// 外部Hosts改写 - 广告屏蔽等使用自动Hosts列表的情况
		if hasRule, _, ruleStr = qs.SubExternalHosts(); hasRule {
			qs.ChildInfo.RewriteRule = ruleStr // 2026-01-11 设置匹配规则字符串 以后加上ruleID首先需要ID转为名称?
			return true, 2, 8                  // 添加一条改写历史记录 hisCode+08=外部Hosts列表
		}
	}
	return false, 0, 0
}

func ResolveRealIPNewInternal(resolveMod int, queryDomain string, queryType uint16) (ips6 []string, ips4 []string) {
	// 创建 channel 用于接收结果
	results := make(chan BackRecord, 2)
	var wg sync.WaitGroup
	//internalMod = 0 InternalNormal = "Normal" // 普通查询
	//internalMod = 1 InternalSNITest = "SNITest" // SNI测试
	//internalMod = 2 InternalBypass = "Bypass" // 内部分流查询
	//internalMod = 3 InternalRecursion = "Recursion" // 递归查询
	//internalMod = default:  = "Unknown"

	switch resolveMod {
	case 1: // 只得到指定的记录
		// 查询自定义类型记录
		wg.Add(1)
		go func() {
			defer wg.Done()
			tmpMsg := InternalDNS(queryDomain, queryType, 1, []string{}, InternalBypass)       // 查询自定义类型记录
			results <- BackRecord{Type: queryType, Record: dnsfunc.GetRecordIP(tmpMsg.Answer)} // HTTPS记录
		}()
	default:
		// 查询 A 记录
		wg.Add(1)
		go func() {
			defer wg.Done()
			tmpMsg := InternalDNS(queryDomain, 1, 1, []string{}, InternalBypass)       // 查询A记录
			results <- BackRecord{Type: 1, Record: dnsfunc.GetRecordIP(tmpMsg.Answer)} // A记录
		}()
		// 查询 AAAA 记录
		wg.Add(1)
		go func() {
			defer wg.Done()
			tmpMsg := InternalDNS(queryDomain, 28, 1, []string{}, InternalBypass)       // 查询AAAA记录
			results <- BackRecord{Type: 28, Record: dnsfunc.GetRecordIP(tmpMsg.Answer)} // AAAA记录
		}()
	}

	// 等待所有查询完成
	go func() {
		wg.Wait()
		close(results)
	}()

	//// 收集结果
	//var tmpIPList []string
	//for ips := range results {
	//	tmpIPList = BypassPreferIPv6(tmpIPList, ips.Record, ips.Type)
	//}
	//return tmpIPList

	// 调用提取出来的函数并直接返回结果
	return CollectIPResults(results)
}

// 来决定IPv6与IPv4的排序

// CollectIPResults 从 channel 中读取并按 IPv6/IPv4 分类返回
func CollectIPResults(results <-chan BackRecord) (ips6 []string, ips4 []string) {
	for res := range results {
		if len(res.Record) == 0 {
			continue
		}
		switch res.Type {
		case 28: // AAAA 记录
			ips6 = append(ips6, res.Record...)
		case 1: // A 记录
			ips4 = append(ips4, res.Record...)
		default:
			// 其他类型记录（如 HTTPS/65）的处理逻辑，如果需要可以扩展
		}
	}
	return ips6, ips4
}

type BackRecord struct {
	Type   uint16
	Record []string
}

func ResolveRealIPNewExternal(host string) (ips6 []string, ips4 []string) { // 使用外部dns查询
	// 创建 channel 用于接收结果
	results := make(chan BackRecord, 2)
	var wg sync.WaitGroup

	// 查询 A 记录
	wg.Add(1)
	go func() {
		defer wg.Done()
		tmpMsg := getQuery(host, 1)                                                // 查询A记录
		results <- BackRecord{Type: 1, Record: dnsfunc.GetRecordIP(tmpMsg.Answer)} // A记录
	}()

	// 查询 AAAA 记录
	wg.Add(1)
	go func() {
		defer wg.Done()
		tmpMsg := getQuery(host, 28)                                                // 查询AAAA记录
		results <- BackRecord{Type: 28, Record: dnsfunc.GetRecordIP(tmpMsg.Answer)} // AAAA记录
	}()

	// 等待所有查询完成
	go func() {
		wg.Wait()
		close(results)
	}()

	//// 收集结果
	//var tmpIPList []string
	//for ips := range results {
	//	//switch ips.Type {
	//	//case 28:
	//	//	tmpIPList = append(tmpIPList, ips.Record...)
	//	//case 1:
	//	//	tmpIPList = append(ips.Record, tmpIPList...)
	//	//default:
	//	//	tmpIPList = append(tmpIPList, ips.Record...)
	//	//}
	//	tmpIPList = BypassPreferIPv6(tmpIPList, ips.Record, ips.Type)
	//}
	//return tmpIPList

	// 调用提取出来的函数并直接返回结果
	return CollectIPResults(results)
}

func getQuery(hostName string, queryType uint16) *dns.Msg {
	upstreamDNS := upstream.DNSQueryUpstream(dnsfunc.BuildUpstreamDNSQuery(true, hostName, queryType), strings.Split(dnsconfig.CfgBypassDNS, ","))
	switch upstreamDNS.Status {
	case querydns.ErrorTimeout: // -1 = 超时 避免不必要的判断
		return &dns.Msg{}
	case querydns.ErrorNone: // 0 = 无错误 1 = RCode非0，避免复杂计算
		return upstreamDNS.DnsData // ListRecordIP(upstreamDNS.DnsData) // 得到IP列表
	default: // 其他错误，统一处理
		return &dns.Msg{}
	}
}

func format7(slice []uint64, start int) string {
	strList := make([]string, len(slice))
	for i, v := range slice {
		// %7d 表示：数字右对齐，不足7位补空格
		strList[i] = fmt.Sprintf("值【%d】%7d", start+i, v)
	}
	return "[" + strings.Join(strList, ", ") + "]"
}

func (qs *QuerySource) AddHistory(hisStatus int8, hisCode int8) {
	//system.DNSLog.See(system.FormatString(qs.QueryDomain), fmt.Sprint(fmt.Sprintf("%16s T:%3d", system.GetHisCode(int(hisCode)), qs.QueryType), format7(qs.TTMMTest.XTime[0:7], 0), format7(qs.TTMMTest.XTime[7:11], 7)))
	//system.DNSLog.See(fmt.Sprint(fmt.Sprintf("%16s T:%3d", system.GetHisCode(int(hisCode)), qs.QueryType), format7(qs.TTMMTest.XTime[0:7], 0), format7(qs.TTMMTest.XTime[15:18], 15)))

	// 2026-03-19 ？？？不记录历史激励
	if qs.InternalMod == InternalIterate || qs.InternalMod == InternalOriginClean { // 普通内查询不记录	迭代查询也不记录
		return
	}

	// hisCode 用来记录源路径 记录具体规则出处
	statistics.PlusCount(hisStatus) // 增加统计计数器值
	// 添加客户端 IP 维度的屏蔽数统计
	if hisStatus == -3 || hisStatus == 2 { // -3=阻断，2=黑名单
		statistics.AppendIpBlockedCount(qs.ClientID)
		statistics.AppendIpBlockedCount("全部查询") // 同时统计到全部查询
	}
	// 1<=TXT
	// 10=PTR
	// 10=其他查询
	tmpQuery := *qs
	tmpQuery.QueryStatus = hisStatus // 设置状态值
	//// 2025-12-22 视情况使用GetRecordInfo而废弃qs.Record.WriteIPList?
	//if len(qs.Record.WriteIPList) > 0 {
	//	if qs.IsRewritten == true { // 如果有二次改写数据则传输修改后的数据
	//		qs.BackInfoList = strings.Join(qs.Record.WriteIPList, "\n")
	//	}
	//}
	tmpQuery.ChildInfo.HisCode = hisCode // 规则路径溯源
	tmpQuery.ChildInfo.Delay = uint64(time.Since(qs.NowTime).Microseconds())

	system.DNSLog.See(fmt.Sprintf("IP:%s ID:%s %s %15s T:%3d [总: %8d]", system.FormatString(qs.ClientIP, 40), system.FormatString(qs.ClientID, 40), system.FormatString(qs.QueryDomain, 20), system.GetHisCode(int(hisCode)), qs.QueryType, tmpQuery.ChildInfo.Delay),
		format7(qs.TTMMTest.XTime[0:9], 0), "  ", format7(qs.TTMMTest.XTime[10:18], 10))

	//tmpQuery.ChildInfo.Delay = uint64(time.Since(tmpQuery.QueryTime).Microseconds()) // 计算协程运行时间 time.Since(cStartTime).String() 微秒 改为uint64

	statistics.AppendIpQueryTime("全部查询", float64(tmpQuery.ChildInfo.Delay))
	statistics.AppendIpQueryTime(qs.ClientID, float64(tmpQuery.ChildInfo.Delay))
	if hisStatus == -1 {
		statistics.AppendIpQueryCount("超时")
	}

	if qs.HasClientCfg && !qs.ClientCfg.RecordHistory {
		return
	}
	//uint64(time.Since(tmpQuery.StartTime).Microseconds())
	if dnsconfig.SwitchHisOpen == 0 { // 不记录历史记录
		return
	}
	database.HistoryQueue <- tmpQuery.DNSQueryHistory // 发送到队列，由 worker 处理
}
