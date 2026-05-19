package dnsserver

import (
	"GOGDNS/dnsconfig"
	"GOGDNS/dnsrecord"
	"GOGDNS/nettools"
	"GOGDNS/rulefile"
	"crypto/tls"
	"errors"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/miekg/dns"
)

const (
	RoamDont    = -1
	RoamUnknown = 0
	RomaMust    = 1

	SNIDont    = -1
	SNIUnknown = 0
	SNIMust    = 1

	PolluteNone    = -2
	PolluteDont    = -1
	PolluteUnknown = 0
	PolluteMust    = 1
)

var collectSNILock sync.Mutex     // 专门给 SNI 列表用
var collectBlockedLock sync.Mutex // 专门给 Blocked 列表用

//func domainToCollectSNI(domain string) {
//	_, hasRule := rulefile.SNIBypassList.MatchListWithIgnore(domain)
//	if !hasRule { // 如果不存在于列表则添加
//		rulefile.SNIBypassList.AddDomain(domain)                               // 添加至列表变量
//		rulefile.AppendToFile("", "CollectSNI.txt", strings.TrimSpace(domain)) // 添加至列表变量
//		go nettools.SingleSync("6")                                            // 自动同步修改后的数据
//	}
//}
//
//func domainToCollectBlocked(domain string) {
//	_, hasRule := rulefile.DnsListRoam.MatchListWithIgnore(domain)
//	if !hasRule { // 如果不存在于列表则添加
//		rulefile.DnsListRoam.AddDomain(domain)                                     // 添加至列表变量
//		rulefile.AppendToFile("", "CollectBlocked.txt", strings.TrimSpace(domain)) // 添加至列表变量
//		go nettools.SingleSync("5")                                                // 自动同步修改后的数据
//	}
//}

func domainToCollectSNI(domain string) {
	// 锁外快速预检 (不影响性能)
	if _, has := rulefile.SNIBypassList.MatchListWithIgnore(domain); has {
		return
	}
	// 准备修改，加锁
	collectSNILock.Lock()
	defer collectSNILock.Unlock()
	// 锁内二次检查 (防止重复添加)
	if _, has := rulefile.SNIBypassList.MatchListWithIgnore(domain); has {
		return
	}
	// 立即修改内存
	// 此时当前协程持有锁，修改是安全的。
	// 只要 AddDomain 内部用“指针替换”更新 map/slice，并发的 Match 就不会 panic。
	rulefile.SNIBypassList.AddDomain(domain)
	// 执行文件写入
	rulefile.AppendToFile("", "CollectSNI.txt", strings.TrimSpace(domain))
	// 逻辑结束，解锁。后续代码此时执行 Match 一定能搜到！
	go nettools.SingleSync("6") // 自动同步修改后的数据
}

func domainToCollectBlocked(domain string) {
	// 锁外快速预检：如果内存已经有了，直接返回（无锁，极快）
	if _, hasRule := rulefile.DnsListRoam.MatchListWithIgnore(domain); hasRule {
		return
	}
	// 准备修改，加锁
	collectBlockedLock.Lock()
	defer collectBlockedLock.Unlock()
	// 锁内二次检查：防止在等待锁的过程中，另一个协程（比如 AAAA 记录探测）已经加过了
	if _, hasRule := rulefile.DnsListRoam.MatchListWithIgnore(domain); hasRule {
		return
	}
	// 立即修改内存 (Copy-On-Write 逻辑已经在 AddDomain 内部实现)
	// 确保后续代码立刻 MatchListWithIgnore 就能搜到
	rulefile.DnsListRoam.AddDomain(domain)
	// 执行文件写入
	rulefile.AppendToFile("", "CollectBlocked.txt", strings.TrimSpace(domain))
	// 自动同步（如果需要）
	go nettools.SingleSync("5")
}

// 2026-03-05 SNI阻断检测模块

func HandshakeState(mainQueryInfo *dnsrecord.DNSQueryHistory) (int8, time.Duration, []string, error) {
	var testIP string
	var tmpAllCacheIPList []string
	// 确定探测 IP
	if len(mainQueryInfo.BackIPList) > 0 {
		tmpAllCacheIPList = mainQueryInfo.BackIPList
		testIP = tmpAllCacheIPList[0]
	} else {
		// 假设 ResolveRealIPNewInternal 返回 []string
		bIP6, bIP4 := ResolveRealIPNewInternal(1, mainQueryInfo.QueryDomain, mainQueryInfo.QueryType)
		tmpAllCacheIPList = append(bIP6, bIP4...)
		if len(tmpAllCacheIPList) == 0 {
			testIP = mainQueryInfo.QueryDomain // 退回到域名解析
		} else {
			testIP = tmpAllCacheIPList[0]
		}
	}

	// 定义总超时和各阶段细分超时
	const tcpTimeout = 600 * time.Millisecond
	const handshakeTimeout = 1000 * time.Millisecond

	//if system.IsIPv6(testIP) {
	//	testIP = "[" + testIP + "]"
	//}

	startTime := time.Now()

	// --- 步骤 1: 纯 TCP 建立连接 ---
	dialer := &net.Dialer{
		Timeout: tcpTimeout,
		Control: func(network, address string, c syscall.RawConn) error {
			return c.Control(func(fd uintptr) {
				// 直接调用定义的条件编译文件中的函数
				setSocketOptions(fd)
			})
		},
	}
	rawConn, err := dialer.Dial("tcp", setSourceIP(testIP))
	tcpElapsed := time.Since(startTime)
	if err != nil {
		// 只可能是13.107.21.200连接不通 仅更换一个极速的外网IP即可 与后续SNI检测无关，只求快速连通
		// TCP 层直接失败：可能是 IP 被封、端口未开或网络丢包
		//fmt.Printf("调试: IP连接失败 [%s] %s 耗时: %v\n", mainQueryInfo.QueryDomain, err.Error(), tcpElapsed)
		return -2, tcpElapsed, tmpAllCacheIPList, err
	}
	defer rawConn.Close()

	// --- 步骤 2: 构建 TLS 客户端 ---
	tlsConfig := &tls.Config{
		ServerName:         mainQueryInfo.QueryDomain,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
		MaxVersion:         tls.VersionTLS12, // 锁定 1.3 减少往返，探测更精准
	}
	tlsConn := tls.Client(rawConn, tlsConfig)
	defer tlsConn.Close()

	// 关键:重新设置 Deadline,只给握手留 500ms
	rawConn.SetDeadline(time.Now().Add(handshakeTimeout))
	// --- 步骤 3: 执行 TLS 握手 ---
	err = tlsConn.Handshake()
	totalElapsed := time.Since(startTime)

	if err != nil {
		mErr := err.Error()
		// 如果 TCP 通了，但握手报 Reset 或 Timeout，基本为 SNI 阻断
		if errors.Is(err, syscall.ECONNRESET) || strings.Contains(mErr, "reset") || strings.Contains(mErr, "forcibly closed") {
			//fmt.Printf("调试: 检测到 SNI 阻断 [%s] %s 耗时: %v\n", mainQueryInfo.QueryDomain, mErr, totalElapsed)
			return 1, totalElapsed, tmpAllCacheIPList, err
		}
		if strings.Contains(mErr, "timeout") || strings.Contains(mErr, "deadline exceeded") {
			//fmt.Println("调试:", "检查SNI超时", mainQueryInfo.QueryDomain)
			return 2, totalElapsed, tmpAllCacheIPList, err // 链接超时
		}
		return -1, totalElapsed, tmpAllCacheIPList, err
	}
	// 握手成功
	//fmt.Printf("调试: 成功握手 [%s] 耗时: %v\n", mainQueryInfo.QueryDomain, totalElapsed)
	return 0, totalElapsed, tmpAllCacheIPList, nil
}

func (qs *QuerySource) SNIBypassTest() (isNeedSNI bool, hisStatus int8, hisCode int8) {
	if dnsconfig.SwitchCollectorBypass != 1 { // 进行自动化分流检测
		return false, 0, 0 // 未开启自动化分流检测
	}
	// 2026-03-07 !如果仅对A记录进行测试，由于测试时间较长，则会导致浏览器首先收到AAAA与HTTPS记录
	// 不允许减少检测开销 保证所有浏览器进行查询的类型都进行了检测
	if qs.QueryType != dns.TypeA && qs.QueryType != dns.TypeAAAA && qs.QueryType != dns.TypeHTTPS {
		return false, 0, 0
	}

	if qs.ChildInfo.IsSNI == SNIDont { // 完全不需要SNI检测
		return false, 0, 0 // SNIDont标志被设置
	}

	var syncTest bool
	// 是否启用同步的实验性SNI与漫游鉴别收集器 [0=不使用 1=使用 默认0]【实验性】
	if dnsconfig.SwitchCollectorSyncBypass == 1 { // SNI鉴别收集器同步模式 // 注：开启后某些情况下会造成最高500ms(以固定设置值为准)的延迟
		syncTest = true // 同步
	} else {
		syncTest = false // 异步
	}

	isBypass, tmpStatus, tmpHisCode := qs.getSNIState(syncTest)
	if isBypass {
		return true, tmpStatus, tmpHisCode
	}
	return false, 0, 0 // 不需要
}

func IsCDN(ipList []string) bool { // 根据CDN列表判断是否为CDN
	//# 在 Linux 环境下，可以使用 whois 命令实时获取某个 CDN 的所有网段（以 Cloudflare 为例）：
	//# whois -h whois.radb.net -- '-i origin AS13335' | grep '^route'
	//# Cloudflare: AS13335
	//# CDN77: AS60068
	//# Akamai: AS20940, AS16625, AS35994
	// 判断是否是CDN 当是CDN的情况下即便使用SNI域前置也无法得到数据 所以需要先判断CDN的情况 CDN列表是dnsconfig.CDNList
	// 如果是CF等的CDN则也需要添加到自动漫游列表
	for _, getIP := range ipList {
		if hasRule := rulefile.CDNList.IsMatchCDNCIDR(getIP); hasRule {
			return true // 是CDN
		}
	}
	return false // 不是CDN
}
