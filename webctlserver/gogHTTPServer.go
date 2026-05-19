package webctlserver

import (
	"GOGDNS/database"
	"GOGDNS/dnscachedata"
	"GOGDNS/dnsconfig"
	"GOGDNS/dnsinit"
	"GOGDNS/dnsrecord"
	"GOGDNS/dnsserver"
	"GOGDNS/fileupdate"
	"GOGDNS/mainserver"
	"GOGDNS/nettools"
	"GOGDNS/rulefile"
	"GOGDNS/rulefilter"
	"GOGDNS/statistics"
	"GOGDNS/system"
	"GOGDNS/webdoh"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/labstack/echo/v4"
	"github.com/miekg/dns"
	"gopkg.in/ini.v1"
)

func webSubmit(c echo.Context) error { //解析登录内容 以后再添加 需要分解 Cookie 等一些扥估数据 增加安全性
	// 设置响应头部 不缓存
	//c.Response().Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
	//c.Response().Header().Set("Pragma", "no-cache")
	//c.Response().Header().Set("Expires", "0")
	return c.String(http.StatusOK, "OK")
}

// getCacheHitTop100 获取缓存 Hit 榜 Top100
func getCacheHitTop100(c echo.Context) error {
	type CacheHitItem struct {
		Rank     int    `json:"rank"`
		Domain   string `json:"domain"`
		QType    string `json:"qtype"`
		HitCount uint64 `json:"count"`
	}

	// 从 MainCache 中提取 hit 数据
	var hitList []CacheHitItem
	dnscachedata.MainCache.Range(func(key, value interface{}) bool {
		// 读取并断言 value
		cache, okV := value.(*dnscachedata.DNSCache)
		if !okV {
			return true // value 类型不匹配，跳过
		}
		// 读取并断言 key
		kCacheKey, okK := key.(dnscachedata.CacheKey)
		if !okK {
			return true // key 类型不匹配，跳过当前项继续循环
		}
		hitCount := atomic.LoadUint64(cache.Hit)
		if hitCount > 0 {
			// 尝试从 CacheKey 中提取域名和查询类型
			// 将数字类型的查询类型转换为字符串表示（如 1->A, 28->AAAA）
			qtype := dns.TypeToString[kCacheKey.Type]
			if qtype == "" {
				qtype = fmt.Sprintf("TYPE%d", kCacheKey.Type)
			}

			hitList = append(hitList, CacheHitItem{
				Domain:   kCacheKey.Domain,
				QType:    qtype,
				HitCount: hitCount,
			})
		}

		return true
	})

	// 按 hit 数排序
	sort.Slice(hitList, func(i, j int) bool {
		return hitList[i].HitCount > hitList[j].HitCount
	})

	// 取前 100 个
	top100 := make([]CacheHitItem, 0, 100)
	for i := 0; i < len(hitList) && i < 100; i++ {
		item := hitList[i]
		item.Rank = i + 1
		top100 = append(top100, item)
	}

	return c.JSON(http.StatusOK, top100)
}
func AfterServerInit() {
	// 程序最后收尾的函数，处理一些零散操作

	system.DNSLog.Info(fmt.Sprintf("启动耗时: %d ms", uint16(time.Since(dnsconfig.ServerRestartTime).Milliseconds()))) // 计算协程运行时间 time.Since(cStartTime).String()
}

func downloadFile(c echo.Context) error { // 下载CRT证书文件
	tmpFile := c.QueryParam("file")
	var fileName string
	var fileData []byte
	switch tmpFile {
	case "crt": // 证书文件
		if len(rulefile.CrtCAByte) == 0 {
			return c.String(http.StatusNotFound, "证书文件不存在")
		}
		fileName = "gdns.crt"
		fileData = rulefile.CrtCAByte
	case "ios_doh_cfg":
		tmpDoH, err := system.GetIOSConfigDoH(getAllAbroadIP(), getDoHURL())
		if err != nil {
			return c.String(http.StatusNotFound, err.Error())
		}
		fileName = "ghifundns-doh.mobileconfig"
		fileData = []byte(tmpDoH)
	case "ios_dot_cfg":
		tmpDoT, err := system.GetIOSConfigDoT(getAllAbroadIP(), getDoTList(c.Request().Host))
		if err != nil {
			return c.String(http.StatusNotFound, err.Error())
		}
		fileName = "ghifundns-dot.mobileconfig"
		fileData = []byte(tmpDoT)
	default:
		return c.String(http.StatusNotFound, "参数非法")
	}
	// 设置响应头，指示浏览器下载文件
	c.Response().Header().Set("Content-Disposition", "attachment; filename=\""+fileName+"\"")
	c.Response().Header().Set("Content-Type", "application/octet-stream")
	// 写入文件内容
	return c.Blob(http.StatusOK, "application/octet-stream", fileData)
}

type roamJSON struct {
	Rule   roamRule   `json:"rule"`
	Config roamConfig `json:"config"`
}

type roamConfig struct {
	Proxy []uint16 `json:"proxy"`
}

type roamRule struct {
	Domains []string `json:"roam"`
	Ignore  []string `json:"ignore"`
}

func getDoHURL() string {
	dohURL := dnsconfig.CfgDohUrl
	var integrated string
	if dnsconfig.SwitchIntegratedDoH == 1 { // SERVER_DOH_INTEGRATED 是否集成到Web服务 [默认0 0=独立端口 1=集成到Web端口]
		integrated = "/doh"
		if WebH3Start {
			return "https://" + dnsconfig.CfgHttp3Addr + integrated + dohURL
		}
		if WebHTTPSIsStart {
			return "https://" + dnsconfig.CfgHttpsAddr + integrated + dohURL
		}
		if WebHTTPIsStart {
			return "http://" + dnsconfig.CfgHttpAddr + integrated + dohURL
		}
	} else {
		// 判断HTTP服务或HTTPS服务开启
		if webdoh.DNSOverHTTP3IsStart {
			return "https://" + dnsconfig.CfgDoH3Addr + dohURL
		}
		if webdoh.DNSOverHTTPSIsStart {
			return "https://" + dnsconfig.CfgDoH2Addr + dohURL
		}
		if webdoh.DNSOverHTTPIsStart {
			return "http://" + dnsconfig.CfgDoHAddr + dohURL
		}
	}
	return ""
}

func getDoTList(hostName string) string {
	// 判断DoT服务开启
	if len(dnsconfig.ServerListDoT) <= 0 {
		return ""
	}
	for _, tmpDoT := range dnsconfig.ServerListDoT {
		if strings.Contains(tmpDoT, ":853") {
			before, _, found := strings.Cut(hostName, ":")
			if found {
				return before
			} else {
				return hostName
			}
		}
	}
	_, after, found := strings.Cut(dnsconfig.ServerListDoT[0], ":")
	if found {
		return hostName + ":" + after
	}
	return ""
}

func getRoamList(c echo.Context) error {
	tmpConf := roamConfig{
		Proxy: getBypassPorts(),
	}
	// 添加漫游列表内容
	tmpRule := roamRule{
		Domains: rulefile.TmpDnsListRoam.Rule,
		Ignore:  rulefile.TmpDnsListRoam.RuleIgnore,
	}
	// 添加域前置列表内容
	tmpRule.Domains = append(tmpRule.Domains, rulefile.TmpSNIBypassList.Rule...)
	tmpRule.Ignore = append(tmpRule.Ignore, rulefile.TmpSNIBypassList.RuleIgnore...)
	tmpJson := roamJSON{
		Config: tmpConf,
		Rule:   tmpRule,
	}
	c.Response().Header().Set("Access-Control-Allow-Origin", "*")
	return c.JSON(http.StatusOK, tmpJson)
}

// getServerIP 获取服务器外网IP地址 MainAutoIPv4Abroad
func getServerIP4(c echo.Context) error { // 加载分组改写列表
	return c.String(http.StatusOK, dnsconfig.MainAutoIPv4Abroad)
}
func getServerIP6(c echo.Context) error { // 加载分组改写列表
	return c.String(http.StatusOK, dnsconfig.MainAutoIPv6Abroad)
}

func groupBlack(c echo.Context) error { // 阻止服务列表相关
	///////////////////////////////////////////////////////////
	tCtl := c.QueryParam("ctl") // 操作模式
	switch c.Request().Method {
	case "GET": // 主动与从服务器执行同步
		switch tCtl {
		case "all": // 加载整个json数据
			rulefilter.LoadGroupList()
			return c.String(http.StatusOK, rulefilter.GroupRewriteJson)
		case "get": // 仅获取启用的规则
			return c.String(http.StatusOK, rulefilter.GetSwitchGroupList()) // 仅获取启用的规则)
		default:
			return c.String(http.StatusOK, "参数非法")
		}
	case "POST":
		switch tCtl {
		case "set": // 设置当前项的开关
			// 读取POST请求体中的JSON数据
			var enabledGroups []string
			if err := c.Bind(&enabledGroups); err != nil {
				system.DNSLog.Error(fmt.Sprintf("解析启用组列表失败: %s", err.Error()))
				return c.String(http.StatusBadRequest, "数据格式错误")
			}
			// 调用规则过滤器保存启用的组
			err := rulefilter.SetBlackGroupIDs(enabledGroups)
			if err != nil {
				system.DNSLog.Error(fmt.Sprintf("保存启用组列表失败: %s", err.Error()))
				return c.String(http.StatusInternalServerError, "保存失败")
			}
			rulefilter.LoadGroupAllRuleList() // 重新装载屏蔽数据
			return c.String(http.StatusOK, "Success")
		default:
			return c.String(http.StatusOK, "参数非法")
		}
	default:
		return c.String(http.StatusOK, "参数非法")
	}
}

func doSync(c echo.Context) error {
	switch c.Request().Method {
	case "GET": // 主动与从服务器执行同步
		c.Response().Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		c.Response().Header().Set("Cache-Control", "no-cache")
		c.Response().Header().Set("Connection", "keep-alive")
		c.Response().Header().Set("Access-Control-Allow-Origin", "*")
		if dnsconfig.SyncServer == "" || dnsconfig.SyncUser == "" || dnsconfig.SyncPassword == "" {
			fmt.Fprintf(c.Response(), "data: %s\n\n", "未设置同步服务器或账号")
			c.Response().Flush()
			//goto IsEndSync
			fmt.Fprint(c.Response(), "event: close\n")
			fmt.Fprint(c.Response(), "data: Connection closed\n\n")
			c.Response().Flush()
			return nil
		}

		tmpSyncServer := dnsconfig.SyncServer
		// if strings.HasSuffix(tmpSyncServer, "/") {
		// 	tmpSyncServer = tmpSyncServer[:len(tmpSyncServer)-1]
		// }
		// 修改后：直接赋值，无需判断
		tmpSyncServer = strings.TrimSuffix(tmpSyncServer, "/")
		fmt.Fprintf(c.Response(), "data: %s\n\n", "正在向"+tmpSyncServer+"/进行数据同步...")
		c.Response().Flush()

		tmpSyncAuth := dnsconfig.SyncUser + ":" + dnsconfig.SyncPassword
		tmpBack := nettools.SyncURL("GET", tmpSyncServer+"/api/web_submit", tmpSyncAuth, "", "")
		if string(tmpBack.HTML) != "OK" {
			fmt.Fprintf(c.Response(), "data: %s\n\n", "登录失败!")
			//c.Response().Flush()
			fmt.Fprint(c.Response(), "event: close\n")
			fmt.Fprint(c.Response(), "data: Connection closed\n\n")
			c.Response().Flush()
			return nil
		}
		fmt.Fprintf(c.Response(), "data: %s\n\n", "登录成功!")
		c.Response().Flush()
		// 向客户端发送数据
		tmpSingleSyncType := c.QueryParam("type")
		if tmpSingleSyncType != "" { // 同步一个类别
			tmpRuleName, err := system.GetRuleName(tmpSingleSyncType)
			if err != nil {
				fmt.Fprintf(c.Response(), "data: %s\n\n", "同步"+tmpRuleName+"时读取本地数据失败!:"+err.Error())
				c.Response().Flush()
			}
			ruleStr, err := system.LoadCfgTXTFile(tmpRuleName)
			if err != nil {
				fmt.Fprintf(c.Response(), "data: %s\n\n", "读取规则"+tmpRuleName+"数据失败!:"+err.Error())
				c.Response().Flush()
			}

			tmpGet := nettools.SyncURL("POST", tmpSyncServer+"/api/system/sync_dns_data", tmpSyncAuth, tmpSingleSyncType, ruleStr)
			if tmpGet.Error != nil {
				fmt.Fprintf(c.Response(), "data: %s\n\n", "同步"+tmpRuleName+"时建立远程链接失败!:"+tmpGet.Error.Error())
				c.Response().Flush()
			} else {
				tmpHTML := string(tmpGet.HTML)
				if strings.Contains(tmpHTML, "服务器被设置禁止同步") {
					fmt.Fprint(c.Response(), "event: close\n")
					fmt.Fprint(c.Response(), "data: Connection closed\n\n")
					c.Response().Flush()
					system.DNSLog.Warning("与" + tmpSyncServer + "同步失败!(目标服务器被设置禁止同步)")
				}
				fmt.Fprintf(c.Response(), "data: %s\n\n", string(tmpGet.HTML))
				c.Response().Flush()
			}
		} else { // 同步所有类别
			for i := 1; i < 13; i++ { // 10个项目 每当增加同步项目需要修改数值
				tmpRuleName, err := system.GetRuleName(strconv.Itoa(i))
				if err != nil {
					fmt.Fprintf(c.Response(), "data: %s\n\n", "同步"+tmpRuleName+"时读取本地数据失败!:"+err.Error())
					c.Response().Flush()
					continue
				}
				ruleStr, err := system.LoadCfgTXTFile(tmpRuleName)
				if err != nil {
					fmt.Fprintf(c.Response(), "data: %s\n\n", "读取规则"+tmpRuleName+"数据失败!:"+err.Error())
					c.Response().Flush()
				}
				tmpGet := nettools.SyncURL("POST", tmpSyncServer+"/api/system/sync_dns_data", tmpSyncAuth, strconv.Itoa(i), ruleStr)
				if tmpGet.Error != nil {
					fmt.Fprintf(c.Response(), "data: %s\n\n", "同步"+tmpRuleName+"时建立远程链接失败!:"+tmpGet.Error.Error())
					c.Response().Flush()
				} else {
					tmpHTML := string(tmpGet.HTML)
					if strings.Contains(tmpHTML, "服务器被设置禁止同步") {
						fmt.Fprint(c.Response(), "event: close\n")
						fmt.Fprint(c.Response(), "data: Connection closed\n\n")
						c.Response().Flush()
						system.DNSLog.Warning("与" + tmpSyncServer + "同步失败!(目标服务器被设置禁止同步)")
					}
					fmt.Fprintf(c.Response(), "data: %s\n\n", string(tmpGet.HTML))
					c.Response().Flush()
				}
			}
		}
		fmt.Fprintf(c.Response(), "data: %s\n\n", "数据同步完毕!")
		//c.Response().Flush()
		fmt.Fprint(c.Response(), "event: close\n")
		fmt.Fprint(c.Response(), "data: Connection closed\n\n")
		c.Response().Flush()
		system.DNSLog.Warning("与" + tmpSyncServer + "/完成数据同步!")
		return nil
	case "POST": // 得到主服务器传送过来的同步数据

		if dnsconfig.SyncAllow == 0 { // 服务器是否允许被同步
			return c.String(http.StatusOK, "服务器被设置禁止同步")
		}

		tmpData := c.FormValue("data") // 同步的数据内容
		strData := []byte(tmpData)     // 将保存的字符串转换为字节流 把数据写入TXT
		tmpID := c.FormValue("id")     // 同步内容 ID=0 设置 ID=1 改写数据
		//switch tmpID {
		//case "1": // IP白名单
		//	tmpName = "IPAllowed"
		//case "2": // IP黑名单
		//	tmpName = "IPBlocked"
		//case "3": // 域名阻断
		//	tmpName = "BlockedDomain"
		//case "4": // 域名黑名单
		//	tmpName = "BlackDomain"
		//case "5": // 漫游
		//	tmpName = "Roam"
		//case "6": // 域前置
		//	tmpName = "SNIBypass"
		//case "7": // Hosts
		//	tmpName = "Hosts"
		//case "8": // CDN优选
		//	tmpName = "CDNOptimization"
		//case "9": // 查询分流
		//	tmpName = "DNSShunt"
		//case "10": // 频繁缓存
		//	tmpName = "CacheTTL"
		//case "11": // 自动化域前置
		//	tmpName = "CollectSNI"
		//case "12": // 自动化漫游
		//	tmpName = "CollectBlocked"
		//default:
		//	return c.String(http.StatusOK, "同步时发生错误:未知的ID[ID="+tmpID+"]")
		//}

		syncName, err := system.GetRuleName(tmpID)
		if err != nil {
			return c.String(http.StatusOK, fmt.Sprintf("同步规则时出错: %s", err.Error()))
		}
		err = system.SaveToLists(syncName+".txt", strData, 0644) // 保存到文件
		if err != nil {
			return c.String(http.StatusNotFound, "同步时发生错误:ID[ID="+tmpID+"]:"+err.Error())
		}
		ReadMultipleConfigTXT(syncName) // 重载各项列表
		return c.String(http.StatusOK, syncName+"数据同步成功!")
	default:
		return c.String(http.StatusOK, "Unknown")
	}
}

// http://url/auth?code=billghifun
func authCode(c echo.Context) error { // 使用授权码来授权使用DNS服务器
	//c.Request().Header.Add()
	tmpClient := c.QueryParam("code")
	if tmpClient == dnsconfig.CfgWebUser+":"+dnsconfig.CfgWebPass {
		var tmpAddr netip.AddrPort
		var tmpClientIP string
		tmpAddr, _ = netip.ParseAddrPort(c.Request().RemoteAddr) // 0.0.0.0:7333 [fe80::e540:4de8:7693:3279]:7333
		if !tmpAddr.Addr().IsValid() {
			tmpClientIP = "Unknown"
		} else {
			tmpClientIP = tmpAddr.Addr().String()
		}
		// 确定IP来源,如果是外网则添加至白名单列表 // 如果是内网则不添加?
		var tmpMsg string
		if hasRule := rulefile.DnsQueryIpWhite.IsIPIDMatched(tmpClientIP); hasRule { // 2026-01-11 以后WEB中是否要加入一个登录日志? 仅记录被禁止的IP?
			tmpMsg = "Already in the whitelist" // 已在白名单列表中
		} else { // 添加到白名单列表
			tmpMsg = rulefile.AppendToFile("", "IPAllowed.txt", tmpClientIP)
			if tmpMsg == "SUCCESS" { // 重载SNI名单
				rulefile.ReadConfigTXT("IPAllowed.txt") // 重载白名单列表
			}
		}
		return c.String(http.StatusOK, "IPv4:"+dnsconfig.MainAutoIPv4Abroad+"\r\nIPv6:"+dnsconfig.MainAutoIPv6Abroad+"\r\nYour IP:"+tmpClientIP+"\r\nAdd to whitelist:"+tmpMsg)
	} else {
		return c.String(http.StatusForbidden, "Unauthorized")
	}
}

func getNetwork(c echo.Context) error { // 获取网络配置信息
	output, err := nettools.GetNetworkInfo()
	if err != nil {
		return c.String(http.StatusInternalServerError, err.Error())
	}

	// 通过 Header 告诉前端这是什么系统，方便前端判断编码
	// 或者直接约定：Windows 返回 GBK，其他返回 UTF-8
	osHeader := "linux"
	if system.OSType == 0 {
		osHeader = "windows"
	}
	c.Response().Header().Set("X-OS-Type", osHeader)

	// 使用 Blob 直接发送原始字节，不经过 Go 的 string 转换（避免损耗）
	return c.Blob(http.StatusOK, "text/plain; charset=binary", output)
	//return c.String(http.StatusOK, nettools.GetNetworkInfo())
}

func getClientChartData(c echo.Context) error { // 显示日志数据
	tmpClient := c.QueryParam("client")
	return c.String(http.StatusOK, statistics.GetData(tmpClient))
}

func getClientListData(c echo.Context) error { // 显示日志数据
	return c.String(http.StatusOK, statistics.GetClient())
}

func logApi(c echo.Context) error { // 查看日志数据
	tmpLogType := c.QueryParam("type")
	tmpLogCtl := c.QueryParam("ctl")
	if tmpLogType == "" {
		return c.String(http.StatusForbidden, "未指定日志类型")
	}
	if tmpLogCtl == "" {
		return c.String(http.StatusForbidden, "未指定操作")
	}
	switch tmpLogType {
	case "0": // 系统日志
		switch tmpLogCtl {
		case "load": // 加载
			if system.DNSLog.LogContent == "" {
				return c.String(http.StatusOK, "No System log")
			}
			return c.String(http.StatusOK, system.DNSLog.LogContent)
		case "cls": // 清空
			system.DNSLog.Clear()
			return c.String(http.StatusOK, "No System log")
		default:
			return c.String(http.StatusForbidden, "未知的操作")
		}
	case "1": // Bypass日志 // 查看SNIBypass日志数据
		switch tmpLogCtl {
		case "load": // 加载
			if dnsconfig.SwitchBypassOpen == 0 {
				return c.String(http.StatusOK, "未启用BypassTool")
			}
			if system.BypassLog.LogContent == "" {
				return c.String(http.StatusOK, "No BypassTool log")
			}
			return c.String(http.StatusOK, system.BypassLog.LogContent)
		case "cls": // 清空
			system.BypassLog.Clear()
			return c.String(http.StatusOK, "No BypassTool log")
		default:
			return c.String(http.StatusForbidden, "未知的操作")
		}
	default:
		return c.String(http.StatusForbidden, "未指定日志类型")
	}
}

func getSNIStatus(c echo.Context) error {
	tmpDomain := c.QueryParam("domain")
	var tmpStatus []string
	tmpStatus = append(tmpStatus, tmpDomain)
	var tmpStr string
	tmpStr = strings.Repeat("=", 45)
	// 使用协程探测黑名单级别并加入到收集器
	tmpDNSQueryHistory := &dnsrecord.DNSQueryHistory{
		QueryDomain: tmpDomain,
		QueryType:   1,
	}
	sniMod, useSNITime, ipList, err := dnsserver.HandshakeState(tmpDNSQueryHistory)
	if err != nil {
		switch sniMod {
		case -2:
			//tmpStatus = append(tmpStatus, "状态: 无法连接到测试用IP")
			tmpStatus = append(tmpStatus, fmt.Sprintf("状态: 使用测试IP进行TCP连接失败(%s)", err.Error()))
		case -1:
			//tmpStatus = append(tmpStatus, "状态: 无法完成握手")
			tmpStatus = append(tmpStatus, fmt.Sprintf("状态: 握手阶段错误(%s)", err.Error()))
		//case 0:
		//	tmpStatus = append(tmpStatus, "状态: 正常")
		case 1:
			tmpStatus = append(tmpStatus, "状态: SNI被阻断") // connection reset by peer
		case 2:
			tmpStatus = append(tmpStatus, "状态: 超时(IP可能被屏蔽)")
		default:
			tmpStatus = append(tmpStatus, "状态: 未知")
		}
	} else {
		//switch sniMod {
		//case 0:
		tmpStatus = append(tmpStatus, "状态: 正常")
		//}
	}

	tmpStatus = append(tmpStatus, "测试时长:"+useSNITime.String())
	tmpStatus = append(tmpStatus, tmpStr)
	tmpStatus = append(tmpStatus, ipList...)
	return c.String(http.StatusOK, strings.Join(tmpStatus, "<br>"))
}

// serverRestart 重启服务器
func serverRestart(c echo.Context) error {
	// 执行完全重启（优雅关闭所有资源后启动新进程）
	system.DNSLog.Info("收到重启请求，正在执行完全重启...")

	// 先立即返回响应给前端
	c.String(http.StatusOK, "重启指令已发送，服务即将重启")

	// 异步执行重启流程（不阻塞 HTTP 响应）
	go func() {
		// 短暂延迟，确保 HTTP 响应已完全发送
		time.Sleep(100 * time.Millisecond)

		// 优雅关闭所有服务和资源（同步等待完成）
		shutdownAllServices()

		// 启动新进程并退出当前进程
		system.Restart()
	}()

	return nil
}

// shutdownAllServices 优雅关闭所有服务和资源（用于完全重启前）
func shutdownAllServices() {
	//system.DNSLog.Info("========== 开始执行完全重启 ==========")

	// 停止所有后台定时器和协程
	system.DNSLog.Info("正在停止后台定时器...")

	// 停止缓存清理定时器
	dnscachedata.StopAutoCleanupCache()

	// 停止统计定时器
	statistics.StopCountChart()
	statistics.StopCountScheduler()

	// 停止DDNS更新定时器
	nettools.StopDDNSTicker()

	// 停止历史记录写入器
	database.StopHistoryWorker()

	// 2. 停止 Bypass 服务（SNI代理）
	stopBypassService()

	// 3. 停止 DNS 服务（UDP/TCP/DoT/DoQ）
	system.DNSLog.Info("正在停止DNS服务...")
	dnsinit.ServerStop()

	// 4. 停止 DoH 服务（HTTP/HTTPS/HTTP3）
	system.DNSLog.Info("正在停止DoH服务...")
	webdoh.StopAllWebServers()

	// 5. 停止 Web 控制台
	system.DNSLog.Info("正在停止Web控制台...")
	StopWebEngine()
	StopAllWebServers()

	// 6. 关闭所有数据库连接
	system.DNSLog.Info("正在关闭数据库连接...")
	database.CloseAllDatabases()

	// 7. 等待短暂时间确保资源释放（缩短为200ms）
	system.DNSLog.Info("等待资源释放...")
	time.Sleep(200 * time.Millisecond)

	//system.DNSLog.Info("========== 所有服务已关闭 ==========")
}

// checkUpdateOnly 仅检查更新，不执行下载和安装
func checkUpdateOnly(c echo.Context) error {
	system.DNSLog.Info("正在检查更新...")

	targetAsset, newVer, changeLog, hasUpdate, err := fileupdate.CheckForUpdate()
	if err != nil {
		system.DNSLog.Info(fmt.Sprintf("检查失败: %v", err))
		return c.String(http.StatusNotFound, fmt.Sprintf("检查失败: %v\n", err))
	}

	if hasUpdate {
		system.DNSLog.Info(fmt.Sprintf("发现新版本: %s", newVer))
		response := fmt.Sprintf("发现新版本: %s\n下载地址: %s\n更新日志:\n%s\n",
			newVer,
			targetAsset.BrowserDownloadUrl,
			changeLog)
		return c.String(http.StatusOK, response)
	}

	system.DNSLog.Info(fmt.Sprintf("当前已是最新版本: [%s] -> [%s]", system.GetVersion(), newVer))
	return c.String(http.StatusOK, fmt.Sprintf("当前已是最新版本: [%s] -> [%s]\n", system.GetVersion(), newVer))
}

// executeUpdate 执行更新操作，使用 flush 实时返回进度消息
func executeUpdate(c echo.Context) error {
	// 获取 ResponseWriter 以支持 flush
	w := c.Response().Writer
	flusher, ok := w.(http.Flusher)
	if !ok {
		return c.String(http.StatusInternalServerError, "服务器不支持流式响应")
	}

	// 设置响应头为流式传输
	c.Response().Header().Set("Content-Type", "text/plain; charset=utf-8")
	c.Response().Header().Set("Cache-Control", "no-cache")
	c.Response().Header().Set("Connection", "keep-alive")
	c.Response().WriteHeader(http.StatusOK)

	// 辅助函数：发送消息并立即刷新
	sendMessage := func(msg string) {
		fmt.Fprint(w, msg+"\n")
		flusher.Flush()
	}

	sendMessage("开始执行更新流程...")
	system.DNSLog.Info("开始执行更新流程...")

	// 步骤1：检查更新
	sendMessage("[1/5] 正在检查更新...")
	targetAsset, newVer, _, hasUpdate, err := fileupdate.CheckForUpdate()
	if err != nil {
		sendMessage(fmt.Sprintf("检查失败: %v", err))
		return nil
	}

	if !hasUpdate {
		sendMessage(fmt.Sprintf("当前已是最新版本: [%s] -> [%s]", system.GetVersion(), newVer))
		return nil
	}

	// 步骤2：下载更新
	sendMessage(fmt.Sprintf("[2/5] 正在下载新版本..."))
	system.DNSLog.Info(fmt.Sprintf("正在下载新版本: %s", newVer))

	// 步骤2：下载更新（带进度回调）
	err = fileupdate.ApplyUpdate(targetAsset, func(downloaded, total int) {
		if total > 0 {
			percent := float64(downloaded) / float64(total) * 100
			sendMessage(fmt.Sprintf("[2/5] 正在下载: %.1f%% (%.2fMB/%.2fMB)",
				percent,
				float64(downloaded)/1024/1024,
				float64(total)/1024/1024))
		} else {
			sendMessage(fmt.Sprintf("[2/5] 正在下载: %.2fMB",
				float64(downloaded)/1024/1024))
		}
	})
	if err != nil {
		sendMessage(err.Error())
		system.DNSLog.Info(err.Error())
		return nil
	}

	sendMessage("[3/5] 下载完毕，正在停止服务...")
	system.DNSLog.Info("下载完毕，正在停止服务...")

	// 步骤3：停止所有服务
	stopBypassForUpdate(sendMessage)

	sendMessage("      正在停止 DNS 服务器...")
	dnsinit.ServerStop()

	sendMessage("      正在关闭 WEB 服务...")
	StopAllWebServers()

	sendMessage("      正在关闭数据库连接...")
	database.CloseAllDatabases()

	sendMessage("      等待资源释放...")
	time.Sleep(1 * time.Second)

	// 步骤4：重启服务
	sendMessage("[5/5] 更新成功，服务正在重启...")
	system.DNSLog.Info("更新成功，服务正在重启...")

	// 异步重启，确保 HTTP 响应已发送
	go func() {
		time.Sleep(100 * time.Millisecond)
		fileupdate.Restart()
	}()

	return nil
}

func webClearCache(c echo.Context) error { // 清空缓存
	dnscachedata.ClearCache() // 清空现有缓存
	return c.String(http.StatusOK, "缓存已全部清除!")
}

// historyDel 清空历史记录
func historyDel(c echo.Context) error { // 清空历史记录
	err := database.DeleteHistoryTable()
	if err != nil {
		return c.String(http.StatusOK, fmt.Sprintln("清空历史记录失败!", err.Error()))
	}
	system.DNSLog.Warning("清空历史记录")
	return c.String(http.StatusOK, "历史记录数据已清空!")
}

func countDel(c echo.Context) error { // 计数器归零
	statistics.ClearDBCount() // 归零计数器数据库中的值
	statistics.InitCount()    // 各项计数器清零
	system.DNSLog.Warning("重置计数器")
	return c.String(http.StatusOK, "计数器已重置!")
}

// QR生成
////b.GET("/qrcode.jpg", createQRCode) // 生成QR二维码
//b.GET("/qrcode*link", createQRCode) // 生成QR二维码
//func createQRCode(c echo.Context) error {
//	var tmpMod int
//	var tmpLevel int
//	tmpMod = 1
//	tmpLevel = 1
//	// 需要修改 根据当前HTTP或HTTPS服务来返回URL
//	tmpQRCode, err := qrcode.New("http://"+dnsconfig.MainAutoIPv4Abroad+"/api/getstart?mod="+strconv.Itoa(tmpMod)+"level="+strconv.Itoa(tmpLevel)+"time="+strconv.FormatInt(time.Now().UnixNano(), 10), qrcode.Medium)
//	if err != nil {
//		return c.String(http.StatusNotFound, "生成二维码失败")
//	}
//	//tmpQRCode, err := qrcode.Encode("GOGDNS", qrcode.High, 256)
//	tmpQRCode.DisableBorder = false // 缩小边距
//	//tmpQRCode.ForegroundColor = color.RGBA{R: 0xFF, G: 0x57, B: 0x22, A: 0xFF}	// 前景色
//	//tmpQRCode.BackgroundColor = color.RGBA{R: 0xF5, G: 0xF5, B: 0xF5, A: 0xFF}	// 背景色
//	//err = tmpQRCode.e(256, fname)
//	tmpPng, err := tmpQRCode.PNG(150)
//	if err != nil {
//		return c.String(http.StatusNotFound, "生成二维码失败")
//	}
//	return c.Blob(http.StatusOK, "image/png", tmpPng)
//}

func hostsExternal(c echo.Context) error {
	///////////////////////////////////////////////////////////
	var backHTML string
	tCtl := c.QueryParam("ctl") // 操作模式
	switch tCtl {
	case "get":
		var err error
		backHTML, err = database.GetExternalHostsList()
		if err != nil {
			return c.String(http.StatusOK, backHTML)
		}
	case "add": // 增加一个Hosts链接
		tURL := c.QueryParam("url")
		if tURL == "" {
			return c.String(http.StatusOK, "没有设置数据源的URL!")
		}
		tName := c.QueryParam("name")
		if tName == "" {
			return c.String(http.StatusOK, "没有设置数据源的名称!")
		}
		err := database.InsertExternalData(tName, tURL)
		if err != nil {
			return c.String(http.StatusOK, fmt.Sprintf("添加外部过滤规则时发生错误: %s", err.Error()))
		}
		//添加外部过滤规则时发生错误: sql: no rows in result set
		backHTML = "Success"
		//backHTML = "已存在于列表中"
	case "setstate": // 设置当前项的开关
		tURL := c.QueryParam("url")
		if tURL == "" {
			return c.String(http.StatusOK, "没有指定设置状态的数据源!")
		}
		tState := c.QueryParam("state")
		if tState == "" {
			return c.String(http.StatusOK, "没有指定数据源状态!")
		}
		tmpState, err := strconv.ParseInt(tState, 10, 8)
		if err != nil || tmpState < 0 || tmpState > 1 {
			return c.String(http.StatusOK, "非法的数据源状态!")
		}
		err = database.SetExternalState(tURL, int8(tmpState))
		if err != nil {
			return c.String(http.StatusOK, fmt.Sprintf("设置外部过滤规则的状态时发生错误: %s", err.Error()))
		}
		backHTML = "Success"
	case "del":
		tURL := c.QueryParam("url")
		if tURL == "" {
			return c.String(http.StatusOK, "没有指定删除的数据源!")
		}
		err := database.DeleteExternal(tURL)
		if err != nil {
			return c.String(http.StatusOK, fmt.Sprintf("删除外部过滤规则时发生错误: %s", err.Error()))
		}
		backHTML = "Success"
	case "update":
		tURL := c.QueryParam("url")
		if tURL == "" {
			return c.String(http.StatusOK, "没有指定更新的数据源!")
		}
		err := database.UpdateExternalData(tURL)
		if err != nil {
			return c.String(http.StatusOK, fmt.Sprintf("更新外部过滤规则数据源时发生错误: %s", err.Error()))
		}
		backHTML = "Success"
	case "apply": // 未实现 可改为更新全部
		//backHTML = database.LoadExternalInfo()
	}
	return c.String(http.StatusOK, backHTML)
	//return c.String(http.StatusOK, "")
}

//func getRomaIP() string {
//	var tmpRoamIp []string
//	tmpRoamIp = append(tmpRoamIp, dnsconfig.SrvRoamIp.IPv4Map...)
//	if dnsconfig.SrvRoamIp.HasMY4 {
//		tmpRoamIp = append(tmpRoamIp, dnsconfig.MainAutoIPv4Abroad)
//	} // 漫游本机IPv4地址
//	tmpRoamIp = append(tmpRoamIp, dnsconfig.SrvRoamIp.IPv6Map...)
//	if dnsconfig.SrvRoamIp.HasMY6 {
//		tmpRoamIp = append(tmpRoamIp, dnsconfig.MainAutoIPv6Abroad)
//	} // 漫游本机IPv4地址
//	if len(tmpRoamIp) == 0 {
//		return "无"
//	}
//	return strings.Join(tmpRoamIp, "<br>")
//}

func getRomaIP() string {
	var tmpRoamIp []string
	// 防止bypass未编译时SrvRoamIp为nil导致panic
	if dnsconfig.SrvRoamIp == nil {
		return "无"
	}
	// 遍历 IPv4 Map 的键
	for ip := range dnsconfig.SrvRoamIp.IPv4Map {
		tmpRoamIp = append(tmpRoamIp, ip)
	}
	// 漫游本机IPv4地址
	if dnsconfig.SrvRoamIp.HasMY4 {
		tmpRoamIp = append(tmpRoamIp, dnsconfig.MainAutoIPv4Abroad)
	}
	// 遍历 IPv6 Map 的键
	for ip := range dnsconfig.SrvRoamIp.IPv6Map {
		tmpRoamIp = append(tmpRoamIp, ip)
	}
	// 漫游本机IPv6地址
	if dnsconfig.SrvRoamIp.HasMY6 {
		tmpRoamIp = append(tmpRoamIp, dnsconfig.MainAutoIPv6Abroad)
	}
	if len(tmpRoamIp) == 0 {
		return "无"
	}
	// 使用 <br> 连接成字符串用于前端显示
	return strings.Join(tmpRoamIp, "<br>")
}

// 获得请求峰值时的协程数
//func getPeakCount() string {
//	// 使用 atomic 安全读取最新的峰值（防止读取时同时有写入导致的数据竞争）
//	count := atomic.LoadUint64(&statistics.PeakCount)
//	// 转换 uint64 为字符串
//	countStr := strconv.FormatUint(count, 10)
//	// 拼接原始逻辑（保持原来的 6 位对齐和时间显示）
//	// 注意：这里为了防止 countStr 长度不足 6 位导致溢出，建议加个空格填充
//	tmpStr := countStr + "      "
//	return strings.Replace(tmpStr[:6]+"["+statistics.PeakTime+"]", " ", "&nbsp;", -1)
//}

//func getPeakCount() string {
//	// 安全读取
//	count := atomic.LoadUint64(&statistics.PeakCount)
//	peakTime := statistics.PeakTime
//	// 判空逻辑：如果没有统计到数据或时间为空
//	if count == 0 || peakTime == "" {
//		// 返回 Not Yet，并补齐大致宽度，防止页面元素跳动
//		return "Not Yet"
//	}
//	// 格式化数字：使用 fmt.Sprintf 自动处理对齐
//	// %-6d 意思是：数字占 6 位，左对齐，不足 6 位自动在右侧补空格
//	countStr := fmt.Sprintf("%-6d", count)
//	// 拼接返回
//	// 结果示例: "123   [2024-05-20 14:00]"
//	return countStr + "[" + peakTime + "]"
//}

func getPeakData() (string, string) {
	count := atomic.LoadUint64(&statistics.PeakCount)
	if count == 0 {
		return "Not Yet", ""
	}
	return strconv.FormatUint(count, 10), statistics.PeakTime
}

func getAllAbroadIP() []string { // 得到公网IPv4\IPv6地址
	var tmpStr []string
	if dnsconfig.MainAutoIPv4Abroad != "" {
		tmpStr = append(tmpStr, dnsconfig.MainAutoIPv4Abroad)
	}
	if dnsconfig.MainAutoIPv6Abroad != "" {
		tmpStr = append(tmpStr, dnsconfig.MainAutoIPv6Abroad)
		//tmpStr = tmpStr + "<br>" + dnsconfig.MainAutoIPv6Abroad
	}
	//if tmpStr == "" {
	//	tmpStr = "无法获取公网IP地址"
	//}
	return tmpStr
}

type switchStatusTable struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Value string `json:"value"`
	Link  string `json:"link"`
}

func switchStatus(c echo.Context) error {
	var tmpStatusTables []switchStatusTable
	tmpStatusTables = []switchStatusTable{
		//{
		//	ID:    "QUERY_ALLOWEDIPLIST_SWITCH", // IP白名单开关
		//	Name:  "IP白名单",
		//	Value: strconv.Itoa(dnsconfig.SwitchAllowedIpList),
		//	Link:  "/rule_editor.html#ipwhite",
		//}, {
		//	ID:    "QUERY_BLOCKEDIPLIST_SWITCH", // IP黑名单开关
		//	Name:  "IP黑名单",
		//	Value: strconv.Itoa(dnsconfig.SwitchBlockedIpList),
		//	Link:  "/rule_editor.html#ipblack",
		//},
		{
			ID:    "DNS_QUERY_METHOD", // DNS运作模式
			Name:  "DNS运作模式",
			Value: strconv.Itoa(dnsconfig.CfgQueryMethod),
		}, {
			ID:    "DNS_CACHE_SWITCH", // 缓存功能开关
			Name:  "使用缓存",
			Value: strconv.Itoa(dnsconfig.SwitchDnsCache),
		}, {
			ID:    "DNS_CACHE_OPTIM", // 乐观缓存开关
			Name:  "乐观缓存",
			Value: strconv.Itoa(dnsconfig.SwitchCacheOptimize),
		}, {
			ID:    "HIS_OPEN", // 记录历史记录
			Name:  "记录历史请求",
			Value: strconv.Itoa(dnsconfig.SwitchHisOpen),
			Link:  "/history.html",
		}, {
			ID:    "MAIN_IPV4_ENABLE", // IPv4开关
			Name:  "允许IPv4",
			Value: strconv.Itoa(dnsconfig.SwitchDnsQueryIpv4),
		}, {
			ID:    "MAIN_IPV6_ENABLE", // IPv6开关
			Name:  "允许IPv6",
			Value: strconv.Itoa(dnsconfig.SwitchDnsQueryIpv6),
		}, {
			ID:    "MAIN_HTTPS_ENABLE", // HTTPS开关
			Name:  "允许HTTPS",
			Value: strconv.Itoa(dnsconfig.SwitchDnsQueryHTTPS),
		}, {
			ID:    "IP_TEST_PING", // Ping测速开关
			Name:  "Ping测速",
			Value: strconv.Itoa(dnsconfig.SwitchIPSortPing),
		}, {
			ID:    "TTL_AUTO_DYNAMIC", // 动态权重TTL调整开关
			Name:  "动态TTL权重",
			Value: strconv.Itoa(dnsconfig.SwitchTTLAutoDynamic),
		}, {
			ID:    "MAIN_DEBUG_WRITETOLOGFILE", // 使用日志开关
			Name:  "使用日志",
			Value: strconv.Itoa(dnsconfig.CfgLogEnable),
		}, {
			ID:    "DOMAIN_BLOCKEDLIST_SWITCH", // 域名阻断列表
			Name:  "域名阻断列表",
			Value: strconv.Itoa(dnsconfig.SwitchBlockedDomain),
			Link:  "/rule_editor.html#domainblocked",
		}, {
			ID:    "DOMAIN_BLACKLIST_SWITCH", // 域名黑名单开关
			Name:  "域名黑名单",
			Value: strconv.Itoa(dnsconfig.SwitchBlacklist),
			Link:  "/rule_editor.html#domainblack",
		}, {
			ID:    "ROAM_SWITCH", // 漫游开关
			Name:  "漫游",
			Value: strconv.Itoa(dnsconfig.SwitchRoam),
			Link:  "/rule_editor.html#roam",
		}, {
			ID:    "ADBLOCK_SWITCH", // 外部Hosts列表开关
			Name:  "外部Hosts",
			Value: strconv.Itoa(dnsconfig.SwitchExternalHosts),
			Link:  "/externalhosts.html",
		}, {
			ID:    "BetterCDNSwitch", // CDN优选开关
			Name:  "CDN优选",
			Value: strconv.Itoa(dnsconfig.SwitchCDNOptimized),
			Link:  "/rule_editor.html#cdn",
		}, {
			ID:    "MAIN_OTHERQUERY_ENABLE", // 扩展查询开关
			Name:  "扩展查询",
			Value: strconv.Itoa(dnsconfig.SwitchOtherQuery),
		}, {
			ID:    "BYPASS_AUTO_COLLECTOR", // 自动域前置判断开关
			Name:  "自动域前置判断",
			Value: strconv.Itoa(dnsconfig.SwitchCollectorBypass),
			Link:  "/rule_editor.html#sniauto",
		}, {
			ID:    "BYPASS_SWITCH", // 域前置列表开关
			Name:  "域前置",
			Value: strconv.Itoa(dnsconfig.SwitchSNIBypassList),
			Link:  "/rule_editor.html#snibypass",
		}}
	backJsonTXT, err := json.Marshal(tmpStatusTables)
	if err != nil {
		return c.String(http.StatusOK, string(backJsonTXT)) //err.Error()
	}
	return c.String(http.StatusOK, string(backJsonTXT))
}

func showDepend(c echo.Context) error { // 显示系统依赖
	return c.String(http.StatusOK, system.GetDependenciesInfo())
}

func ruleLoad(c echo.Context) error {
	tmpName := c.QueryParam("list")
	ruleName, err := system.GetRuleName(tmpName)
	if err != nil {
		return c.String(http.StatusOK, fmt.Sprintf("读取规则%s错误: %s", ruleName, err.Error()))
	}
	ruleStr, err := system.LoadCfgTXTFile(ruleName)
	if err != nil {
		fmt.Fprintf(c.Response(), "data: %s\n\n", fmt.Sprintf("读取规则%s数据失败!: %s", ruleName, err.Error()))
		c.Response().Flush()
	}
	return c.String(http.StatusOK, ruleStr) // 输出文本内容
}

func ruleUpdate(c echo.Context) error {
	tmpTypeName := c.QueryParam("name")
	if tmpTypeName == "" {
		return c.String(http.StatusOK, "规则名称不能为空")
	}
	tmpStr := c.FormValue("rule")
	if len(tmpStr) > 0 && string(tmpStr[len(tmpStr)-1:][0]) != "\n" {
		tmpStr = tmpStr + "\n"
	}
	tmpStr = strings.Replace(tmpStr, "\r", "", -1)
	tmpStr = strings.Replace(tmpStr, "\n", "\r\n", -1)
	ruleStr := []byte(tmpStr) // 将保存的字符串转换为字节流 把数据写入TXT
	// CacheTTL=频繁缓存
	// DomainBlocked=域名阻断列表
	// CDNOptimization=CDN优选
	// IPBlack=IP黑名单
	// IPWhite=IP白名单
	// roamList=漫游列表
	// Hosts=改写列表
	// DomainBlack=域名黑名单
	// DNSShunt=自定义分流查询列表
	// SNIBypass=SNI域前置列表
	// SNIAuto=自动化SNI域前置列表
	// ROAMAuto=自动化漫游列表

	//var tmpName string
	//switch tmpTypeName {
	//case "Hosts":
	//	tmpName = "Hosts"
	//case "DomainBlack":
	//	tmpName = "BlackDomain"
	//case "roamList":
	//	tmpName = "Roam"
	//case "IPWhite":
	//	tmpName = "IPAllowed"
	//case "IPBlack":
	//	tmpName = "IPBlocked"
	//case "CDNOptimization":
	//	tmpName = "CDNOptimization"
	//case "DomainBlocked":
	//	tmpName = "BlockedDomain"
	//case "CacheTTL":
	//	tmpName = "CacheTTL"
	//case "DNSShunt":
	//	tmpName = "DNSShunt"
	//case "SNIBypass":
	//	tmpName = "SNIBypass"
	//case "SNIAuto":
	//	tmpName = "CollectSNI"
	//case "ROAMAuto":
	//	tmpName = "CollectBlocked"
	//default:
	//	return c.String(http.StatusOK, "Unknown Config File")
	//}

	saveName, err := system.GetRuleName(tmpTypeName)
	if err != nil {
		return c.String(http.StatusOK, fmt.Sprintf("保存规则%s失败: %s", saveName, err.Error()))
	}
	err = system.SaveToLists(saveName+".txt", ruleStr, 0644) // 保存到文件
	if err != nil {
		return c.String(http.StatusOK, fmt.Sprintf("保存规则%s失败: %s", saveName, err.Error()))
	}
	// 2025-06-15 由于有些规则是多个部分组成 所以修改一个文件时必须同时重新读取多个文件 否则会丢失后面的列表数据
	ReadMultipleConfigTXT(saveName)  // 重载各项列表
	go nettools.SingleSync(saveName) // 自动同步修改后的数据
	return c.String(http.StatusOK, "OK")
}

func ReadMultipleConfigTXT(fileName string) {
	switch fileName {
	case "SNIBypass", "CollectSNI":
		// 重载SNI列表
		rulefile.ReloadSNI()
		autoCloseBypassConnections()
	case "Roam", "CollectBlocked":
		// 重载漫游列表
		rulefile.ReloadRoam()
		autoCloseBypassConnections()
	default:
		// 重载其他列表
		rulefile.ReadConfigTXT(fileName + ".txt") // 重载各项列表
	}
}

// 通过WEB控制台设置开关状态
func setSwitch(c echo.Context) error {
	tn := c.QueryParam("name")
	tv := c.QueryParam("switch")
	tmpValue, err := strconv.Atoi(tv)
	if err != nil && tmpValue != 1 && tmpValue != 0 {
		return c.String(http.StatusOK, "ERROR")
	}
	switch tn {
	case "DNS_QUERY_METHOD": // DNS运作模式
		dnsconfig.CfgQueryMethod = tmpValue
	//case "QUERY_ALLOWEDIPLIST_SWITCH": // IP白名单开关
	//	dnsconfig.SwitchAllowedIpList = tmpValue
	//case "QUERY_BLOCKEDIPLIST_SWITCH": // IP黑名单开关
	//	dnsconfig.SwitchBlockedIpList = tmpValue
	case "DOMAIN_BLACKLIST_SWITCH": // 域名黑名单开关
		dnsconfig.SwitchBlacklist = tmpValue
	case "DNS_CACHE_SWITCH": // 是否启用缓存功能
		dnsconfig.SwitchDnsCache = tmpValue
	case "HIS_OPEN": // 是否记录历史记录
		dnsconfig.SwitchHisOpen = tmpValue
	case "MAIN_IPV4_ENABLE": // 是否启允许IPv4查询
		dnsconfig.SwitchDnsQueryIpv4 = tmpValue
	case "MAIN_IPV6_ENABLE": // 是否启允许IPv6查询
		dnsconfig.SwitchDnsQueryIpv6 = tmpValue
	case "MAIN_HTTPS_ENABLE": // 是否启允许HTTPS查询
		dnsconfig.SwitchDnsQueryHTTPS = tmpValue
	case "DNS_CACHE_OPTIM": // 乐观缓存开关
		dnsconfig.SwitchCacheOptimize = tmpValue
	case "MAIN_OTHERQUERY_ENABLE": // 扩展查询开关
		dnsconfig.SwitchOtherQuery = tmpValue
	case "BYPASS_AUTO_COLLECTOR": // 自动域前置判断开关
		dnsconfig.SwitchCollectorBypass = tmpValue
	case "BYPASS_SWITCH": // 域前置列表开关
		dnsconfig.SwitchSNIBypassList = tmpValue
	case "ROAM_SWITCH": // 漫游开关
		dnsconfig.SwitchRoam = tmpValue
	case "BetterCDNSwitch": // CDN优选开关
		dnsconfig.SwitchCDNOptimized = tmpValue
	case "DOMAIN_BLOCKEDLIST_SWITCH": // 域名阻断列表
		dnsconfig.SwitchBlockedDomain = tmpValue
	case "ADBLOCK_SWITCH": // 外部Hosts列表
		dnsconfig.SwitchExternalHosts = tmpValue
	case "IP_TEST_PING": // Ping测速开关
		dnsconfig.SwitchIPSortPing = tmpValue
	case "TTL_AUTO_DYNAMIC": // 动态权重TTL调整开关
		dnsconfig.SwitchTTLAutoDynamic = tmpValue
	case "MAIN_DEBUG_WRITETOLOGFILE": // 使用日志开关
		dnsconfig.CfgLogEnable = tmpValue
	}
	return c.String(http.StatusOK, "OK")
}

type jsonHis struct {
	His          []bHis `json:"his"`
	SearchIP     string `json:"sip"`
	SearchDomain string `json:"sdomain"`
	SearchType   string `json:"stype"`
	SearchState  string `json:"sstate"`
	NextLine     uint64 `json:"nextline"`
	UseTime      string `json:"tat"` // 查询耗时
}

type bHis struct {
	Server    string `json:"server"`
	ClientID  string `json:"client_id"`
	ClientIP  string `json:"client_ip"`
	Domain    string `json:"domain"`
	RCode     int    `json:"rcode"`
	Type      uint16 `json:"type"`
	Pollute   string `json:"pollute"`
	Weight    string `json:"weight"`
	Upstream  string `json:"upstream"`
	State     string `json:"state"`
	HisCode   string `json:"his_code"`
	MatchRule string `json:"his_rule"`
	Delay     string `json:"delay"`
	List      string `json:"list"`
	Time      string `json:"time"`
}

func getHistoryHTML(c echo.Context) error {
	//http://192.168.0.x:5380/history/search?ip=*&domain=*&type=*&state=*&page=2

	tmpIp := c.QueryParam("ip")
	tmpDomain := c.QueryParam("domain")
	tmpType := c.QueryParam("type")
	tmpState := c.QueryParam("state")
	tmpNextLine := c.QueryParam("nextline")

	//tmpPage := c.QueryParam("page")
	// 设置默认值
	if tmpIp == "" {
		tmpIp = "*"
	}
	if tmpDomain == "" {
		tmpDomain = "*"
	}
	if tmpType == "" {
		tmpType = "*"
	}
	if tmpState == "" {
		tmpState = "*"
	}

	sIp := strings.Replace(tmpIp, "*", "%", -1)
	sDomain := strings.Replace(tmpDomain, "*", "%", -1)
	sType := strings.Replace(tmpType, "*", "%", -1)
	sState := strings.Replace(tmpState, "*", "%", -1)

	tmpNowTime := time.Now()

	// tmpNL转换为整数 tmpNL=NextLine下一行
	tmpNL, err := strconv.Atoi(tmpNextLine)
	if err != nil {
		tmpNL = -1
	}

	tmpBackHisList := database.SearchHistory(sIp, sDomain, sType, sState, tmpNL)
	// 添加对空列表的检查
	var tmpHisList jsonHis
	var tmpHis bHis
	if tmpBackHisList.MatchList == nil {
		tmpHisList.His = make([]bHis, 0)
	} else {
		for _, tmpBackList := range tmpBackHisList.MatchList {
			//fmt.Println(tmpBackList.ChildInfo.IsPollute)
			tmpHis = bHis{
				Server:   tmpBackList.ServerAddr,      // 本地地址
				ClientIP: tmpBackList.ClientIP,        // 客户端IP
				ClientID: tmpBackList.ClientID,        // 客户端ID
				Domain:   tmpBackList.QueryDomain,     // 域名
				RCode:    tmpBackList.ChildInfo.RCode, // RCode
				//Type:      system.GetTypeName(dns.Type(tmpBackList.QueryType)), // 类型
				Type:      tmpBackList.QueryType,                              // 类型
				Pollute:   strconv.Itoa(int(tmpBackList.ChildInfo.IsPollute)), // 污染状态
				Weight:    strconv.Itoa(int(tmpBackList.ChildInfo.Weight)),    // 权重
				Upstream:  tmpBackList.ChildInfo.Upstream,                     // 上游
				State:     strconv.Itoa(int(tmpBackList.QueryStatus)),         // 状态
				HisCode:   strconv.Itoa(int(tmpBackList.ChildInfo.HisCode)),   // 规则路径溯源
				MatchRule: tmpBackList.ChildInfo.RewriteRule,                  // 匹配规则字符串
				Delay:     strconv.Itoa(int(tmpBackList.ChildInfo.Delay)),     // 耗时
				List:      strings.Replace(tmpBackList.BackInfoList, "\r\n", "<br>", -1),
				//Time:     tmpBackList.QueryTime.Format("2006-01-02 15:04:05"),
				Time: time.Unix(tmpBackList.QueryTime, 0).Format("2006-01-02 15:04:05"),
			}
			tmpHisList.His = append(tmpHisList.His, tmpHis)
		}
	}
	tmpHisList.NextLine = tmpBackHisList.NextLine

	tmpHisList.UseTime = fmt.Sprintf("%d ms", uint16(time.Since(tmpNowTime).Milliseconds()))

	backJsonTXT, err := json.Marshal(tmpHisList)
	if err != nil {
		//fmt.Println("返回搜索结果时错误:", err.Error())
		//return err
		system.DNSLog.Error(fmt.Sprintf("序列化历史记录时错误: %s", err.Error()))
		return c.JSON(http.StatusInternalServerError, map[string]string{"error": "内部服务器错误"})
	}

	return c.String(http.StatusOK, string(backJsonTXT))
}

func quickAdd(c echo.Context) error {
	tType := c.QueryParam("type")
	tmpDomain := strings.TrimSpace(c.QueryParam("domain"))
	if tmpDomain == "" {
		return c.String(http.StatusOK, "请输入有效的域名")
	}
	if tType == "" {
		return c.String(http.StatusOK, "请输入有效的类型")
	}
	switch tType {
	case "roam":
		if _, hasRoam := rulefile.DnsListRoam.MatchListWithIgnore(tmpDomain); hasRoam {
			return c.String(http.StatusOK, "已存在于漫游列表")
		}
		tmpMsg := rulefile.AppendToFile("", "Roam.txt", tmpDomain)
		if tmpMsg == "SUCCESS" { // 重载漫游列表
			rulefile.ReloadRoam() // 重载漫游列表
		}
		return c.String(http.StatusOK, tmpMsg)
	case "black":
		if _, hasBlack := rulefile.DnsListBlackNormal.MatchListWithIgnore(tmpDomain); hasBlack {
			return c.String(http.StatusOK, "已存在于黑名单列表")
		}
		tmpMsg := rulefile.AppendToFile("", "BlackDomain.txt", tmpDomain)
		if tmpMsg == "SUCCESS" { // 重载域名黑名单
			rulefile.ReadConfigTXT("BlackDomain.txt") // 重载域名黑名单
		}
		return c.String(http.StatusOK, tmpMsg)
	case "sni":
		if _, hasSNI := rulefile.SNIBypassList.MatchListWithIgnore(tmpDomain); hasSNI {
			return c.String(http.StatusOK, "已存在于SNI列表")
		}
		tmpMsg := rulefile.AppendToFile("", "SNIBypass.txt", tmpDomain)
		if tmpMsg == "SUCCESS" { // 重载SNI名单
			rulefile.ReloadSNI() // 重载SNI列表
		}
		return c.String(http.StatusOK, tmpMsg)
	default:
		return c.String(http.StatusOK, "请输入有效的类型")
	}
}

func systemRetrieveIpAbroad(c echo.Context) error { // 重新获取IP
	var tmpIPlist []string
	var tmpBack string
	var tmpFat nettools.HtmlFat
	tmpFat = nettools.GetAbroadIP(0) // 0=Ipv4 1=ipv6
	if tmpFat.Error == nil {
		if string(tmpFat.HTML) != "" {
			tmpIPlist = append(tmpIPlist, string(tmpFat.HTML))
		}
	}
	tmpFat = nettools.GetAbroadIP(1) // 0=Ipv4 1=ipv6
	if tmpFat.Error == nil {
		if string(tmpFat.HTML) != "" {
			tmpIPlist = append(tmpIPlist, string(tmpFat.HTML))
		}
	}
	for _, tmpList := range tmpIPlist {
		if tmpBack == "" {
			tmpBack = tmpList
		} else {
			tmpBack = tmpBack + "<br>" + tmpList
		}
	}
	if tmpBack == "" {
		tmpBack = "无法获取公网IP地址"
	}
	return c.String(http.StatusOK, tmpBack)
}

func getQueryIPStat(c echo.Context) error {
	tmpSort := c.QueryParam("sort")
	var tmpBackCount string
	var tmpErr error
	switch tmpSort {
	case "0": // 按请求数排序
		//sort.Sort(statistics.QueryIPStat) // 从大到小排序
		tmpBackCount, tmpErr = statistics.GetIPCount(0)
		if tmpErr != nil {
			//return tmpErr
			return c.String(http.StatusInternalServerError, "")
		}
	default: // case "1": // 按IP排序
		//sort.Sort(sort.Reverse(statistics.QueryIPStat)) // 从小到大排序
		tmpBackCount, tmpErr = statistics.GetIPCount(1)
		if tmpErr != nil {
			//return tmpErr
			return c.String(http.StatusInternalServerError, "")
		}
	}
	return c.String(http.StatusOK, tmpBackCount)
}

// getClientLocations 获取客户端地理位置信息（用于 3D 地球可视化）
func getClientLocations(c echo.Context) error {
	tmpBack := statistics.GetClientLocations()
	return c.String(http.StatusOK, tmpBack)
}

func showARPTable(c echo.Context) error {
	// 获取客户端列表 ARP
	tmpArpType := c.QueryParam("type") // 0=arp4 1=arp6
	arpType, err := strconv.Atoi(tmpArpType)
	if err != nil {
		return c.String(http.StatusBadRequest, `{"err":"1","msg":"非法参数"}`)
	}
	tmpCtl := c.QueryParam("ctl")
	var tmpBack string
	switch tmpCtl {
	case "0": // 显示
		tmpBack = GetARPTable(arpType, false)
	case "1": // 刷新
		tmpBack = GetARPTable(arpType, true)
	default:
		return c.String(http.StatusBadRequest, `{"err":"1","msg":"非法参数"}`)
	}
	return c.String(http.StatusOK, tmpBack)
}

func getAnalyzer(c echo.Context) error {
	//tmpIP := strings.TrimSpace(c.QueryParam("ip"))
	tmpMod := c.QueryParam("mod")
	tmpDomain := strings.TrimSpace(c.QueryParam("domain"))
	tmpType := c.QueryParam("type")
	tmpClass := c.QueryParam("class")
	tmpDns := strings.TrimSpace(c.QueryParam("dns"))

	//var tmpAddr netip.AddrPort
	//var tmpClientIP string
	//tmpAddr, _ = netip.ParseAddrPort(c.Request().RemoteAddr) // 先解析IP:端口-->IP
	//if !tmpAddr.Addr().IsValid() {
	//	tmpClientIP = ""
	//} else {
	//	tmpClientIP = tmpAddr.Addr().String()
	//}

	if system.IsIPv6(tmpDomain) {
		return c.String(http.StatusOK, `{"err":"1","msg":"暂时无法查询IPv6地址"}`)
	}

	if system.IsIPv4(tmpDomain) { // 如果检测的只是IP地址
		var tmpPMutex sync.Mutex
		var tmpP = make(map[string]bPoint)
		var tmpGetAllInfo string
		getMapPoint("", tmpDomain, tmpP, &tmpPMutex)
		tmpGetAllInfo = system.AddStr(strings.Replace(GetHTTP(tmpDomain), "\r\n", "<br>", -1), tmpGetAllInfo)
		return c.String(http.StatusOK, getDistance(tmpP, tmpGetAllInfo))
	}

	//return c.String(http.StatusOK, GetDnsInformation(strconv.Itoa(-1), tmpDomain, tmpType, tmpClass, tmpDns))
	// 测距
	return c.String(http.StatusOK, GetDnsInformation(tmpMod, tmpDomain, tmpType, tmpClass, tmpDns))
}

func cmdExecute(c echo.Context) error { // 执行程序内置命令
	tmpCMD := c.QueryParam("cmd")
	var tmpCount int
	var tmpStr string
	var tmpCMDStr string
	tmpCMDStr = strings.ToLower(tmpCMD)
	var tmpExecute = strings.Fields(tmpCMDStr) // 去掉字符串首尾多余空格并获取为数组格式的命令+参数
	switch len(tmpExecute) {
	case 2: // 命令+参数
		switch tmpExecute[0] {
		case "compress": // 压缩数据库
			if tmpExecute[1] == "his_db" { // 使缓存TTL时间过期(使缓存全部失效)
				//tmpStr = "正在压缩"+ tmpExecute[1]+"..."	// 现在还不是实时的
				err := database.VacuumHistoryDB()
				if err != nil {
					tmpStr = tmpStr + "\n" + "压缩数据库" + tmpExecute[1] + "失败:" + err.Error()
				} else {
					tmpStr = tmpStr + "\n" + "压缩数据库" + tmpExecute[1] + "完毕"
				}
			}
		case "del": // 删除指定的缓存
			dnscachedata.MainCache.Range(func(key, value interface{}) bool {
				if k, ok := key.(dnscachedata.CacheKey); ok {
					match, _ := filepath.Match(tmpExecute[1]+"*", k.Domain+":"+strconv.Itoa(int(k.Type))+":"+strconv.Itoa(int(k.Class))+":"+k.SubNet)
					if match {
						dnscachedata.MainCache.Delete(key)
						tmpCount = tmpCount + 1
						if tmpCount <= 20 {
							tmpStr = tmpStr + "\n" + k.Domain + ":" + strconv.Itoa(int(k.Type)) + ":" + strconv.Itoa(int(k.Class)) + ":" + k.SubNet
						}
					}
				}
				return true // 继续遍历
			})
			if tmpCount > 20 {
				tmpStr = tmpStr + "\n...\n\n等 共计" + strconv.Itoa(tmpCount) + "条缓存记录已删除!"
			} else {
				tmpStr = tmpStr + "\n\n" + strconv.Itoa(tmpCount) + "条缓存记录已删除!"
			}
		case "list": // 得到大致的缓存列表
			dnscachedata.MainCache.Range(func(key, value interface{}) bool {
				if k, ok := key.(dnscachedata.CacheKey); ok {
					match, _ := filepath.Match(tmpExecute[1]+"*", k.Domain)
					if match {
						tmpCount = tmpCount + 1
						if tmpCount <= 60 {
							// 在字符串里展示 Domain
							tmpStr = tmpStr + "\n" + k.Domain + ":" + strconv.Itoa(int(k.Type)) + ":" + strconv.Itoa(int(k.Class)) + ":" + k.SubNet
						}
					}
				}
				return true // 继续遍历
			})
			if tmpCount > 60 {
				tmpStr = tmpStr + "\n...\n\n等 共计" + strconv.Itoa(tmpCount) + "条缓存记录匹配"
			} else {
				tmpStr = tmpStr + "\n\n" + strconv.Itoa(tmpCount) + "条缓存记录匹配"
			}
		case "see": // 查看缓存数据
			tmpSee := strings.Split(tmpExecute[1], ":")
			if len(tmpSee) != 4 {
				return c.String(http.StatusOK, "非法参数")
			}
			tmpDomain := fmt.Sprintf("%s", tmpSee[0]) // 组成的map查询
			tmpValue, err := strconv.Atoi(tmpSee[1])
			if err != nil {
				return c.String(http.StatusOK, "错误的Type")
			}
			tmpType := uint16(tmpValue)
			tmpValue, err = strconv.Atoi(tmpSee[2])
			if err != nil {
				return c.String(http.StatusOK, "错误的Class")
			}
			tmpSubNet := fmt.Sprintf("%s", tmpSee[3]) // 组成的map查询
			tmpClass := uint16(tmpValue)
			tmpStr = dnsrecord.SeeCache(tmpDomain, tmpType, tmpClass, tmpSubNet)
		case "reset": // 缓存初始化TTL (会使全部缓存的项目过期)[用于调试]
			if tmpExecute[1] == "cache" { // 使缓存TTL时间过期(使缓存全部失效)
				dnscachedata.MainCache.Range(func(key, value interface{}) bool {
					if cacheData, ok := value.(*dnscachedata.DNSCache); ok {
						//fmt.Printf("Key: %v, Value: %+v\n", key, *cacheData)
						// 修改 Pollute 字段
						cacheData.QueryTime = cacheData.QueryTime - dnsconfig.CfgDnsTtlDynamic
						dnscachedata.MainCache.Store(key, cacheData) // 存回 sync.Map
					}
					return true // 继续遍历
				})
				return c.String(http.StatusOK, "OK")
			}
		case "renew": // 重新获取 IPv4 IPv6 DDNS更新
			switch tmpExecute[1] {
			case "ip":
				var tmpLog string
				tmpFat := nettools.GetAbroadIP(0) // 0=Ipv4 1=ipv6
				if tmpFat.Error != nil {
					tmpLog = "获取IPv4失败: " + tmpFat.Error.Error()
				} else {
					tmpLog = "获取IPv4成功: " + string(tmpFat.HTML)
				}
				tmpFat = nettools.GetAbroadIP(1) // 0=Ipv4 1=ipv6
				if tmpFat.Error != nil {
					tmpLog = tmpLog + "\n" + "获取IPv6失败: " + tmpFat.Error.Error()
				} else {
					tmpLog = tmpLog + "\n" + "获取IPv6成功: " + string(tmpFat.HTML)
				}
				return c.String(http.StatusOK, tmpLog)
			case "ipv4":
				tmpFat := nettools.GetAbroadIP(0) // 0=Ipv4 1=ipv6
				if tmpFat.Error != nil {
					return c.String(http.StatusOK, tmpFat.Error.Error())
				}
				tmpBak := string(tmpFat.HTML)
				return c.String(http.StatusOK, tmpBak)
			case "ipv6":
				tmpFat := nettools.GetAbroadIP(1) // 0=Ipv4 1=ipv6
				if tmpFat.Error != nil {
					return c.String(http.StatusOK, tmpFat.Error.Error())
				}
				tmpBak := string(tmpFat.HTML)
				return c.String(http.StatusOK, tmpBak)
			case "ddns":
				if len(dnsconfig.CfgDDNSAutoURL) == 0 { // 未设置DDNS
					return c.String(http.StatusOK, "未设置自动更新DDNS地址")
				}
				var tmpLog string
				tmpFat := nettools.GetAbroadIP(0) // 0=Ipv4 1=ipv6
				if tmpFat.Error != nil {
					tmpLog = "获取IPv4失败: " + tmpFat.Error.Error()
				} else {
					tmpLog = "获取IPv4成功: " + string(tmpFat.HTML)
				}
				tmpFat = nettools.GetAbroadIP(1) // 0=Ipv4 1=ipv6
				if tmpFat.Error != nil {
					tmpLog = tmpLog + "\n" + "获取IPv6失败: " + tmpFat.Error.Error()
				} else {
					tmpLog = tmpLog + "\n" + "获取IPv6成功: " + string(tmpFat.HTML)
				}
				return c.String(http.StatusOK, tmpLog+"\n"+nettools.UpdateDDNS()) // 更新DDNS成功
			case "gfw":
				backStr, err := nettools.LoadGFWList(true) // 强制刷新文件
				if err != nil {
					return c.String(http.StatusOK, err.Error()) // 更新GFW错误
				}
				return c.String(http.StatusOK, backStr) // 更新GFW成功
			case "root": // 强制拉取根数据
				err := nettools.GetRootMsgData(true)
				if err != nil {
					system.DNSLog.Error(fmt.Sprintf("更新根数据失败: %v", err))
					return c.String(http.StatusOK, fmt.Sprintf("更新根数据失败: %v", err)) // 更新Root成功
				}
				system.DNSLog.Info(fmt.Sprintf("更新根数据完毕"))
				return c.String(http.StatusOK, "更新根数据完毕") // 更新Root成功
			}
		}
	case 1: // 仅命令
		switch tmpExecute[0] {
		case "restart": // 重启服务器
			system.DNSLog.Info("重启服务器...")
			go func() {
				shutdownAllServices()    // 先优雅关闭所有服务和定时器
				mainserver.StartGOGDNS() // 重新启动所有服务
				WebHandleList()          // 重新启动 WEB 控制台
			}()
			return c.String(http.StatusOK, "OK")
		default:
			return c.String(http.StatusOK, "未知命令")
		}
	default:
		return c.String(http.StatusOK, "非法参数")
	}
	return c.String(http.StatusOK, tmpStr)
}

// checkInitialSetup 检查系统是否已初始化（配置文件中是否有账号密码）
func checkInitialSetup(c echo.Context) error {
	// 检查配置文件中是否设置了管理员账号和密码
	if dnsconfig.CfgWebUser == "" || dnsconfig.CfgWebPass == "" {
		return c.String(http.StatusOK, "NOT_INITIALIZED")
	}
	return c.String(http.StatusOK, "INITIALIZED")
}

// initialSetup 初始设置管理员账号（写入配置文件）
func initialSetup(c echo.Context) error {
	// 检查是否已经初始化
	if dnsconfig.CfgWebUser != "" && dnsconfig.CfgWebPass != "" {
		return c.String(http.StatusBadRequest, "系统已初始化，无法重复设置")
	}

	// 获取 POST 参数
	username := strings.TrimSpace(c.FormValue("username"))
	password := c.FormValue("password")

	// 验证参数
	if username == "" || password == "" {
		return c.String(http.StatusBadRequest, "用户名和密码不能为空")
	}

	if len(username) < 3 {
		return c.String(http.StatusBadRequest, "用户名长度至少 3 个字符")
	}

	if len(password) < 5 {
		return c.String(http.StatusBadRequest, "密码长度至少 5 个字符")
	}

	// 写入配置文件
	err := updateConfigCredentials(username, password)
	if err != nil {
		system.DNSLog.Error(fmt.Sprintf("设置管理员账号失败：%s", err.Error()))
		return c.String(http.StatusInternalServerError, "设置失败："+err.Error())
	}

	system.DNSLog.Info(fmt.Sprintf("管理员账号设置成功：%s", username))
	return c.String(http.StatusOK, "SUCCESS")
}

// updateConfigCredentials 更新配置文件中的管理员账号密码
func updateConfigCredentials(username, password string) error {
	cfgFile := filepath.Join(system.MainWorkstationPath, "Config.ini")

	// 加载配置文件，保留原有格式
	options := ini.LoadOptions{
		IgnoreInlineComment:    false, // 忽略行内注释
		AllowShadows:           true,  // 允许多个相同键
		AllowNonUniqueSections: true,  // 允许同名 section
	}

	cfg, err := ini.LoadSources(options, cfgFile)
	if err != nil {
		return fmt.Errorf("读取配置失败：%v", err)
	}

	// 获取 monitor section
	monitorSection, err := cfg.GetSection("monitor")
	if err != nil {
		return fmt.Errorf("未找到 monitor 配置节：%v", err)
	}

	// 更新 MONITOR_AUTH_USER
	err = dnsconfig.UpdateSectionWithString(monitorSection, "MONITOR_AUTH_USER", username)
	if err != nil {
		return fmt.Errorf("更新用户名失败：%v", err)
	}

	// 更新 MONITOR_AUTH_PASS
	err = dnsconfig.UpdateSectionWithString(monitorSection, "MONITOR_AUTH_PASS", password)
	if err != nil {
		return fmt.Errorf("更新密码失败：%v", err)
	}

	// 保存到临时文件，然后替换原文件
	tempFile := cfgFile + ".tmp"
	err = cfg.SaveTo(tempFile)
	if err != nil {
		return fmt.Errorf("保存配置失败：%v", err)
	}

	// 替换原文件
	err = os.Rename(tempFile, cfgFile)
	if err != nil {
		return fmt.Errorf("替换配置文件失败：%v", err)
	}

	// 重新加载配置文件中的账号密码
	dnsconfig.CfgWebUser = username
	dnsconfig.CfgWebPass = password
	dnsconfig.AdminUser = base64.StdEncoding.EncodeToString([]byte(username + ":" + password))

	return nil
}
