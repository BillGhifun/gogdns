package nettools

import (
	"GOGDNS/dnsconfig"
	"GOGDNS/system"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

// 2025-04-30 因为dnsconfig.ReadCache修复了BUG，现在这个函数返回的是原始数据包 可能需要进行所有改写处理 尤其是各种分流的时候要特别注意

var LoopBackAddr map[string]bool //= make(map[string]string) // 回环地址列表

// 预解析的私有网络范围，用于快速IP内外网判断
var (
	privateIPv4Nets []*net.IPNet
	privateIPv6Nets []*net.IPNet
)

// initPrivateNets 初始化预解析的私有网络范围
func initPrivateNets() {
	ipv4Ranges := []string{
		"127.0.0.0/8",
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
	}
	ipv6Ranges := []string{
		"fc00::/7",  // Unique Local Address (ULA)
		"fd00::/8",  // Unique Local Address (ULA - RFC 4193)
		"fe80::/10", // Link-local Address
		"::1/128",   // Loop-back Address
	}

	privateIPv4Nets = make([]*net.IPNet, 0, len(ipv4Ranges))
	for _, cidr := range ipv4Ranges {
		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			system.DNSLog.Warning(fmt.Sprintf("解析IPv4私有网络范围失败: %s", err))
			continue
		}
		privateIPv4Nets = append(privateIPv4Nets, ipNet)
	}

	privateIPv6Nets = make([]*net.IPNet, 0, len(ipv6Ranges))
	for _, cidr := range ipv6Ranges {
		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			system.DNSLog.Warning(fmt.Sprintf("解析IPv6私有网络范围失败: %s", err))
			continue
		}
		privateIPv6Nets = append(privateIPv6Nets, ipNet)
	}
}

func init() {
	initPrivateNets()
}

func SyncURL(nMod string, nURL string, nUserPass string, nID string, nData string) (bFat HtmlFat) {
	httpClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		Timeout: 3 * time.Second,
	}
	var req *http.Request
	var err error
	switch nMod {
	case "GET":
		req, err = http.NewRequest("GET", nURL, nil)
	case "POST":
		sendData := url.Values{
			"id":   []string{nID},
			"data": []string{nData},
		}
		req, err = http.NewRequest("POST", nURL, strings.NewReader(sendData.Encode()))
		if err != nil {
			return HtmlFat{Error: fmt.Errorf("传输数据时出错: %s", err)}
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	default:
		return HtmlFat{Error: fmt.Errorf("创建请求时出错:未知的请求方式")}
	}
	if err != nil {
		return HtmlFat{Error: fmt.Errorf("创建请求时出错(%s)", err.Error())}
	}
	cookie := &http.Cookie{
		Name:  "GDNS-AUTH",
		Value: base64.StdEncoding.EncodeToString([]byte(nUserPass)),
	}
	req.AddCookie(cookie)
	defer httpClient.CloseIdleConnections()
	resp, err := httpClient.Do(req)
	if err != nil {
		return HtmlFat{Error: fmt.Errorf("发送请求时出错(%s)", err.Error())}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return HtmlFat{Error: fmt.Errorf("获取页面数据时发生错误(%s)", err.Error())}
	}
	return HtmlFat{HTML: body}
}

func SingleSync(typeID string) error {
	if dnsconfig.SyncServer == "" || dnsconfig.SyncUser == "" || dnsconfig.SyncPassword == "" {
		return errors.New("未设置同步服务器、账号或密码")
	}
	tmpSyncServer := dnsconfig.SyncServer
	if strings.HasSuffix(tmpSyncServer, "/") {
		tmpSyncServer = tmpSyncServer[:len(tmpSyncServer)-1]
	}
	var tmpRuleID string
	switch typeID {
	case "IPAllowed": // IP白名单
		tmpRuleID = "1"
	case "IPBlocked": // IP黑名单
		tmpRuleID = "2"
	case "BlockedDomain": // 域名阻断
		tmpRuleID = "3"
	case "BlackDomain": // 域名黑名单
		tmpRuleID = "4"
	case "Roam": // 漫游
		tmpRuleID = "5"
	case "SNIBypass": // 域前置
		tmpRuleID = "6"
	case "Hosts": // Hosts
		tmpRuleID = "7"
	case "CDNOptimization": // CDN优选
		tmpRuleID = "8"
	case "DNSShunt": // 查询分流
		tmpRuleID = "9"
	case "CacheTTL": // 频繁缓存
		tmpRuleID = "10"
	case "CollectSNI": // 自动化域前置
		tmpRuleID = "11"
	case "CollectBlocked": // 自动化漫游
		tmpRuleID = "12"
	default:
		return fmt.Errorf("同步时发生错误:未知的ID[ID=%s]", typeID)
	}
	tmpRuleName, err := system.GetRuleName(tmpRuleID)
	if err != nil {
		return fmt.Errorf("同步规则%s时失败: %s", tmpRuleName, err.Error())
	}
	ruleStr, err := system.LoadCfgTXTFile(tmpRuleName)
	if err != nil {
		return fmt.Errorf("规则%s读取失败: %s", tmpRuleName, err.Error())
	}
	tmpSyncAuth := dnsconfig.SyncUser + ":" + dnsconfig.SyncPassword
	tmpGet := SyncURL("POST", tmpSyncServer+"/api/system/sync_dns_data", tmpSyncAuth, tmpRuleID, ruleStr)
	if tmpGet.Error != nil {
		return fmt.Errorf("同步 %s 时建立远程链接失败!: %s", tmpRuleName, tmpGet.Error.Error())
	} else {
		tmpHTML := string(tmpGet.HTML)
		if strings.Contains(tmpHTML, "服务器被设置禁止同步") {
			return fmt.Errorf("与 %s 同步失败!(目标服务器被设置禁止同步)", tmpSyncServer)
		}
		return nil
	}
}

func UpdateDDNS() string { // 更新DDNS
	if len(dnsconfig.CfgDDNSAutoURL) > 0 {
		var wg sync.WaitGroup
		var mu sync.Mutex
		var allBack string
		for _, tmpUpdateLink := range dnsconfig.CfgDDNSAutoURL {
			wg.Add(1)
			go func(tUpdateLink string) {
				defer wg.Done()
				tmpDDNSLink := strings.Replace(tUpdateLink, "{ipv4}", dnsconfig.MainAutoIPv4Abroad, -1) // 使用{ipv4}和{ipv6}替代获取的公网ip
				tmpDDNSLink = strings.Replace(tmpDDNSLink, "{ipv6}", dnsconfig.MainAutoIPv6Abroad, -1)
				tmpGetURL := NewGetURL()
				tmpGetURL.DNSAddress = dnsconfig.DDNSUseDNS
				requestClient, err := tmpGetURL.CreateUrlRequest()
				if err != nil {
					return
				}
				urlHTML := tmpGetURL.DoURLRequest(requestClient, tmpDDNSLink)
				var tmpStr string
				if urlHTML.Error != nil {
					tmpStr = system.DNSLog.Warning(fmt.Sprintf("更新DDNS失败(" + urlHTML.Error.Error() + ")"))
				} else {
					tmpStr = system.DNSLog.Info(fmt.Sprintf("更新DDNS(" + strings.Replace(string(urlHTML.HTML), "\n", "", -1) + ")"))
				}
				mu.Lock()
				allBack = system.StrPlus(allBack, "\r\n", tmpStr) // 加锁后调用
				mu.Unlock()
			}(tmpUpdateLink)
		}
		wg.Wait()
		return strings.TrimSpace(allBack)
	}
	return "未设置DDNS更新URL"
}

func GetIPLocal() { // 判断回环地址 本地地址
	LoopBackAddr = make(map[string]bool) // 初始化map
	interfaces, err := net.Interfaces()  // 获取所有接口信息
	if err != nil {
		system.DNSLog.Warning(fmt.Sprintf("获取本地IP错误: %s", err)) // 获取接口信息失败
		return
	}
	var ipLines []string
	for _, iFace := range interfaces { // 遍历每个接口
		addRs, err := iFace.Addrs() // 获取接口的地址信息
		if err != nil {
			system.DNSLog.Warning(fmt.Sprintf("获取本地IP错误: %s", err)) // 获取接口地址失败
			continue
		}
		for _, addr := range addRs { // 遍历每个地址
			ipNet, ok := addr.(*net.IPNet) // 检查是否为IP地址
			if !ok {
				continue
			}
			ipStr := ipNet.IP.String()
			LoopBackAddr[ipStr] = true
			if dnsconfig.CfgLogLevel < 1 {
				ipLines = append(ipLines, ipStr)
			}
		}
	}
	// 所有IP收集完毕后，逐条输出（同步执行，日志自然连续）
	if dnsconfig.CfgLogLevel < 0 {
		for _, ip := range ipLines {
			system.DNSLog.Debug(fmt.Sprintf("LocalIP: %s", ip))
		}
	}
}

func GetLoopBackAddr() []string {
	// 转换map为字符串切片
	loopBackAddrList := make([]string, 0, len(LoopBackAddr))
	for addr := range LoopBackAddr {
		loopBackAddrList = append(loopBackAddrList, addr)
	}
	return loopBackAddrList
}

func IsLoopBackAddr(aIP string) (isRight bool) { // 判断IP是否为本地地址与本地回环地址
	ip := net.ParseIP(aIP)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	_, exists := LoopBackAddr[aIP]
	return exists
}

func IsLocalIPWithPort(sourceIP string) bool { // 判断IP:PORT是否是本地回环地址
	tmpAddr, err := netip.ParseAddrPort(sourceIP) // 先判断是否合法
	if err != nil {                               // 不为IP:PORT形式
		return IsLoopBackAddr(sourceIP)
	}
	return IsLoopBackAddr(tmpAddr.Addr().String()) // 为IP:PORT形式
}

func IsInIPList(ipAddr string, hostIPAddrs []string) bool { // 判断某IP在列表中
	ipa := net.ParseIP(ipAddr)
	for _, tmpAddr := range hostIPAddrs {
		if tmpAddr == "MY4" {
			if ipAddr == dnsconfig.MainAutoIPv4Abroad {
				return true
			}
		}
		if tmpAddr == "MY6" {
			if ipAddr == dnsconfig.MainAutoIPv6Abroad {
				return true
			}
		}
		ipb := net.ParseIP(tmpAddr)
		if ipa != nil && ipb != nil && ipAddr == tmpAddr {
			return true
		}
	}
	return false
}

//func IsInIPPool(ipAddr string, ipPool dnsconfig.IPPool) bool { // 判断某IP在列表中
//	ipa := net.ParseIP(ipAddr)
//	if ipPool.HasMY4 {
//		if ipAddr == dnsconfig.MainAutoIPv4Abroad {
//			return true
//		}
//	}
//	if ipPool.HasMY6 {
//		if ipAddr == dnsconfig.MainAutoIPv6Abroad {
//			return true
//		}
//	}
//	for _, tmpAddr := range ipPool.IPv4 {
//		ipb := net.ParseIP(tmpAddr)
//		if ipa != nil && ipb != nil && ipAddr == tmpAddr {
//			return true
//		}
//	}
//	for _, tmpAddr := range ipPool.IPv6 {
//		ipb := net.ParseIP(tmpAddr)
//		if ipa != nil && ipb != nil && ipAddr == tmpAddr {
//			return true
//		}
//	}
//	return false
//}

//type Charset string
//
//const (
//	UTF8    = Charset("UTF-8")
//	GB18030 = Charset("GB18030")
//)

func GetNetworkInfo() ([]byte, error) { // 修改获取逻辑，返回原始字节流
	var cmd *exec.Cmd
	if system.OSType == 0 {
		// Windows 直接调用，不用 chcp，直接拿原始 GBK 字节
		cmd = exec.Command("ipconfig", "/all")
	} else {
		cmd = exec.Command("ifconfig")
	}
	return cmd.Output()
}

//func GetNetworkInfo() string {
//	// OSType int         // windows=0 linux=1
//	if system.OSType == 0 {
//		// 在Windows系统上获取网络信息
//		// 直接调用系统命令，让系统处理编码
//		cmd := exec.Command("cmd", "/c", "chcp 65001 >nul && ipconfig /all")
//		//cmd := exec.Command("ipconfig", "/all")
//		output, err := cmd.Output()
//		if err != nil {
//			return fmt.Sprintln("Error:", err)
//		}
//		return ConvertByte2String(output, 0)
//	} else {
//		// 在Linux系统上获取网络信息
//		cmd := exec.Command("ifconfig")
//		output, err := cmd.Output()
//		if err != nil {
//			return fmt.Sprintln("Error:", err)
//		}
//		return string(output)
//	}
//}

func IPv4Extranet(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false // IP错误 假设为内网IP
	}
	privateRanges := []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
	}
	for _, privateRange := range privateRanges {
		_, subnet, _ := net.ParseCIDR(privateRange)
		if subnet.Contains(ip) {
			return false
		}
	}
	return true // IP是外网地址
}

func IPv6Extranet(ipv6 string) bool {
	ip := net.ParseIP(ipv6)
	if ip == nil {
		return false
	}
	privateRanges := []string{
		"fc00::/7",  // Unique Local Address (ULA)
		"fd00::/8",  // Unique Local Address (ULA - RFC 4193)
		"fe80::/10", // Link-local Address
		"::1/128",   // Loop-back Address
	}
	for _, privateRange := range privateRanges {
		_, subnet, _ := net.ParseCIDR(privateRange)
		if subnet.Contains(ip) {
			return false
		}
	}
	return true
}

func IPIsExtranet(ipStr string) bool { // 判断IP为外网
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false // IP错误 假设为内网IP
	}
	if IsLoopBackAddr(ipStr) { // 如果是本地回环
		return false
	}
	// 特殊地址处理
	if ipStr == "0.0.0.0" {
		return false // 将0.0.0.0视为内网/特殊用途地址
	}

	// 检查IP是否属于私有网络范围
	if ip.To4() != nil {
		// IPv4地址
		for _, subnet := range privateIPv4Nets {
			if subnet.Contains(ip) {
				return false
			}
		}
	} else {
		// IPv6地址
		for _, subnet := range privateIPv6Nets {
			if subnet.Contains(ip) {
				return false
			}
		}
	}
	return true // IP是外网地址
}

// 校验并返回处理后的 IP、端口字符串及错误
func GetListenConfigByAddr(addr string) (ipStr string, portStr string, err error) {
	// 分解 host 和 port
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", "", fmt.Errorf("地址格式错误 (预期 ip:port): %v", err)
	}
	// 校验端口合法性
	p, err := net.LookupPort("tcp", port) // 自动校验 1-65535 并支持解析 "http" 等服务名
	if err != nil {
		return "", "", fmt.Errorf("无效端口: %s", port)
	}
	portStr = strconv.Itoa(p)
	// 解析 IP
	parsedIP := net.ParseIP(host)
	if parsedIP == nil {
		return "", "", fmt.Errorf("无效 IP 地址: %s", host)
	}
	// 逻辑判断：非本地与回环地址则降级为 0.0.0.0
	finalIP := "0.0.0.0"
	if IsLoopBackAddr(host) {
		finalIP = host
		// 处理 IPv6 格式
		if parsedIP.To4() == nil {
			finalIP = "[" + finalIP + "]"
		}
	}
	return finalIP, portStr, nil
}

//EDNS 主要包含以下内容：
//EDNS0 (RFC 2671/6891)
//基础扩展机制，允许更大的DNS消息包（超过512字节）
//支持更大的UDP数据包传输
//提供扩展返回码(RCODE)支持
//EDNS Client Subnet (ECS) (RFC 7871)
//允许递归DNS服务器向权威服务器传递客户端子网信息
//用于实现基于地理位置的DNS解析优化
//在 GetSubNet 函数中被使用，用于根据客户端IP地址提供更精确的DNS响应
//DNSSEC 相关选项
//支持DNS安全扩展
//提供数据完整性和来源验证
//其他常见EDNS选项
//COOKIE: 用于防止DNS欺骗和DDoS攻击
//TCP Keepalive: 维持TCP连接
//Padding: 对齐数据包大小，增强隐私保护
//Chain Query: 支持DNS链式查询
//Key Tag: 用于DNSSEC密钥管理

// 当启用ECS（EDNS Client Subnet）功能时：
// - 若客户端请求已携带ECS记录，则优先使用该记录；
// - 否则根据客户端IP自动构造并附加ECS记录。
// - 在构造ECS前应检查是否已有ECS记录避免重复添加，若必须使用自动构造的ECS记录则需先剔除原请求的ECS。
// - 可手动构造ECS子网，模拟不同地理位置的DNS查询结果。
// 添加配置文件 是否保留客户端ECS

// 2026-03-19 ECS逻辑需要重构

//func GetSubNet(tmpClientIP string, tmpMsg *dns.Msg, ori int8) string { // 如果正确则返回子网 如果不正确则返回0.0.0.0
//
//	//tmpUseTime0 := time.Now()
//
//	if dnsconfig.SwitchAddOPTECS == 0 { // 使用添加ECS [默认0 关闭 0=不启用ECS 1=启用ECS]
//		return "0.0.0.0" // IP无效 未开启ECS功能则使用默认缓存数据
//	}
//
//	if dnsconfig.CfgOPTECSSubnet == "" {
//		if ori != 1 {
//			if tmpClientOriECS := GetOriECS(tmpMsg); tmpClientOriECS != "" { // 使用原始消息自带的ECS
//				//qs.TTMMTest.XTime[19] = uint64(time.Since(tmpUseTime0).Microseconds())
//				return tmpClientOriECS
//			}
//		}
//	} else { // 使用配置的ECS子网
//		tmpClientIP = dnsconfig.CfgOPTECSSubnet
//	}
//
//	parsedIP := net.ParseIP(tmpClientIP)
//	if parsedIP == nil {
//		return "0.0.0.0" // IP无效
//	}
//
//	var tmpMask net.IPMask
//	// 如果客户端是本地IP则使用服务器公网IP 如果客户端是外网IP则使用客户端IP
//	if IPIsExtranet(tmpClientIP) { // 是外网客户端
//		if parsedIP.To4() != nil { // IPv4
//			tmpMask = net.CIDRMask(16, 32)
//			return parsedIP.Mask(tmpMask).String()
//		} else if parsedIP.To16() != nil { // IPv6
//			tmpMask = net.CIDRMask(32, 128)
//			return parsedIP.Mask(tmpMask).String()
//		} else {
//			return "0.0.0.0" // IP无效
//		}
//	} else { // 是内网客户端
//		//根据 ECS 标准，内网客户端通常应使用内网路由器(如果本dns搭建在内网)的公网 IP 作为 ECS 地址。
//		if parsedIP.To4() != nil { // IPv4
//			parsedIP = net.ParseIP(dnsconfig.MainAutoIPv4Abroad) // 需要动态获取服务器公网IP 这里暂时使用IPv4
//			if parsedIP == nil {                                 // 没有得到公网IP或错误
//				return "0.0.0.0" // IP无效
//			}
//			tmpMask = net.CIDRMask(16, 32)
//			return parsedIP.Mask(tmpMask).String()
//		} else if parsedIP.To16() != nil { // IPv6
//			parsedIP = net.ParseIP(dnsconfig.MainAutoIPv6Abroad) // 需要动态获取服务器公网IP 这里暂时使用IPv4
//			if parsedIP == nil {                                 // 没有得到公网IP或错误
//				return "0.0.0.0" // IP无效
//			}
//			tmpMask = net.CIDRMask(32, 128)
//			return parsedIP.Mask(tmpMask).String()
//		} else {
//			return "0.0.0.0" // IP无效
//		}
//	}
//}

//func GetOriECS(tmpMsg *dns.Msg) string { // 返回自带ECS的客户端子网 或 去除自带ECS的客户端子网数据
//	if dnsconfig.SwitchAddOPTECS == 0 { // 使用添加ECS [默认0 关闭 0=不启用ECS 1=启用ECS]
//		return "" // IP无效 未开启ECS功能则使用默认缓存数据
//	}
//	// 如果有EDNS数据则优先使用自带EDNS 或 如果设置必须使用服务器设定值则删除EDNS数据
//	if len(tmpMsg.Extra) <= 0 {
//		return "" // IP无效 未开启ECS功能则使用默认缓存数据
//	}
//	var tmpClientECSAddr string
//	for _, tmpExtra := range tmpMsg.Extra {
//		if aRec, ok := tmpExtra.(*dns.OPT); ok { // 判断RR类型
//			// 遍历OPT记录中的所有选项
//			// COOKIE: Option Code 10，用于防止DNS欺骗
//			// TCP KEEPALIVE: Option Code 11，维持TCP连接
//			// PADDING: Option Code 12，数据包填充
//			// CHAIN: Option Code 13，链式查询
//			var remainingOptions []dns.EDNS0
//			//hasECS := false
//			for _, option := range aRec.Option {
//				// 处理客户端子网信息
//				//return GetSubNet(tmpClientECSAddr, tmpMsg, 1)
//				//case *dns.EDNS0_COOKIE:
//				//	// COOKIE选项处理
//				//case *dns.EDNS0_TCP_KEEPALIVE:
//				//	// TCP Keepalive选项处理
//				//case *dns.EDNS0_PADDING:
//				//	// Padding选项处理
//				if tmpECS, ok := option.(*dns.EDNS0_SUBNET); ok {
//					// ECS选项处理
//					tmpClientECSAddr = tmpECS.Address.String() // 子网
//					//hasECS = true
//				} else {
//					// 保存其他选项
//					remainingOptions = append(remainingOptions, option)
//				}
//			}
//			// 如果找到ECS且还有其他选项，更新选项列表
//			if len(remainingOptions) > 0 {
//				aRec.Option = remainingOptions
//			}
//		}
//	}
//
//	if tmpClientECSAddr == "" {
//		return ""
//	}
//	return GetSubNet(tmpClientECSAddr, tmpMsg, 1)
//}

func GetRootServersFromInternic() (string, error) { // 建立默认的NS根请求
	// 下载到本地 是否需要设置权限
	// 获取RootServers从https://www.internic.net/domain/named.root
	rootFileLink := "https://www.internic.net/domain/named.root"
	tmpGetURL := NewGetURL()
	requestClient, err := tmpGetURL.CreateUrlRequest()
	if err != nil {
		return "", fmt.Errorf("无法创建获取根数据文件的链接")
	}
	tmpRootString := tmpGetURL.DoURLRequest(requestClient, rootFileLink)
	if tmpRootString.Error != nil {
		return "", fmt.Errorf("无法获取根数据")
	}
	return string(tmpRootString.HTML), nil
}
