package rulefile

import (
	"GOGDNS/dnsconfig"
	"GOGDNS/system"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gobwas/glob"
	"github.com/miekg/dns"
	"github.com/yl2chen/cidranger" // 需要 go get github.com/yl2chen/cidranger
)

type OptimizedRule struct {
	//sync.RWMutex // 嵌入锁

	staticIgnore   map[string]struct{}
	suffixIgnore   []string   // 存储如 .google.com
	prefixIgnore   []string   // 存储如 adserver.
	containsIgnore []string   // 存储如 google. (针对 *google.*)
	complexIgnore  []itemGlob // 存储如 wudgui*2ds9h.com

	staticRule   map[string]struct{}
	suffixRule   []string
	prefixRule   []string
	containsRule []string
	complexRule  []itemGlob
}

type itemGlob struct {
	original string
	g        glob.Glob
	first    byte // 预过滤：规则的第一个字符
	last     byte // 预过滤：规则的最后一个字符
}

type GOGRule struct { // 程序特有的过滤结构
	RuleIgnore []string // 忽略列表
	Rule       []string // 黑名单列表
}

////////////////////////////////IP\ID黑白名单////////////////////////////////////////////////

var DnsQueryIpWhite ListCtl // IP白名单列表
var DnsQueryIpBlack ListCtl // IP黑名单列表

type ListCtl struct { // 对ID\IP进行黑白名单过滤
	stringMAP  map[string]struct{} // 直接匹配列表
	stringCIDR cidranger.Ranger    // CIDR列表
	wildcard   []regexp.Regexp     // 通配符列表

	ignoreMAP            map[string]struct{} // 用于忽略列表
	stringArrayMAPFirst  map[string][]string // 用于带分组内容的列表
	stringArrayMAPSecond map[string][]string // 用于带分组内容的列表

	stringGroupMAP map[string]string
	stringWildcard []StringRegexp
	groupWildcard  []GroupRegexp
}

func NewListCtl() ListCtl { // 初始化
	return ListCtl{
		stringMAP:  make(map[string]struct{}),   // 直接匹配列表
		stringCIDR: cidranger.NewPCTrieRanger(), // CIDR列表
		wildcard:   make([]regexp.Regexp, 0),    // 初始化为空切片而不是 nil

		ignoreMAP:            make(map[string]struct{}), // 用于忽略列表
		stringArrayMAPFirst:  make(map[string][]string), // 用于带分组内容的列表
		stringArrayMAPSecond: make(map[string][]string), // 用于带分组内容的列表

		stringGroupMAP: make(map[string]string),
		stringWildcard: make([]StringRegexp, 0), // 初始化为空切片而不是 nil
		groupWildcard:  make([]GroupRegexp, 0),  // 初始化为空切片而不是 nil
	}
}

func (c *ListCtl) Clear() {
	c.stringMAP = make(map[string]struct{})
	c.stringCIDR = cidranger.NewPCTrieRanger() // 重新创建一个空的前缀树
	c.wildcard = []regexp.Regexp{}             // 初始化为空切片而不是 nil

	c.ignoreMAP = make(map[string]struct{}) // 用于忽略列表
	c.stringArrayMAPFirst = make(map[string][]string)
	c.stringArrayMAPSecond = make(map[string][]string)

	c.stringGroupMAP = make(map[string]string)
	c.stringWildcard = []StringRegexp{} // 或者 nil
	c.groupWildcard = []GroupRegexp{}   // 或者 nil
}

type StringRegexp struct { // 按通配符匹配 然后取出Group
	Regexp regexp.Regexp
	Group  string
	Rule   string
}

type GroupRegexp struct { // 按通配符匹配 然后取出Group
	Regexp regexp.Regexp
	Group  []string
}

func (c *ListCtl) IsIPIDMatched(input string) bool { // 判断输入的字符串是否命中了该名单
	if c == nil {
		return false
	}
	// 最高优先级：Map 精确匹配 (ID 或单 IP)
	// 这一步是 O(1)，能瞬间处理绝大多数情况
	if _, ok := c.stringMAP[input]; ok {
		return true
	}
	// 第二优先级：CIDR 匹配 (针对 IP 地址)
	// 只有当 input 符合 IP 格式时才执行
	ip := net.ParseIP(input)
	if ip != nil {
		if contains, _ := c.stringCIDR.Contains(ip); contains {
			return true
		}
	}
	// 第三优先级：正则通配符匹配 (最慢，最后兜底)
	// 遍历切片，仅在 ID 复杂或 IP 无法转 CIDR 时生效
	for i := range c.wildcard {
		if c.wildcard[i].MatchString(input) {
			return true
		}
	}
	return false
}

func IdControl(clientID string, clientIP string) (bool, string) { // ID联网控制
	// 情况 A: 两个名单都没开，直接放行
	if dnsconfig.SwitchBlockedIpList == 0 && dnsconfig.SwitchAllowedIpList == 0 {
		return false, ""
	}
	// 情况 B: 启用了白名单 (最严格的过滤：非请勿入)
	// 逻辑：如果开启了白名单，必须命中白名单才能继续，否则直接拦截
	if dnsconfig.SwitchAllowedIpList == 1 {
		// 同时检查 ID 和 IP，只要有一个在白名单就行（或者根据业务决定必须都在）
		inWhite := DnsQueryIpWhite.IsIPIDMatched(clientID) || DnsQueryIpWhite.IsIPIDMatched(clientIP)
		if !inWhite {
			return true, "不在白名单"
		}
		// 注意：如果在白名单里，不要在这里 return false，还要继续过黑名单检查
	}
	// 情况 C: 检查黑名单 (精准拦截)
	// 逻辑：如果开启了黑名单，命中了就拦截
	if dnsconfig.SwitchBlockedIpList == 1 { // 启用了黑名单
		inBlack := DnsQueryIpBlack.IsIPIDMatched(clientID) || DnsQueryIpBlack.IsIPIDMatched(clientIP)
		if inBlack { // 黑名单命中
			return true, "IP黑名单"
		}
		// 黑名单未命中
	}
	// 白名单黑名单都没启用
	// 默认通过（经过了白名单的筛选且没被黑名单拦截，或者是只开了黑名单但没命中）
	return false, ""
}

//////////////////////////////////DNS分流列表//////////////////////////////////////////////

var DnsListShunt ListCtl // 分流查询列表

func (c *ListCtl) IsShuntMatched(input string) (string, bool) { // 判断输入的字符串是否命中了该名单
	if c == nil {
		return "", false // 返回空字符串和false
	}
	// 最高优先级：Map 精确匹配 (ID 或单 IP)
	// 这一步是 O(1)，能瞬间处理绝大多数情况
	if group, ok := c.stringGroupMAP[input]; ok {
		return group, true // 返回找到的分组和true
	}
	// 第二优先级：正则通配符匹配 (最慢，最后兜底)
	// 遍历切片，仅在 ID 复杂或 IP 无法转 CIDR 时生效
	for _, pattern := range c.stringWildcard {
		if pattern.Regexp.MatchString(input) {
			return pattern.Group, true // 返回匹配的分组和true
		}
	}
	return "", false // 未匹配，返回空字符串和false
}

///////////////////////////////CDN优选列表////////////////////////////////////////////////

var DnsListCDNOptimize ListCtl // CDN优选列表

type CDNRangerEntry struct { // 关联网段与组名
	network net.IPNet
	Group   string
}

func (b *CDNRangerEntry) Network() net.IPNet { return b.network }

func (c *ListCtl) IsMatchCDNGroup(domain string, ipList []string) (bool, []string) {
	if c == nil {
		return false, nil // 返回空字符串和false
	}

	// 排除忽略域名
	if _, ignored := c.stringMAP[domain]; ignored { // CDN优选忽略列表
		return false, nil
	}
	// 遍历结果 IP 并在树中查找归属组 (如 cloudflare)
	for _, ipStr := range ipList { // 循环确认IP列表中的IP为CDN
		parsedIP := net.ParseIP(ipStr)
		if parsedIP == nil {
			continue
		}
		// 在前缀树中瞬间定位 (不随规则数量增加而变慢)
		entries, err := c.stringCIDR.ContainingNetworks(parsedIP) // CIDR匹配  匹配列表只能是CIDR或IP
		if err != nil || len(entries) == 0 {
			continue
		}
		if entry, ok := entries[0].(*CDNRangerEntry); ok { // 按分组匹配然后返回改写IP或CNAME域名
			// 找到组名后，直接返回该组对应的优选 IP 列表
			if ips, found := c.stringArrayMAPFirst[entry.Group]; found {
				return true, ips
			}
		}
	}
	return false, nil
}

func (c *ListCtl) IsMatchCDNCIDR(ipStr string) bool { // 判断是否匹配CIDR表
	// 1. 防御性检查：确保 Receiver 不为 nil
	if c == nil {
		return false
	}
	// 2. 关键修复：确保前缀树对象已初始化
	// 报错通常是因为 stringCIDR 为空导致的
	if c.stringCIDR == nil {
		// 可以记录一条错误日志，方便排查为什么规则没加载
		// system.BypassLog.Error("CDN CIDR 匹配树未初始化")
		return false
	}
	// 遍历结果 IP 并在树中查找归属组 (如 cloudflare)
	parsedIP := net.ParseIP(ipStr) // 并非IP
	if parsedIP == nil {
		return false
	}
	// 在前缀树中瞬间定位 (不随规则数量增加而变慢)
	entries, err := c.stringCIDR.ContainingNetworks(parsedIP) // CIDR匹配  匹配列表只能是CIDR或IP
	if err != nil || len(entries) == 0 {
		return false // 不匹配
	}
	return true
}

// /////////////////////////////SNI域前置列表和漫游列表/////////////////////////////////////////////////
var DnsListHosts ListCtl // HOSTS改写列表 常规格式
var DnsListCNAME ListCtl // 实验性CNAME改写

//var DnsListBlackNormal ListCtl // 黑名单
//var DnsListBlocked ListCtl     // 域名阻断列表
//var SNIBypassList ListCtl      // SNI域前置列表
//var DnsListRoam ListCtl        // 漫游列表

var DnsListBlackNormal *OptimizedRule // 黑名单
var DnsListBlocked *OptimizedRule     // 域名阻断列表

var SNIBypassList *OptimizedRule // SNI域前置列表
var DnsListRoam *OptimizedRule   // 漫游列表

var TmpSNIBypassList GOGRule
var TmpDnsListRoam GOGRule

var CDNList ListCtl // 自动SNI域前置功能使用的判断CDN列表 如果是CDN则分流到漫游 如果非CDN则分流到SNI域前置

func (c *ListCtl) IsDomainMatched(input string) (string, bool) { // 判断域名是否命中了该名单
	if c == nil {
		return "", false // 返回空字符串和false
	}
	// 最高优先级：Map 精确匹配
	// 这一步是 O(1)，能瞬间处理绝大多数情况
	if _, match := c.ignoreMAP[input]; match { // 忽略放行
		return input, false // 返回找到的分组和true
	}
	// 匹配完整域名
	if _, match := c.stringMAP[input]; match {
		return input, true
	}
	// 第二优先级：正则通配符匹配 (最慢，最后兜底)
	// 遍历切片 通配符匹配
	for _, pattern := range c.stringWildcard {
		if pattern.Regexp.MatchString(input) {
			return pattern.Group, true // 返回匹配的分组和true
		}
	}
	return "", false // 未匹配，返回空字符串和false
}

func (c *ListCtl) AddDomainMAP(input string) { // 判断域名是否命中了该名单
	if c == nil {
		return
	}
	c.stringMAP[input] = struct{}{} // 匹配完整域名
}

func (c *ListCtl) GetIgnoreMAP() []string { // 得到ignoreMAP
	if c == nil {
		return []string{}
	}
	return system.MapToStringSlice(c.ignoreMAP)
}

func (c *ListCtl) GetStringMAP() []string { // 得到stringMAP
	if c == nil {
		return []string{}
	}
	return system.MapToStringSlice(c.stringMAP)
}

func (c *ListCtl) GetStringGroupWildcard() []string { // 得到stringGroupWildcard
	if c == nil {
		return []string{}
	}
	var tmpList []string
	for _, pattern := range c.stringWildcard {
		tmpList = append(tmpList, pattern.Group)
	}
	return tmpList
}

func (c *ListCtl) IsMatchGroup(domain string) ([]string, bool) { // 得到stringGroupWildcard与stringArrayMAP的First
	if c == nil {
		return []string{}, false
	}
	if ips, found := c.stringArrayMAPFirst[domain]; found {
		return ips, true
	}
	for _, pattern := range c.groupWildcard {
		if pattern.Regexp.MatchString(domain) {
			return pattern.Group, true // 返回匹配的分组和true
		}
	}
	return []string{}, false
}

func AddOrUpdateStringRegexp(list *[]GroupRegexp, newRegexp *regexp.Regexp, newGroup string) {
	// 检查是否已存在相同的正则表达式
	for i, item := range *list {
		// 比较正则表达式的字符串表示
		if item.Regexp.String() == newRegexp.String() {
			// 如果存在，拼接Group值
			(*list)[i].Group = append((*list)[i].Group, newGroup)
			return
		}
	}
	// 如果不存在，添加新元素
	*list = append(*list, GroupRegexp{
		Regexp: *newRegexp,
		Group:  []string{newGroup},
	})
}

// ///////////////////////////////////////////////////////////////////////////////

//var DnsListExternalHosts // 外部Hosts列表

var DnsFrequentCacheTTL []FrequentCache // 频繁缓存列表

type FrequentCache struct { // 频繁缓存列表结构体
	Domain string
	TTL    int64
}

////////////////////////////////////////////////////////////////////////////////

var CrtCAByte []byte // CA证书文件

//func LoadConfig() {
//	ReloadRoam() // 读取漫游列表
//	ReloadSNI()  // 读取域前置列表
//	var wg sync.WaitGroup
//	wg.Add(11)
//	ReadConfigTXTOrder(&wg, "Hosts.txt")           // 读取Hosts
//	ReadConfigTXTOrder(&wg, "BlackDomain.txt")     // 读取黑名单
//	ReadConfigTXTOrder(&wg, "IPAllowed.txt")       // 读取IP白名单列表
//	ReadConfigTXTOrder(&wg, "IPBlocked.txt")       // 读取IP黑名单列表
//	ReadConfigTXTOrder(&wg, "CDNOptimization.txt") // 读取CDN优选列表
//	ReadConfigTXTOrder(&wg, "BlockedDomain.txt")   // 读取域名阻断列表
//	ReadConfigTXTOrder(&wg, "CacheTTL.txt")        // 读取域名阻断列表
//	ReadConfigTXTOrder(&wg, "DNSShunt.txt")        // 读取分流查询列表
//	ReadConfigTXTOrder(&wg, "CDNList.txt")         // CDN判断依据列表
//	ReadConfigTXTOrder(&wg, "CollectPollute4.txt") // 污染IP列表收集器IPv4
//	ReadConfigTXTOrder(&wg, "CollectPollute6.txt") // 污染IP列表收集器IPv6
//	wg.Wait()
//}

//func ReadConfigTXTOrder(wg *sync.WaitGroup, fileName string) {
//	go func() {
//		defer wg.Done()
//		ReadConfigTXT(fileName)
//	}()
//}

func LoadConfig() {
	ReloadRoam() // 读取漫游列表
	ReloadSNI()  // 读取域前置列表
	// 定义所有需要加载的配置文件及其用途
	files := []string{
		"Hosts.txt",           // 静态域名解析记录
		"BlackDomain.txt",     // 域名黑名单（直接拒绝解析）
		"IPAllowed.txt",       // IP白名单（允许访问的来源或目标）
		"IPBlocked.txt",       // IP黑名单（禁止访问的来源或目标）
		"CDNOptimization.txt", // CDN加速优选路由列表
		"BlockedDomain.txt",   // 域名阻断列表（针对特定后缀或关键字）
		"CacheTTL.txt",        // 自定义域名缓存生存时间配置
		"DNSShunt.txt",        // DNS分流查询逻辑配置
		"CDNList.txt",         // 用于判断解析结果是否属于CDN的特征库
		"CollectPollute4.txt", // 收集并记录到的受污染 IPv4 地址库
		"CollectPollute6.txt", // 收集并记录到的受污染 IPv6 地址库
	}
	var wg sync.WaitGroup
	for _, f := range files {
		wg.Add(1)
		// 开启并发加载，提高系统启动/重载配置的速度
		go func(fileName string) {
			defer wg.Done()
			ReadConfigTXT(fileName)
		}(f)
	}
	wg.Wait() // 确保所有配置文件加载完成后，函数才返回
}

func ReadCfgFile(cfgPath string, nFile string, nMod int, nAddStr string) (string, error) { // 读取文本文件
	// 必须指定一个目录 否则无法建立配置文本文档
	//var cfgPath string
	//cfgPath = system.MainListsPath
	ContentCfg, err := os.ReadFile(cfgPath + nFile)
	if err != nil && os.IsNotExist(err) {
		// 如果文件不存在，则创建新文件
		newFile, err := os.Create(cfgPath + nFile)
		if err != nil {
			return "", errors.New("创建新文件时出错:" + err.Error())
		}
		defer newFile.Close()
		if nFile == "IPAllowed.txt" {
			// 写入一些初始内容到新文件
			_, err = newFile.WriteString("*\n")
			if err != nil {
				return "", errors.New("写入初始内容时出错:" + err.Error())
			} else {
				return "*\n", nil
			}
		}
		if nAddStr != "" {
			// 写入一些初始内容到新文件
			_, err = newFile.WriteString(nAddStr + "\n")
			if err != nil {
				return "", errors.New("写入初始内容时出错:" + err.Error())
			}
		}
		return "", nil
	} else if err != nil {
		// 读取文件时出错
		return "", err
	}
	//文件已存在则读取
	// 解码文件内容为 UTF-8 格式
	//decodedContent, _ := utf8.DecodeRune(ContentCfg)
	// 去除 BOM
	ContentCfg = system.RemoveBOM(ContentCfg)

	var bakTXT string
	switch nMod {
	case 0:
		bakTXT = strings.Replace(string(ContentCfg), "\r", "", -1) // 先去掉回车符
	default:
		bakTXT = string(ContentCfg)
	}
	return bakTXT, err
}

func ReadConfigTXT(nFile string) {
	startRunTime := time.Now()
	var fileName = nFile // 不可以转换大小写
	tmpCfgTXT, err := ReadCfgFile(system.MainListsPath, fileName, system.DelCRLF, "")
	if err != nil {
		system.DNSLog.Error(fmt.Sprintf("读取文件时发生错误[%s]:%s", nFile, err))
		return
	}
	var tmpInfo string
	switch fileName {
	case "Hosts.txt": //Hosts改写列表
		tmpList := NewListCtl()      // 初始化函数
		tmpListCNAME := NewListCtl() // 初始化函数
		var tmpCount int
		splitCfgStr := strings.Split(tmpCfgTXT, "\n")
		for _, v := range splitCfgStr {
			tmpLine, skipLine := system.SkipLine(v) // 转为小写
			if skipLine {                           // 跳过空行与注释行
				continue
			}
			fieldStr := strings.Fields(tmpLine)
			switch len(fieldStr) { // 等于2个元素
			case 1:
			case 2:
				address := net.ParseIP(fieldStr[0])
				if address != nil || fieldStr[0] == "my4" || fieldStr[0] == "my6" { // 合法IP地址 或 内部值 MY4 MY6
					// 需要加入一个判断 判断fieldStr[1]为IP时再加入map 如果不为IP则查询到匹配项fieldStr[1]时改写被自动转到0.0.0.0
					// 判断域名是否合法
					// 0.0.0.0 www.baidu.com 普通改写
					domainPattern := fieldStr[1]
					if strings.Contains(domainPattern, "*") { // 带通配符的域名匹配
						// 将通配符转换为正则表达式 例如将 "2408:*" 转换为 "^2408:.*"
						expr := strings.ReplaceAll(domainPattern, ".", "\\.") // 转义点号
						expr = strings.ReplaceAll(expr, "*", ".*")            // 将 * 换成正则的 .*
						expr = "^" + expr + "$"                               // 加上边界符
						re, err := regexp.Compile(expr)
						if err == nil {
							AddOrUpdateStringRegexp(&tmpList.groupWildcard, re, fieldStr[0])
							tmpCount++
						}
						continue
					}
					tmpList.stringArrayMAPFirst[domainPattern] = append(tmpList.stringArrayMAPFirst[domainPattern], fieldStr[0])
					tmpCount++
				}
			default:
				// cname www.baidu.com www.google.com 1.1.1.1 2.2.2.2
				// 会将www.baidu.com改为返回cname www.google.com并且A为1.1.1.1与2.2.2.2的记录
				// 大于等于3个元素  "cname 原域名 指向域名"
				if strings.ToLower(fieldStr[0]) != "cname" { // 并非实验性CNAME改写条目
					continue
				}
				// 第一元素必须为"cname"
				// 第二或第三元素不为域名
				domainPattern := fieldStr[1]
				if !system.IsValidDomainWithAnyWildcard(dns.Fqdn(domainPattern)) { // 允许带通配符的域名，但如果不是域名则跳过
					continue
				}
				if !system.IsValidDomain(dns.Fqdn(fieldStr[2])) { // 第三元素必须为域名
					continue
				}
				if strings.Contains(domainPattern, "*") { // 带通配符的域名匹配
					// 将通配符转换为正则表达式
					// 例如将 "2408:*" 转换为 "^2408:.*"
					expr := strings.ReplaceAll(domainPattern, ".", "\\.") // 转义点号
					expr = strings.ReplaceAll(expr, "*", ".*")            // 将 * 换成正则的 .*
					expr = "^" + expr + "$"                               // 加上边界符
					re, err := regexp.Compile(expr)
					if err == nil {
						tmpListCNAME.stringWildcard = append(tmpListCNAME.stringWildcard, StringRegexp{*re, strings.Join(fieldStr[2:], ","), v})
						tmpCount++
					}
					continue
				}
				tmpListCNAME.stringGroupMAP[domainPattern] = strings.Join(fieldStr[2:], ",") // 使用strings.Join转换为逗号分隔的字符串
				tmpCount++
			}
		}
		DnsListHosts = tmpList      // HOSTS改写列表 常规格式
		DnsListCNAME = tmpListCNAME // 实验性CNAME改写
		tmpInfo = fmt.Sprintf("装载Hosts:[%d]条", tmpCount)
	case "BlockedDomain.txt", "BlackDomain.txt", "SNIBypass.txt", "Roam.txt", "CollectSNI.txt", "CollectBlocked.txt": // CollectBlocked 自动探测屏蔽列表(漫游自动化)列表收集器 // CollectSNI SNI阻断列表收集器 // BlockedDomain 域名阻断列表 // BlackDomain 域名黑名单 // Roam 漫游列表 // SNIBypass 域前置列表
		// Bypass相关检查（如果启用了bypass编译选项）
		if shouldSkipBypassFile(fileName) {
			return
		}

		var ignoreList []string
		var matchList []string // 初始化函数
		var tmpCount int
		SNIBypassCfgStr := strings.Split(tmpCfgTXT, "\n")
		for _, v := range SNIBypassCfgStr {
			tmpLine, skipLine := system.SkipLine(v) // 转为小写
			if skipLine {                           // 跳过空行与注释行
				continue
			}
			fieldStr := strings.Fields(tmpLine)
			switch len(fieldStr) {
			case 2: // 有2个元素
				if fieldStr[0] == "ignore" { // 忽略列表	// 目前不允许*通配符
					ignoreList = append(ignoreList, fieldStr[1])
					tmpCount++
				}
			case 1: // 仅有1个元素 匹配域前置 允许通配符
				if system.IsValidDomainWithAnyWildcard(v) { // 允许带通配符的域名
					matchList = append(matchList, v)
					tmpCount++
				}
			}
		}
		var rawData = GOGRule{
			RuleIgnore: ignoreList,
			Rule:       matchList,
		}
		switch fileName {
		case "BlockedDomain.txt": // BlockedDomain 域名阻断列表
			DnsListBlocked = NewOptimizedRule(rawData)
			//判断域名是否合法
			tmpInfo = fmt.Sprintf("装载域名阻断列表:[%d]条", tmpCount)
		case "BlackDomain.txt": // BlackDomain 域名黑名单
			DnsListBlackNormal = NewOptimizedRule(rawData)
			tmpInfo = fmt.Sprintf("装载域名黑名单:[%d]条", tmpCount)
		case "SNIBypass.txt": // SNIBypass 域前置列表
			TmpSNIBypassList = rawData
			SNIBypassList = NewOptimizedRule(TmpSNIBypassList)
			tmpInfo = fmt.Sprintf("装载自定义域前置列表:[%d]条", tmpCount)
		case "Roam.txt": // Roam 漫游列表
			TmpDnsListRoam = rawData
			DnsListRoam = NewOptimizedRule(TmpDnsListRoam)
			tmpInfo = fmt.Sprintf("装载漫游列表:[%d]条", tmpCount)
		case "CollectSNI.txt":
			TmpSNIBypassList.RuleIgnore = append(TmpSNIBypassList.RuleIgnore, rawData.RuleIgnore...)
			TmpSNIBypassList.Rule = append(TmpSNIBypassList.Rule, rawData.Rule...)
			SNIBypassList = NewOptimizedRule(TmpSNIBypassList)
			tmpInfo = fmt.Sprintf("装载SNI阻断列表(域前置自动化)收集器:[%d]条", tmpCount)
		case "CollectBlocked.txt": // 漫游收集列表
			TmpDnsListRoam.RuleIgnore = append(TmpDnsListRoam.RuleIgnore, rawData.RuleIgnore...)
			TmpDnsListRoam.Rule = append(TmpDnsListRoam.Rule, rawData.Rule...)
			DnsListRoam = NewOptimizedRule(TmpDnsListRoam)
			tmpInfo = fmt.Sprintf("装载自动探测屏蔽列表(漫游自动化)收集器:[%d]条", tmpCount)
		}
	case "IPAllowed.txt", "IPBlocked.txt", "CDNList.txt": //IP白名单列表、IP黑名单列表、CDN识别列表
		tmpList := NewListCtl() // 初始化函数
		var tmpCount int
		idCtlStr := strings.Split(tmpCfgTXT, "\n")
		for _, v := range idCtlStr {
			tmpLine, skipLine := system.SkipLine(v) // 转为小写
			if skipLine {                           // 跳过空行与注释行
				continue
			}
			// 尝试解析为 CIDR (例如 192.168.1.0/24)
			if network, err := system.ParseToIPNet(tmpLine); err == nil {
				tmpList.stringCIDR.Insert(cidranger.NewBasicRangerEntry(*network))
				tmpCount++
				continue
			}
			// 尝试解析为单个 IP (转换为 /32 或 /128 的 CIDR 以提高性能，或者直接入 MAP)
			ip := net.ParseIP(tmpLine)
			if ip != nil {
				// 方案 A: 放入 Map (查询最快)
				tmpList.stringMAP[tmpLine] = struct{}{}
				tmpCount++
				// 方案 B: 统一放入 CIDR (如果希望逻辑统一)
				// mask := 32; if ip.To4() == nil { mask = 128 }
				// _, cidrIP, _ := net.ParseCIDR(fmt.Sprintf("%s/%d", adrBlk, mask))
				// tmpList.idCIDR.Insert(cidranger.NewBasicRangerEntry(*cidrIP))
				continue
			}
			// 处理带通配符的 ID (例如 2408:* 或 *.google.com)
			if strings.Contains(tmpLine, "*") {
				// 将通配符转换为正则表达式
				// 例如将 "2408:*" 转换为 "^2408:.*"
				expr := strings.ReplaceAll(tmpLine, ".", "\\.") // 转义点号
				expr = strings.ReplaceAll(expr, "*", ".*")      // 将 * 换成正则的 .*
				expr = "^" + expr + "$"                         // 加上边界符
				re, err := regexp.Compile(expr)
				if err == nil {
					tmpList.wildcard = append(tmpList.wildcard, *re)
					tmpCount++
				}
				continue
			}
			// 普通 ID 匹配 (例如域名或设备ID)
			tmpList.stringMAP[tmpLine] = struct{}{}
			tmpCount++
			// 判断域名是否合法
		}
		switch fileName {
		case "IPAllowed.txt":
			DnsQueryIpWhite = tmpList // 一次性覆盖全局变量
			tmpInfo = fmt.Sprintf("装载IP白名单列表:[%d]条", tmpCount)
		case "IPBlocked.txt": //IP黑名单列表
			DnsQueryIpBlack = tmpList // 一次性覆盖全局变量
			tmpInfo = fmt.Sprintf("装载IP黑名单列表:[%d]条", tmpCount)
		case "CDNList.txt":
			CDNList = tmpList
			tmpInfo = fmt.Sprintf("装载CDN识别列表:[%d]条", tmpCount)
		}
	case "CDNOptimization.txt": //CDN优选功能
		tmpList := NewListCtl() // 初始化函数
		var tmpCount int
		splitCfgCDN := strings.Split(tmpCfgTXT, "\n")
		for _, v := range splitCfgCDN {
			tmpLine, skipLine := system.SkipLine(v) // 转为小写
			if skipLine {                           // 跳过空行与注释行
				continue
			}
			fieldStr := strings.Fields(tmpLine)
			if len(fieldStr) != 2 {
				continue
			}

			p1, p2 := fieldStr[0], fieldStr[1]

			// 处理 ignore 逻辑 (ignore example.com)
			if p1 == "ignore" {
				tmpList.stringMAP[strings.ToLower(p2)] = struct{}{}
				tmpCount++
				continue
			}

			// 识别并装载逻辑
			// 尝试看 p2 是不是 CIDR/IP（匹配规则：组名在前，网段在后）
			if network, err := system.ParseToIPNet(p2); err == nil {
				tmpList.stringCIDR.Insert(&CDNRangerEntry{
					network: *network,
					Group:   p1, // 此时 p1 是组名，如 cloudflare
				})
				tmpCount++
				continue
			}

			if strings.Contains(p1, ".") && !strings.Contains(p2, ".") {
				tmpList.stringArrayMAPFirst[p2] = append(tmpList.stringArrayMAPFirst[p2], p1)
				tmpCount++
				continue
			}
		}
		DnsListCDNOptimize = tmpList
		tmpInfo = fmt.Sprintf("装载CDN优选组:[%d]条", tmpCount)
	case "CacheTTL.txt": // 频繁缓存
		DnsFrequentCacheTTL = nil //清空数组内容
		roamCfgStr := strings.Split(tmpCfgTXT, "\n")
		for _, v := range roamCfgStr {
			tmpLine, skipLine := system.SkipLine(v) // 转为小写
			if skipLine {                           // 跳过空行与注释行
				continue
			}
			fieldStr := strings.Fields(tmpLine)
			var tmpFrequent FrequentCache
			switch len(fieldStr) {
			case 1: // 默认30秒
				tmpFrequent.Domain = fieldStr[0]
				tmpFrequent.TTL = 30
				DnsFrequentCacheTTL = append(DnsFrequentCacheTTL, tmpFrequent)
			case 2: // 自定义
				tmpFrequent.Domain = fieldStr[0]
				parseInt, err := strconv.ParseInt(fieldStr[1], 10, 64)
				if err != nil { // 小于0 或超过int64
					tmpFrequent.TTL = 30
					DnsFrequentCacheTTL = append(DnsFrequentCacheTTL, tmpFrequent)
				} else {
					if parseInt > 0 && parseInt < 86400 { // 大于0小于86400才作为有效值
						tmpFrequent.TTL = parseInt
						DnsFrequentCacheTTL = append(DnsFrequentCacheTTL, tmpFrequent)
					} else {
						tmpFrequent.TTL = 30
						DnsFrequentCacheTTL = append(DnsFrequentCacheTTL, tmpFrequent)
					}
				}
			}
		}
		tmpInfo = fmt.Sprintf("装载自定义TTL列表:[%d]条", len(DnsFrequentCacheTTL))
	case "DNSShunt.txt": // DNS查询分流
		tmpList := NewListCtl() // 初始化函数
		var tmpCount int
		roamCfgStr := strings.Split(tmpCfgTXT, "\n")
		for _, v := range roamCfgStr {
			tmpLine, skipLine := system.SkipLine(v) // 转为小写
			if skipLine {                           // 跳过空行与注释行
				continue
			}
			fieldStr := strings.Fields(tmpLine)
			switch len(fieldStr) {
			case 2: // 自定义
				// 处理带通配符的域名 *.google.com\*.google.*
				if strings.Contains(fieldStr[0], "*") {
					// 将通配符转换为正则表达式
					// 例如将 "google.*" 转换为 "^google.*"
					expr := strings.ReplaceAll(fieldStr[0], ".", "\\.") // 转义点号
					expr = strings.ReplaceAll(expr, "*", ".*")          // 将 * 换成正则的 .*
					expr = "^" + expr + "$"                             // 加上边界符
					re, err := regexp.Compile(expr)
					if err == nil {
						tmpList.stringWildcard = append(tmpList.stringWildcard, StringRegexp{
							Regexp: *re,
							Group:  fieldStr[1], // 使用的分流上游DNS列表 以逗号分割
						})
						tmpCount++
					}
					continue
				}
				// 兜底保存有完整域名的
				tmpList.stringGroupMAP[fieldStr[0]] = fieldStr[1]
				tmpCount++
			}
		}
		DnsListShunt = tmpList
		tmpInfo = fmt.Sprintf("装载自定义分流查询列表:[%d]条", tmpCount)
	case "CollectPollute4.txt": // 污染IP列表收集器IPv4	// 只进行了收集没有确实的使用这个列表
		CollectPollute4.Range(func(key, value interface{}) bool { // 清空数组内容
			CollectPollute4.Delete(key)
			return true // continue iterating
		})
		roamCfgStr := strings.Split(tmpCfgTXT, "\n")
		var tmpCollectPollute4Len int
		for _, v := range roamCfgStr {
			tmpLine, skipLine := system.SkipLine(v) // 转为小写
			if skipLine {                           // 跳过空行与注释行
				continue
			}
			AddToCollectPollute4(strings.ToLower(tmpLine)) // 把域名全部转为小写
			tmpCollectPollute4Len++
			//判断域名是否合法
		}
		tmpInfo = fmt.Sprintf("装载污染IP列表收集器(IPv4):[%d]条", tmpCollectPollute4Len)
	case "CollectPollute6.txt": // 污染IP列表收集器IPv6	// 只进行了收集没有确实的使用这个列表
		CollectPollute6.Range(func(key, value interface{}) bool { // 清空数组内容
			CollectPollute6.Delete(key)
			return true // continue iterating
		})
		roamCfgStr := strings.Split(tmpCfgTXT, "\n")
		var tmpCollectPollute6Len int
		for _, v := range roamCfgStr {
			tmpLine, skipLine := system.SkipLine(v) // 转为小写
			if skipLine {                           // 跳过空行与注释行
				continue
			}
			AddToCollectPollute6(strings.ToLower(tmpLine)) // 把域名全部转为小写
			tmpCollectPollute6Len++
			//判断域名是否合法
		}
		tmpInfo = fmt.Sprintf("装载污染IP列表收集器(IPv6):[%d]条", tmpCollectPollute6Len)
	}
	system.DNSLog.Info(fmt.Sprintf("%s%s", tmpInfo,
		system.DNSLog.PDebug(fmt.Sprintf(" ...耗时: %s", time.Since(startRunTime)))))
}

func ReloadRoam() { // 漫游列表重载
	// 重载漫游列表
	ReadConfigTXT("Roam.txt")           // 漫游列表
	ReadConfigTXT("CollectBlocked.txt") // 自动探测屏蔽列表(漫游自动化)列表收集器
}

func ReloadSNI() { // 漫游列表重载
	// 重载SNI列表
	ReadConfigTXT("SNIBypass.txt")  // 读取域前置列表
	ReadConfigTXT("CollectSNI.txt") // SNI阻断列表收集器
}

func AppendToFile(filePath string, fileName string, str string) (bMsg string) { // 在文本后追加字符串
	if filePath == "" {
		filePath = system.MainListsPath
	}
	fullPath := filepath.Join(filePath, fileName)
	f, err := os.OpenFile(fullPath, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0644) // 写入文件 filePath+fileName
	if err != nil {                                                          // 无法打开文件
		bMsg = "ERROR"
		return
	}
	_, err = f.WriteString(str + "\r\n")
	if err != nil {
		err := f.Close()
		if err != nil {
			return "ERROR"
		}
		return "FAILED"
	}
	err = f.Close()
	if err != nil {
		return "ERROR"
	}
	return "SUCCESS"
}
