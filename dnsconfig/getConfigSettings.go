package dnsconfig

import (
	"GOGDNS/system"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/ini.v1"
)

// 2026-03-25 全部重构为结构体!!! 按功能分类

var ServerListUDP []string // UDP服务列表
var ServerListTCP []string // TCP服务列表
var ServerListDoT []string // DoT服务列表
var ServerListDoH string   // DoH服务列表
var ServerListDoQ []string // DoQ服务列表

var ServerFirstStartTime time.Time
var ServerRestartTime time.Time
var MainMonitorLoadTime int64 // 程序启动时间

var MainAutoIPv4Abroad string // 本机公网IPv4地址
var MainAutoIPv6Abroad string // 本机公网IPv6地址

var tmpUDPAddress string // DNS服务器地址
var tmpTCPAddress string // TCP服务端口
var tmpDoTAddress string // DoT服务端口
var tmpDoQAddress string // DoQ服务端口

var CfgUDPAddress = []string{"0.0.0.0:53"} // DNS服务器地址
var CfgTCPAddress []string                 // TCP服务端口
var CfgDoTAddress []string                 // DoT服务端口
var CfgDoQAddress []string                 // DoQ服务端口
//var CfgDoQPort []string // DoQ服务端口

var RootServers []string // 根服务器列表

var OptInternalList = "223.6.6.255,223.6.6.127,114.114.114.91,114.114.114.110"                  // 查询上游DNS
var OptAbroadList = "94.140.14.140:5353,208.67.222.222:443,45.90.30.44:5353,208.67.220.220:443" // 无污染组DNS
var DnsInternalList []string                                                                    // 查询上游DNS
var DnsAbroadList []string                                                                      // 无污染组DNS

var OptPTRDNSList string   // 查询上游PTR_DNS 查询PTR记录时使用的DNS
var DnsPTRDNSList []string // 查询上游PTR_DNS

//var CfgWebUser = "admin"
//var CfgWebPass = "billghifun"

var CfgWebUser = ""
var CfgWebPass = ""

var AdminUser string // 账号和密码// base64.StdEncoding.EncodeToString([]byte(tmpName + ":" + tmpPass))

var SwitchHttpServer = 1         // 是否开启HTTP [默认0 0=不启用 1=启用]
var CfgHttpAddr = "0.0.0.0:5380" // 指定WEB服务地址

var SwitchHttpsServer = 1         // 是否开启HTTPS [默认0 不启用]
var CfgHttpsAddr = "0.0.0.0:4380" // 指定HTTPS服务地址

var SwitchHttp3Server = 0         // 是否开启HTTP3 [默认0 不启用]
var CfgHttp3Addr = "0.0.0.0:4380" // 指定HTTP3服务地址
var CfgHttp30RTT = 0              // HTTP3是否开启0RTT [默认0 0=不启用 1=启用]
/////////////////////////////////////////////////////////////////////////////////////

var SwitchIntegratedDoH = 0 // SERVER_DOH_INTEGRATED 是否集成到Web服务 [默认0 0=独立端口 1=集成到Web端口]

var SwitchDnsQueryDoH = 0  // 是否打开DoH服务
var SwitchDnsQueryDoH3 = 0 // 是否打开DoH3服务

var SwitchDoHMainWeb = 0                             // 当DoH分离时是否显示首页自定义内容
var CfgDoHMainWebPath = filepath.Join("www", "html") // /www/html/" // 复用路径

var CfgDohUrl = "dns-query"     // CFG_DOH_URL 自定义DoH_URL 默认dns-query
var CfgDoHAddr = "0.0.0.0:80"   // SERVER_DOH_HTTP_ADDR 指定DoH-HTTP服务地址和端口
var CfgDoH2Addr = "0.0.0.0:443" // SERVER_DOH_HTTPS_ADDR 指定DoH-HTTPS服务地址和端口
var CfgDoH2CertFile string      // SERVER_DOH_HTTPS_CERT_FILE DoH-HTTPS服务使用的证书
var CfgDoH2CertKey string       // SERVER_DOH_HTTPS_CERT_KEY DoH-HTTPS服务使用的私钥

var CfgDoH3Addr = "0.0.0.0:443" // SERVER_DOH3_ADDR 指定DoH3服务地址和端口
var CfgDoH3CertFile string      // SERVER_DOH3_CERT_FILE DoH3服务使用的证书
var CfgDoH3CertKey string       // SERVER_DOH3_CERT_KEY DoH3服务使用的私钥
var CfgDoH30RTT = 0             // SERVER_DOH3_0RTT 是否开启0RTT [默认0 0=不启用 1=启用]

var CfgDoHOpenPQC = 1 //SERVER_DOH_PQC_OPEN 是否开启实验性PQC后量子加密 [默认1 0=不启用 1=启用]
/////////////////////////////////////////////////////////////////////////////////////

var CfgLogEnable = 0     // 使用日志开关
var CfgLogLevel int8 = 1 // 日志记录级别

var CfgInitScript string // NIT_SCRIPT // 启动时运行脚本

/////////////////////////////////污染探测相关///////////////////////////////////////////

var CfgPolluteBaitLevel = 2           // 诱饵污染探测循环次数
var CfgPolluteBaitDns = "66.66.66.66" // 诱饵污染探测DNS FakeIP
var CfgPolluteBaitTimeout uint = 50   // 诱饵污染探测超时

var CfgPolluteTailLevel = 0 // TAIL污染鉴别逻辑 TAIL

var CfgPolluteCTCPLevel = 0 // CTCP污染鉴别逻辑 CTCP

var CfgPolluteIPMatch = 0 // 是否使用污染IP列表来鉴别污染 0=不启用 1=启用 [默认0 不启用]

var CfgGFWListMode = 0                                                          // 是否使用GFWList方式来鉴别污染
var CfgGFWListURL = "https://gitlab.com/gfwlist/gfwlist/raw/master/gfwlist.txt" // 设置的GFWList更新链接

/////////////////////////////////////////////////////////////////////////////////////

var CfgDnsTtlDynamic int64 = 3600 // 缓存TTL时间
var CfgDnsTtlFixed int64 = 60     // 返回的固定TTL值
var CfgPingTimeout int64 = 500    // Ping测速超时时间

var CfgUpstreamDnsTimeout int64 = 500 // 上游DNS超时

// DNSSEC 相关

var CfgDnssecLevel = 0       // DNSSEC_OPEN_LEVEL 设置DNSSEC验证级别 0=禁用DNSSEC,1=信任上游,2=本地验证
var CfgDnssecStrictLevel = 0 // DNSSEC_STRICT_LEVEL 0=宽松,1=严格

var CfgDDNSAutoURL []string // 自动更新的DDNS
var CfgDdnsAutoTime = 3600  // DDNS自动更新间隔

type IPPool struct { // 程序特有的过滤结构
	IPv4   []string
	IPv6   []string
	HasMY4 bool // 是否包含MY4
	HasMY6 bool // 是否包含MY6
}

type OptimizedIPPool struct {
	IPv4Map map[string]struct{}
	IPv6Map map[string]struct{}
	HasMY4  bool
	HasMY6  bool
}

var CfgRoamWEBAPI string // Roam插件的API

// Bypass相关变量已移至bypass_vars_enabled.go和bypass_vars_disabled.go

var DoTCertFile string
var DoTCertKey string

var DoQCertFile string
var DoQCertKey string
var DoQ0RTT = 0 // DoQ是否开启0-RTT [默认0 0=不启用 1=启用]

var MainCfgGetIPv4 = "https://ipv4.seeip.org"
var MainCfgGetIPv6 = "https://ipv6.seeip.org"

var CfgGetIPv4 = MainCfgGetIPv4 // 用于自动获取IPv4
var CfgGetIPv6 = MainCfgGetIPv6 // 用于自动获取IPv6

// 黑名单中的域名改写至指定的IP

var MainCfgBlackIPv4 = "0.0.0.0"
var MainCfgBlackIPv6 = "::"

var CfgBlackIPv4 = MainCfgBlackIPv4 // 黑名单中的域名改写至指定的IPV4
var CfgBlackIPv6 = MainCfgBlackIPv6 // 黑名单中的域名改写至指定的IPV6

var DDNSUseDNS = "0.0.0.0:53" // 用于DDNS自动更新的DNS地址

// ----------------------各项开关-----------------------------------------

var CfgQueryMethod = 1 // !DNS运作方式 [0=迭代 1=递归 默认递归]

var SwitchDnsCache = 1      // 是否使用缓存 1=使用 0=不使用 [默认0]
var SwitchDnsQueryIpv4 = 1  // 是否允许IPv4(1)查询
var SwitchDnsQueryIpv6 = 1  // 是否允许IPv6(28)查询
var SwitchDnsQueryHTTPS = 1 // 是否允许HTTPS(65)查询
var SwitchDnsQueryANY = 1   // 是否允许ANY(255)查询
var SwitchAllowedIpList = 1 // IP白名单开关 1=使用 0=不使用 [默认0]
var SwitchBlockedIpList = 1 // IP黑名单开关 1=使用 0=不使用 [默认0]
var SwitchCacheOptimize = 1 // 乐观缓存开关 1=使用 0=不使用 [默认0]
var SwitchBlacklist = 1     // 域名黑名单开关 1=使用 0=不使用 [默认0]
var SwitchOtherQuery = 0    // 扩展查询开关 1=使用 0=不使用 [默认0]
var SwitchCDNOptimized = 1  // CDN优选开关 1=使用 0=不使用 [默认1]
var SwitchCDNOptDual = 0    // 允许CDN优选返回双栈IP 1=使用 0=不使用 [默认0]
var SwitchBlockedDomain = 1 // 域名阻断列表开关
var SwitchExternalHosts = 0 // 外部Hosts列表开关
// var SwitchPingTest int   // Ping测速开关

var SwitchCollectorPollute = 0 // 是否启用实验性受污染IP收集器

var DnsListBlackType = make(map[string]string) // 用于指定屏蔽某域名的某记录

var CfgCacheDatabaseDel int64 = 259200 // 自动删除的过期缓存 [当前只在程序重启时删除过期缓存] 259200=3天 604800=7天

var CfgRewriteGroupPath = "" // CFG_REWRITE_GROUP_PATH 指定的分组改写文件夹

var SyncAllow = 0       // 服务器是否允许被同步
var SyncServer string   // 目标同步服务器
var SyncUser string     // 用户名
var SyncPassword string // 密码

var SwitchIPSortPing = 0     // IP结果排序 使用Ping测速排序 开关
var SwitchIPSortDistance = 0 // IP结果排序 使用经纬距离排序IP 开关

var SwitchAddOPTECS = 0 // 使用添加ECS

var CfgOPTECSSubnet string // DNS_QUERY_ECS_SUBNET 自定义ECS子网 [默认空:外网请求时使用客户端子网，内网请求时使用服务器子网]

var SwitchTTLAutoDynamic = 1          // 动态权重TTL调整开关
var SwitchTTLAutoWeightTime int64 = 5 // 动态权重TTL单值

var SwitchHisOpen = 1         // HIS_OPEN 记录历史记录
var SwitchHisCacheTimeout = 0 // 当使用缓存时不记录因更新缓存超时的历史记录 0=不记录 1=记录 [默认 0 不记录]

var SwitchDebugWeb = 0      // 用于WEB目录调试
var CfgDebugWebPath = "www" // "MONITOR_WEB_PATH" WEB页面调试模式 WEBUI使用的文件夹  ../www/

var SwitchDebugQuery = 0 // 用户显示请求Debug

var SwitchRespHisOther = 1 // 是否在历史记录中记录SOA\NS\MX\TXT等响应内容 0=不启用 1=启用 [默认0 不启用]

var CfgCertFile string // 证书
var CfgCertKey string  // 秘钥

var MainDistanceDBFile string  // 数据库名称
var MainLocalLatitude float64  //= 39.897541  // 本地纬度
var MainLocalLongitude float64 //= 116.576347 // 本地经度

var MacVendorDBPath string // MAC厂商数据库

var MainConfigFilename string // 配置文件的文件名
func InitSetting(cfgFile string) error {

	var tmpCfg = strings.TrimSpace(cfgFile) // 去掉字符串首尾多余空格
	if tmpCfg == "" {                       // 如果不为空
		// 未指定配置文件
		// 搜索目录下是否存在Config.ini
		MainConfigFilename = "Config.ini"
	}
	CfgFilePath := filepath.Join(system.MainWorkstationPath, MainConfigFilename) // 先安全地生成纯文件路径

	// 文件名和文件是否存在检查
	_, err := os.Stat(CfgFilePath)
	if err != nil {
		return errors.New(fmt.Sprintf("无法加载配置文件:\"%s\",请检查路径的有效性!(%s)", CfgFilePath, err.Error()))
	}

	system.DNSLog.Info(fmt.Sprintf("读取配置文件: %s", MainConfigFilename))

	// 2025-07-10 更新ini读取方式
	//Cfg, err := ini.ShadowLoad(CfgFilePath) // tmpCfg="Config.ini"
	// 替换原来的 ShadowLoad 为 LoadSources 并配置适当的选项
	Cfg, err := ini.LoadSources(ini.LoadOptions{
		IgnoreInlineComment: false, // 略行内注释（保持默认）
		//AllowBooleanKeys:            false,
		AllowShadows: true, // 替代 ShadowLoad 的主要功能
		//PreserveComments: true, // 保留原有注释
		//SpaceBeforeInlineComment: false, // 保留行内注释
		//ReaderBufferSize:            0,
		AllowNonUniqueSections: true, // 允许同名 section
		//AllowDuplicateShadowValues:  false,
		// 加载配置时指定键值分隔符（读取时不强制空格）
		//KeyValueDelimiters: "=", // 只使用=作为分隔符，不加空格
		//// 关键选项：保存时指定键值分隔符（禁止空格）
		//KeyValueDelimiterOnWrite: "=",
	}, CfgFilePath)

	if err != nil {
		// 释放带有默认配置的Config.ini
		//return errors.New(system.DNSLog.Error(fmt.Sprintf("无法访问 " + CfgFilePath + " 错误:" + err.Error())))
		return errors.New(fmt.Sprintf("无法访问文件: %s, 错误: %s", CfgFilePath, err.Error()))
	}
	//RUN_MODE = debug  --->  RunMode := Cfg.Section("").Key("RUN_MODE").MustString("debug") //示例 默认内容
	cfgServer, err := Cfg.GetSection("server") //读取内部配置
	if err != nil {
		system.DNSLog.Error(fmt.Sprintf("读取配置文件出错: 无法找到‘server’节点,错误: %s", err.Error()))
	} else {
		//CfgUDPAddress = Cfg.Section("server").Key("SERVER_UDP_ADDR").ValueWithShadows() // DNS服务地址和端口
		//CfgTCPAddress = Cfg.Section("server").Key("SERVER_TCP_ADDR").ValueWithShadows() // TCP服务地址和端口
		//CfgDoTAddress = Cfg.Section("server").Key("SERVER_DOT_ADDR").ValueWithShadows() // DoT[TCP]服务地址和端口
		//CfgDoQAddress = Cfg.Section("server").Key("SERVER_DOQ_ADDR").ValueWithShadows() // DoQ[UDP]服务地址和端口

		tmpUDPAddress = cfgServer.Key("SERVER_UDP_ADDR").MustString("") // DNS服务地址和端口
		tmpTCPAddress = cfgServer.Key("SERVER_TCP_ADDR").MustString("") // TCP服务地址和端口
		tmpDoTAddress = cfgServer.Key("SERVER_DOT_ADDR").MustString("") // DoT[TCP]服务地址和端口
		tmpDoQAddress = cfgServer.Key("SERVER_DOQ_ADDR").MustString("") // DoQ[UDP]服务地址和端口

		SwitchIntegratedDoH = cfgServer.Key("SERVER_DOH_INTEGRATED").MustInt(0) // 是否集成到Web服务 [默认0 0=独立端口 1=集成到Web端口]

		SwitchDnsQueryDoH = cfgServer.Key("SERVER_DOH_OPEN").MustInt(0)     // 是否打开DoH服务
		SwitchDnsQueryDoH3 = cfgServer.Key("SERVER_DOH3_OPEN").MustInt(0)   // 是否打开DoH3服务
		CfgDohUrl = cfgServer.Key("SERVER_DOH_URL").MustString("dns-query") // 自定义DoH_URL 默认dns-query

		SwitchDoHMainWeb = cfgServer.Key("SERVER_DOH_MAIN_WEB_SWITCH").MustInt(0)                              // 当DoH分离时是否显示首页自定义内容
		CfgDoHMainWebPath = cfgServer.Key("SERVER_DOH_MAIN_WEB_PATH").MustString(filepath.Join("www", "html")) // 复用路径

		// DoH相关
		CfgDoHAddr = cfgServer.Key("SERVER_DOH_HTTP_ADDR").MustString("") // 指定DoH-HTTP服务地址和端口

		CfgDoH2Addr = cfgServer.Key("SERVER_DOH_HTTPS_ADDR").MustString("")          // 指定DoH-HTTPS服务地址和端口
		CfgDoH2CertFile = cfgServer.Key("SERVER_DOH_HTTPS_CERT_FILE").MustString("") // DoH-HTTPS服务使用的证书
		CfgDoH2CertKey = cfgServer.Key("SERVER_DOH_HTTPS_CERT_KEY").MustString("")   // DoH-HTTPS服务使用的私钥

		CfgDoH3Addr = cfgServer.Key("SERVER_DOH3_ADDR").MustString("")          // 指定DoH3服务地址和端口
		CfgDoH3CertFile = cfgServer.Key("SERVER_DOH3_CERT_FILE").MustString("") // DoH3服务使用的证书
		CfgDoH3CertKey = cfgServer.Key("SERVER_DOH3_CERT_KEY").MustString("")   // DoH3服务使用的私钥
		CfgDoH30RTT = cfgServer.Key("SERVER_DOH3_0RTT").MustInt(0)              // 是否开启0RTT [默认0 0=不启用 1=启用]

		CfgDoHOpenPQC = cfgServer.Key("SERVER_DOH_PQC_OPEN").MustInt(1) // 是否开启实验性PQC后量子加密 [默认1 0=不启用 1=启用]

	}

	// monitor 节点
	cfgMonitor, err := Cfg.GetSection("monitor") //读取内部配置
	if err != nil {
		system.DNSLog.Error(fmt.Sprintf("读取配置文件出错: 无法找到‘monitor’节点,错误: %s", err.Error()))
	} else {
		SwitchHttpServer = cfgMonitor.Key("MONITOR_HTTP_OPEN").MustInt(1) // 是否开启HTTP [默认0 0=不启用 1=启用]
		// 2025-02-02 改为ADDR
		CfgHttpAddr = cfgMonitor.Key("MONITOR_HTTP_ADDR").MustString("0.0.0.0:5380") // 指定HTTP服务地址 旧:MONITOR_IP

		SwitchHttpsServer = cfgMonitor.Key("MONITOR_HTTPS_OPEN").MustInt(1) // 是否开启HTTPS [默认0 0=不启用 1=启用]
		// 2025-02-02 改为ADDR
		CfgHttpsAddr = cfgMonitor.Key("MONITOR_HTTPS_ADDR").MustString("0.0.0.0:4380") // 指定HTTPS服务地址

		SwitchHttp3Server = cfgMonitor.Key("MONITOR_HTTP3_OPEN").MustInt(0) // 是否开启HTTP3 [默认0 0=不启用 1=启用]
		// 2025-02-02 改为ADDR
		CfgHttp3Addr = cfgMonitor.Key("MONITOR_HTTP3_ADDR").MustString("0.0.0.0:4380") // 指定HTTP3服务地址
		CfgHttp30RTT = cfgMonitor.Key("MONITOR_HTTP3_0RTT").MustInt(0)                 // HTTP3是否开启0RTT [默认0 0=不启用 1=启用]

		//CfgWebUser = cfgMonitor.Key("MONITOR_AUTH_USER").MustString("admin")      // 指定WEB服务账户
		//CfgWebPass = cfgMonitor.Key("MONITOR_AUTH_PASS").MustString("billghifun") // 指定WEB服务密码
		CfgWebUser = cfgMonitor.Key("MONITOR_AUTH_USER").MustString("") // 指定WEB服务账户
		CfgWebPass = cfgMonitor.Key("MONITOR_AUTH_PASS").MustString("") // 指定WEB服务密码
		CfgCertFile = cfgMonitor.Key("MONITOR_CERT_FILE").MustString("")
		CfgCertKey = cfgMonitor.Key("MONITOR_CERT_KEY").MustString("")
		MacVendorDBPath = cfgMonitor.Key("MONITOR_MAC_VENDOR_DB").MustString("") // MAC厂商数据库
		SwitchDebugWeb = cfgMonitor.Key("MONITOR_DEBUG").MustInt(0)              // 用于WEB目录调试
		CfgDebugWebPath = cfgMonitor.Key("MONITOR_WEB_PATH").MustString("www")   // WEB页面调试模式 WEBUI使用的文件夹  ../www/

	}

	// dns 节点
	cfgDNS, err := Cfg.GetSection("dns") //读取内部配置
	if err != nil {
		system.DNSLog.Error(fmt.Sprintf("读取配置文件出错: 无法找到‘dns’节点,错误: %s", err.Error()))
	} else {
		//////////////////////////////////////////污染相关///////////////////////////////////////////////////////////////////
		CfgPolluteBaitLevel = cfgDNS.Key("POLLUTE_BAIT_LEVEL").MustInt(1)            // 污染循环探测次数[当网络状况不佳时可以设置为2或3]
		CfgPolluteBaitDns = cfgDNS.Key("POLLUTE_BAIT_DNS").MustString("66.66.66.66") // 污染探测DNS FakeIP
		CfgPolluteBaitTimeout = cfgDNS.Key("POLLUTE_BAIT_TIMEOUT").MustUint(50)      // 污染探测超时 默认50毫秒

		CfgPolluteTailLevel = cfgDNS.Key("POLLUTE_TAIL_LEVEL").MustInt(0) // 使用新的去污染逻辑 TAIL

		CfgPolluteCTCPLevel = cfgDNS.Key("POLLUTE_CTCP_LEVEL").MustInt(0) // 使用新的去污染逻辑 CTCP

		CfgPolluteIPMatch = cfgDNS.Key("POLLUTE_IP_OPEN").MustInt(0) // 是否使用污染IP列表来鉴别污染 0=不启用 1=启用 [默认0 不启用]

		CfgGFWListMode = cfgDNS.Key("POLLUTE_GFW_OPEN").MustInt(0)                                                            // 是否使用GFWList方式来鉴别污染 0=不启用 1=启用 [默认0 不启用]
		CfgGFWListURL = cfgDNS.Key("POLLUTE_GFW_URL").MustString("https://gitlab.com/gfwlist/gfwlist/raw/master/gfwlist.txt") // 设置的GFWList更新链接

		/////////////////////////////////////////////////////////////////////////////////////////////////////////////

		SwitchDnsCache = cfgDNS.Key("DNS_CACHE_OPEN").MustInt(1)               // 是否使用缓存 1=使用 0=不使用 [默认1]
		SwitchCacheOptimize = cfgDNS.Key("DNS_CACHE_OPTIMIZE").MustInt(1)      // 乐观缓存开关
		CfgCacheDatabaseDel = cfgDNS.Key("DNS_CACHE_DB_DEL").MustInt64(259200) // 自动删除的过期缓存 [当前只在程序重启时删除过期缓存] 259200=3天 604800=7天

		CfgDnsTtlDynamic = cfgDNS.Key("DNS_TTL_DYNAMIC").MustInt64(3600)         // 缓存 TTL 时间 默认 1 小时
		CfgDnsTtlFixed = cfgDNS.Key("DNS_TTL_FIXED").MustInt64(60)               // 返回的固定 TTL 值
		SwitchTTLAutoDynamic = cfgDNS.Key("DNS_TTL_AUTO_DYNAMIC").MustInt(1)     // 动态权重 TTL 调整
		SwitchTTLAutoWeightTime = cfgDNS.Key("DNS_TTL_WEIGHT_TIME").MustInt64(5) // 动态权重 TTL 单值

		OptPTRDNSList = cfgDNS.Key("UPSTREAM_PTR").MustString("") // 查询 PTR 记录时使用的 DNS
		OptInternalList = cfgDNS.Key("UPSTREAM_LIST_INTERNAL").MustString("223.6.6.255,223.6.6.127,114.114.114.91,114.114.114.110")
		OptAbroadList = cfgDNS.Key("UPSTREAM_LIST_ABROAD").MustString("94.140.14.140:5353,208.67.222.222:443,45.90.30.44:5353,208.67.220.220:443")
		CfgUpstreamDnsTimeout = cfgDNS.Key("UPSTREAM_TIMEOUT").MustInt64(500) // 上游 DNS 超时 默认 1 秒

		SwitchAllowedIpList = cfgDNS.Key("CLIENT_IP_ALLOWED").MustInt(1) // IP 白名单开关
		SwitchBlockedIpList = cfgDNS.Key("CLIENT_IP_BLOCKED").MustInt(1) // IP 黑名单开关

		// DNSSEC 相关
		CfgDnssecLevel = cfgDNS.Key("DNSSEC_OPEN_LEVEL").MustInt(0)         // 设置DNSSEC验证级别 0=禁用DNSSEC,1=信任上游,2=本地验证
		CfgDnssecStrictLevel = cfgDNS.Key("DNSSEC_STRICT_LEVEL").MustInt(0) // 0=宽松,1=严格

		//RecursionQuery
		CfgQueryMethod = cfgDNS.Key("DNS_QUERY_METHOD").MustInt(1) // !DNS运作方式 [0=迭代 1=递归 默认递归]

		SwitchOtherQuery = cfgDNS.Key("DNS_QUERY_EXTEND").MustInt(0)                   // 扩展查询开关
		SwitchBlacklist = cfgDNS.Key("DNS_QUERY_DOMAIN_BLACK").MustInt(1)              // 域名黑名单开关
		SwitchBlockedDomain = cfgDNS.Key("DNS_QUERY_DOMAIN_BLOCKED").MustInt(1)        // 域名阻断列表开关
		SwitchCDNOptimized = cfgDNS.Key("DNS_QUERY_CDN_OPTIMIZE").MustInt(1)           // CDN优选开关
		SwitchCDNOptDual = cfgDNS.Key("DNS_QUERY_CDN_OPTIMIZE_DUAL").MustInt(0)        // 允许CDN优选返回双栈IP 启用CDN优选返回双栈IP [默认0 不启用 1=启用 0=不启用]
		SwitchExternalHosts = cfgDNS.Key("DNS_QUERY_BLACK_EXTERNAL").MustInt(0)        // 外部Hosts列表
		CfgRewriteGroupPath = cfgDNS.Key("DNS_QUERY_BLACK_GROUP").MustString("")       // 指定的分组改写文件夹
		SwitchDnsQueryIpv4 = cfgDNS.Key("DNS_QUERY_IPV4").MustInt(1)                   // 是否允许IPv4(1)查询
		SwitchDnsQueryIpv6 = cfgDNS.Key("DNS_QUERY_IPV6").MustInt(1)                   // 是否允许IPv6(28)查询
		SwitchDnsQueryHTTPS = cfgDNS.Key("DNS_QUERY_HTTPS").MustInt(1)                 // 是否允许HTTPS(65)查询
		SwitchDnsQueryANY = cfgDNS.Key("DNS_QUERY_ANY").MustInt(1)                     // 是否允许ANY(255)查询
		CfgBlackIPv4 = cfgDNS.Key("DNS_QUERY_BLACK_IPV4").MustString(MainCfgBlackIPv4) // 黑名单中的域名改写至指定的IPV4
		CfgBlackIPv6 = cfgDNS.Key("DNS_QUERY_BLACK_IPV6").MustString(MainCfgBlackIPv6) // 黑名单中的域名改写至指定的IPV6
		SwitchAddOPTECS = cfgDNS.Key("DNS_QUERY_ADD_ECS").MustInt(0)                   // 使用添加ECS [默认0 关闭 0=不启用ECS 1=启用ECS]

		CfgOPTECSSubnet = cfgDNS.Key("DNS_QUERY_ECS_SUBNET").MustString("") // 自定义ECS子网 [默认空:外网请求时使用客户端子网，内网请求时使用服务器子网]

	}

	// Bypass相关配置（如果启用了bypass编译选项）
	loadBypassConfig(Cfg)

	cfgOptions, err := Cfg.GetSection("options") //读取内部配置
	if err != nil {
		system.DNSLog.Error(fmt.Sprintf("读取配置文件出错: 无法找到‘cert’节点,错误: %s", err.Error()))
	} else {

		CfgGetIPv4 = cfgOptions.Key("OPTIONS_GET_IPV4").MustString(MainCfgGetIPv4) // 用于自动获取IPv4
		CfgGetIPv6 = cfgOptions.Key("OPTIONS_GET_IPV6").MustString(MainCfgGetIPv6) // 用于自动获取IPv6
		SwitchDebugQuery = cfgOptions.Key("OPTIONS_QUERY_DEBUG").MustInt(0)        // 用于显示请求Debug 0=不启用 1=启用 [默认0 不启用]
		CfgLogEnable = cfgOptions.Key("OPTIONS_LOG_ENABLE").MustInt(0)             // 记录并写入日志 默认0关闭 1=生成日志文件
		CfgLogLevel = int8(cfgOptions.Key("OPTIONS_LOG_LEVEL").MustInt(1))         // 日志记录级别 默认3 -1=PDebug 0=Debug 1=Info 2=Warning 3=Error

		CfgInitScript = cfgOptions.Key("INIT_SCRIPT").MustString("") // 启动时运行脚本

		SwitchIPSortPing = cfgOptions.Key("IPSORT_PING_ENABLE").MustInt(0)              // IP结果排序 使用Ping测速排序 开关
		CfgPingTimeout = cfgOptions.Key("IPSORT_PING_TIMEOUT").MustInt64(500)           // Ping测速超时时间 默认500毫秒
		SwitchIPSortDistance = cfgOptions.Key("IPSORT_DISTANCE_ENABLE").MustInt(0)      // IP结果排序 使用经纬距离排序IP 开关
		MainDistanceDBFile = cfgOptions.Key("IPSORT_DISTANCE_DB").MustString("")        // 数据库文件
		MainLocalLatitude = cfgOptions.Key("IPSORT_DISTANCE_LATITUDE").MustFloat64(0)   // 本地纬度
		MainLocalLongitude = cfgOptions.Key("IPSORT_DISTANCE_LONGITUDE").MustFloat64(0) // 本地经度

		SwitchHisOpen = cfgOptions.Key("HIS_OPEN").MustInt(1)                      // 记录历史记录
		SwitchHisCacheTimeout = cfgOptions.Key("HIS_ADD_CACHE_TIMEOUT").MustInt(0) // 当使用缓存时不记录因更新缓存超时的历史记录 0=不记录 1=记录 [默认0 不记录]
		SwitchRespHisOther = cfgOptions.Key("HIS_ADD_OTHER").MustInt(1)            // 是否在历史记录中记录SOA\NS\MX\TXT等响应内容 0=不启用 1=启用 [默认1 启用]

		SwitchCollectorPollute = cfgOptions.Key("COLLECTOR_POLLUTE_ENABLE").MustInt(0) // 是否启用实验性受污染IP收集器 1=使用 0=不使用 [默认0] 【实验性】
		// Bypass相关配置已移至bypass_config_enabled.go和bypass_config_disabled.go

		DDNSUseDNS = cfgOptions.Key("DDNS_UPDATE_DNS").MustString("0.0.0.0:53")           // 用于DDNS自动更新的DNS地址
		CfgDDNSAutoURL = Cfg.Section("options").Key("DDNS_UPDATE_URL").ValueWithShadows() // 自动更新的DDNS
		CfgDdnsAutoTime = cfgOptions.Key("DDNS_UPDATE_TIME").MustInt(3600)                // 自动更新的DDNS

		DoTCertFile = cfgOptions.Key("SERVER_DOT_CERT_FILE").MustString("")
		DoTCertKey = cfgOptions.Key("SERVER_DOT_CERT_KEY").MustString("")

		DoQCertFile = cfgOptions.Key("SERVER_DOQ_CERT_FILE").MustString("")
		DoQCertKey = cfgOptions.Key("SERVER_DOQ_CERT_KEY").MustString("")
		DoQ0RTT = cfgOptions.Key("SERVER_DOQ_0RTT").MustInt(0) // DoQ是否开启0-RTT [默认0 0=不启用 1=启用]

		SyncAllow = cfgOptions.Key("SYNC_ALLOW").MustInt(0)       // 服务器是否允许被同步 [0=不允许 1=允许]
		SyncServer = cfgOptions.Key("SYNC_SERVER").MustString("") // 设置被同步的服务器IP
		SyncUser = cfgOptions.Key("SYNC_USR").MustString("")      // 设置被同步的服务器账号
		SyncPassword = cfgOptions.Key("SYNC_PWD").MustString("")  // 设置被同步的服务器密码
	}

	AfterSetting() // 加载配置文件后进行一些初始化处理

	return nil
}

// validateTTLParams 验证 TTL 参数范围
func validateTTLParams() {
	// 验证 CfgDnsTtlDynamic 范围 (最小 60 秒，最大 86400 秒)
	if CfgDnsTtlDynamic < 60 {
		CfgDnsTtlDynamic = 60
		system.DNSLog.Warning("DNS_TTL_DYNAMIC 设置过小，已自动调整为 60 秒")
	}
	if CfgDnsTtlDynamic > 86400 {
		CfgDnsTtlDynamic = 86400
		system.DNSLog.Warning("DNS_TTL_DYNAMIC 设置过大，已自动调整为 86400 秒 (24 小时)")
	}

	// 验证 CfgDnsTtlFixed 范围 (最小 1 秒，最大 3600 秒)
	if CfgDnsTtlFixed < 1 {
		CfgDnsTtlFixed = 1
		system.DNSLog.Warning("DNS_TTL_FIXED 设置过小，已自动调整为 1 秒")
	}
	if CfgDnsTtlFixed > 3600 {
		CfgDnsTtlFixed = 3600
		system.DNSLog.Warning("DNS_TTL_FIXED 设置过大，已自动调整为 3600 秒")
	}

	// SwitchTTLAutoDynamic == 1 如果开启自动TTL权重
	// 验证 SwitchTTLAutoWeightTime 范围 (最小 5 秒，最大 3600 秒)
	if SwitchTTLAutoWeightTime < 5 {
		SwitchTTLAutoWeightTime = 5
		system.DNSLog.Warning("DNS_TTL_WEIGHT_TIME 设置过小，已自动调整为 5 秒")
	}
	if SwitchTTLAutoWeightTime > 3600 {
		SwitchTTLAutoWeightTime = 3600
		system.DNSLog.Warning("DNS_TTL_WEIGHT_TIME 设置过大，已自动调整为 3600 秒")
	}

	// 验证上游超时参数
	if CfgUpstreamDnsTimeout < 100 {
		CfgUpstreamDnsTimeout = 100
		system.DNSLog.Warning("UPSTREAM_TIMEOUT 设置过小，已自动调整为 100ms")
	}
	if CfgUpstreamDnsTimeout > 10000 {
		CfgUpstreamDnsTimeout = 10000
		system.DNSLog.Warning("UPSTREAM_TIMEOUT 设置过大，已自动调整为 10000ms")
	}
}

func SetRootServers() { // 设置根服务器列表
	// 不使用a、l根服务器
	// https://www.internic.net/domain/named.root
	RootServers = []string{
		//"a.root-servers.net", // Verisign, Inc.
		"b.root-servers.net", // University of Southern California, Information Sciences Institute
		"c.root-servers.net", // Cogent Communications
		"d.root-servers.net", // University of Maryland
		"e.root-servers.net", // NASA (Ames Research Center)
		"f.root-servers.net", // Internet Systems Consortium, Inc.
		"g.root-servers.net", // US Department of Defense (NIC)
		"h.root-servers.net", // US Army (Research Lab)
		"i.root-servers.net", // Netnod
		"j.root-servers.net", // Verisign, Inc.
		"k.root-servers.net", // RIPE NCC
		//"l.root-servers.net", // ICANN
		"m.root-servers.net", // WIDE Project
	}
}

func AfterSetting() { // 加载配置文件后进行一些初始化处理

	PQCSwitch() // 实验性PQC

	SetRootServers() // 设置根服务器列表

	// 使用新函数处理四种服务地址
	CfgUDPAddress = processServiceAddresses(tmpUDPAddress) // DNS服务地址和端口
	CfgTCPAddress = processServiceAddresses(tmpTCPAddress) // TCP服务地址和端口
	CfgDoTAddress = processServiceAddresses(tmpDoTAddress) // DoT[TCP]服务地址和端口
	CfgDoQAddress = processServiceAddresses(tmpDoQAddress) // DoQ[UDP]服务地址和端口

	for _, tmpPTRServer := range strings.Split(OptPTRDNSList, ",") { //	上游PTR_DNS
		if net.ParseIP(tmpPTRServer) != nil {
			DnsPTRDNSList = append(DnsPTRDNSList, tmpPTRServer)
		}
	}

	// 验证各项参数范围
	validateTTLParams()

	// 判断哪些是有效的DNS服务器
	//DnsInternalList = strings.Split(OptInternalList, ",") //	上游DNS 以后做更严谨的判断 判断TCP、UDP、DoT、DoQ等地址类型
	//DnsAbroadList = strings.Split(OptAbroadList, ",")     //	上游DNS 以后做更严谨的判断 判断TCP、UDP、DoT、DoQ等地址类型
	DnsInternalList = system.GetDNSServerFromString(OptInternalList) //	上游DNS 以后做更严谨的判断 判断TCP、UDP、DoT、DoQ等地址类型
	DnsAbroadList = system.GetDNSServerFromString(OptAbroadList)     //	上游DNS 以后做更严谨的判断 判断TCP、UDP、DoT、DoQ等地址类型

	AdminUser = base64.StdEncoding.EncodeToString([]byte(CfgWebUser + ":" + CfgWebPass))

	// Bypass相关初始化（如果启用了bypass编译选项）
	afterSettingBypass()

	if !system.IsIPv4(CfgBlackIPv4) { // 如果是非IPv4则使用0.0.0.0
		CfgBlackIPv4 = "0.0.0.0"
	}
	if !system.IsIPv6(CfgBlackIPv6) { // 如果是非IPv6则使用::
		CfgBlackIPv6 = "::"
	}

	if strings.TrimSpace(CfgDohUrl) == "" || !system.IsValidString(CfgDohUrl) {
		CfgDohUrl = "/dns-query"
	}
	// 确保DoH URL以/开头
	if !strings.HasPrefix(CfgDohUrl, "/") {
		CfgDohUrl = "/" + CfgDohUrl
	}

	// 使用统一的ECS配置验证函数
	validatedEnable, validatedSubnet, _ := ValidateECSConfig(SwitchAddOPTECS, CfgOPTECSSubnet)
	SwitchAddOPTECS = validatedEnable
	CfgOPTECSSubnet = validatedSubnet

	// Roam插件的API MAIN_ROAM_WEB_API
	CfgRoamWEBAPI = "/api/get_roam"

	//// IP非法时不设置域前置IP
	//if !system.IsIPv4(SNIListenAddress) && !system.IsIPv6(SNIListenAddress) { // IPv4\IPv6漫游IP均非法时关闭域前置功能
	//	SNIListenAddress = ""
	//	SwitchBypassOpen = 0
	//}

	//SaveINITest()
}

func PQCSwitch() { // PQC开关
	// 核心逻辑：检查并注入 GODEBUG
	currentGoDebug := os.Getenv("GODEBUG")
	if CfgDoHOpenPQC == 0 && !strings.Contains(currentGoDebug, "tlsmlkem=0") {
		system.DNSLog.Warning(fmt.Sprintf("正在根据配置文件禁用PQC后量子加密支持..."))
		// 构建新的环境变量
		newEnv := os.Environ()
		if currentGoDebug == "" {
			newEnv = append(newEnv, "GODEBUG=tlsmlkem=0")
		} else {
			// 如果已有其他 GODEBUG 选项，则追加
			newEnv = append(newEnv, "GODEBUG="+currentGoDebug+",tlsmlkem=0")
		}
		// 重新启动当前程序
		cmd := exec.Command(os.Args[0], os.Args[1:]...)
		cmd.Env = newEnv
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		cmd.Stdin = os.Stdin

		if err := cmd.Run(); err != nil {
			system.DNSLog.Warning(fmt.Sprintf("重启程序失败: %v", err))
		}
		os.Exit(0) // 退出原始进程
	}
	// 检查 PQC 是否处于活动状态
	if strings.Contains(os.Getenv("GODEBUG"), "tlsmlkem=0") {
		system.DNSLog.Warning(fmt.Sprintf("已禁用PQC后量子加密(X25519+ML-KEM)"))
	}
}

// ValidateECSConfig 验证ECS配置的合法性
func ValidateECSConfig(enableECS int, ecsSubnet string) (validEnable int, validSubnet string, errMsg string) {
	if enableECS == 1 {
		if ecsSubnet == "" {
			// ECS子网为空时关闭ECS功能
			return 0, "", "ECS子网IP为空，已自动关闭ECS功能"
		} else if net.ParseIP(ecsSubnet) == nil {
			// ECS子网IP不合法时关闭ECS功能
			return 0, "", fmt.Sprintf("ECS子网IP非法: %s 已自动关闭ECS功能", ecsSubnet)
		}
		// ECS配置合法
		return 1, ecsSubnet, ""
	}
	// ECS功能未启用
	return 0, "", ""
}

// processServiceAddresses 处理服务地址，验证IP:端口格式并过滤本地回环地址
func processServiceAddresses(addresses string) []string {
	var validAddresses []string
	for _, addr := range strings.Split(addresses, ",") {
		if tmpIP, _, ok := system.IsIPPort(addr); ok {
			if system.IsLocalOrLoopback(tmpIP) {
				validAddresses = append(validAddresses, addr)
			}
		}
	}
	return validAddresses
}

func GetIPPool(ipListStr string) IPPool {
	tmpList := strings.Split(ipListStr, ",")
	tmpPool := IPPool{}
	for _, ip := range tmpList {
		tmpIP := strings.TrimSpace(ip)
		if system.IsIPv4(tmpIP) {
			tmpPool.IPv4 = append(tmpPool.IPv4, tmpIP)
		} else if system.IsIPv6(tmpIP) {
			tmpPool.IPv6 = append(tmpPool.IPv6, tmpIP)
		} else {
			switch strings.ToUpper(tmpIP) {
			case "MY4":
				tmpPool.HasMY4 = true
			case "MY6":
				tmpPool.HasMY6 = true
			}
		}
	}
	return tmpPool
}

func NewOptimizedIPPool(src IPPool) *OptimizedIPPool {
	dest := &OptimizedIPPool{
		IPv4Map: make(map[string]struct{}),
		IPv6Map: make(map[string]struct{}),
		HasMY4:  src.HasMY4,
		HasMY6:  src.HasMY6,
	}
	for _, ip := range src.IPv4 {
		dest.IPv4Map[ip] = struct{}{}
	}
	for _, ip := range src.IPv6 {
		dest.IPv6Map[ip] = struct{}{}
	}
	return dest
}

func IsInIPPoolOptimized(ipAddr string, pool *OptimizedIPPool) bool { // 判断某IP在列表中
	if pool == nil {
		return false
	}
	// 特殊标记检查
	if pool.HasMY4 && ipAddr == MainAutoIPv4Abroad {
		return true
	}
	if pool.HasMY6 && ipAddr == MainAutoIPv6Abroad {
		return true
	}
	// 直接哈希查找 (不涉及 ParseIP)
	if _, ok := pool.IPv4Map[ipAddr]; ok {
		return true
	}
	if _, ok := pool.IPv6Map[ipAddr]; ok {
		return true
	}
	return false
}
