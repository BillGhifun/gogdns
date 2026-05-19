//go:build nobypass
// +build nobypass

package dnsconfig

// Bypass相关变量声明（未启用bypass编译选项时）

var CfgRoamIp string           // 漫游IP
var SrvRoamIp *OptimizedIPPool //IPPool // 漫游IP列表

var CfgSNIAddr string           // SNI域前置分流改写目标地址[多个以逗号分隔]
var SrvSNIAddr *OptimizedIPPool //IPPool // SNI域前置分流改写目标地址[多个以逗号分隔]

var CfgBypassAddr string   // 设置本机Bypass服务地址[多个以逗号分隔]
var SrvBypassAddr []string // 设置本机Bypass服务地址[多个以逗号分隔]

var CfgBypassDNS string     // 本地Bypass漫游时使用的Proxy查询DNS
var CfgBypassPreferIPv6 = 0 // BYPASS_PREFER_IPV6 内部查询是否优先使用解析出的IPV6 [默认0 1=优先使用IPV6]

var CfgBypassRoamAddr string // 本地Bypass漫游时使用的Proxy地址
var CfgBypassRoamUsr string  // 本地Bypass漫游时使用的Proxy用户名
var CfgBypassRoamPwd string  // 本地Bypass漫游时使用的Proxy密码

var SNICertFile string
var SNICertKey string

var SwitchBypassOpen = 0           // 是否启用SNIBypass 0=不启用 1=启用 [默认0 不启用]
var SwitchBypassLoopbackCheck = 1  // 是否对客户端IP进行本地回环检查 0=不使用 1=使用 [默认1 使用] 本地使用时设为0
var SwitchSNIBypassList = 0        // 启用SNI域前置改写列表 0=不启用 1=启用 [默认0 不启用]
var SwitchSNILog = 0               // #是否记录SNIBypass的debug日志 0=不记录 1=记录 [默认0 不记录]
var SwitchRoam = 0                 // 漫游开关 1=使用 0=不使用 [默认0]
var SwitchRoamHTTPSRecord = 0      // 使用HTTPS记录实现漫游功能开关 1=使用 0=不使用 [默认0] 【实验性】
var SwitchRoamHTTPSAlways = 0      // 在任何情况下都返回HTTPS记录，CFG_ROAM_HTTPS_ENABLE关闭时失效 1=启用 0=不启用 [默认0]
var SwitchRoamHTTPSPort uint = 443 // 指定HTTPS记录使用的端口
var CfgCnameRewrite = 0            // 是否使用实验性CNAME改写功能 [0=不使用 1=使用 默认0] 【实验性】
var SwitchCollectorBypass = 0      // 是否启用实验性SNI与漫游鉴别收集器
var SwitchCollectorSyncBypass = 0  // 实验性SNI与漫游鉴别收集器的模式 [0=异步 1=同步 默认0]【实验性】注：开启后某些情况下会造成最高500ms(以固定设置值为准)的延迟
var SwitchCollectorSNIOpen = 0     // 是否启用实验性自动SNI鉴别收集器列表 [0=不使用 1=使用 默认0] 【实验性】
var SwitchCollectorBlockedOpen = 0 // 是否启用实验性自动漫游鉴别收集器列表 [0=不使用 1=使用 默认0] 【实验性】
