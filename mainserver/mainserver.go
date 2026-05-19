package mainserver

import (
	"GOGDNS/database"
	"GOGDNS/dnsconfig"
	"GOGDNS/dnsinit"
	"GOGDNS/nettools"
	"GOGDNS/releasefile"
	"GOGDNS/rulefile"
	"GOGDNS/rulefilter"
	"GOGDNS/statistics"
	"GOGDNS/system"
	"fmt"
	"os"
	"sync"
	"time"
)

// 速记与参考:
// https://taoshu.in/
// https://fast.v2ex.com/t/943316
// https://rce.moe/2022/06/05/cdnlookup/

func StartGOGDNS() {
	//startTime := time.Now()
	dnsconfig.ServerRestartTime = time.Now() // 程序当前启动耗时

	system.GetRootPath() // 先得到程序目录

	// 首次运行先向指定文件夹释放运行所需配置文件
	// 先检查文件或文件夹是否存在
	// Config.ini /group /config /www /cert /db
	err := releasefile.CheckFolders()
	if err != nil {
		system.DNSLog.Error("检查并创建运行所需的文件夹失败!", err.Error())
		os.Exit(4) // 指定配置文件时发生错误 文件可能不存在
	}

	err = releasefile.ExtractWorkstation()
	if err != nil {
		system.DNSLog.Error("释放运行所需的配置文件失败!", err.Error())
		os.Exit(6) // 指定配置文件时发生错误 文件可能不存在
	}

	// 启动参数设置--debug-web 释放web数据进行前端调试
	/////////////////////////////////////////////////////////////////
	if *system.MainCmdFlags.DebugWeb { // 释放WEB静态数据
		err = releasefile.ExtractWeb() // 检查是否有www文件夹
		if err != nil {
			system.DNSLog.Error("释放WEB数据失败!", err.Error())
			//os.Exit(5) // 指定配置文件时发生错误 文件可能不存在
		} else {
			system.DNSLog.Info("释放WEB数据完毕!")
		}
	}
	//////////////////////////////////////////////////////////////////

	// CMD命令行与INI配置文件解析器
	// 读取INI配置文件
	err = dnsconfig.InitSetting(*system.MainCmdFlags.Cfg) // 读取INI配置文件
	if err != nil {
		// 读取配置文件发生错误 , err <---此时还未启用日志记录功能
		system.DNSLog.Error(err.Error())
		os.Exit(8002) // 指定配置文件时发生错误 文件可能不存在
		// 实际上可以脱离INI运行，因为已经预设置了变量的初始值
	} // 命令行或INI配置文件中 首选配置服务器参数

	if dnsconfig.CfgLogEnable == 1 { // 使用日志
		system.DNSLog.LogOpen = true
	} else {
		system.DNSLog.LogOpen = false
	}
	//if os.Getenv("DEBUG") != "" { // 非调试环境
	if dnsconfig.CfgLogLevel == -1 { // -1=PDebug
		// 调试时使用
		system.DNSLog.PrintDebugInfo = true
	}

	system.DNSLog.LogWriteLevel = dnsconfig.CfgLogLevel // 设置日志记录级别
	system.DNSLog.SetLogPath("log", "log.txt")          // 设置日志文件路径和日志文件名
	system.DNSLog.Info(fmt.Sprintf("日志级别: %d", system.DNSLog.LogWriteLevel))

	system.RunScript(dnsconfig.CfgInitScript) // 程序启动时运行的脚本 dnsconfig.CfgInitScript

	// ========== 并行启动：不依赖关系的任务可以并发 ==========
	var wg sync.WaitGroup

	// 获取本地IP
	nettools.GetIPLocal()

	// 加载IP定位数据库
	wg.Add(1)
	go func() {
		defer wg.Done()
		statistics.LoadDistanceDB() // 如果启用了功能则加载ip2location-go数据库
	}()

	// 加载MAC厂商数据库
	wg.Add(1)
	go func() {
		defer wg.Done()
		database.LoadMACDB() // 加载MAC厂商数据库
	}()

	// 加载全部数据库
	database.LoadDatabase() // 加载全部数据库相关内容 包括初始化和装载数据等

	// 加载分组改写列表
	wg.Add(1)
	go func() {
		defer wg.Done()
		rulefilter.InitGroupRewrite() // 加载分组改写列表
	}()

	// 得到根数据
	wg.Add(1)
	go func() {
		defer wg.Done()
		nettools.GetRootMsg() // 得到根数据
	}()

	// GFWList列表初始化
	wg.Add(1)
	go func() {
		defer wg.Done()
		nettools.InitGFWListFilter() // GFWList列表初始化
	}()

	// 读取各项改写的文本文件
	wg.Add(1)
	go func() {
		defer wg.Done()
		rulefile.LoadConfig() // 读取各项改写的文本文件
	}()

	// 等待所有异步任务完成
	wg.Wait()

	statistics.StartTicker() // 启动各项计时器

	dnsinit.ServerStart() // DNS各项服务启动

	// Bypass启动（如果启用了bypass编译选项）
	startBypass()

	go nettools.AutoUpdateDDNS() // DDNS

	go nettools.GetAbroadIP(0) // 得到本机IPv4地址
	go nettools.GetAbroadIP(1) // 得到本机IPv6地址

	//system.DNSLog.Info(fmt.Sprintf("主程序启动耗时: %d ms", time.Since(startTime).Milliseconds()))
}

func ProgramStart() { // 程序启动
	dnsconfig.ServerFirstStartTime = time.Now()
	dnsconfig.MainMonitorLoadTime = dnsconfig.ServerFirstStartTime.Unix() // 记录程序启动时间
	system.Start()                                                        // 程序初始化
	StartGOGDNS()                                                         // 主启动
}
