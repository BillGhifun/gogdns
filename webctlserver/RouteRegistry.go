package webctlserver

import (
	"GOGDNS/dnsconfig"
	"GOGDNS/system"
	"GOGDNS/webdoh"
	"fmt"
	"net/http"
	"path/filepath"

	"github.com/labstack/echo/v4"
)

// 2025-09-26 需要标准化、格式化API

func RouteRegistryMain() {

	mainWeb.Use(MainMiddleware)
	// 使用中间件函数 RouteRegistryNotFound() 当 404 时直接隐式跳转到文档站首页 https://billghifun.github.io/gogdns-docs/
	mainWeb.Use(RouteRegistryNotFound()) // 404 时自动跳转到首页

	// 使用初始设置中间件（检查是否已初始化，未初始化则只允许访问 setup.html）
	mainWeb.Use(InitialSetupMiddleware)

	// 初始化和设置相关 API（不需要认证）
	mainWeb.GET("/api/check_initial_setup", checkInitialSetup) // 检查系统是否已初始化
	mainWeb.POST("/api/initial_setup", initialSetup)           // 初始设置管理员账号

	mainWeb.GET("/auth", authCode) // 使用授权码来授权使用 DNS 服务器

	mainWeb.GET("/api/get_roam", getRoamList)

	mainWeb.GET("/api/get_ipv4", getServerIP4) // 获取服务器IPv4
	mainWeb.GET("/api/get_ipv6", getServerIP6) // 获取服务器IPv6

	b := mainWeb.Group("/api")
	b.Use(IPCtlMiddleware, AuthMiddleware)
	b.GET("/web_submit", webSubmit) // 认证页面

	// 获取信息
	b.GET("/status_server", serverStatus)          // 设置访问的路由
	b.GET("/status_switch", switchStatus)          // 设置访问的路由
	b.GET("/status_client", getQueryIPStat)        // IP 请求次数统计
	b.GET("/client_locations", getClientLocations) // 客户端地理位置信息（用于 3D 地球可视化）
	b.GET("/status_network_info", getNetwork)      // 获取网络配置信息
	b.GET("/cache_hit_top100", getCacheHitTop100)  // 缓存 Hit 榜 Top100
	b.GET("/qps_trend", getQPSTrend)               // QPS 趋势接口（最近 60 秒）
	// 客户端统计与曲线图
	b.GET("/get_client_list", getClientListData)
	b.GET("/get_client_chart", getClientChartData)

	// 分离的服务器状态端点
	b.GET("/status_counter", counterStatus)  // 计数器状态
	b.GET("/status_time", serverTime)        // 服务器时间
	b.GET("/status_chart", countChart)       // 统计图表数据
	b.GET("/system/config", getSystemConfig) // 系统配置信息

	// 系统操作
	b.GET("/system/restart", serverRestart)                    // 重启服务器
	b.GET("/system/cache_clear", webClearCache)                // 清除缓存
	b.GET("/system/refresh_ip_abroad", systemRetrieveIpAbroad) // 重新获得公网IP
	b.GET("/system/count_reset", countDel)                     // 重置计数器	// 2025-08-30 未加入到UI
	b.GET("/system/system_depend", showDepend)                 // 显示系统依赖
	// 系统更新
	b.GET("/system/check_update", checkUpdateOnly) // 仅检查更新
	b.GET("/system/execute_update", executeUpdate) // 执行更新（带实时进度）
	// 日志操作 系统日志/BypassTool日志数据
	b.GET("/system/log", logApi)
	// BypassTable链接统计表（如果启用了bypass编译选项）
	registerBypassRoutes(b)
	// 关闭指定 Bypass 连接
	b.GET("/system/sync_dns_data", doSync)  // 在主从服务器之间同步改写数据与设置
	b.POST("/system/sync_dns_data", doSync) // 在主从服务器之间同步改写数据与设置
	// 设置操作
	b.GET("/system/switch", setSwitch)   // 修改开关状态
	b.GET("/system/execute", cmdExecute) // 执行程序命令
	// 配置文件设置
	b.GET("/system/settings", systemSettings)  // 获取系统配置
	b.POST("/system/settings", systemSettings) // 设置系统配置

	// 规则操作 quickAdd以后合并
	b.GET("/rules/quick_add", quickAdd)      // 快速添加列表 漫游\黑名单
	b.GET("/rules/rule_load", ruleLoad)      // 读取文本文件
	b.POST("/rules/rule_update", ruleUpdate) // 修改文本文件
	b.GET("/hosts/external", hostsExternal)  // 外部Hosts操作
	// 阻止服务 加载\刷新\设置状态
	b.GET("/group_black", groupBlack)
	b.POST("/group_black", groupBlack)

	// 工具
	b.GET("/tools/dns_tools", getAnalyzer)  // dns analyzer
	b.GET("/tools/sni_test", getSNIStatus)  // sni tester
	b.GET("/tools/arp_table", showARPTable) // 客户端面板 ARP4\ARP6 客户列表

	// 客户端配置
	b.GET("/client_cfg/get_client_lst", clientGetLst)        // 获取客户端配置列表
	b.GET("/client_cfg/get_client_cfg", clientGetCfg)        // 获取客户端配置
	b.POST("/client_cfg/client_cfg_create", clientCfgCreate) // 创建客户端配置
	b.POST("/client_cfg/client_cfg_edit", clientCfgEdit)     // 编辑客户端配置
	b.POST("/client_cfg/client_cfg_del", clientCfgDel)       // 删除客户端配置
	//b.POST("/client_cfg/client_cfg_edit", clientCfgEdit) // 编辑客户端配置文件

	// 下载文件 CRT证书\IOS-DoT配置文件\IOS-DoT配置文件
	b.GET("/download", downloadFile) // 下载文件

	// 历史记录操作
	b.GET("/history/search", getHistoryHTML) // 历史记录查询
	b.GET("/history/del", historyDel)        // 清空历史记录

	if dnsconfig.SwitchIntegratedDoH == 1 { // SERVER_DOH_INTEGRATED 是否集成到Web服务 [默认0 0=独立端口 1=集成到Web端口]
		// 2026-02-26 使用配置文件参数合并DoH路由
		// 注册主路由 注册DoH
		dohGroup := mainWeb.Group("/doh")
		webdoh.RouteRegistryDoH(dohGroup)
		system.DNSLog.Info(fmt.Sprintf("已将DoH路由聚合到WEB控制台"))
	}

	rootWeb := mainWeb.Group("/*") // 必须"/*"
	rootWeb.Use(IPCtlMiddleware)

	var tmpWEBUI string
	if dnsconfig.SwitchDebugWeb == 1 { // 用于WEB目录调试 1=打开DEBUG 0=关闭 [默认=0]
		tmpWEBUI = dnsconfig.CfgDebugWebPath
		if tmpWEBUI == "" {
			tmpWEBUI = "www" // 不要带 ./，交给 filepath 处理
		}
	} else {
		tmpWEBUI = "www"
	}

	webPath := filepath.Join(system.MainWorkstationPath, tmpWEBUI)

	// --- 情况 A: 访问物理磁盘上的 webui 文件夹 ---
	// 访问 URL: /webui/config.json -> 实际指向: 磁盘 path/to/webui/config.json
	webuiDirPath := filepath.Join(webPath, "webui")
	mainWeb.Static("/webui", webuiDirPath)

	// --- 情况 B: 访问具体的物理配置文件 ---
	// 访问 URL: /config/config.json -> 实际指向: 磁盘 path/to/config/config.json
	configFilePath := filepath.Join(webPath, "config", "config.json")
	mainWeb.File("/config/config.json", configFilePath)

	if dnsconfig.SwitchDebugWeb == 1 { // 使用调试目录
		// 使用外部目录
		//if _, err := os.Stat(fullPath); err == nil {
		// 使用外部目录（调试模式且目录存在）
		rootWeb.Static("/", filepath.Join(system.MainWorkstationPath, tmpWEBUI))
	} else {
		// 使用内置目录
		//// 建议直接使用 Echo 的封装，而不是 WrapHandler，这样性能更好且更符合 Echo 风格
		//assetHandler := http.FileServer(StaticAssets("/www/"))
		//rootWeb.GET("/", echo.WrapHandler(assetHandler))

		fs := StaticAssets("/www/")
		assetHandler := http.FileServer(fs)
		// 使用匿名中间件拦截目录访问
		rootWeb.GET("/*", func(c echo.Context) error {
			// 获取请求路径
			p := c.Param("*")
			// 尝试打开路径查看是否为目录
			file, err := fs.Open(p)
			if err == nil {
				defer file.Close()
				stat, _ := file.Stat()
				// 核心逻辑：如果是目录，且不是根目录，且没有 index.html，则拒绝访问
				if stat.IsDir() {
					// 检查 index.html 是否存在
					indexPath := filepath.Join(p, "index.html")
					if _, errIndex := fs.Open(indexPath); errIndex != nil {
						return echo.ErrNotFound // 或者返回 ErrForbidden
					}
				}
			}
			// 正常的静态文件请求交给原生的 assetHandler
			err = echo.WrapHandler(assetHandler)(c)
			if err != nil {
				return err
			}
			return nil
		})
	}

}
