package webctlserver

import (
	"GOGDNS/dnsconfig"
	"GOGDNS/dnsfunc"
	"GOGDNS/querydns"
	"GOGDNS/system"
	"GOGDNS/upstream"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/labstack/echo/v4"
)

// ConfigStruct 定义了完整的配置参数结构体
type ConfigStruct struct {
	ServiceConfig        ServiceConfig        `json:"service_config"`        // 服务配置
	UpstreamDNS          UpstreamDNS          `json:"upstream_dns"`          // 上游DNS配置
	CacheSettings        CacheSettings        `json:"cache_settings"`        // 缓存设置
	ECSSetting           ECSSetting           `json:"ecs_setting"`           // ECS设置
	PollutionDefense     PollutionDefense     `json:"pollution_defense"`     // 污染防御
	ExperimentalSettings ExperimentalSettings `json:"experimental_settings"` // 实验性设置
}

// ServiceConfig 服务配置结构体
type ServiceConfig struct {
	UDPConfig   string `json:"udp_config"`   // UDP服务配置
	TCPConfig   string `json:"tcp_config"`   // TCP服务配置
	DOTConfig   string `json:"dot_config"`   // DoT服务配置
	DOQConfig   string `json:"doq_config"`   // DoQ服务配置
	DOHEnabled  bool   `json:"doh_enabled"`  // DoH服务启用状态
	DOH3Enabled bool   `json:"doh3_enabled"` // DoH3服务启用状态
	DOHRoute    string `json:"doh_route"`    // DoH路由配置
}

// UpstreamDNS 上游DNS配置结构体
type UpstreamDNS struct {
	AbroadConfig    string `json:"abroad_config"`    // 国外DNS配置
	InternalConfig  string `json:"internal_config"`  // 国内DNS配置
	UpstreamTimeout int64  `json:"upstream_timeout"` // 上游超时时间
}

// CacheSettings 缓存设置结构体
type CacheSettings struct {
	EnableCache                 bool  `json:"enable_cache"`                    // 启用缓存
	EnableOptimisticCache       bool  `json:"enable_optimistic_cache"`         // 启用乐观缓存
	AutoDeleteExpiredCacheCycle int64 `json:"auto_delete_expired_cache_cycle"` // 自动删除过期缓存周期
	DynamicTTL                  int64 `json:"dynamic_ttl"`                     // 动态TTL
	FixedTTL                    int64 `json:"fixed_ttl"`                       // 固定TTL
	AutoDynamicTTLWeight        bool  `json:"auto_dynamic_ttl_weight"`         // 启用自动动态TTL权重
	AutoDynamicTTLWeightSingle  int64 `json:"auto_dynamic_ttl_weight_single"`  // 自动动态TTL权重单值
}

// ECSSetting ECS设置结构体
type ECSSetting struct {
	EnableECS       bool   `json:"enable_ecs"`        // 启用ECS
	CustomECSSubnet string `json:"custom_ecs_subnet"` // 自定义ECS子网
}

// PollutionDefense 污染防御结构体
type PollutionDefense struct {
	HoneypotProbe                bool `json:"honeypot_probe"`                 // 诱饵探测
	GFWListPollite               bool `json:"gfw_list_pollite"`               // GFW列表
	ExperimentalPollutionDefense bool `json:"experimental_pollution_defense"` // 实验性防污染
	TCPSegmentation              bool `json:"tcp_segmentation"`               // TCP分段
}

// ExperimentalSettings 实验性设置结构体
type ExperimentalSettings struct {
	ExperimentalSNIRoamingCollector     bool `json:"experimental_sni_roaming_collector"`      // 实验性SNI与漫游鉴别收集器
	SyncExperimentalSNIRoamingCollector bool `json:"sync_experimental_sni_roaming_collector"` // 同步的实验性SNI与漫游鉴别收集器
	ExperimentalPollutionIPCollector    bool `json:"experimental_pollution_ip_collector"`     // 实验性污染IP收集器
	ExperimentalSNICollectorList        bool `json:"experimental_sni_collector_list"`         // 实验性SNI鉴别收集器列表
	ExperimentalRoamingCollectorList    bool `json:"experimental_roaming_collector_list"`     // 实验性漫游鉴别收集器列表
}

// 获取服务配置
//func GetServiceConfig() ServiceConfig { // 服务设置参数结构体
//	serviceConfig := ServiceConfig{
//		UDPEnabled:  false,
//		UDPConfig:   strings.Join(dnsconfig.ServerListUDP, "\n"),
//		TCPEnabled:  false,
//		TCPConfig:   strings.Join(dnsconfig.ServerListTCP, "\n"),
//		DOTEnabled:  false,
//		DOTConfig:   strings.Join(dnsconfig.ServerListDoT, "\n"),
//		DOQEnabled:  false,
//		DOQConfig:   strings.Join(dnsconfig.ServerListDoQ, "\n"),
//		DOHEnabled:  false,
//		DOHRoute:    "",
//		DOH3Enabled: false,
//		DOH3Route:   "",
//	}
//	return serviceConfig
//}

func GetServiceConfig() ServiceConfig { // 服务设置参数结构体
	serviceConfig := ServiceConfig{
		UDPConfig:   strings.Join(dnsconfig.CfgUDPAddress, "\n"),
		TCPConfig:   strings.Join(dnsconfig.CfgTCPAddress, "\n"),
		DOTConfig:   strings.Join(dnsconfig.CfgDoTAddress, "\n"),
		DOQConfig:   strings.Join(dnsconfig.CfgDoQAddress, "\n"),
		DOHEnabled:  system.IntToBool(dnsconfig.SwitchDnsQueryDoH),
		DOH3Enabled: system.IntToBool(dnsconfig.SwitchDnsQueryDoH3),
		DOHRoute:    dnsconfig.CfgDohUrl,
	}
	return serviceConfig
}

func GetUpstreamConfig() UpstreamDNS { // 上游DNS参数结构体
	upstreamConfig := UpstreamDNS{
		AbroadConfig:    strings.Join(dnsconfig.DnsAbroadList, "\n"),
		InternalConfig:  strings.Join(dnsconfig.DnsInternalList, "\n"),
		UpstreamTimeout: dnsconfig.CfgUpstreamDnsTimeout,
	}
	return upstreamConfig
}

func GetCacheConfig() CacheSettings { // 缓存设置参数结构体
	cacheConfig := CacheSettings{
		EnableCache:                 system.IntToBool(dnsconfig.SwitchDnsCache),
		EnableOptimisticCache:       system.IntToBool(dnsconfig.SwitchCacheOptimize),
		AutoDeleteExpiredCacheCycle: dnsconfig.CfgCacheDatabaseDel,
		DynamicTTL:                  dnsconfig.CfgDnsTtlDynamic,
		FixedTTL:                    dnsconfig.CfgDnsTtlFixed,
		AutoDynamicTTLWeight:        system.IntToBool(dnsconfig.SwitchTTLAutoDynamic),
		AutoDynamicTTLWeightSingle:  dnsconfig.SwitchTTLAutoWeightTime,
	}
	return cacheConfig
}

func GetECSConfig() ECSSetting { // ECS设置参数结构体
	ecsConfig := ECSSetting{
		EnableECS:       system.IntToBool(dnsconfig.SwitchAddOPTECS),
		CustomECSSubnet: dnsconfig.CfgOPTECSSubnet,
	}
	return ecsConfig
}

func getPollutionSetting() bool { // 诱饵探测次数
	// CfgPolluteTimes 如果是0则关闭 如果大于0则为探测次数
	//POLLUTE_BAIT_LEVEL          = 2
	//POLLUTE_BAIT_DNS            = 78.78.78.78	// 诱饵探测IP
	//POLLUTE_BAIT_TIMEOUT        = 40	// 探测超时
	if dnsconfig.CfgPolluteBaitLevel > 0 {
		return true
	}
	return false
}

// GetPollutionConfig 2026-03-22 需要重构
func GetPollutionConfig() PollutionDefense { // 污染防御参数结构体
	ecsConfig := PollutionDefense{
		HoneypotProbe:                getPollutionSetting(),
		GFWListPollite:               system.IntToBool(dnsconfig.CfgGFWListMode),      // 以后添加参数 CfgGFWListURL
		ExperimentalPollutionDefense: system.IntToBool(dnsconfig.CfgPolluteTailLevel), // 新型污染探测
		TCPSegmentation:              false,                                           // 暂未启用 注:需设置上游国外TCP服务器时才可使用
	}
	return ecsConfig
}

func GetExperimentalConfig() ExperimentalSettings { // 实验性设置参数结构体
	experimentalConfig := ExperimentalSettings{
		ExperimentalSNIRoamingCollector:     system.IntToBool(dnsconfig.SwitchCollectorBypass),
		SyncExperimentalSNIRoamingCollector: system.IntToBool(dnsconfig.SwitchCollectorSyncBypass),
		ExperimentalPollutionIPCollector:    system.IntToBool(dnsconfig.SwitchCollectorPollute),
		ExperimentalSNICollectorList:        system.IntToBool(dnsconfig.SwitchCollectorSNIOpen),
		ExperimentalRoamingCollectorList:    system.IntToBool(dnsconfig.SwitchCollectorBlockedOpen),
	}
	return experimentalConfig
}

func GetINIConfig() ConfigStruct {
	mainConfig := ConfigStruct{
		ServiceConfig:        GetServiceConfig(),      // 这里初始化服务配置结构体字段
		UpstreamDNS:          GetUpstreamConfig(),     // 这里初始化上游DNS结构体字段
		CacheSettings:        GetCacheConfig(),        // 这里初始化缓存设置结构体字段
		ECSSetting:           GetECSConfig(),          // 这里初始化ECS设置结构体字段
		PollutionDefense:     GetPollutionConfig(),    // 这里初始化污染防御结构体字段
		ExperimentalSettings: GetExperimentalConfig(), // 这里初始化实验性设置结构体字段
	}
	return mainConfig
}

//func GetINIConfig() ConfigStruct {
//	config := ConfigStruct{
//		ServiceConfig: ServiceConfig{
//			// 这里初始化服务配置结构体字段
//		},
//		UpstreamDNS: UpstreamDNS{
//			// 这里初始化上游DNS结构体字段
//		},
//		CacheSettings: CacheSettings{
//			// 这里初始化缓存设置结构体字段
//		},
//		ECSSetting: ECSSetting{
//			// 这里初始化ECS设置结构体字段
//		},
//		PollutionDefense: PollutionDefense{
//			// 这里初始化污染防御结构体字段
//		},
//		ExperimentalSettings: ExperimentalSettings{
//			// 这里初始化实验性设置结构体字段
//		},
//	}
//	return config
//}

// 获取系统配置与设置系统配置
func systemSettings(c echo.Context) error {
	switch c.Request().Method {
	case "GET": // 主动与从服务器执行同步
		// 以分组形式按组返回参数JSON或直接返回全部参数到JSON
		//tn := c.QueryParam("name")
		//tv := c.QueryParam("switch")
		marshalJson, err := json.Marshal(GetINIConfig())
		if err != nil {
			//return err
			return c.String(http.StatusOK, "OK") // 这里应该返回错误或403或500
		}
		// 添加bypass编译状态
		response := map[string]interface{}{
			"config":         string(marshalJson),
			"bypass_enabled": IsBypassEnabled(),
		}
		responseJson, _ := json.Marshal(response)
		//system.DNSLog.Warning("与" + tmpSyncServer + "/完成数据同步!")
		return c.String(http.StatusOK, string(responseJson))
	case "POST": // 得到主服务器传送过来的同步数据
		// 得到参数后先测试再设置保存到配置文件中，如果测试没有通过则不设置到配置文件中，并在前端提示设置失败

		//tmpData := c.FormValue("data") // 同步的数据内容
		//strData := []byte(tmpData)     // 将保存的字符串转换为字节流 把数据写入TXT
		//tmpID := c.FormValue("id")     // 同步内容 ID=0 设置 ID=1 改写数据
		//
		//syncName, err := system.GetRuleName(tmpID)
		//if err != nil {
		//	return c.String(http.StatusOK, fmt.Sprintf("同步规则时出错: %s", err.Error()))
		//}
		//cfgFileName := system.MainListsPath + syncName + ".txt"
		//err = os.WriteFile(cfgFileName, strData, 0777) // 保存到文件
		//if err != nil {
		//	return c.String(http.StatusNotFound, "同步时发生错误:ID[ID="+tmpID+"]:"+err.Error())
		//}
		//ReadMultipleConfigTXT(syncName) // 重载各项列表
		//return c.String(http.StatusOK, syncName+"数据同步成功!")

		//case "POST":
		// 读取请求体中的JSON数据
		reqBody, err := io.ReadAll(c.Request().Body)
		if err != nil {
			return c.JSON(http.StatusBadRequest, map[string]interface{}{
				"success": false,
				"message": "读取请求数据失败: " + err.Error(),
			})
		}

		err = checkSetValue(reqBody)
		if err != nil {
			return c.JSON(http.StatusBadRequest, map[string]interface{}{
				"success": false,
				"message": "配置验证失败: " + err.Error(),
			})
		}

		return c.JSON(http.StatusOK, map[string]interface{}{
			"success": true,
			"message": "配置已成功接收并保存",
		})

	default:
		return c.String(http.StatusOK, "Unknown")
	}
}

func checkSetValue(reqBody []byte) error { // 检查传来的设置值
	// 创建一个变量来存储解析后的数据
	var configData ConfigStruct
	// 解析JSON数据
	if err := json.Unmarshal(reqBody, &configData); err != nil {
		return fmt.Errorf("解析JSON数据失败: %s", err)
	}
	// 得到参数后先测试再设置保存到配置文件中，如果测试没有通过则不设置到配置文件中，并在前端提示设置失败
	// 打印所有值
	//system.DNSLog.Info("接收到的配置数据:")
	// 服务配置
	if isValid, errAddr := system.IsRemoteIPPort(parseSrvAddr(configData.ServiceConfig.UDPConfig)); !isValid {
		return fmt.Errorf("UDP服务监听地址 %s 非法", errAddr)
	}

	if isValid, errAddr := system.IsRemoteIPPort(parseSrvAddr(configData.ServiceConfig.TCPConfig)); !isValid {
		return fmt.Errorf("TCP服务监听地址 %s 非法", errAddr)
	}

	if isValid, errAddr := system.IsRemoteIPPort(parseSrvAddr(configData.ServiceConfig.DOTConfig)); !isValid {
		return fmt.Errorf("DoT服务监听地址 %s 非法", errAddr)
	}

	if isValid, errAddr := system.IsRemoteIPPort(parseSrvAddr(configData.ServiceConfig.DOQConfig)); !isValid {
		return fmt.Errorf("DoQ服务监听地址 %s 非法", errAddr)
	}

	//system.DNSLog.Info(fmt.Sprintf("UDP Enabled: %v", configData.ServiceConfig.UDPEnabled))
	//system.DNSLog.Info(fmt.Sprintf("UDP Config: %s", configData.ServiceConfig.UDPConfig))
	//system.DNSLog.Info(fmt.Sprintf("TCP Enabled: %v", configData.ServiceConfig.TCPEnabled))
	//system.DNSLog.Info(fmt.Sprintf("TCP Config: %s", configData.ServiceConfig.TCPConfig))
	//system.DNSLog.Info(fmt.Sprintf("DOT Enabled: %v", configData.ServiceConfig.DOTEnabled))
	//system.DNSLog.Info(fmt.Sprintf("DOT Config: %s", configData.ServiceConfig.DOTConfig))
	//system.DNSLog.Info(fmt.Sprintf("DOQ Enabled: %v", configData.ServiceConfig.DOQEnabled))
	//system.DNSLog.Info(fmt.Sprintf("DOQ Config: %s", configData.ServiceConfig.DOQConfig))

	//system.DNSLog.Info(fmt.Sprintf("DOH Enabled: %v", configData.ServiceConfig.DOHEnabled))
	//system.DNSLog.Info(fmt.Sprintf("DOH Route: %s", configData.ServiceConfig.DOHRoute))
	//system.DNSLog.Info(fmt.Sprintf("DOH3 Enabled: %v", configData.ServiceConfig.DOH3Enabled))
	//system.DNSLog.Info(fmt.Sprintf("DOH3 Route: %s", configData.ServiceConfig.DOH3Route))

	// 上游DNS配置
	sAddr, err := checkServerArray(parseSrvAddr(configData.UpstreamDNS.AbroadConfig))
	if err != nil {
		return fmt.Errorf("ABROAD上游DNS %s", sAddr)
	}
	sAddr, err = checkServerArray(parseSrvAddr(configData.UpstreamDNS.InternalConfig))
	if err != nil {
		return fmt.Errorf("INTERNAL上游DNS %s", sAddr)
	}
	// 检查 UpstreamTimeout 是否在 0 到 15000 范围内（不包含15000）
	timeout := configData.UpstreamDNS.UpstreamTimeout
	if !isInClosedRange(timeout, 1, 15000) {
		return fmt.Errorf("上游DNS超时时间必须大于等于1且小于等于15000，当前值: %d", timeout)
	}

	//system.DNSLog.Info(fmt.Sprintf("Abroad Config: %s", configData.UpstreamDNS.AbroadConfig))
	//system.DNSLog.Info(fmt.Sprintf("Internal Config: %s", configData.UpstreamDNS.InternalConfig))
	//system.DNSLog.Info(fmt.Sprintf("Upstream Timeout: %d", configData.UpstreamDNS.UpstreamTimeout))

	// 缓存设置
	timeout = configData.CacheSettings.AutoDeleteExpiredCacheCycle
	if !isInClosedRange(timeout, 3600, 2592000) {
		return fmt.Errorf("自动删除过期缓存间隔时间必须大于等于3600(1小时)且小于等于2592000(30天)，当前值: %d", timeout)
	}
	timeout = configData.CacheSettings.DynamicTTL
	if !isInClosedRange(timeout, 0, 864000) {
		return fmt.Errorf("动态TTL值(TTL范围)必须大于等于0且小于等于864000(10天)，当前值: %d", timeout)
	}
	timeout = configData.CacheSettings.FixedTTL
	if !isInClosedRange(timeout, 0, 2592000) {
		return fmt.Errorf("固定TTL必须大于等于0且小于等于864000(10天)，当前值: %d", timeout)
	}
	timeout = configData.CacheSettings.AutoDynamicTTLWeightSingle
	if !isInClosedRange(timeout, 0, 2592000) {
		return fmt.Errorf("自动动态TTL权重单值必须大于等于0且小于等于3600(1小时)，当前值: %d", timeout)
	}

	//system.DNSLog.Info(fmt.Sprintf("Enable Cache: %v", configData.CacheSettings.EnableCache))
	//system.DNSLog.Info(fmt.Sprintf("Enable Optimistic Cache: %v", configData.CacheSettings.EnableOptimisticCache))
	//system.DNSLog.Info(fmt.Sprintf("Auto Delete Expired Cache Cycle: %d", configData.CacheSettings.AutoDeleteExpiredCacheCycle))
	//system.DNSLog.Info(fmt.Sprintf("Dynamic TTL: %d", configData.CacheSettings.DynamicTTL))
	//system.DNSLog.Info(fmt.Sprintf("Fixed TTL: %d", configData.CacheSettings.FixedTTL))
	//system.DNSLog.Info(fmt.Sprintf("Auto Dynamic TTL Weight: %v", configData.CacheSettings.AutoDynamicTTLWeight))
	//system.DNSLog.Info(fmt.Sprintf("Auto Dynamic TTL Weight Single: %d", configData.CacheSettings.AutoDynamicTTLWeightSingle))

	// 使用统一的ECS配置验证函数
	validatedEnable, validatedSubnet, _ := dnsconfig.ValidateECSConfig(system.BoolToInt(configData.ECSSetting.EnableECS), configData.ECSSetting.CustomECSSubnet)
	configData.ECSSetting.EnableECS = system.IntToBool(validatedEnable)
	configData.ECSSetting.CustomECSSubnet = validatedSubnet

	//system.DNSLog.Info(fmt.Sprintf("Enable ECS: %v", configData.ECSSetting.EnableECS))
	//system.DNSLog.Info(fmt.Sprintf("Custom ECS Subnet: %s", configData.ECSSetting.CustomECSSubnet))

	// 污染防御
	//system.DNSLog.Info(fmt.Sprintf("Honeypot Probe: %v", configData.PollutionDefense.HoneypotProbe))
	//system.DNSLog.Info(fmt.Sprintf("GFW List Pollite: %v", configData.PollutionDefense.GFWListPollite))
	//system.DNSLog.Info(fmt.Sprintf("Experimental Pollution Defense: %v", configData.PollutionDefense.ExperimentalPollutionDefense))
	//system.DNSLog.Info(fmt.Sprintf("TCP Segmentation: %v", configData.PollutionDefense.TCPSegmentation))

	// 实验性设置
	//system.DNSLog.Info(fmt.Sprintf("Experimental SNI Roaming Collector: %v", configData.ExperimentalSettings.ExperimentalSNIRoamingCollector))
	//system.DNSLog.Info(fmt.Sprintf("Sync Experimental SNI Roaming Collector: %v", configData.ExperimentalSettings.SyncExperimentalSNIRoamingCollector))
	//system.DNSLog.Info(fmt.Sprintf("Experimental Pollution IP Collector: %v", configData.ExperimentalSettings.ExperimentalPollutionIPCollector))
	//system.DNSLog.Info(fmt.Sprintf("Experimental SNI Collector List: %v", configData.ExperimentalSettings.ExperimentalSNICollectorList))
	//system.DNSLog.Info(fmt.Sprintf("Experimental Roaming Collector List: %v", configData.ExperimentalSettings.ExperimentalRoamingCollectorList))

	return settingSetValue(configData)
}

func settingSetValue(configData ConfigStruct) error { // 设置传来的设置值

	// 服务配置
	dnsconfig.CfgUDPAddress = parseSrvAddr(configData.ServiceConfig.UDPConfig)
	dnsconfig.CfgTCPAddress = parseSrvAddr(configData.ServiceConfig.TCPConfig)
	dnsconfig.CfgDoTAddress = parseSrvAddr(configData.ServiceConfig.DOTConfig)
	dnsconfig.CfgDoQAddress = parseSrvAddr(configData.ServiceConfig.DOQConfig)

	// 暂未设置
	//system.DNSLog.Info(fmt.Sprintf("UDP Enabled: %v", configData.ServiceConfig.UDPEnabled))
	//system.DNSLog.Info(fmt.Sprintf("UDP Config: %s", configData.ServiceConfig.UDPConfig))
	// 暂未设置
	//system.DNSLog.Info(fmt.Sprintf("TCP Enabled: %v", configData.ServiceConfig.TCPEnabled))
	//system.DNSLog.Info(fmt.Sprintf("TCP Config: %s", configData.ServiceConfig.TCPConfig))
	// 暂未设置
	//system.DNSLog.Info(fmt.Sprintf("DOT Enabled: %v", configData.ServiceConfig.DOTEnabled))
	//system.DNSLog.Info(fmt.Sprintf("DOT Config: %s", configData.ServiceConfig.DOTConfig))
	// 暂未设置
	//system.DNSLog.Info(fmt.Sprintf("DOQ Enabled: %v", configData.ServiceConfig.DOQEnabled))
	//system.DNSLog.Info(fmt.Sprintf("DOQ Config: %s", configData.ServiceConfig.DOQConfig))

	dnsconfig.SwitchDnsQueryDoH = system.BoolToInt(configData.ServiceConfig.DOHEnabled)
	dnsconfig.SwitchDnsQueryDoH3 = system.BoolToInt(configData.ServiceConfig.DOH3Enabled)
	dnsconfig.CfgDohUrl = configData.ServiceConfig.DOHRoute // 可能需要路由检查

	// 上游DNS配置
	dnsconfig.DnsAbroadList = parseSrvAddr(configData.UpstreamDNS.AbroadConfig)
	dnsconfig.DnsInternalList = parseSrvAddr(configData.UpstreamDNS.InternalConfig)
	dnsconfig.CfgUpstreamDnsTimeout = configData.UpstreamDNS.UpstreamTimeout

	//system.DNSLog.Info(fmt.Sprintf("Abroad Config: %s", configData.UpstreamDNS.AbroadConfig))
	//system.DNSLog.Info(fmt.Sprintf("Internal Config: %s", configData.UpstreamDNS.InternalConfig))
	//system.DNSLog.Info(fmt.Sprintf("Upstream Timeout: %d", configData.UpstreamDNS.UpstreamTimeout))

	// 缓存设置
	dnsconfig.SwitchDnsCache = system.BoolToInt(configData.CacheSettings.EnableCache)
	dnsconfig.SwitchCacheOptimize = system.BoolToInt(configData.CacheSettings.EnableOptimisticCache)
	dnsconfig.CfgCacheDatabaseDel = configData.CacheSettings.AutoDeleteExpiredCacheCycle
	dnsconfig.CfgDnsTtlDynamic = configData.CacheSettings.DynamicTTL
	dnsconfig.CfgDnsTtlFixed = configData.CacheSettings.FixedTTL
	dnsconfig.SwitchTTLAutoDynamic = system.BoolToInt(configData.CacheSettings.AutoDynamicTTLWeight)
	dnsconfig.SwitchTTLAutoWeightTime = configData.CacheSettings.AutoDynamicTTLWeightSingle

	// ECS设置
	dnsconfig.SwitchAddOPTECS = system.BoolToInt(configData.ECSSetting.EnableECS)
	dnsconfig.CfgOPTECSSubnet = configData.ECSSetting.CustomECSSubnet

	// 污染防御
	if configData.PollutionDefense.HoneypotProbe { // 如果启用了诱饵探测
		//dnsconfig.CfgPolluteDns="77.77.77.77"
		dnsconfig.CfgPolluteBaitLevel = 2
		//dnsconfig.CfgTimeoutPollute=50
	} else {
		dnsconfig.CfgPolluteBaitLevel = 0
	}
	// 2026-03-22 需要增加其他去污染方式的选项
	dnsconfig.CfgGFWListMode = system.BoolToInt(configData.PollutionDefense.GFWListPollite)
	dnsconfig.CfgPolluteTailLevel = system.BoolToInt(configData.PollutionDefense.ExperimentalPollutionDefense)

	//system.DNSLog.Info(fmt.Sprintf("Honeypot Probe: %v", configData.PollutionDefense.HoneypotProbe))
	//system.DNSLog.Info(fmt.Sprintf("GFW List Pollite: %v", configData.PollutionDefense.GFWListPollite))
	//system.DNSLog.Info(fmt.Sprintf("Experimental Pollution Defense: %v", configData.PollutionDefense.ExperimentalPollutionDefense))
	// 暂未设置
	//system.DNSLog.Info(fmt.Sprintf("TCP Segmentation: %v", configData.PollutionDefense.TCPSegmentation))

	// 实验性设置
	dnsconfig.SwitchCollectorPollute = system.BoolToInt(configData.ExperimentalSettings.ExperimentalPollutionIPCollector)       // 是否启用实验性受污染IP收集器 1=使用 0=不使用 [默认0] 【实验性】
	dnsconfig.SwitchCollectorBypass = system.BoolToInt(configData.ExperimentalSettings.ExperimentalSNIRoamingCollector)         // 是否启用实验性分流鉴别收集器 1=使用 0=不使用 [默认0] 【实验性】
	dnsconfig.SwitchCollectorSyncBypass = system.BoolToInt(configData.ExperimentalSettings.SyncExperimentalSNIRoamingCollector) // 实验性SNI与漫游鉴别收集器的模式 [0=异步 1=同步 默认0]【实验性】注：开启后某些情况下会造成最高500ms(以固定设置值为准)的延迟
	dnsconfig.SwitchCollectorSNIOpen = system.BoolToInt(configData.ExperimentalSettings.ExperimentalSNICollectorList)           // 是否启用实验性自动SNI鉴别收集器列表 [0=不使用 1=使用 默认0] 【实验性】
	dnsconfig.SwitchCollectorBlockedOpen = system.BoolToInt(configData.ExperimentalSettings.ExperimentalRoamingCollectorList)   // 是否启用实验性漫游鉴别收集器列表

	//system.DNSLog.Info(fmt.Sprintf("Experimental SNI Roaming Collector: %v", configData.ExperimentalSettings.ExperimentalSNIRoamingCollector))
	//system.DNSLog.Info(fmt.Sprintf("Sync Experimental SNI Roaming Collector: %v", configData.ExperimentalSettings.SyncExperimentalSNIRoamingCollector))
	//system.DNSLog.Info(fmt.Sprintf("Experimental Pollution IP Collector: %v", configData.ExperimentalSettings.ExperimentalPollutionIPCollector))
	//system.DNSLog.Info(fmt.Sprintf("Experimental SNI Collector List: %v", configData.ExperimentalSettings.ExperimentalSNICollectorList))
	//system.DNSLog.Info(fmt.Sprintf("Experimental Roaming Collector List: %v", configData.ExperimentalSettings.ExperimentalRoamingCollectorList))

	err := dnsconfig.SaveSettings() // 保存到配置文件
	if err != nil {
		return err
	}

	return nil
}

// isInClosedRange 检查数值是否在指定范围内（闭区间 [min, max]）
func isInClosedRange(value, min, max int64) bool {
	return value >= min && value <= max
}

// 将服务器配置字符串解析为字符串数组
func parseSrvAddr(configString string) []string {
	// 按换行符分割，并过滤掉空行和注释行
	lines := strings.Split(configString, "\n")
	result := make([]string, 0, len(lines))
	for _, line := range lines {
		trimmedLine := strings.TrimSpace(line)
		// 忽略空行和注释行（以#开头）
		if trimmedLine != "" && !strings.HasPrefix(trimmedLine, "#") {
			result = append(result, trimmedLine)
		}
	}
	return result
}

func checkServerArray(serverAddrs []string) (string, error) { // 检查IP字符串数组
	for _, serverAddr := range serverAddrs {
		// 避免不必要的对象创建，直接操作结果
		upstreamDNS := upstream.GetUpstream(dnsfunc.BuildUpstreamDNSQuery(true, "www.baidu.com", 1), []string{serverAddr})
		switch upstreamDNS.Status {
		case querydns.ErrorTimeout: // -1 = 超时 避免不必要的判断
			return fmt.Sprintf("%s 超时", serverAddr), errors.New("time out")
		case querydns.ErrorNone: // 0 = 无错误 1 = RCode非0，避免复杂计算
			//fmt.Println("应用设置:", "检查通过:", serverAddr)
		default: // 其他错误，统一处理
			return fmt.Sprintf("%s 非法", serverAddr), fmt.Errorf("data error: %d", upstreamDNS.Status)
		}
	}
	return "", nil
}

// validateServerAddress 检查服务器地址格式（支持IP、IP:端口格式）
func validateServerAddress(addr string) bool {
	addr = strings.TrimSpace(addr)
	// 先尝试IP:端口格式
	if _, _, ok := system.IsIPPort(addr); ok {
		return true
	}
	// 再尝试纯IP格式
	if system.IsIP(addr) {
		return true
	}
	return false
}
