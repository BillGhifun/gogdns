package dnsconfig

import (
	"GOGDNS/system"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"gopkg.in/ini.v1"
)

//func SaveSettings() error {
//	// 服务配置
//	CfgUDPAddress
//	CfgTCPAddress
//	CfgDoTAddress
//	CfgDoQAddress
//
//	// 暂未设置
//	//system.DNSLog.Info(fmt.Sprintf("UDP Enabled: %v", configData.ServiceConfig.UDPEnabled))
//	//system.DNSLog.Info(fmt.Sprintf("UDP Config: %s", configData.ServiceConfig.UDPConfig))
//	// 暂未设置
//	//system.DNSLog.Info(fmt.Sprintf("TCP Enabled: %v", configData.ServiceConfig.TCPEnabled))
//	//system.DNSLog.Info(fmt.Sprintf("TCP Config: %s", configData.ServiceConfig.TCPConfig))
//	// 暂未设置
//	//system.DNSLog.Info(fmt.Sprintf("DOT Enabled: %v", configData.ServiceConfig.DOTEnabled))
//	//system.DNSLog.Info(fmt.Sprintf("DOT Config: %s", configData.ServiceConfig.DOTConfig))
//	// 暂未设置
//	//system.DNSLog.Info(fmt.Sprintf("DOQ Enabled: %v", configData.ServiceConfig.DOQEnabled))
//	//system.DNSLog.Info(fmt.Sprintf("DOQ Config: %s", configData.ServiceConfig.DOQConfig))
//
//	// 暂未设置
//	//system.DNSLog.Info(fmt.Sprintf("DOH Enabled: %v", configData.ServiceConfig.DOHEnabled))
//	//system.DNSLog.Info(fmt.Sprintf("DOH Route: %s", configData.ServiceConfig.DOHRoute))
//	//system.DNSLog.Info(fmt.Sprintf("DOH3 Enabled: %v", configData.ServiceConfig.DOH3Enabled))
//	//system.DNSLog.Info(fmt.Sprintf("DOH3 Route: %s", configData.ServiceConfig.DOH3Route))
//
//	// 上游DNS配置
//	DnsAbroadList
//	DnsInternalList
//	CfgUpstreamDnsTimeout
//
//	//system.DNSLog.Info(fmt.Sprintf("Abroad Config: %s", configData.UpstreamDNS.AbroadConfig))
//	//system.DNSLog.Info(fmt.Sprintf("Internal Config: %s", configData.UpstreamDNS.InternalConfig))
//	//system.DNSLog.Info(fmt.Sprintf("Upstream Timeout: %d", configData.UpstreamDNS.UpstreamTimeout))
//
//	// 缓存设置
//	SwitchDnsCache
//	SwitchCacheOptimize
//	CfgCacheDatabaseDel
//	CfgDnsTtlDynamic
//	CfgDnsTtlFixed
//	SwitchTTLAutoDynamic
//	SwitchTTLAutoWeightTime
//
//	//system.DNSLog.Info(fmt.Sprintf("Enable Cache: %v", configData.CacheSettings.EnableCache))
//	//system.DNSLog.Info(fmt.Sprintf("Enable Optimistic Cache: %v", configData.CacheSettings.EnableOptimisticCache))
//	//system.DNSLog.Info(fmt.Sprintf("Auto Delete Expired Cache Cycle: %d", configData.CacheSettings.AutoDeleteExpiredCacheCycle))
//	//system.DNSLog.Info(fmt.Sprintf("Dynamic TTL: %d", configData.CacheSettings.DynamicTTL))
//	//system.DNSLog.Info(fmt.Sprintf("Fixed TTL: %d", configData.CacheSettings.FixedTTL))
//	//system.DNSLog.Info(fmt.Sprintf("Auto Dynamic TTL Weight: %v", configData.CacheSettings.AutoDynamicTTLWeight))
//	//system.DNSLog.Info(fmt.Sprintf("Auto Dynamic TTL Weight Single: %d", configData.CacheSettings.AutoDynamicTTLWeightSingle))
//
//	// ECS设置
//	SwitchAddOPTECS
//	CfgOPTECSSubnet
//
//	//system.DNSLog.Info(fmt.Sprintf("Enable ECS: %v", configData.ECSSetting.EnableECS))
//	//system.DNSLog.Info(fmt.Sprintf("Custom ECS Subnet: %s", configData.ECSSetting.CustomECSSubnet))
//
//	// 污染防御
//	if configData.PollutionDefense.HoneypotProbe { // 如果启用了诱饵探测
//		//dnsconfig.CfgPolluteDns="77.77.77.77"
//		dnsconfig.CfgPolluteTimes = 2
//		//dnsconfig.CfgTimeoutPollute=50
//	} else {
//		dnsconfig.CfgPolluteTimes = 0
//	}
//	CfgGFWListMode
//	SwitchNewPolluteTest
//
//	//system.DNSLog.Info(fmt.Sprintf("Honeypot Probe: %v", configData.PollutionDefense.HoneypotProbe))
//	//system.DNSLog.Info(fmt.Sprintf("GFW List Pollite: %v", configData.PollutionDefense.GFWListPollite))
//	//system.DNSLog.Info(fmt.Sprintf("Experimental Pollution Defense: %v", configData.PollutionDefense.ExperimentalPollutionDefense))
//	// 暂未设置
//	//system.DNSLog.Info(fmt.Sprintf("TCP Segmentation: %v", configData.PollutionDefense.TCPSegmentation))
//
//	// 实验性设置
//
//	SwitchCollectorPollute    // 是否启用实验性受污染IP收集器 1=使用 0=不使用 [默认0] 【实验性】
//	SwitchCollectorBypass     // 是否启用实验性分流鉴别收集器 1=使用 0=不使用 [默认0] 【实验性】
//	SwitchCollectorSyncBypass // 实验性SNI与漫游鉴别收集器的模式 [0=异步 1=同步 默认0]【实验性】注：开启后某些情况下会造成最高500ms(以固定设置值为准)的延迟
//	SwitchCollectorSNIOpen    // 是否启用实验性自动SNI鉴别收集器列表 [0=不使用 1=使用 默认0] 【实验性】
//	SwitchCollectorBlockedOpen
//
//	//system.DNSLog.Info(fmt.Sprintf("Experimental SNI Roaming Collector: %v", configData.ExperimentalSettings.ExperimentalSNIRoamingCollector))
//	//system.DNSLog.Info(fmt.Sprintf("Sync Experimental SNI Roaming Collector: %v", configData.ExperimentalSettings.SyncExperimentalSNIRoamingCollector))
//	//system.DNSLog.Info(fmt.Sprintf("Experimental Pollution IP Collector: %v", configData.ExperimentalSettings.ExperimentalPollutionIPCollector))
//	//system.DNSLog.Info(fmt.Sprintf("Experimental SNI Collector List: %v", configData.ExperimentalSettings.ExperimentalSNICollectorList))
//	//system.DNSLog.Info(fmt.Sprintf("Experimental Roaming Collector List: %v", configData.ExperimentalSettings.ExperimentalRoamingCollectorList))
//
//}

func SaveSettings() error {
	//tmpCfg := "Config.ini"
	var tmpCfgPath string
	var tmpCfg = strings.TrimSpace(MainConfigFilename) // 去掉字符串首尾多余空格
	if tmpCfg == "" {
		tmpCfgPath = "Config.ini"
	} else {
		tmpCfgPath = MainConfigFilename
	}

	CfgFilePath := filepath.Join(system.MainWorkstationPath, tmpCfgPath)
	// 加载配置文件时保留格式
	options := ini.LoadOptions{
		IgnoreInlineComment: false, // 忽略行内注释
		AllowShadows:        true,  // 允许多个相同键
		//UnparseableSections: []string{}, // 不可解析的段
		AllowNonUniqueSections: true, // 允许同名 section
	}

	cfg, err := ini.LoadSources(options, CfgFilePath)
	if err != nil {
		return fmt.Errorf("读取配置失败: %v", err)
	}

	// 保存服务配置
	serverSection, err := cfg.GetSection("server")
	if err != nil {
		serverSection, _ = cfg.NewSection("server")
	}

	// 2026-02-13 已把SERVER_UDP_ADDR、SERVER_TCP_ADDR、SERVER_DOT_ADDR、SERVER_DOQ_ADDR转为单行值
	// 从多影子值变为单值 updateSectionWithPreservation --> updateSectionWithSingle
	// 更新或添加键值对，保留原有格式
	err = updateSectionWithSingle(serverSection, "SERVER_UDP_ADDR", CfgUDPAddress)
	if err != nil {
		return err
	}
	err = updateSectionWithSingle(serverSection, "SERVER_TCP_ADDR", CfgTCPAddress)
	if err != nil {
		return err
	}
	err = updateSectionWithSingle(serverSection, "SERVER_DOT_ADDR", CfgDoTAddress)
	if err != nil {
		return err
	}
	err = updateSectionWithSingle(serverSection, "SERVER_DOQ_ADDR", CfgDoQAddress)
	if err != nil {
		return err
	}
	// 保存DoH开关状态
	err = UpdateSectionWithString(serverSection, "SERVER_DOH_OPEN", SwitchDnsQueryDoH)
	if err != nil {
		return err
	}
	// 保存DoH3开关状态
	err = UpdateSectionWithString(serverSection, "SERVER_DOH3_OPEN", SwitchDnsQueryDoH3)
	if err != nil {
		return err
	}
	// 保存DoH路由
	err = UpdateSectionWithString(serverSection, "SERVER_DOH_URL", CfgDohUrl) // 可能需要路由检查
	if err != nil {
		return err
	}

	// 保存DNS配置
	dnsSection, err := cfg.GetSection("dns")
	if err != nil {
		dnsSection, _ = cfg.NewSection("dns")
	}

	// 保存上游DNS列表
	err = updateSectionWithSingle(dnsSection, "UPSTREAM_LIST_ABROAD", DnsAbroadList) // 保存国外DNS列表
	if err != nil {
		return err
	}
	err = updateSectionWithSingle(dnsSection, "UPSTREAM_LIST_INTERNAL", DnsAbroadList) // 保存国内DNS列表
	if err != nil {
		return err
	}
	err = UpdateSectionWithString(dnsSection, "UPSTREAM_TIMEOUT", CfgUpstreamDnsTimeout) // 上游超时
	if err != nil {
		return err
	}

	// 缓存设置
	err = UpdateSectionWithString(dnsSection, "DNS_CACHE_OPEN", SwitchDnsCache) // 是否使用缓存
	if err != nil {
		return err
	}
	err = UpdateSectionWithString(dnsSection, "DNS_CACHE_OPTIMIZE", SwitchCacheOptimize) // 乐观缓存开关
	if err != nil {
		return err
	}
	err = UpdateSectionWithString(dnsSection, "DNS_CACHE_DB_DEL", CfgCacheDatabaseDel) // 自动删除的过期缓存
	if err != nil {
		return err
	}
	err = UpdateSectionWithString(dnsSection, "DNS_TTL_DYNAMIC", CfgDnsTtlDynamic) // 缓存TTL时间
	if err != nil {
		return err
	}
	err = UpdateSectionWithString(dnsSection, "DNS_TTL_FIXED", CfgDnsTtlFixed) // 返回的固定TTL值
	if err != nil {
		return err
	}
	err = UpdateSectionWithString(dnsSection, "DNS_TTL_AUTO_DYNAMIC", SwitchTTLAutoDynamic) // 动态权重TTL调整
	if err != nil {
		return err
	}
	err = UpdateSectionWithString(dnsSection, "DNS_TTL_WEIGHT_TIME", SwitchTTLAutoWeightTime) // 动态权重TTL单值
	if err != nil {
		return err
	}

	// ECS设置
	err = UpdateSectionWithString(dnsSection, "DNS_QUERY_ADD_ECS", SwitchAddOPTECS) // 使用添加ECS
	if err != nil {
		return err
	}
	err = UpdateSectionWithString(dnsSection, "DNS_QUERY_ECS_SUBNET", CfgOPTECSSubnet) // 自定义ECS子网
	if err != nil {
		return err
	}

	// 污染防御
	err = UpdateSectionWithString(dnsSection, "POLLUTE_BAIT_LEVEL", CfgPolluteBaitLevel) // 污染循环探测次数
	if err != nil {
		return err
	}
	err = UpdateSectionWithString(dnsSection, "POLLUTE_GFW_OPEN", CfgGFWListMode) // 是否使用GFWList方式来鉴别污染
	if err != nil {
		return err
	}
	err = UpdateSectionWithString(dnsSection, "POLLUTE_TAIL_LEVEL", CfgPolluteTailLevel) // 使用新的去污染逻辑
	if err != nil {
		return err
	}

	// 保存options配置
	optionsSection, err := cfg.GetSection("options")
	if err != nil {
		optionsSection, _ = cfg.NewSection("options")
	}
	// 实验性设置
	err = UpdateSectionWithString(optionsSection, "COLLECTOR_POLLUTE_ENABLE", SwitchCollectorPollute) // 是否启用实验性受污染IP收集器
	if err != nil {
		return err
	}
	// Bypass相关配置保存（如果启用了bypass编译选项）
	err = saveBypassConfig(optionsSection)
	if err != nil {
		return err
	}

	// 保存到临时文件，然后替换原文件
	tempFile := CfgFilePath + ".tmp"
	err = cfg.SaveTo(tempFile)
	if err != nil {
		return fmt.Errorf("保存配置失败: %v", err)
	}

	// 替换原文件
	return os.Rename(tempFile, CfgFilePath)
}

func updateSectionWithPreservation(section *ini.Section, keyName string, values []string) error {
	if len(values) == 0 {
		section.DeleteKey(keyName)
		return nil
	}
	// 获取旧键以提取注释
	var comment string
	if section.HasKey(keyName) {
		comment = section.Key(keyName).Comment
		section.DeleteKey(keyName) // 彻底删除旧键（及其所有的影子值）
	}
	// 创建第一个键（主键）并恢复注释
	primaryKey, err := section.NewKey(keyName, values[0])
	if err != nil {
		return err
	}
	primaryKey.Comment = comment
	// 使用 AddShadow 添加后续的同名键
	// 注意：不要重复调用 NewKey，那样会创建冲突或行为不可控
	for _, value := range values[1:] {
		err = primaryKey.AddShadow(value)
		if err != nil {
			return err
		}
	}
	return nil
}

//func updateSectionWithSingle(section *ini.Section, keyName string, values []string) error {
//	// 保存原有的注释和格式信息
//	existingKey := section.Key(keyName)
//	var comment string
//	if existingKey != nil {
//		comment = existingKey.Comment
//	}
//	// 删除现有键
//	section.DeleteKey(keyName)
//	newKey, err := section.NewKey(keyName, strings.Join(values, ","))
//	if err != nil {
//		return err
//		//continue
//	}
//	// 为第一个值添加原有注释
//	if comment != "" {
//		newKey.Comment = comment
//	}
//	return nil
//}

func updateSectionWithSingle(section *ini.Section, keyName string, values []string) error {
	// 直接查找现有键
	existingKey := section.Key(keyName)
	if existingKey != nil {
		// 直接修改现有键的值
		existingKey.SetValue(strings.Join(values, ","))
	} else {
		// 如果键不存在，则创建新键
		_, err := section.NewKey(keyName, strings.Join(values, ","))
		if err != nil {
			return err
		}
		// 新键不需要处理注释，因为它没有原有注释
	}
	return nil
}

//func updateSectionWithString(section *ini.Section, keyName string, value interface{}) error {
//	// 自动断言并转换为字符串
//	var stringValue string
//	switch v := value.(type) {
//	case string:
//		stringValue = v
//	case int, int8, int16, int32, int64:
//		stringValue = fmt.Sprintf("%d", v)
//	case uint, uint8, uint16, uint32, uint64:
//		stringValue = fmt.Sprintf("%d", v)
//	case float32, float64:
//		stringValue = fmt.Sprintf("%g", v)
//	case bool:
//		stringValue = strconv.FormatBool(v)
//	default:
//		// 对于其他类型，使用fmt.Sprintf进行转换
//		stringValue = fmt.Sprintf("%v", v)
//	}
//
//	// 保存原有的注释和格式信息
//	existingKey := section.Key(keyName)
//	var comment string
//	if existingKey != nil {
//		comment = existingKey.Comment
//	}
//	// 删除现有键
//	section.DeleteKey(keyName)
//	newKey, err := section.NewKey(keyName, stringValue)
//	if err != nil {
//		return err
//	}
//	// 为新键添加原有注释
//	if comment != "" {
//		newKey.Comment = comment
//	}
//	return nil
//}

func updateSectionWithString(section *ini.Section, keyName string, value interface{}) error {
	// 自动断言并转换为字符串
	var stringValue string
	switch v := value.(type) {
	case string:
		stringValue = v
	case int, int8, int16, int32, int64:
		stringValue = fmt.Sprintf("%d", v)
	case uint, uint8, uint16, uint32, uint64:
		stringValue = fmt.Sprintf("%d", v)
	case float32, float64:
		stringValue = fmt.Sprintf("%g", v)
	case bool:
		stringValue = strconv.FormatBool(v)
	default:
		// 对于其他类型，使用 fmt.Sprintf 进行转换
		stringValue = fmt.Sprintf("%v", v)
	}

	// 查找现有键
	existingKey := section.Key(keyName)
	if existingKey != nil {
		// 直接修改现有键的值
		existingKey.SetValue(stringValue)
	} else {
		// 如果键不存在，则创建新键
		_, err := section.NewKey(keyName, stringValue)
		if err != nil {
			return err
		}
		// 新键不需要处理注释，因为它没有原有注释
	}
	return nil
}

// UpdateSectionWithString 导出函数供其他包使用
func UpdateSectionWithString(section *ini.Section, keyName string, value interface{}) error {
	return updateSectionWithString(section, keyName, value)
}
