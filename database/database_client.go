package database

import (
	"GOGDNS/rulefilter"
	"GOGDNS/system"
	"encoding/json"
	"path/filepath"
	"sync"

	"github.com/jmoiron/sqlx"
	_ "github.com/logoove/sqlite"

	"fmt"
	"os"
	"strings"
	"time"
)

var MainClientDatabase *sqlx.DB

var ClientCfg []ClientCfgData

type ClientCfgData struct { // 客户端配置文件在数据库中的结构
	UUID     string `json:"uuid"      db:"UUID"`     // UUID主键 对应数据库 UUID
	ClientID string `json:"client_id" db:"ClientID"` // 客户端标识（IP或域名）对应数据库 ClientID
	ClientIP string `json:"client_ip" db:"ClientIP"` // 客户端IP地址 对应数据库 ClientIP
	Describe string `json:"describe"  db:"Describe"` // 描述信息 对应数据库 Describe
	Config   string `json:"config"    db:"Config"`   // 配置JSON数据 对应数据库 Config
	State    int8   `json:"state"     db:"State"`    // 状态（0=禁用，1=启用） 对应数据库 State
}

type ClientConfig struct { // 客户端配置结构体
	UUID           string `json:"uuid,omitempty"`  // UUID唯一标识（可选，用于数据库关联）
	ClientID       string `json:"client_id"`       // 客户端ID
	ClientDescribe string `json:"client_describe"` // 用户文件描述 可用于调试或UI显示或用户自定义
	RecordHistory  bool   `json:"record_history"`  // 是否记录历史记录
	CacheEnabled   bool   `json:"cache_enabled"`   // 是否对用户开启缓存
	//MaxHistorySize int    `json:"max_history_size"`
	//LogLevel       string `json:"log_level"`
	//CustomUpstream string `json:"custom_upstream"`
	Rule struct {
		//Data            []string `json:"data"`
		MainGlobalControl bool `json:"global_control"` // 全局设定 包括IP策略、一些类型限制
		// 弃用HostsTypeControl
		HostsTypeControl bool `json:"global_hosts_type"` // 全局设定 是否使用Hosts中的特殊的改写":blocked"":black"":none"":roam"		// 弃用
		MainGlobalBlack  bool `json:"global_black"`      // 全局设定 黑名单
		// 弃用MainGlobalSingleHosts
		MainGlobalSingleHosts   bool `json:"global_hosts_single"`   // 全局设定 单客户端改写功能	// 弃用
		MainGlobalBypassRoam    bool `json:"global_bypass_roam"`    // 全局设定 漫游
		MainGlobalBypassSNI     bool `json:"global_bypass_sni"`     // 全局设定 SNI域前置
		MainGlobalBypassHTTPS   bool `json:"global_bypass_https"`   // 全局设定 实验性https分流
		MainGlobalHosts         bool `json:"global_hosts"`          // 全局设定 Hosts规则改写
		MainGlobalExternalHosts bool `json:"global_hosts_external"` // 全局设定 外部过滤规则改写
		CDNRewrite              bool `json:"global_cdn_rewrite"`    // 客户端配置文件是否使用了CDN二次改写优选
		OpenTypeA               bool `json:"open_type_a"`
		OpenTypeAAAA            bool `json:"open_type_aaaa"`
		OpenTypeHTTPS           bool `json:"open_type_https"`

		OpenCustomRules bool `json:"open_custom_rules"` // 是否使用客户端自定义规则
	} `json:"rule"`
	CustomRules []string `json:"custom_rules"` // 用户自定义规则
}

func InitClientCfg() {

	LoadClientDB() // 建立一个默认的客户端配置数据库

	err := LoadClientConfigs() // 加载ClientConfig中的客户端配置文件
	if err != nil {
		system.DNSLog.Error(fmt.Sprintf("装载客户端配置文件时错误: %s\n", err.Error()))
		return
	}
	system.DNSLog.Info(fmt.Sprintf("装载客户端配置文件:[%d]个", GetClientConfigsCount()))
	err = rulefilter.InitMainClientFilter()
	if err != nil {
		system.DNSLog.Error(fmt.Sprintf("初始化客户端配置文件自定义规则过滤器时错误: %s", err))
	}
	GetClientConfigCustomRule() // 得到所有客户端配置文件中的自定义规则数据
}
func LoadClientConfigs() error {
	// 直接操作全局变量：清空现有数据
	// 这样可以避免直接赋值导致的锁拷贝报错
	ClientConfigs.Range(func(key, value interface{}) bool {
		ClientConfigs.Delete(key)
		return true
	})

	// 先检查database.ClientCfg是否已准备好

	// 遍历文件并加载
	for _, tmpClient := range ClientCfg {
		// 用 jsonc 剥离 JSON 中的注释
		var config ClientConfig
		if err := json.Unmarshal([]byte(tmpClient.Config), &config); err != nil {
			system.DNSLog.Warning(fmt.Sprintf("装载客户端配置文件 %s (%s) 失败,请检查格式", tmpClient.ClientID, tmpClient.UUID))
			continue
		}
		config.UUID = tmpClient.UUID // 把UUID给子项
		// 直接 Store 到全局变量中
		ClientConfigs.Store(config.ClientID, config)
	}
	return nil
}

func LoadClientDB() { // 建立一个默认的客户端配置数据库
	startRunTime := time.Now()

	// 删除文件 os.Remove("./gog.db")
	// 如果已有数据库连接，先关闭它（无论是否有效）
	if MainClientDatabase != nil {
		_ = MainClientDatabase.Close() // 忽略关闭错误，因为即将重新打开
	}

	dbFile := filepath.Join(system.MainWorkstationPath, "db", "gogdb.db") // 先安全地生成纯文件路径
	dsn := fmt.Sprintf("file:%s?cache=shared&_journal_mode=WAL", dbFile)  // 拼接 SQLite 的 URI 协议前缀和参数 注意：SQLite 要求使用 "file:" 前缀来启用高级参数

	var err error
	MainClientDatabase, err = sqlx.Open("sqlite", dsn) // 打开数据库
	if err != nil {
		system.DNSLog.Error(fmt.Sprintf("打开客户端配置数据库时发生错误: %s\n", err.Error()))
		os.Exit(2000)
	}

	//============================================================================
	//// 启用 WAL 模式
	//_, err := MainDatabase.Exec("PRAGMA journal_mode=WAL;")
	////_, err := MainDatabase.Exec("PRAGMA busy_timeout = 5000;")
	//if err != nil {
	//	system.DNSLog.Warning(fmt.Sprintf("无法设置数据库WAL: %s\n", err.Error()))
	//}

	// 设置连接池
	// SetMaxIdleConns 设置空闲连接池中连接的最大数量
	//MainHisDatabase.SetMaxIdleConns(10)
	// SetMaxOpenConns 设置打开数据库连接的最大数量。
	//MainCacheDatabase.SetMaxOpenConns(30)

	//MainHisDatabase.SetConnMaxLifetime(5 * time.Minute) // 连接的最大生命周期
	//============================================================================

	createClientTable() // 建立客户端配置文件数据表
	ClientCfg, err = GetClientCfgList()
	if err != nil {
		system.DNSLog.Info(fmt.Sprintf("初始化客户端配置列表失败%s%s", err,
			system.DNSLog.PDebug(fmt.Sprintf(" ...耗时: %s", time.Since(startRunTime)))))
		return
	}
	system.DNSLog.Info(fmt.Sprintf("初始化客户端配置列表完毕%s",
		system.DNSLog.PDebug(fmt.Sprintf(" ...耗时: %s", time.Since(startRunTime)))))
}

func createClientTable() { // 建立客户端配置文件数据表
	startRunTime := time.Now()
	sqlStmt := `CREATE TABLE IF NOT EXISTS gogClient (
		UUID TEXT PRIMARY KEY DEFAULT (hex(randomblob(16))),  -- UUID作为主键
		ClientID TEXT UNIQUE NOT NULL,                       -- 客户端标识（IP或域名）
		ClientIP TEXT,                                       -- 客户端IP地址
		Describe TEXT,                                       -- 描述信息
		Config TEXT,                                         -- 配置JSON数据
		State INT8                                           -- 状态（0=禁用，1=启用）
	);`
	_, err := MainClientDatabase.Exec(sqlStmt)
	if err != nil {
		if !strings.Contains(err.Error(), "already exists") {
			system.DNSLog.Error(fmt.Sprintf("建立客户端配置数据库表时发生错误: %s\n", err.Error()))
			os.Exit(2002)
		}
	}
	// 验证表结构
	var count int
	err = MainClientDatabase.Get(&count, "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='gogClient'")
	if err != nil {
		system.DNSLog.Error(fmt.Sprintf("验证客户端配置数据库表时发生错误: %s\n", err.Error()))
	} else {
		//system.DNSLog.Info(fmt.Sprintf("客户端配置表验证通过: 表存在"))
	}
	system.DNSLog.Info(fmt.Sprintf("初始化客户端配置数据库表完毕%s",
		system.DNSLog.PDebug(fmt.Sprintf(" ...耗时: %s", time.Since(startRunTime)))))
}

func GetClientCfgList() ([]ClientCfgData, error) { // 得到全部客户端配置
	var clientList []ClientCfgData
	query := `SELECT UUID, ClientID, ClientIP, Describe, Config, State 
			  FROM gogClient 
			  ORDER BY ClientID`

	err := MainClientDatabase.Select(&clientList, query)
	if err != nil {
		system.DNSLog.Error(fmt.Sprintf("查询客户端配置列表时发生错误: %s", err.Error()))
		return nil, fmt.Errorf("查询客户端配置列表失败: %w", err)
	}
	return clientList, nil
}

func SetClientCfgState(clientID string, sState int8) error { // 修改客户端配置State状态
	query := `UPDATE gogClient SET State = ? WHERE ClientID = ?`
	result, err := MainClientDatabase.Exec(query, sState, clientID)
	if err != nil {
		system.DNSLog.Error(fmt.Sprintf("更新客户端状态时发生错误: %s", err.Error()))
		return fmt.Errorf("更新客户端状态失败: %w", err)
	}
	// 检查是否有记录被更新
	rowsAffected, err := result.RowsAffected()
	if err != nil {
		system.DNSLog.Warning(fmt.Sprintf("获取更新行数时发生错误: %s", err.Error()))
		return nil // 即使无法获取行数，更新操作本身可能已经成功
	}
	if rowsAffected == 0 {
		return fmt.Errorf("未找到ClientID为 %s 的客户端配置", clientID)
	}
	system.DNSLog.Info(fmt.Sprintf("成功更新客户端 %s 的状态为 %d", clientID, sState))
	return nil
}

func UpdateClientCfg(uuid string, clientCfg ClientCfgData) error { // 根据UUID更新客户端配置
	// 验证必需字段
	if uuid == "" {
		return fmt.Errorf("UUID不能为空")
	}
	if clientCfg.ClientID == "" {
		return fmt.Errorf("ClientID不能为空")
	}
	query := `UPDATE gogClient 
			  SET ClientID = ?, ClientIP = ?, Describe = ?, Config = ?, State = ? 
			  WHERE UUID = ?`
	result, err := MainClientDatabase.Exec(query,
		clientCfg.ClientID,
		clientCfg.ClientIP,
		clientCfg.Describe,
		clientCfg.Config,
		clientCfg.State,
		uuid)
	if err != nil {
		// 检查是否为唯一约束违反错误
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return fmt.Errorf("客户端ID %s 已存在", clientCfg.ClientID)
		}
		system.DNSLog.Error(fmt.Sprintf("更新客户端配置时发生错误: %s", err.Error()))
		return fmt.Errorf("更新客户端配置失败: %w", err)
	}
	// 检查是否有记录被更新
	rowsAffected, err := result.RowsAffected()
	if err != nil {
		system.DNSLog.Warning(fmt.Sprintf("获取更新行数时发生错误: %s", err.Error()))
		return nil
	}
	if rowsAffected == 0 {
		return fmt.Errorf("数据库中未找到UUID为 %s 的客户端配置", uuid)
	}
	system.DNSLog.Info(fmt.Sprintf("数据库成功更新客户端配置: %s (UUID: %s)", clientCfg.ClientID, uuid))
	return nil
}

func InsertClientCfg(clientCfg ClientCfgData) error { // 增加一条客户端配置
	// 验证必需字段
	if clientCfg.ClientID == "" {
		return fmt.Errorf("ClientID不能为空")
	}
	query := `INSERT INTO gogClient (ClientID, ClientIP, Describe, Config, State) 
			  VALUES (?, ?, ?, ?, ?)`
	_, err := MainClientDatabase.Exec(query,
		clientCfg.ClientID,
		clientCfg.ClientIP,
		clientCfg.Describe,
		clientCfg.Config,
		clientCfg.State)
	if err != nil {
		// 检查是否为唯一约束违反错误
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return fmt.Errorf("客户端ID %s 已存在", clientCfg.ClientID)
		}
		system.DNSLog.Error(fmt.Sprintf("数据库添加客户端配置时发生错误: %s", err.Error()))
		return fmt.Errorf("数据库添加客户端配置失败: %w", err)
	}
	system.DNSLog.Info(fmt.Sprintf("数据库成功添加客户端配置: %s", clientCfg.ClientID))
	return nil
}

func DeleteClientCfg(uuid string) error { // 根据UUID删除客户端配置
	if uuid == "" {
		return fmt.Errorf("UUID不能为空")
	}

	query := `DELETE FROM gogClient WHERE UUID = ?`

	result, err := MainClientDatabase.Exec(query, uuid)
	if err != nil {
		system.DNSLog.Error(fmt.Sprintf("删除客户端配置时发生错误: %s", err.Error()))
		return fmt.Errorf("删除客户端配置失败: %w", err)
	}

	// 检查是否有记录被删除
	rowsAffected, err := result.RowsAffected()
	if err != nil {
		system.DNSLog.Warning(fmt.Sprintf("获取删除行数时发生错误: %s", err.Error()))
		return nil
	}

	if rowsAffected == 0 {
		return fmt.Errorf("数据库未找到UUID为 %s 的客户端配置", uuid)
	}

	system.DNSLog.Info(fmt.Sprintf("成功删除数据库中客户端配置 (UUID: %s)", uuid))
	return nil
}

var ClientConfigs sync.Map // 存储所有客户端配置的sync.Map

func GetClientConfig(clientID string, clientIP string) (ClientConfig, bool) { // 根据clientID获取客户端配置
	// 2025-09-18 改为支持通配符、CIDR、IP、ID
	// 先尝试精确匹配
	if value, ok := ClientConfigs.Load(clientID); ok {
		if config, ok := value.(ClientConfig); ok {
			return config, true
		}
	}
	// 如果精确匹配失败，再进行模糊匹配
	var matchedConfig ClientConfig
	found := false
	ClientConfigs.Range(func(key, value interface{}) bool {
		config, ok := value.(ClientConfig)
		if ok { // 类型断言
			// 使用system包中的MatchClient函数检查是否匹配
			if system.MatchClient(clientID, clientIP, config.ClientID) {
				matchedConfig = config
				found = true
				return false // 找到匹配项，停止遍历
			}
		}
		return true // 继续循环遍历查找
	})
	return matchedConfig, found // 返回默认配置
}

// SetClientConfig 设置客户端配置
func SetClientConfig(clientID string, config ClientConfig) {
	ClientConfigs.Store(clientID, config)
}

// DeleteClientConfig 删除客户端配置
func DeleteClientConfig(clientID string) {
	ClientConfigs.Delete(clientID)
}

// GetAllClientConfigs 获取所有客户端配置（用于调试和管理）
func GetAllClientConfigs() map[string]ClientConfig {
	result := make(map[string]ClientConfig)

	ClientConfigs.Range(func(key, value interface{}) bool {
		clientID, ok := key.(string)
		if !ok {
			return true
		}

		config, ok := value.(ClientConfig)
		if !ok {
			return true
		}

		result[clientID] = config
		return true
	})

	return result
}

type ClientBrief struct {
	UUID           string `json:"uuid"`
	ClientID       string `json:"client_id"`
	ClientDescribe string `json:"client_describe"`
}

func GetAllClientBriefs() []ClientBrief { // 得到客户端配置文件列表
	var briefs []ClientBrief
	for _, tmpClient := range ClientCfg {
		briefs = append(briefs, ClientBrief{
			UUID:           tmpClient.UUID,
			ClientID:       tmpClient.ClientID,
			ClientDescribe: tmpClient.Describe,
		})
	}
	return briefs
	//ClientConfigs.Range(func(key, value interface{}) bool {
	//	config, ok := value.(ClientConfig)
	//	if !ok {
	//		return true // 类型断言失败则跳过
	//	}
	//	// 组装简要信息
	//	briefs = append(briefs, ClientBrief{
	//		UUID:           config.UUID,
	//		ClientID:       config.ClientID,
	//		ClientDescribe: config.ClientDescribe,
	//	})
	//	return true
	//})
	//return briefs
}

// 根据 ID 返回完整的 JSON 字符串
func GetFullConfigByUUID(UUID string) (string, error) { // 按UUID返回完整配置数据结构
	// 遍历全局存储查找匹配UUID的配置
	var targetConfig ClientConfig
	var found = false
	//for _, tmpClient := range ClientCfg {
	//	if tmpClient.UUID==UUID{
	//		found=true
	//	}
	//}

	ClientConfigs.Range(func(key, value interface{}) bool {
		if config, ok := value.(ClientConfig); ok {
			if config.UUID == UUID {
				targetConfig = config
				found = true
				return false // 找到后停止遍历
			}
		}
		return true // 继续遍历
	})
	if !found {
		return "", fmt.Errorf("未找到UUID为 %s 的客户端配置", UUID)
	}
	// 将配置结构体转换为JSON
	jsonData, err := json.Marshal(targetConfig)
	if err != nil {
		return "", fmt.Errorf("序列化配置数据失败: %w", err)
	}
	return string(jsonData), nil
}

func GetClientConfigCustomRule() { // 得到所有客户端配置文件中的自定义规则数据
	var tmpCount int
	ClientConfigs.Range(func(key, value interface{}) bool {
		clientID, ok := key.(string)
		if !ok {
			return true
		}
		config, ok := value.(ClientConfig)
		if !ok {
			return true
		}
		allowFilters, blockFilters, tmpLines, err := rulefilter.LoadAndProcessRulesFromStringArray(config.CustomRules) // 加入到过滤列表中
		if err != nil {
			system.DNSLog.Error(fmt.Sprintf("无法加载客户端[%s]的配置文件自定义规则数据,错误: %s", clientID, err.Error()))
			return true
		}
		rulefilter.GlobalClientFilter.AddRuleGroup(rulefilter.MainFilter{
			Switch:       true,     // 启用
			Name:         clientID, // 唯一
			URL:          clientID, // 唯一
			GID:          0,
			Line:         tmpLines,
			AllowFilters: allowFilters,
			BlockFilters: blockFilters,
		})
		tmpCount += tmpLines // 计数器
		return true
	})
	system.DNSLog.Info(fmt.Sprintf("装载客户端配置文件自定义规则:[%d]条", tmpCount))
}

func GetClientConfigsCount() int { // 获取客户端配置数量
	count := 0
	ClientConfigs.Range(func(key, value interface{}) bool {
		count++
		return true
	})
	return count
}
