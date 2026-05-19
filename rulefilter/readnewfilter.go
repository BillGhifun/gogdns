// 支持多规则组的域名过滤系统

package rulefilter

import (
	"GOGDNS/system"
	"context"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"

	"github.com/AdguardTeam/urlfilter"
	"github.com/AdguardTeam/urlfilter/filterlist"
	"github.com/AdguardTeam/urlfilter/rules"
)

var GlobalGFWList *RuleFilter // GFWList列表

var GlobalHostsFilter *RuleFilter // 外部过滤列表

var GlobalGroupFilter *RuleFilter // 分组改写列表

var GlobalClientFilter *RuleFilter // 客户端配置文件自定义改写列表

//func NewRuleFilter(logger *slog.Logger, mainFilters []MainFilter) (*RuleFilter, error) {
//	rf := &RuleFilter{
//		logger:     logger,
//		ruleGroups: mainFilters,
//	}
//
//	if err := rf.initFiltering(context.Background()); err != nil {
//		return nil, fmt.Errorf("初始化过滤失败: %w", err)
//	}
//
//	return rf, nil
//}

func preprocessRules(rules []string) (allowRules []string, blockRules []string) { // 预处理规则，分离例外规则和阻止规则
	for _, rule := range rules {
		rule = strings.TrimSpace(rule)
		if rule == "" || strings.HasPrefix(rule, "!") || strings.HasPrefix(rule, "#") {
			continue // 跳过注释和空行
		}

		if strings.HasPrefix(rule, "@@") {
			allowRules = append(allowRules, rule)
		} else {
			blockRules = append(blockRules, rule)
		}
	}
	return allowRules, blockRules
}

// 使用示例
func LoadAndProcessRulesFromStringArray(rules []string) (allowFilters, blockFilters []Filter, line int, err error) {
	allowRules, blockRules := preprocessRules(rules)
	allowFilters = []Filter{
		{
			ID:   1, // 允许规则ID
			Data: []byte(strings.Join(allowRules, "\n")),
		},
	}
	blockFilters = []Filter{
		{
			ID:   2, // 阻止规则ID
			Data: []byte(strings.Join(blockRules, "\n")),
		},
	}
	return allowFilters, blockFilters, len(allowRules) + len(blockRules), nil
}

// Filter 表示过滤规则
type Filter struct {
	FilePath string
	Data     []byte
	ID       int
}

// MainFilter 表示主过滤规则组
type MainFilter struct {
	Switch       bool   // 开关状态
	ID           int    // 规则组ID
	Name         string // 规则组名称
	URL          string // 规则来源URL 可设置唯一URL
	GID          int    // 可设置唯一ID
	Line         int
	AllowFilters []Filter
	BlockFilters []Filter
}

// Result 包含规则匹配结果信息
type Result struct {
	Matched       bool
	Rule          string
	FilterID      int
	FilterGroupID int
	IsException   bool
}

// RuleFilter 检查域名是否匹配过滤规则
type RuleFilter struct {
	logger *slog.Logger

	// 使用切片存储多个规则组
	ruleGroups []MainFilter

	// 每个规则组有自己的引擎
	ruleEngines []*ruleEngine
	engineLock  sync.RWMutex

	// 用于生成唯一ID
	nextID int
	mu     sync.Mutex
}

// ruleEngine 封装单个规则组的引擎
type ruleEngine struct {
	groupID              int
	rulesStorage         *filterlist.RuleStorage
	filteringEngine      *urlfilter.DNSEngine
	rulesStorageAllow    *filterlist.RuleStorage
	filteringEngineAllow *urlfilter.DNSEngine
}

// New 创建新的 RuleFilter 实例
func NewRuleFilter(logger *slog.Logger) (*RuleFilter, error) {
	rf := &RuleFilter{
		logger: logger,
		nextID: 1, // 从1开始
	}

	return rf, nil
}

// AddRuleGroup 添加新的规则组
func (rf *RuleFilter) AddRuleGroup(newGroup MainFilter) (int, error) {
	//func (rf *RuleFilter) AddRuleGroup(name, url string, allowFilters, blockFilters []Filter) (int, error) {
	rf.mu.Lock()
	id := rf.nextID
	rf.nextID++
	rf.mu.Unlock()

	newGroup.ID = id

	//newGroup := MainFilter{
	//	Switch:       true, // 默认启用
	//	ID:           id,
	//	Name:         name,
	//	URL:          url,
	//	AllowFilters: allowFilters,
	//	BlockFilters: blockFilters,
	//}

	rf.engineLock.Lock()
	defer rf.engineLock.Unlock()

	// 添加到规则组列表
	rf.ruleGroups = append(rf.ruleGroups, newGroup)

	// 重新初始化过滤引擎
	if err := rf.initFiltering(context.Background()); err != nil {
		// 如果初始化失败，移除刚添加的规则组
		for i, group := range rf.ruleGroups {
			if group.ID == id {
				rf.ruleGroups = append(rf.ruleGroups[:i], rf.ruleGroups[i+1:]...)
				break
			}
		}
		return 0, fmt.Errorf("添加规则组失败: %w", err)
	}

	rf.logger.Info("添加规则组成功", "group_id", id, "name", newGroup.Name)
	return id, nil
}

// RemoveRuleGroup 移除规则组
func (rf *RuleFilter) RemoveRuleGroup(groupID int) error {
	rf.engineLock.Lock()
	defer rf.engineLock.Unlock()

	// 查找规则组
	found := false
	for i, group := range rf.ruleGroups {
		if group.ID == groupID {
			rf.ruleGroups = append(rf.ruleGroups[:i], rf.ruleGroups[i+1:]...)
			found = true
			break
		}
	}

	if !found {
		return fmt.Errorf("未找到ID为 %d 的规则组", groupID)
	}

	// 重新初始化过滤引擎
	if err := rf.initFiltering(context.Background()); err != nil {
		return fmt.Errorf("移除规则组后重新初始化失败: %w", err)
	}

	rf.logger.Info("移除规则组成功", "group_id", groupID)
	return nil
}

func (rf *RuleFilter) RemoveRuleGroupFromURL(URL string) error {
	rf.engineLock.Lock()
	defer rf.engineLock.Unlock()

	// 查找规则组
	found := false
	for i, group := range rf.ruleGroups {
		if group.URL == URL {
			rf.ruleGroups = append(rf.ruleGroups[:i], rf.ruleGroups[i+1:]...)
			found = true
			break
		}
	}

	if !found {
		return fmt.Errorf("未找到URL为 %s 的规则组", URL)
	}

	// 重新初始化过滤引擎
	if err := rf.initFiltering(context.Background()); err != nil {
		return fmt.Errorf("移除规则组后重新初始化失败: %w", err)
	}

	rf.logger.Info("移除规则组成功", "group_url", URL)
	return nil
}

// UpdateRuleGroup 更新规则组
func (rf *RuleFilter) UpdateRuleGroup(groupID int, name, url string, allowFilters, blockFilters []Filter) error {
	rf.engineLock.Lock()
	defer rf.engineLock.Unlock()

	// 查找并更新规则组
	found := false
	for i, group := range rf.ruleGroups {
		if group.ID == groupID {
			rf.ruleGroups[i].Name = name
			rf.ruleGroups[i].URL = url
			rf.ruleGroups[i].AllowFilters = allowFilters
			rf.ruleGroups[i].BlockFilters = blockFilters
			found = true
			break
		}
	}

	if !found {
		return fmt.Errorf("未找到ID为 %d 的规则组", groupID)
	}

	// 重新初始化过滤引擎
	if err := rf.initFiltering(context.Background()); err != nil {
		return fmt.Errorf("更新规则组后重新初始化失败: %w", err)
	}

	rf.logger.Info("更新规则组成功", "group_id", groupID, "name", name)
	return nil
}

// func (rf *RuleFilter) UpdateRuleGroupFromURL(URL string, name string, allowFilters, blockFilters []Filter) error {
func (rf *RuleFilter) UpdateRuleGroupFromURL(URL string, filter *MainFilter) error {
	rf.engineLock.Lock()
	defer rf.engineLock.Unlock()

	// 查找并更新规则组
	found := false
	for i, group := range rf.ruleGroups {
		if group.URL == URL {
			//rf.ruleGroups[i].Name = name
			//rf.ruleGroups[i].GID = group.GID
			rf.ruleGroups[i].Name = group.Name // 保持原名称
			rf.ruleGroups[i].URL = URL
			rf.ruleGroups[i].Line = filter.Line
			rf.ruleGroups[i].AllowFilters = filter.AllowFilters
			rf.ruleGroups[i].BlockFilters = filter.BlockFilters
			found = true
			break
		}
	}

	if !found {
		return fmt.Errorf("未找到URL为 %s 的规则组", URL)
	}

	// 重新初始化过滤引擎
	if err := rf.initFiltering(context.Background()); err != nil {
		return fmt.Errorf("更新规则组后重新初始化失败: %w", err)
	}

	rf.logger.Info("更新规则组成功", "group_url", URL)
	return nil
}

// GetRuleGroup 获取特定规则组
func (rf *RuleFilter) GetRuleGroup(groupID int) (*MainFilter, error) {
	rf.engineLock.RLock()
	defer rf.engineLock.RUnlock()

	for _, group := range rf.ruleGroups {
		if group.ID == groupID {
			return &group, nil
		}
	}

	return nil, fmt.Errorf("未找到ID为 %d 的规则组", groupID)
}

// GetRuleGroup 获取特定规则组
func (rf *RuleFilter) GetRuleGroupFromURL(URL string) (*MainFilter, error) {
	rf.engineLock.RLock()
	defer rf.engineLock.RUnlock()

	for _, group := range rf.ruleGroups {
		if group.URL == URL {
			return &group, nil
		}
	}

	return nil, fmt.Errorf("未找到URL为 %s 的规则组", URL)
}

// GetAllRuleGroups 获取所有规则组
func (rf *RuleFilter) GetAllRuleGroups() []MainFilter {
	rf.engineLock.RLock()
	defer rf.engineLock.RUnlock()

	// 返回副本以避免外部修改
	groups := make([]MainFilter, len(rf.ruleGroups))
	copy(groups, rf.ruleGroups)
	return groups
}

// ToggleRuleGroup 切换规则组的开关状态
func (rf *RuleFilter) ToggleRuleGroup(groupID int, enabled bool) error {
	rf.engineLock.Lock()
	defer rf.engineLock.Unlock()

	// 查找并更新规则组开关状态
	found := false
	for i, group := range rf.ruleGroups {
		if group.ID == groupID {
			rf.ruleGroups[i].Switch = enabled
			found = true
			break
		}
	}

	if !found {
		return fmt.Errorf("未找到ID为 %d 的规则组", groupID)
	}

	// 重新初始化过滤引擎
	if err := rf.initFiltering(context.Background()); err != nil {
		return fmt.Errorf("切换规则组状态后重新初始化失败: %w", err)
	}

	status := "启用"
	if !enabled {
		status = "禁用"
	}
	rf.logger.Info("切换规则组状态", "group_id", groupID, "status", status)
	return nil
}

func (rf *RuleFilter) ToggleRuleGroupFromGID(GID int, enabled bool) error {
	rf.engineLock.Lock()
	defer rf.engineLock.Unlock()

	// 查找并更新规则组开关状态
	found := false
	for i, group := range rf.ruleGroups {
		if group.GID == GID {
			rf.ruleGroups[i].Switch = enabled
			found = true
			break
		}
	}

	if !found {
		return fmt.Errorf("未找到GID为 %d 的规则组", GID)
	}

	// 重新初始化过滤引擎
	if err := rf.initFiltering(context.Background()); err != nil {
		return fmt.Errorf("切换规则组状态后重新初始化失败: %w", err)
	}

	status := "启用"
	if !enabled {
		status = "禁用"
	}
	rf.logger.Info("切换规则组状态", "group_gid", GID, "status", status)
	return nil
}

func (rf *RuleFilter) ToggleRuleGroupFromURL(URL string, enabled bool) error {
	rf.engineLock.Lock()
	defer rf.engineLock.Unlock()

	// 查找并更新规则组开关状态
	found := false
	for i, group := range rf.ruleGroups {
		if group.URL == URL {
			rf.ruleGroups[i].Switch = enabled
			found = true
			break
		}
	}

	if !found {
		return fmt.Errorf("未找到URL为 %s 的规则组", URL)
	}

	// 重新初始化过滤引擎
	if err := rf.initFiltering(context.Background()); err != nil {
		return fmt.Errorf("切换规则组状态后重新初始化失败: %w", err)
	}

	status := "启用"
	if !enabled {
		status = "禁用"
	}
	rf.logger.Info("切换规则组状态", "group_url", URL, "status", status)
	return nil
}

// initFiltering 初始化所有规则组的过滤引擎
func (rf *RuleFilter) initFiltering(ctx context.Context) error {
	// 清空现有引擎
	for _, engine := range rf.ruleEngines {
		if engine.rulesStorage != nil {
			engine.rulesStorage.Close()
		}
		if engine.rulesStorageAllow != nil {
			engine.rulesStorageAllow.Close()
		}
	}
	rf.ruleEngines = nil

	// 为每个启用的规则组创建引擎
	for _, group := range rf.ruleGroups {
		if !group.Switch {
			rf.logger.DebugContext(ctx, "跳过禁用规则组", "group_id", group.ID)
			continue
		}

		engine, err := rf.createRuleEngine(ctx, group)
		if err != nil {
			rf.logger.ErrorContext(ctx, "创建规则引擎失败", "group_id", group.ID, "error", err)
			continue
		}

		rf.ruleEngines = append(rf.ruleEngines, engine)
		rf.logger.DebugContext(ctx, "规则组引擎初始化完成",
			"group_id", group.ID,
			"name", group.Name)
	}

	if len(rf.ruleEngines) == 0 {
		rf.logger.WarnContext(ctx, "没有启用的规则组")
	}

	return nil
}

// createRuleEngine 为单个规则组创建引擎
func (rf *RuleFilter) createRuleEngine(ctx context.Context, group MainFilter) (*ruleEngine, error) {
	// 初始化允许规则引擎（处理 @@ 例外规则）
	rulesStorageAllow, err := newRuleStorage(group.AllowFilters)
	if err != nil {
		return nil, fmt.Errorf("创建允许规则存储失败: %w", err)
	}
	filteringEngineAllow := urlfilter.NewDNSEngine(rulesStorageAllow)

	// 初始化阻止规则引擎（处理普通阻止规则）
	rulesStorage, err := newRuleStorage(group.BlockFilters)
	if err != nil {
		return nil, fmt.Errorf("创建阻止规则存储失败: %w", err)
	}
	filteringEngine := urlfilter.NewDNSEngine(rulesStorage)

	return &ruleEngine{
		groupID:              group.ID,
		rulesStorage:         rulesStorage,
		filteringEngine:      filteringEngine,
		rulesStorageAllow:    rulesStorageAllow,
		filteringEngineAllow: filteringEngineAllow,
	}, nil
}

// newRuleStorage 从过滤器创建规则存储
func newRuleStorage(filters []Filter) (*filterlist.RuleStorage, error) {
	lists := make([]filterlist.Interface, 0, len(filters))
	for _, f := range filters {
		rl, skip, err := ruleListFromFilter(f)
		if skip {
			continue
		}
		if err != nil {
			return nil, err
		}
		tmpFilterString := filterlist.NewString(rl)
		lists = append(lists, tmpFilterString)
	}
	return filterlist.NewRuleStorage(lists)
}

// ruleListFromFilter 从 Filter 创建 RuleList
func ruleListFromFilter(f Filter) (*filterlist.StringConfig, bool, error) {
	if len(f.Data) != 0 {
		return &filterlist.StringConfig{
			ID:             rules.ListID(f.ID),
			RulesText:      string(f.Data),
			IgnoreCosmetic: true,
		}, false, nil
	}

	if f.FilePath == "" {
		return nil, true, nil
	}

	data, err := os.ReadFile(f.FilePath)
	if err != nil {
		return nil, false, fmt.Errorf("读取过滤文件失败: %w", err)
	}

	return &filterlist.StringConfig{
		ID:             rules.ListID(f.ID),
		RulesText:      string(data),
		IgnoreCosmetic: true,
	}, false, nil
}

// Match 检查域名是否匹配任何过滤规则
func (rf *RuleFilter) Match(domain string) (bool, *Result) {
	domain = strings.ToLower(domain)
	if domain == "" {
		return false, nil
	}

	rf.engineLock.RLock()
	defer rf.engineLock.RUnlock()

	// 检查所有规则组
	for _, engine := range rf.ruleEngines {
		ufReq := &urlfilter.DNSRequest{
			Hostname: domain,
			DNSType:  1, // A 记录
		}

		// 首先检查例外规则（@@）
		if engine.filteringEngineAllow != nil {
			dnsRes, ok := engine.filteringEngineAllow.MatchRequest(ufReq)
			if ok {
				return false, &Result{
					Matched:       true,
					IsException:   true,
					Rule:          getRuleText(dnsRes),
					FilterID:      getFilterID(dnsRes),
					FilterGroupID: engine.groupID,
				}
			}
		}

		// 然后检查阻止规则
		if engine.filteringEngine != nil {
			dnsRes, ok := engine.filteringEngine.MatchRequest(ufReq)
			if ok {
				return true, &Result{
					Matched:       true,
					Rule:          getRuleText(dnsRes),
					FilterID:      getFilterID(dnsRes),
					FilterGroupID: engine.groupID,
				}
			}
		}
	}

	return false, nil
}

//func (rf *RuleFilter) MatchWithID(clientID string, domain string) (bool, *Result) { // 根据分组ID进行匹配
//	domain = strings.ToLower(domain)
//	if domain == "" {
//		return false, nil
//	}
//
//	rf.engineLock.RLock()
//	defer rf.engineLock.RUnlock()
//
//	tmpID, err := rf.GetRuleGroupIDWithClientID(clientID)
//	if err != nil {
//		return false, nil
//	}
//
//	// 检查所有规则组
//	for _, engine := range rf.ruleEngines {
//		if engine.groupID != tmpID {
//			continue // 不匹配客户端ID规则
//		}
//		ufReq := &urlfilter.DNSRequest{
//			Hostname: domain,
//			DNSType:  1, // A 记录
//		}
//
//		// 首先检查例外规则（@@）
//		if engine.filteringEngineAllow != nil {
//			dnsres, ok := engine.filteringEngineAllow.MatchRequest(ufReq)
//			if ok {
//				return false, &Result{
//					Matched:       true,
//					IsException:   true,
//					Rule:          getRuleText(dnsres),
//					FilterID:      getFilterID(dnsres),
//					FilterGroupID: engine.groupID,
//				}
//			}
//		}
//
//		// 然后检查阻止规则
//		if engine.filteringEngine != nil {
//			dnsres, ok := engine.filteringEngine.MatchRequest(ufReq)
//			if ok {
//				return true, &Result{
//					Matched:       true,
//					Rule:          getRuleText(dnsres),
//					FilterID:      getFilterID(dnsres),
//					FilterGroupID: engine.groupID,
//				}
//			}
//		}
//	}
//
//	return false, nil
//}

func (rf *RuleFilter) MatchWithIDorIP(clientID string, clientIP string, domain string) (bool, *Result) { // 根据分组ID进行匹配
	domain = strings.ToLower(domain)
	if domain == "" {
		return false, nil
	}

	rf.engineLock.RLock()
	defer rf.engineLock.RUnlock()
	//system.MatchClient
	tmpID, err := rf.GetRuleGroupIDWithClientIDorIP(clientID, clientIP)
	if err != nil {
		return false, nil
	}

	// 检查所有规则组
	for _, engine := range rf.ruleEngines {
		if engine.groupID != tmpID {
			continue // 不匹配客户端ID规则
		}
		ufReq := &urlfilter.DNSRequest{
			Hostname: domain,
			DNSType:  1, // A 记录
		}

		// 首先检查例外规则（@@）
		if engine.filteringEngineAllow != nil {
			dnsres, ok := engine.filteringEngineAllow.MatchRequest(ufReq)
			if ok {
				return false, &Result{
					Matched:       true,
					IsException:   true,
					Rule:          getRuleText(dnsres),
					FilterID:      getFilterID(dnsres),
					FilterGroupID: engine.groupID,
				}
			}
		}

		// 然后检查阻止规则
		if engine.filteringEngine != nil {
			dnsres, ok := engine.filteringEngine.MatchRequest(ufReq)
			if ok {
				return true, &Result{
					Matched:       true,
					Rule:          getRuleText(dnsres),
					FilterID:      getFilterID(dnsres),
					FilterGroupID: engine.groupID,
				}
			}
		}
	}

	return false, nil
}

func (rf *RuleFilter) GetRuleGroupIDWithClientID(clientID string) (int, error) {
	rf.engineLock.RLock()
	defer rf.engineLock.RUnlock()
	for _, group := range rf.ruleGroups {
		if group.Name == clientID {
			return group.ID, nil
		}
	}
	return 0, fmt.Errorf("未找到ClientID为 %s 的客户端自定义规则组", clientID)
}

func (rf *RuleFilter) GetRuleGroupIDWithClientIDorIP(clientID string, clientIP string) (int, error) {
	rf.engineLock.RLock()
	defer rf.engineLock.RUnlock()
	for _, group := range rf.ruleGroups {
		if system.MatchClient(clientID, clientIP, group.Name) {
			return group.ID, nil
		}
		//if group.Name == clientID {
		//	return group.ID, nil
		//}
	}
	return 0, fmt.Errorf("未找到ClientID为 %s 的客户端自定义规则组", clientID)
}

// getRuleText 从 DNS 结果提取规则文本
func getRuleText(dnsres *urlfilter.DNSResult) string {
	if dnsres.NetworkRule != nil {
		return dnsres.NetworkRule.Text()
	}
	if len(dnsres.HostRulesV4) > 0 {
		return dnsres.HostRulesV4[0].Text()
	}
	if len(dnsres.HostRulesV6) > 0 {
		return dnsres.HostRulesV6[0].Text()
	}
	return ""
}

// getFilterID 从 DNS 结果提取过滤器 ID
func getFilterID(dnsres *urlfilter.DNSResult) int {
	if dnsres.NetworkRule != nil {
		return int(dnsres.NetworkRule.GetFilterListID())
	}
	if len(dnsres.HostRulesV4) > 0 {
		return int(dnsres.HostRulesV4[0].GetFilterListID())
	}
	if len(dnsres.HostRulesV6) > 0 {
		return int(dnsres.HostRulesV6[0].GetFilterListID())
	}
	return 0
}

// Close 释放资源
func (rf *RuleFilter) Close() {
	rf.engineLock.Lock()
	defer rf.engineLock.Unlock()

	for _, engine := range rf.ruleEngines {
		if engine.rulesStorage != nil {
			engine.rulesStorage.Close()
		}
		if engine.rulesStorageAllow != nil {
			engine.rulesStorageAllow.Close()
		}
	}

	rf.ruleEngines = nil
	rf.ruleGroups = nil
}
