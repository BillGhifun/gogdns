package rulefilter

import (
	"GOGDNS/dnsconfig"
	"GOGDNS/releasefile"
	"GOGDNS/system"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"go.etcd.io/bbolt"
)

// 循环遍历查看表是否全部正确

var groupDB *bbolt.DB

//type GroupRewriteBox struct { // 分组改写集合
//	Name        string `json:"name"`
//	GroupID     int    `json:"groupid"`
//	Icon        string `json:"icon"`
//	Description string `json:"description"`
//	File        string `json:"file"`
//	Switch      bool   `json:"switch"`
//}
//

// ////////////////////////////////////////////////////////////////////////////////

//type GroupBlackList struct {
//	BlockedServices []struct {
//		Id      string   `json:"id"`
//		Name    string   `json:"name"`
//		IconSvg string   `json:"icon_svg"`
//		Rules   []string `json:"rules"`
//		GroupId string   `json:"group_id"`
//	} `json:"blocked_services"`
//	Groups []struct {
//		Id string `json:"id"`
//	} `json:"groups"`
//}

type GroupBlackList struct {
	BlockedServices []BlockedService `json:"blocked_services"`
	Groups          []struct {
		Id string `json:"id"`
	} `json:"groups"`
}

type BlockedService struct {
	Id      string   `json:"id"`
	Name    string   `json:"name"`
	IconSvg string   `json:"icon_svg"`
	Rules   []string `json:"rules"`
	GroupId string   `json:"group_id"`
}

var GroupBlackBoxes GroupBlackList // 组织服务列表的总数据

var GroupRewriteJson string

func InitDBBlackGroups() { // 初始化分组阻止数据库
	startRunTime := time.Now()

	CloseDBGroup()
	//v := reflect.ValueOf(groupDB) // 数据库指针未初始化实体
	//if !v.IsValid() || (v.Kind() == reflect.Ptr && v.IsNil()) {
	//	// 计数数据库未初始化
	//	//return
	//} else {
	//	err := groupDB.Close()
	//	if err != nil {
	//		system.DNSLog.Error(fmt.Sprintf("重载阻止服务数据库时发生错误: %s\n", err.Error()))
	//		return
	//	}
	//}

	var err error
	dsn := filepath.Join(system.MainWorkstationPath, "db", "group.db")
	groupDB, err = bbolt.Open(dsn, 0600, nil)
	if err != nil {
		system.DNSLog.Error(fmt.Sprintf("bbolt.Open %s", err))
	}

	system.DNSLog.Info(fmt.Sprintf("初始化阻止服务完毕%s",
		system.DNSLog.PDebug(fmt.Sprintf(" ...耗时: %s", time.Since(startRunTime)))))
}

func CloseDBGroup() {
	// 关闭数据库
	if groupDB != nil {
		err := groupDB.Close()
		if err != nil {
			system.DNSLog.Error(fmt.Sprintf("关闭阻止服务数据库失败: %v", err))
		} else {
			system.DNSLog.Info("阻止服务数据库已安全关闭")
		}
	}
}

func LoadGroupList() { // 加载整个json数据
	if GroupRewriteJson != "" { // 先检查是否为空
		return
	}
	sortByGroupID(GroupBlackBoxes.BlockedServices)
	outputGroupJson, err := json.Marshal(GroupBlackBoxes)
	if err != nil {
		system.DNSLog.Error(fmt.Sprintf("序列化阻止服务规则失败: %s", err.Error()))
		return
	}
	GroupRewriteJson = string(outputGroupJson)
}

func GetSwitchGroupList() string { // 得到每个分组列表文件的开关值
	tmpGroup := GetBlackGroupIDs() // 获取map
	var ids []string
	for id := range tmpGroup {
		ids = append(ids, id)
	}
	marshal, _ := json.Marshal(ids)
	return string(marshal)
}

func SetBlackGroupIDs(iDs []string) error { // 设置已启用的阻止服务ID列表
	return groupDB.Update(func(tx *bbolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists([]byte("group_black"))
		if err != nil {
			return err
		}
		formattedIDs := strings.Join(iDs, ",")
		return b.Put([]byte("groupIDs"), []byte(formattedIDs))
	})
}

//func GetBlackGroupIDs() []string { // 获取已启用的阻止服务ID列表
//	var ids []string
//	countersDB.View(func(tx *bbolt.Tx) error {
//		b := tx.Bucket([]byte("group_black"))
//		if b == nil {
//			return nil
//		}
//		val := b.Get([]byte("groupIDs"))
//		if val != nil {
//			// 将字节切片转换为字符串，然后按逗号分割
//			idsStr := string(val)
//			if idsStr != "" {
//				ids = strings.Split(idsStr, ",")
//			}
//		}
//		return nil
//	})
//	return ids
//}

func GetBlackGroupIDs() map[string]bool { // 获取已启用的阻止服务ID列表
	ids := make(map[string]bool)
	groupDB.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte("group_black"))
		if b == nil {
			return nil
		}
		val := b.Get([]byte("groupIDs"))
		if val != nil {
			// 将字节切片转换为字符串，然后按逗号分割
			idsStr := string(val)
			if idsStr != "" {
				idList := strings.Split(idsStr, ",")
				for _, id := range idList {
					ids[id] = true
				}
			}
		}
		return nil
	})
	return ids
}

func sortByGroupID(boxes []BlockedService) {
	sort.Slice(boxes, func(i, j int) bool {
		return boxes[i].Id < boxes[j].Id
	})
}

func InitGroupRewrite() { // 初始化分组改写列表
	GroupRewriteJson = "" // 清空json数据

	InitDBBlackGroups() // 初始化分组阻止数据库

	err := InitMainGroupFilter() // 初始化阻止服务器
	if err != nil {
		system.DNSLog.Error(fmt.Sprintf("初始化阻止服务规则过滤器时错误: %s", err))
	}

	group, err := releasefile.ExtractGroup("group.json")
	if err != nil {
		system.DNSLog.Error(fmt.Sprintf("读取阻止服务静态列表失败: %s", err))
		return
	}

	err = json.Unmarshal(group, &GroupBlackBoxes)
	if err != nil {
		system.DNSLog.Error(fmt.Sprintf("序列化阻止服务列表失败: %s", err))
		return
	}

	// CFG_REWRITE_GROUP_PATH 指定的分组改写文件夹
	// 判断文件夹合法性和是否存在 并加载文件夹中的分组改写文件
	if dnsconfig.CfgRewriteGroupPath != "" {
		mainGroupPath := filepath.Join(system.MainWorkstationPath, dnsconfig.CfgRewriteGroupPath)
		hasGroupPath := system.IsExist(mainGroupPath)
		if hasGroupPath {
			LoadGroupConfig(mainGroupPath)
		} else {
			system.DNSLog.Error(fmt.Sprintf("设置的阻止服务规则文件夹路径非法: %s", mainGroupPath))
		}
	} else {
		system.DNSLog.Info(fmt.Sprintf("未设置阻止服务规则文件夹"))
	}
}

// !2025-08-11 以后需要改为数据库读取

func LoadGroupConfig(cGroupPath string) {
	startRunTime := time.Now()
	var GroupRewriteBoxes []BlockedService
	// 先收集所有需要处理的文件
	var configFiles []string
	err := filepath.Walk(cGroupPath, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.IsDir() && strings.HasSuffix(info.Name(), ".json") { // 只处理 .json 文件
			configFiles = append(configFiles, path)
		}
		return nil
	})
	if err != nil {
		system.DNSLog.Error(fmt.Sprintf("装载外部阻止服务规则 %s 出错: %s", cGroupPath, err.Error()))
		return
	}
	// 使用带缓冲的通道来收集结果
	type groupConfigResult struct {
		box BlockedService
		err error
	}
	// 限制并发数，避免创建过多goroutine
	const maxWorkers = 10
	workerCount := maxWorkers
	if len(configFiles) < workerCount {
		workerCount = len(configFiles)
	}

	jobs := make(chan struct {
		index int
		path  string
	}, len(configFiles))
	results := make(chan groupConfigResult, len(configFiles))

	// 启动工作goroutines
	var wg sync.WaitGroup
	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobs {
				box, err := processGroupConfigFile(job.path)
				results <- groupConfigResult{box: box, err: err}
			}
		}()
	}

	// 发送任务
	for i, path := range configFiles {
		jobs <- struct {
			index int
			path  string
		}{index: i, path: path}
	}
	close(jobs)

	// 等待所有工作完成
	wg.Wait()
	close(results)

	// 收集所有结果
	for result := range results {
		if result.err != nil {
			system.DNSLog.Error(fmt.Sprintf("装载阻止服务规则出错: %s", result.err.Error()))
		} else {
			GroupRewriteBoxes = append(GroupRewriteBoxes, result.box)
		}
	}

	// 把内部与外部json结构合并
	GroupBlackBoxes.BlockedServices = append(GroupBlackBoxes.BlockedServices, GroupRewriteBoxes...)

	LoadGroupAllRuleList() // 装载每个分组的规则

	system.DNSLog.Info(fmt.Sprintf("装载外部阻止服务规则:[%d]个", len(GroupRewriteBoxes)),
		system.DNSLog.PDebug(fmt.Sprintf("...耗时: %s", time.Since(startRunTime))))
}

func processGroupConfigFile(path string) (BlockedService, error) {
	// 文件路径处理
	tmpCfg := strings.TrimSpace(path)
	_, err := os.Stat(tmpCfg)
	if err != nil {
		return BlockedService{}, fmt.Errorf("无法加载阻止服务规则:\"%s\",请检查路径的有效性(%s)",
			tmpCfg, err.Error())
	}
	blackGroup, err := os.ReadFile(tmpCfg)
	if err != nil {
		return BlockedService{}, fmt.Errorf("读取阻止服务文件 %s 出错: %s", tmpCfg, err.Error())
	}
	var emptyBox BlockedService
	err = json.Unmarshal(blackGroup, &emptyBox)
	if err != nil {
		return BlockedService{}, fmt.Errorf("序列化阻止服务文件 %s 出错: %s", tmpCfg, err.Error())
	}
	return emptyBox, nil
}

func InitMainGroupFilter() error { // 初始化外部过滤器
	//warnLogger := slog.Default()
	warnLogger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelWarn + 1}))
	slog.SetDefault(warnLogger)

	// 创建过滤器
	var err error
	GlobalGroupFilter, err = NewRuleFilter(warnLogger)
	if err != nil {
		//panic(err)
		return err
	}
	return nil
}
func LoadGroupAllRuleList() { // 装载所有分组阻止列表到过滤器中
	err := InitMainGroupFilter()
	if err != nil {
		system.DNSLog.Error(fmt.Sprintf("初始化阻止服务规则过滤器时错误: %s", err))
		return
	}
	blackGroups := GetBlackGroupIDs() // 获取已启用的阻止服务ID列表
	for groupIndex, groupBlack := range GroupBlackBoxes.BlockedServices {
		if blackGroups[groupBlack.Id] {
			allowFilters, blockFilters, tmpLines, _ := LoadAndProcessRulesFromStringArray(groupBlack.Rules)
			GlobalGroupFilter.AddRuleGroup(MainFilter{
				Switch:       true,
				Name:         groupBlack.Name,
				GID:          groupIndex,
				Line:         tmpLines,
				AllowFilters: allowFilters,
				BlockFilters: blockFilters,
			})
		}
	}

}
