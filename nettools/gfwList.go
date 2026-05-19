package nettools

import (
	"GOGDNS/dnsconfig"
	"GOGDNS/rulefilter"
	"GOGDNS/system"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"
)

func InitGFWListFilter() { // 初始化GFWList列表过滤器
	//warnLogger := slog.Default()
	warnLogger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelWarn + 1}))
	slog.SetDefault(warnLogger)
	// 创建过滤器
	var err error
	rulefilter.GlobalGFWList, err = rulefilter.NewRuleFilter(warnLogger)
	if err != nil {
		system.DNSLog.Warning(fmt.Sprintf("初始化GFWList发生错误: %s", err))
		return
	}
	go func() {
		_, err = LoadGFWList(false)
		if err != nil {
			system.DNSLog.Warning(err.Error())
			return
		}
	}()
	return
}

//var GFWListLink = "https://gitlab.com/gfwlist/gfwlist/raw/master/gfwlist.txt" // "https://raw.githubusercontent.com/gfwlist/gfwlist/master/gfwlist.txt"

func LoadGFWListOLD() error {
	// 2025-12-15
	// 读取本地GFWList数据，如果数据出错则转为使用网络获取
	// 从网路获取完毕后保存数据位本地列表
	err := AddGFWGroup(dnsconfig.CfgGFWListURL)
	if err != nil {
		return fmt.Errorf("建立GFWList规则时发生错误: %s", err)
	}
	tmpGFW, err := GeGFWListFromInternic() // 加载GFW列表
	if err != nil {
		return fmt.Errorf("获取GFWList时发生错误: %s", err)
	}
	//fmt.Println(gfwList)
	//xCount, _, _ := rulefilter.LoadAndProcessRulesFromStringArray(splitCfgStr, runtime.NumCPU(), nMod) //workerNum：根据 CPU 核心数调整（通常 runtime.NumCPU()）。
	allowFilters, blockFilters, tmpLines, _ := rulefilter.LoadAndProcessRulesFromStringArray(strings.Split(tmpGFW, "\n")) //workerNum：根据 CPU 核心数调整（通常 runtime.NumCPU()）。
	err = rulefilter.GlobalGFWList.UpdateRuleGroupFromURL(dnsconfig.CfgGFWListURL, &rulefilter.MainFilter{
		Line:         tmpLines,
		AllowFilters: allowFilters,
		BlockFilters: blockFilters,
	}) // 添加规则组
	if err != nil {
		return fmt.Errorf("装载GFWList时发生错误: %s", err)
	}
	system.DNSLog.Info(fmt.Sprintf("装载GFWList:[%d]条", tmpLines))
	return nil
}

func LoadGFWList(force bool) (string, error) { // 获取GFWList数据 如果文件不存在或错误 则重新获取
	startRunTime := time.Now()
	// 2025-12-15
	// 读取本地GFWList数据，如果数据出错则转为使用网络获取
	// 从网路获取完毕后保存数据位本地列表
	// force 强制刷新数据
	if dnsconfig.CfgGFWListURL == "" {
		return "", fmt.Errorf("未设置GFWList地址")
	}
	rulefilter.GlobalHostsFilter.RemoveRuleGroupFromURL(dnsconfig.CfgGFWListURL) // 删除规则中的数据组 :D
	//if err != nil {
	//	return fmt.Errorf("清空GFWList规则时发生错误: %s", err)
	//}
	err := AddGFWGroup(dnsconfig.CfgGFWListURL)
	if err != nil {
		return "", fmt.Errorf("建立GFWList规则时发生错误: %s", err)
	}
	var saveFile bool
	var fileName = "gfw.list" // 不可以转换大小写
	tmpGFWListTXT, err := system.ReadFile(system.MainListsPath+fileName, system.KeepCRLF)
	saveFile = false
	if force { // 如果设置强制刷新数据则设置err
		err = errors.New("force")
	}
	if err != nil {
		if os.IsNotExist(err) { // 文件不存在
		} else {
			if system.DeleteIfExists(system.MainListsPath+fileName) != nil { // 尝试删除文件
				return "", fmt.Errorf("删除GFWList文件时发生错误:%s", err)
			}
		}
		saveFile = true
		tmpGFWListTXT, err = GeGFWListFromInternic() // 重新下载GFWList数据
		if err != nil {
			return "", fmt.Errorf("拉取GFWList数据时发生错误:%s", err)
		}
	}
	tmpListData := strings.Split(tmpGFWListTXT, "\n")
	if len(tmpListData) <= 0 {
		return "", fmt.Errorf("拉取的GFWList数据为空:%s", err)
	}
	allowFilters, blockFilters, tmpLines, _ := rulefilter.LoadAndProcessRulesFromStringArray(tmpListData) //workerNum：根据 CPU 核心数调整（通常 runtime.NumCPU()）。
	err = rulefilter.GlobalGFWList.UpdateRuleGroupFromURL(dnsconfig.CfgGFWListURL, &rulefilter.MainFilter{
		Line:         tmpLines,
		AllowFilters: allowFilters,
		BlockFilters: blockFilters,
	}) // 添加规则组
	if err != nil {
		return "", fmt.Errorf("GFWList文件数据异常:%s", tmpGFWListTXT)
	}
	if saveFile == true {
		err = system.SaveToLists(fileName, []byte(tmpGFWListTXT), 0644) // 保存到文件
		if err != nil {
			return "", fmt.Errorf("保存网络GFWList数据时发生错误:%s", err)
		}
	}
	//return system.DNSLog.Info(fmt.Sprintf("装载GFWList:[%d]条", tmpLines)), nil

	return system.DNSLog.Info(fmt.Sprintf("装载GFWList:[%d]条", tmpLines),
		system.DNSLog.PDebug(fmt.Sprintf("...耗时: %s", time.Since(startRunTime)))), nil
}

func GeGFWListFromInternic() (string, error) {
	var tmpHTML HtmlFat
	tmpGetURL := NewGetURL()
	requestClient, err := tmpGetURL.CreateUrlRequest()
	if err != nil {
		return "", err
	}
	tmpHTML = tmpGetURL.DoURLRequest(requestClient, dnsconfig.CfgGFWListURL)
	if tmpHTML.Error != nil {
		return "", fmt.Errorf("请求GFW列表数据时发生错误: %s", tmpHTML.Error)
	}
	// 先去除换行符，然后进行Base64解码
	cleaned := strings.Replace(string(tmpHTML.HTML), "\n", "", -1)
	decoded, err := base64.StdEncoding.DecodeString(cleaned)
	if err != nil { // 处理解码错误
		return "", fmt.Errorf("GFWList的Base64解码失败: %v", err)
	}
	return string(decoded), nil
}

// 参见GlobalGroupFilter
// rulefilter
//var GlobalGFWList *RuleFilter // GFWList列表

func AddGFWGroup(gfwListUrl string) error {
	nFilter := rulefilter.MainFilter{}
	// 添加规则组
	_, err := rulefilter.GlobalGFWList.AddRuleGroup(rulefilter.MainFilter{
		Switch:       true,
		Name:         "GFWList",
		URL:          gfwListUrl,
		Line:         nFilter.Line,
		AllowFilters: nFilter.AllowFilters,
		BlockFilters: nFilter.BlockFilters,
	})
	if err != nil {
		return err
	}
	return nil
}

// InGFWList 使用
func InGFWList(domain string) bool {
	//if dnsconfig.SwitchBlacklist == 0 { // 是否使用GFWList列表过滤
	blocked, _ := rulefilter.GlobalGFWList.Match(domain)
	return blocked
}

func SetGFWListSwitch(nGroupID int, nState bool) error { // 设置每个分组列表文件的开关值
	//// 验证参数
	//if nGroupID <= 0 || nGroupID > len(GroupRewriteBoxes) {
	//	return fmt.Errorf("无效的分组ID: %d", nGroupID-1)
	//}
	err := rulefilter.GlobalGFWList.ToggleRuleGroupFromGID(nGroupID, nState) // 装载阻止列表的数据
	if err != nil {
		return fmt.Errorf("无法设置GFWList规则的状态: %v", err)
	}
	return nil
}

//// 添加
//group, err := rulefilter.GlobalGFWList.AddRuleGroup(rulefilter.MainFilter{
//Switch:       CfgSwitch,
//Name:         CfgName,
//GID:          tmpGroupBox.GroupID,
//Line:         tmpLines,
//AllowFilters: allowFilters,
//BlockFilters: blockFilters,
//})
//if err != nil {
//return
//}
