package nettools

import (
	"GOGDNS/system"
	"fmt"

	"github.com/miekg/dns"
)

var MainDNSRootData *dns.Msg // DNS根数据

func GetRootMsg() {
	err := GetRootMsgData(false)
	if err != nil {
		system.DNSLog.Error(fmt.Sprintf("装载根数据失败: %v", err))
	} else {
		system.DNSLog.Info(fmt.Sprintf("已装载根数据"))
	}
}

func GetRootMsgData(refresh bool) error {
	var fileName = "named.root"
	var tmpRootServersTXT string
	var err error
	var fromNetwork bool // 标记是否来自网络，用于后续保存

	// 1. 如果不刷新，先尝试读本地
	if !refresh {
		tmpRootServersTXT, err = system.ReadFile(system.MainListsPath+fileName, system.KeepCRLF)
	}

	// 2. 如果强制刷新，或者本地读取失败（文件不存在/损坏），则拉取网络数据
	if refresh || err != nil {
		tmpRootServersTXT, err = GetRootServersFromInternic()
		if err != nil {
			return fmt.Errorf("拉取RootServers数据失败: %w", err)
		}
		fromNetwork = true
	}

	// 3. 将字符串转换为 dns.Msg 结构
	rootMsgStr := system.GetMsgFromString(tmpRootServersTXT)

	// 4. 防御性检查：根服务器数据必须同时包含 NS 和对应的 A/AAAA 记录（Extra）
	// 如果数据不完整，哪怕是刚下载的也不能用
	if len(rootMsgStr.Ns) == 0 || len(rootMsgStr.Extra) == 0 {
		return fmt.Errorf("RootServers数据内容非法，解析得到的记录为空")
	}

	// 5. 只有来自网络且校验通过的数据，才执行覆盖写文件操作
	if fromNetwork {
		err = system.SaveToLists(fileName, []byte(tmpRootServersTXT), 0644)
		if err != nil {
			// 这里建议仅记录日志，不一定要阻断返回结果，因为内存里的 rootMsgStr 是可用的
			system.DNSLog.Warning(fmt.Sprintf("保存RootServers文件失败: %v", err))
		}
	}
	MainDNSRootData = rootMsgStr
	return nil
}
