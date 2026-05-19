package upstream

import (
	"GOGDNS/dnsconfig"
	"GOGDNS/dnsfunc"
)

// 测试污染IP列表来判断污染状态
func TestIsPollute(QueryDomain string, QueryType uint16) (polluteState int) { // 测试污染IP列表来判断污染状态
	//var pState int // 0=未知 1=受污染 2=未受污染
	queryDate := dnsfunc.BuildUpstreamDNSQuery(false, QueryDomain, QueryType)

	if dnsconfig.CfgGFWListMode == 1 { // 是否使用GFWList方式来鉴别污染
		//fmt.Println("调试:", "使用GFW列表鉴别污染...")
		if IsPolluteGFWList(QueryDomain) {
			return 1 // 被污染
		}
		//pState = 2 // GFW可能未完全覆盖 如果有别的去污染方式则继续匹配
		//return 2
	}

	if dnsconfig.CfgPolluteBaitLevel > 0 { // 如果次数大0进行污染探测
		//fmt.Println("调试:", "使用诱饵探测鉴别污染...")
		if IsPolluteBait(queryDate, dnsconfig.CfgPolluteBaitLevel) { // 使用构造的查询向上游查询数据
			return 1 // 得知受到污染立即返回受污染状态
		}
		// 完全超时的情况可能是没受到污染或没有正确接收到消息(比如超时值设置太低或网络异常等)
		//return 2 or 0 // 如果判断为超时 保守起见此时应为 未知状态
	}

	return 0 // 返回未知污染状态
}
