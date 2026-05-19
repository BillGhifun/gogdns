package upstream

import (
	"GOGDNS/dnsconfig"
	"GOGDNS/rulefile"
	"GOGDNS/statistics"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// IsPolluteBait 诱饵污染探测
func IsPolluteBait(nMsg *dns.Msg, tmpTestTimes int) (isPollute bool) {
	//tmpTestTimes := dnsconfig.CfgPolluteBaitLevel // 鉴别污染次数
	dataCh := make(chan bool, tmpTestTimes)
	for i := 0; i < tmpTestTimes; i++ { //循环探测污染次数 默认1次
		statistics.AppendIpQueryCount("探测污染")
		go PolluteBaitSingle(nMsg, dnsconfig.CfgPolluteBaitDns, dataCh) // 鉴别污染的使用无效IP
	}
	select {
	case <-dataCh: // 一旦有一个返回数据，立即结束其他请求
		return true
	case <-time.After(time.Duration(dnsconfig.CfgPolluteBaitTimeout) * time.Millisecond): // 鉴别污染超时
		return false // 请求模块完全超时
	}
}

// PolluteBaitSingle 2026-03-22 可能需要重构 两个超时时间可能需要去掉一个
func PolluteBaitSingle(nMsg *dns.Msg, nServer string, dataCh chan bool) {
	tPollute := dns.Client{
		Timeout: time.Duration(dnsconfig.CfgPolluteBaitTimeout) * time.Millisecond, // 设置超时时间为 5 秒
	}
	rMsg, _, err := tPollute.Exchange(nMsg, nServer+":53") // 向上游发起请求
	if err != nil {                                        // 错误 未被污染 超时 和 其他偶发错误
		// 错误包括超时 未被污染
		// 污染探测 err.Error()
		return
	}
	if rMsg.Len() > 0 { // 有数据 被污染
		// 加入收集器
		if dnsconfig.SwitchCollectorPollute == 1 {
			go AddToCollectPollute(rMsg)
		}
		dataCh <- true // 数据被污染
		return
	}
	// 数据未被污染"
	return
}

func AddToCollectPollute(dnsMsg *dns.Msg) {
	var backGetIp string
	for _, tmpRR := range dnsMsg.Answer {
		switch tmpRR.(type) {
		case *dns.A:
			backGetIp = tmpRR.(*dns.A).A.String()
			if backGetIp != "" {
				if !rulefile.IsInCollectPollute4(backGetIp) { // 如果不存在于列表则添加
					rulefile.AddToCollectPollute4(backGetIp)
					rulefile.AppendToFile("", "CollectPollute4.txt", strings.TrimSpace(backGetIp))
				}
			}
		case *dns.AAAA:
			backGetIp = tmpRR.(*dns.AAAA).AAAA.String()
			if backGetIp != "" {
				if !rulefile.IsInCollectPollute6(backGetIp) { // 如果不存在于列表则添加
					rulefile.AddToCollectPollute6(backGetIp)
					rulefile.AppendToFile("", "CollectPollute6.txt", strings.TrimSpace(backGetIp))
				}
			}
		}
	}
}
