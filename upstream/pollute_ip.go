package upstream

import (
	"GOGDNS/dnsconfig"
	"GOGDNS/dnsfunc"
	"GOGDNS/rulefile"
	"GOGDNS/statistics"
	"time"

	"github.com/miekg/dns"
)

// IsPolluteIP 基于污染IP的污染鉴别
func IsPolluteIP(IPs []string) bool {
	for _, testIP := range IPs {
		if rulefile.IsInCollectPollute4(testIP) { // 如果存在于IPv4污染列表
			return true // 被污染
		}
		if rulefile.IsInCollectPollute6(testIP) { // 如果存在于IPv6污染列表
			return true // 被污染
		}
	}
	return false // 未被污染
}

//dnsconfig.DnsAbroadList // 使用去污染列表
//dnsconfig.DnsInternalList // 默认使用正常列表

// PolluteTestIP
// 0=未知
// 1=受污染
// 2=未受污染
func PolluteTestIP(queryMsg *dns.Msg, dnsService []string) int { // 查询上游DNS服务器分组 并查看返回的IP列表中是否含有受污染IP
	// 注: 需要修改 假设查询3个上游DNS
	// 如果首先返回的消息RCode=2则等待一个正常的数据 如果3次查询都没有有效数据则返回RCode=2的消息
	// 如果首先返回的消息为畸形数据则等待一个正常数据 如果3次查询都没有有效数据则返回超时消息

	// 返回的值 0=未知 1=受到污染 2=未受到污染

	// 使用带缓冲的通道，确保所有 goroutines 都能发送数据而不被阻塞
	dataCh := make(chan DNSUpstream, len(dnsService))

	// 启动所有查询 goroutines
	for _, aQueryDNS := range dnsService {
		statistics.AppendIpQueryCount("上游查询")
		go MainUpstreamQuery(queryMsg, aQueryDNS, dataCh)
	}

	// 创建一个计数器来跟踪完成的协程数量
	completed := 0
	// ErrorCode
	// -2=数据错误
	// -1=超时
	// 0=正常
	// 1=RCode错误
	// 遍历从通道接收到的数据
	// 2024-10-10 尽力而为返回尽可能正确的数据 现在已使能够返回RCode错误
	// 当得到RCode错误时继续等待其他服务器完毕，如果有RCode非0的也返回，而不是全部当做错误数据处理
	for {
		select {
		case value := <-dataCh:
			completed++
			// 如果返回的是有效数据（非 -2），则直接返回该数据
			switch value.Status {
			case ErrorNone: // 0 = 正常 1 = RCode非0
				ips := dnsfunc.GetRecordIP(value.DnsData.Answer)
				if len(ips) > 0 {
					if IsPolluteIP(ips) {
						return 1 // 受污染
					}
					return 2 // 未受污染
				}
				continue
			case ErrorTimeout: // 显式处理超时情况
				// 超时情况下继续等待其他可能的成功结果
				continue
			case ErrorUnknown: // 如果返回的是 -2 = 数据错误 或 1 = RCode错误 继续等待下一个返回的数据
				// 错误情况下继续等待其他可能的成功结果
				continue
			}
			// 直接返回成功的结果，让其他查询协程自然完成
			if completed >= len(dnsService) { // 判断是否已经收集了所有协程的返回
				return 0 // 未知
			}
		case <-time.After(time.Duration(dnsconfig.CfgUpstreamDnsTimeout) * time.Millisecond):
			return 0 // 未知
		}
	}
}
