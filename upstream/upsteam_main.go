package upstream

import (
	"GOGDNS/dnsconfig"
	"GOGDNS/dnsfunc"
	"GOGDNS/querydns"
	"GOGDNS/statistics"
	"GOGDNS/system"
	"time"

	"github.com/miekg/dns"
)

func DNSQueryUpstream(queryMsg *dns.Msg, dnsService []string) DNSUpstream { // 查询上游DNS服务器分组
	tmpDNSUpstream := GetUpstream(queryMsg, dnsService)
	if dnsconfig.CfgPolluteIPMatch == 1 { // POLLUTE_IP_OPEN 是否使用污染 IP 列表来鉴别污染 0=不启用 1=启用 [默认 0 不启用]
		//fmt.Println("调试:", "使用污染 IP 列表鉴别污染...")
		// 避免不必要的对象创建，直接操作结果
		// 检查 DnsData 是否为 nil
		if tmpDNSUpstream.DnsData == nil {
			return tmpDNSUpstream
		}
		ips := dnsfunc.GetRecordIP(tmpDNSUpstream.DnsData.Answer)
		if len(ips) > 0 {
			if IsPolluteIP(ips) {
				// 受污染
				return GetUpstream(queryMsg, dnsconfig.DnsAbroadList) // 使用国外列表进行查询
			}
			// 未受污染
			//return tmpDNSUpstream
		}
		// 没有任何IP
		// 如果遇到其他问题导致无法匹配受污染IP列表 未知状态 如果有别的去污染方式则继续匹配
		//return 0
	}
	// 未开启污染IP列表来鉴别
	return tmpDNSUpstream
}

func GetUpstream(queryMsg *dns.Msg, dnsService []string) DNSUpstream { // 查询上游DNS服务器分组
	// 注: 需要修改 假设查询3个上游DNS
	// 如果首先返回的消息RCode=2则等待一个正常的数据 如果3次查询都没有有效数据则返回RCode=2的消息
	// 如果首先返回的消息为畸形数据则等待一个正常数据 如果3次查询都没有有效数据则返回超时消息

	// 使用带缓冲的通道，确保所有 goroutines 都能发送数据而不被阻塞
	dataCh := make(chan DNSUpstream, len(dnsService))

	// 启动所有查询 goroutines
	for _, aQueryDNS := range dnsService {
		statistics.AppendIpQueryCount("上游查询")
		go MainUpstreamQuery(queryMsg, aQueryDNS, dataCh)
	}

	// 创建一个计数器来跟踪完成的协程数量
	completed := 0
	var tmpDNSUpstream DNSUpstream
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
			case ErrorNone: // 0 = 正常 1 = RCode 非 0
				// 2025-12-21 实际上对于 RCode 也可以细分 对于 NXDOMAIN 域名不存在 与其他错误有明显区别
				// 2025-12-21 可以按优先级来存储最后的有意义消息 例如：NXDOMAIN 优先级->SERVFAIL->REFUSED 等等
				if value.RCode == 0 { // 正常数据直接返回
					return value
				}
				// RCode 不为 0 时
				// 临时数据 tmpDNSUpstream 为空 并且成功返回一个 RCode 不为 0 的数据时 记录数据到临时数据中
				// 检查 DnsData 是否为 nil
				if tmpDNSUpstream.DnsData == nil || tmpDNSUpstream.RCode == 0 {
					tmpDNSUpstream = value
				}
				// 直接返回成功的结果，让其他查询协程自然完成
				if completed >= len(dnsService) { // 判断是否已经收集了所有协程的返回
					// 如果有已记录的 RCode 结果且 DnsData 不为空则返回
					if tmpDNSUpstream.DnsData != nil && tmpDNSUpstream.RCode != 0 {
						return tmpDNSUpstream
					}
					return DNSUpstream{Status: ErrorTimeout}
				}
			case ErrorTimeout: // 显式处理超时情况
				// 超时情况下继续等待其他可能的成功结果
				if completed >= len(dnsService) { // 判断是否已经收集了所有协程的返回
					// 如果有已记录的 RCode 结果且 DnsData 不为空则返回
					if tmpDNSUpstream.DnsData != nil && tmpDNSUpstream.RCode != 0 {
						return tmpDNSUpstream
					}

					return DNSUpstream{Status: ErrorTimeout}
				}
				continue
			case ErrorUnknown: // 如果返回的是 -2 = 数据错误 或 1 = RCode 错误 继续等待下一个返回的数据
				// 错误情况下继续等待其他可能的成功结果
				if completed >= len(dnsService) { // 判断是否已经收集了所有协程的返回
					// 如果有已记录的 RCode 结果且 DnsData 不为空则返回
					if tmpDNSUpstream.DnsData != nil && tmpDNSUpstream.RCode != 0 {
						return tmpDNSUpstream
					}

					return DNSUpstream{Status: ErrorUnknown}
				}
				continue
			}
		case <-time.After(time.Duration(dnsconfig.CfgUpstreamDnsTimeout) * time.Millisecond):
			// 超时时检查是否有已记录的有效结果
			if tmpDNSUpstream.DnsData != nil && tmpDNSUpstream.RCode != 0 {
				return tmpDNSUpstream
			}
			return DNSUpstream{Status: ErrorTimeout} // 超时时设置上游为空
		}
	}
}

func MainUpstreamQuery(mSend *dns.Msg, nDNSServer string, dataCh chan DNSUpstream) {
	var tmpDNSDataInfo querydns.DNSUpstream
	switch system.GetUpstreamServerType(&nDNSServer) {
	case system.DnsUnknown: // -1 = 错误的DNS服务器
		tmpDNSDataInfo.Status = ErrorUnknown // -2 = 数据错误
		tmpDNSDataInfo.UpstreamServer = "Unknown Server:" + nDNSServer
	case system.DnsUDP: // 0 = 常规DNS-UDP
		tmpDNSDataInfo = querydns.DNSQuery(*mSend, nDNSServer, "udp")
	case system.DnsTCP: // 1 = 常规DNS-TCP
		tmpDNSDataInfo = querydns.DNSQuery(*mSend, nDNSServer, "tcp")
	case system.DnsDoH: // 2 = DoH
		tmpDNSDataInfo = querydns.DoHQuery(*mSend, "HTTP", nDNSServer)
	case system.DnsDoH3: // 5 = DoH3
		tmpDNSDataInfo = querydns.DoHQuery(*mSend, "HTTP3", nDNSServer)
	case system.DnsDoT: // 3 = DoT
		tmpDNSDataInfo = querydns.DoTQuery(*mSend, nDNSServer)
	case system.DnsDoQ: // 4 = DoQ
		tmpDNSDataInfo = querydns.DoQQuery(*mSend, nDNSServer)
	case system.DnsCTCP: // 128 = TCP清洁	// 2026-03-22 可能需要提取出非标准请求
		tmpDNSDataInfo = querydns.DNSUpstream(IsPolluteCTCP(mSend, nDNSServer))
	case system.DnsTAIL: // 129 = TCP清洁	// 2026-03-22 可能需要提取出非标准请求
		tmpDNSDataInfo = querydns.DNSUpstream(IsPolluteTail(mSend, nDNSServer, 500))
	default: // 常规DNS
		tmpDNSDataInfo = querydns.DNSQuery(*mSend, nDNSServer, "udp")
		// 如果使用 "tcp" 或 "tcp-tls"（基于 TLS 的 DNS 查询），将发起 TCP 请求，否则默认使用 UDP 查询（默认值为 "" 表示 UDP 协议）
	}

	// 2026-02-17 tmpDNSDataInfo.ErrorDescription 如果有以下错误说明包过大
	//read udp 127.0.0.1:53945->127.0.0.1:53: wsarecv: A message sent on a datagram socket was larger than the internal message buffer or some other network limit, or the buffer used to receive a datagram into was smaller than the datagram itself.

	// https://github.com/coredns/coredns/issues/6370
	// http://corednse2e.com
	// 1.12.0.19-->RCode=5
	// RCode=3.... .... .... 0011 = Reply code: No such name (3)
	switch tmpDNSDataInfo.Status { // 1=超时 3=数据错误 数据有错误则返回错误
	case ErrorUnknown: // -2 = 数据错误
		dataCh <- DNSUpstream(tmpDNSDataInfo)
	case ErrorTimeout: // -1 = 超时
		dataCh <- DNSUpstream(tmpDNSDataInfo) // 确保超时结果也发送到通道
	case ErrorNone: // 0 = 正常
		// https://github.com/coredns/coredns/pull/6371
		//switch tmpDNSDataInfo.DnsData.Rcode {
		//case 0: // 正常返回
		//case 1, 2, 3, 4, 5:
		//	0 = NOERROR	无错误 - 查询成功完成
		//	1 = FORMERR	格式错误 - DNS 服务器无法解析查询（格式错误）
		//	2 = SERVFAIL	服务器失败 - 服务器故障 DNS 服务器处理查询时遇到问题
		//	3 = NXDOMAIN	不存在的域名 - 请求的域名不存在
		//	4 = NOTIMP	未实现 Not Implemented - DNS 服务器不支持请求的查询类型
		//	5 = REFUSED	拒绝 - DNS 服务器因策略原因拒绝查询
		//  6-15	(保留)	最初保留供未来使用
		//  16 = BADVERS	错误的版本 - 服务器不支持请求的 EDNS 版本
		//  17 = BADKEY	错误的密钥 - 密钥不被认可
		//  18 = BADTIME	错误的时间戳 - 签名时间超出允许范围
		//  19 = BADMODE	错误的模式 - 不支持的 TKEY 模式
		//  20 = BADNAME	错误的名称 - 重复的密钥名称
		//  21 = BADALG	错误的算法 - 不支持的算法
		//  22-3840	(保留)	保留供未来使用
		//  3841-4095	(私有使用)	可用于私有用途
		//	tmpDNSDataInfo.ErrorCode = ErrorRCode // 1 = RCode 数据错误  "RCode=" + strconv.Itoa(tmpMsgData.RCode)
		//	tmpDNSDataInfo.ErrorDescription = errors.New("RCode Err")
		//default: // 未知错误 // 畸形数据包
		//	tmpDNSDataInfo.ErrorCode = ErrorUnknown // -2 = 数据错误 未知错误  "UNKNOWN ERROR"
		//}
		// 检查 DnsData 是否为 nil
		if tmpDNSDataInfo.DnsData != nil {
			tmpDNSDataInfo.RCode = tmpDNSDataInfo.DnsData.Rcode
		} else {
			tmpDNSDataInfo.Status = ErrorUnknown // 设置为数据错误
		}
		//if tmpDNSDataInfo.DnsData.Rcode != 0 { // 大于或小于 0 虽然 Rcode 定义为正整数
		//	tmpDNSDataInfo.Status = ErrorRCode // 1 = RCode 数据错误  "RCode=" + strconv.Itoa(tmpMsgData.RCode)
		//	tmpDNSDataInfo.ErrorDescription = errors.New("RCode Err")
		//}
		dataCh <- DNSUpstream(tmpDNSDataInfo) // 不返回错误数据
	}
}
