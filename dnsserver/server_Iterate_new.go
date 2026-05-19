package dnsserver

import (
	"GOGDNS/dnsfunc"
	"GOGDNS/nettools"
	"GOGDNS/system"
	"GOGDNS/upstream"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"strings"

	"github.com/miekg/dns"
)

// 根服务器列表: dnsconfig.RootServers https://www.iana.org/domains/root/servers
// https://www.internic.net/domain/named.root

// 2026-03-22 计划 添加 ECS 支持

// 最大 CNAME 链深度，防止无限递归
const maxCNAMEDepth = 10

func IterateQuery(tDomain string, tQueryType uint16, tQueryClass uint16) (*dns.Msg, error) {
	// 先得到RootServers
	if len(nettools.MainDNSRootData.Ns) <= 0 || len(nettools.MainDNSRootData.Extra) <= 0 {
		return &dns.Msg{}, fmt.Errorf("RootServers数据异常,需要更新根数据")
	}

	// 获取随机两个根服务器IP地址
	twoRootDNSServer, err := RandomPickTwo(dnsfunc.GetRecordIP(nettools.MainDNSRootData.Extra))
	if err != nil {
		return &dns.Msg{}, fmt.Errorf("无法抽取随机RootServers列表: %v", err)
	}

	// 构造返回的 DNS 消息
	backDNSMsg := dnsfunc.BuildUpstreamDNSQuery(false, tDomain, tQueryType)
	backDNSMsg.Question[0].Qclass = tQueryClass

	// 开始迭代查询，初始化 CNAME 链追踪
	cnameChain := make(map[string]bool)
	resultMsg, err := performRecursionByLevels(tDomain, tQueryType, tQueryClass, twoRootDNSServer, backDNSMsg, cnameChain, 0)
	if err != nil {
		return &dns.Msg{}, err
	}
	return resultMsg, nil
}

// 按域名层级执行迭代查询
func performRecursionByLevels(targetDomain string, tQueryType uint16, tQueryClass uint16, rootServers []string, responseMsg *dns.Msg, cnameChain map[string]bool, depth int) (*dns.Msg, error) {
	// CNAME 循环检测
	if depth >= maxCNAMEDepth {
		return nil, errors.New("CNAME 链过长，可能存在的循环引用")
	}

	// 检查当前域名是否已在 CNAME 链中
	normalizedDomain := strings.TrimSuffix(strings.ToLower(targetDomain), ".")
	if cnameChain[normalizedDomain] {
		return nil, fmt.Errorf("检测到 CNAME 循环：%s", targetDomain)
	}
	// 添加到 CNAME 链
	cnameChain[normalizedDomain] = true

	// 将域名分解为层级列表，从顶级域开始
	levels := splitDomainLevels(targetDomain)
	var lastResponse *dns.Msg

	// 创建一个新的响应消息，避免修改原始消息
	newResponseMsg := new(dns.Msg)
	newResponseMsg.SetReply(responseMsg)
	newResponseMsg.Question[0] = responseMsg.Question[0]
	//// 添加完整域名到层级列表末尾，用于最终查询
	//domainLevels = append(domainLevels, targetDomain)
	// 当前使用的服务器列表
	currentServers := rootServers
	// 遍历每个层级进行查询
	for i, level := range levels {
		isLastLevel := i == len(levels)-1

		// 1. 确定当前这一级要查什么
		// 如果是中间层级，查 NS；如果是最后一层，查用户要的 Type (如 A)
		// 如果是最终目标域名，查询目标类型；否则查询NS记录
		qType := dns.TypeNS
		if isLastLevel {
			qType = tQueryType
		}

		// 2. 发起查询
		// 这里会触发缓存：InternalDNS 应该先查缓存，再查网络
		// 2026-03-19 把UDP服务器转换为TCP格式 使用内部自建CTCP方式分包发送TCP数据
		// 当使用迭代时的污染判断并决定是否使用CTCP方式查询
		currentServers = upstream.TestPolluteIterateDNS(level, currentServers) // 受到污染 转换为自建TCP清洁逻辑
		// 向当前服务器查询
		queryResult := InternalDNS(level, qType, tQueryClass, currentServers, InternalIterate)

		if queryResult == nil {
			// 如果这一级查不到，不要直接死掉，尝试维持原样进入下一级（可能这一级没有委派）
			continue
		}
		lastResponse = queryResult

		// 处理 CNAME (修复遗漏)
		// 无论哪一级，只要 Answer 里出了 CNAME，逻辑就得重定向
		if len(queryResult.Answer) > 0 {
			cnames := dnsfunc.ListRecordCNAME(queryResult.Answer)
			if len(cnames) > 0 && tQueryType != dns.TypeCNAME {
				// 遇到 CNAME，递归调用整个 IterateQuery 查询新域名
				newTarget := system.DelLastPoint(cnames[0])
				// 传递 CNAME 链和深度计数器
				return performRecursionByLevels(newTarget, tQueryType, tQueryClass, rootServers, responseMsg, cnameChain, depth+1)
			}

			// 如果是最后一层且拿到了最终答案 (A/AAAA)，直接返回
			if isLastLevel {
				return queryResult, nil
			}
		}

		// 4. 更新下一级的 currentServers (关键：处理 NS 的位置)
		// 逻辑：优先找 Additional 的 IP -> 找不到再找 Ns 里的域名并解析
		newServers := extractServersFromMsg(queryResult)
		if len(newServers) > 0 {
			currentServers = newServers
		} else {
			// 如果这一级既没给新 IP 也没给新 NS，说明这一层可能不是委派点
			// 继续用上一层的 currentServers 查下一层级
			continue
		}

	}

	if lastResponse == nil {
		return nil, errors.New("迭代查询未产生任何响应")
	}
	return lastResponse, nil
}

// 辅助函数：从响应中提取下一级的服务器 IP
func extractServersFromMsg(msg *dns.Msg) []string {
	// 1. 尝试从 Extra (Additional) 获取 IP
	if len(msg.Extra) > 0 {
		ips := dnsfunc.GetRecordIP(msg.Extra)
		if len(ips) > 0 {
			res, _ := RandomPickTwo(ips)
			return res
		}
	}

	// 尝试从 Answer (因为显式查了 NS 类型) 或 Ns (Authority) 获取域名
	var nsNames []string
	nsNames = append(nsNames, dnsfunc.ListRecordNS(msg.Answer)...)
	nsNames = append(nsNames, dnsfunc.ListRecordNS(msg.Ns)...)

	if len(nsNames) > 0 {
		selected, _ := RandomPickTwo(nsNames)
		// 如果只有域名没有 IP，必须去解析它。
		// 为了不破坏现有的逻辑，这里可以调用一个简单的 A 记录查询
		var ips []string
		for _, name := range selected {
			// 注意：这里调用简单的上游查询获取 IP，避免死循环
			addr, err := net.LookupHost(name)
			if err == nil && len(addr) > 0 {
				ips = append(ips, addr...)
			}
		}
		return ips
	}
	return nil
}

func splitDomainLevels(domain string) []string {
	parts := strings.Split(domain, ".")
	var levels []string
	// 按从根域开始的顺序（从后向前）添加各个层级
	for i := len(parts) - 1; i >= 0; i-- {
		level := strings.Join(parts[i:], ".")
		levels = append(levels, level)
	}
	levels = append(levels, domain) // 在最后添加完整域名
	return levels
}

func RandomPickTwo(strs []string) ([]string, error) {
	//从Go 1.20开始，全局随机数生成器在程序启动时会自动设置种子，因此不再需要显式调用`rand.Seed`
	//rand.Seed(time.Now().UnixNano())
	switch len(strs) {
	case 0:
		return nil, errors.New("input slice is empty")
	case 1:
		return []string{strs[0]}, nil
	default:
		// 随机选择两个不同的索引
		idx1 := rand.Intn(len(strs))
		idx2 := rand.Intn(len(strs) - 1)
		if idx2 >= idx1 {
			idx2++
		}
		return []string{strs[idx1], strs[idx2]}, nil
	}
}
