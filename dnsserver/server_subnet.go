package dnsserver

import (
	"GOGDNS/dnsconfig"
	"GOGDNS/nettools"
	"net"
	"strings"

	"github.com/miekg/dns"
)

// msg: 原始 DNS 请求消息
// 返回值: 最终设置的子网字符串 (x.x.0.0)，失败或禁用则返回 "0.0.0.0"

// ProcessEDNS0 集中处理 DNS 消息的 EDNS0 (OPT 伪资源记录) 扩展数据。
// 职责涵盖：ECS (客户端子网注入/清洗)、DNSSEC (安全标志位与大包处理)、ECH (HTTPS/SVCB 类型适配)。
//
// tmpClientIP: 建议的子网IP（可为空，通常为客户端真实IP）
// msg: 原始 DNS 请求消息 (将被就地修改)
// 注意：此函数不返回数据，最终使用的 Subnet 结果将通过控制台打印（供后续业务逻辑或日志捕获）。
func (qs *QuerySource) ProcessEDNS0() {
	//tmpClientIP string, msg *dns.Msg
	tmpClientIP := qs.ClientIP
	msg := qs.SourceData
	// 安全校验：防止空指针引发 Panic
	if msg == nil {
		//fmt.Println("[ProcessEDNS0] Error: qs.SourceData is nil")
		return
	}
	// ==========================================
	// 1. 内部查询模式：数据极度清洁化处理
	// ==========================================
	if qs.InternalMod != External {
		// 【优化点】：如果是内部查询（如服务器自身缓存刷新、纯本地规则流转），
		// 上游或本地规则通常不需要（甚至可能因为不兼容而拒绝）复杂的 OPT 附加数据。
		// 这里直接暴力且安全地移除所有 OPT 记录，保持报文最原始、最干净的状态。
		removeAllOPT(msg)
		// 恢复 Header 标志位至最普通的查询状态（防御客户端污染）
		msg.AuthenticatedData = false
		msg.CheckingDisabled = false
		//fmt.Printf("[ProcessEDNS0] Final Subnet: 0.0.0.0 (Internal Mod, completely stripped OPT)\n")
		return
	}

	// ==========================================
	// 2. 确保 OPT 记录存在且唯一
	// ==========================================
	opt := msg.IsEdns0()
	if opt == nil {
		// 如果原始请求没带 OPT 需加上。
		// 【默认值优化】：为什么是 1232？因为以太网 MTU 一般是 1500。
		// 1500 - 20(IPv4) - 8(UDP) = 1472。考虑到复杂的网络隧道(VPN/PPPoE)会吃掉额外头部，
		// 1232 是目前 DNS 业界公认的、能最大概率避免 IP 层分片 (Fragmentation) 的安全阈值。
		msg.SetEdns0(1232, false)
		opt = msg.IsEdns0()
	}

	// ==========================================
	// 3. DNSSEC 逻辑处理与兜底
	// ==========================================
	// DNSSEC_OPEN_LEVEL: 0=禁用, 1=信任上游, 2=本地验证
	// DO Bit	核心开关：请求签名记录	true
	// AD Bit	信任服务器的验证结果	true
	// RD Bit	递归查询（代码里已设）	true

	//级别	含义     DO 位 (EDNS0)	AD 位 (Header)	CD 位 (Header)	核心诉求
	//0	    禁用	    0 (默认)	        false	        false	        普通 DNS 查询，不要签名。
	//1	    信任上游	1	            true	        false	        请上游代为验证，并告验证结果（看返回包的 AD）。
	//2	    本地验证	1	            false	        true	        绕过上游的过滤，把所有签名记录传回来，自己验证。
	// --- DNSSEC 逻辑处理 ---

	if dnsconfig.CfgDnssecLevel > 0 {
		opt.SetDo()          // 开启 DO (DNSSEC OK) 位，告诉上游：获得签名记录
		opt.SetUDPSize(4096) // DNSSEC 的签名记录 (RRSIG/DNSKEY) 极其庞大，必须强行放宽 UDP 限制，否则会被频繁截断转 TCP

		switch dnsconfig.CfgDnssecLevel {
		case 1:
			// 信任上游：AD=1, CD=0
			// 含义：信任验证结果。如果验证通过了，在回包头里把 AD 设为 1 。
			msg.AuthenticatedData = true
			msg.CheckingDisabled = false
		case 2:
			// 本地验证：AD=0, CD=1
			// 含义：哪怕上游签名是伪造的 (Bogus)，也别把包丢弃，把所有原始数据发回来，本地代码验证。
			// 警告：如果上游不支持 DNSSEC，强送 CD=1 可能会导致某些不规范的服务器返回 SERVFAIL 或 NOTIMP。
			msg.CheckingDisabled = true
			msg.AuthenticatedData = false
		}
	} else {
		// 【防御性编程】：如果系统关闭了 DNSSEC，必须强制清洗掉客户端可能传上来的 AD/CD 标志。
		// 防止因为透传了异常客户端的标记，导致上游行为异常。
		msg.AuthenticatedData = false
		msg.CheckingDisabled = false
	}

	// ==========================================
	// 4. ECH (HTTPS/SVCB) 大包兼容适配
	// ==========================================
	// 哪怕没有开启 DNSSEC，如果查的是 TypeHTTPS (65) 或 TypeSVCB (64)，
	// 由于里面可能包含 ECHConfig (加密公钥数据)，记录也会比传统的 A 记录大得多。
	if qs.QueryType == dns.TypeHTTPS || qs.QueryType == dns.TypeSVCB {
		if opt.UDPSize() < 1232 {
			// 至少保障有 1232 的空间，避免 ECH 握手因为 DNS 截断 (TC=1) 而被迫走 TCP，导致首屏极慢
			opt.SetUDPSize(1232)
		}
	}

	// ==========================================
	// 5. ECS (客户端子网) 来源判断与提取
	// ==========================================
	finalIP := "0.0.0.0"

	// 只有在全局 ECS 开关开启时，才进行复杂的 IP 计算
	if dnsconfig.SwitchAddOPTECS > 0 {
		// 配置文件强制覆盖
		if dnsconfig.CfgOPTECSSubnet != "" {
			tmpClientIP = dnsconfig.CfgOPTECSSubnet
		}

		isExternal := nettools.IPIsExtranet(tmpClientIP)

		if !isExternal {
			// 情况 A: 内网客户端 (或者传入的是内网 IP)
			// 根据查询类型 (A 或 AAAA) 分配服务器对应的出口公网 IP，确保 CDN 解析不乱跑
			if qs.QueryType == dns.TypeAAAA { // 优化：使用标准库常量替代魔法数字 28
				finalIP = dnsconfig.MainAutoIPv6Abroad
			} else {
				finalIP = dnsconfig.MainAutoIPv4Abroad
			}
		} else {
			// 情况 B: 外网客户端
			if tmpClientIP != "" {
				// 传参有明确公网 IP，优先使用
				finalIP = tmpClientIP
			} else {
				// 传参为空，检查原始 DNS 报文里是不是已经带有上级节点传来的 ECS
				origECS := getECSSubnet(msg)
				if origECS != "" && nettools.IPIsExtranet(origECS) {
					finalIP = origECS
				}
				// 若最终还是空，finalIP 依然是 "0.0.0.0"
			}
		}
	}

	// ==========================================
	// 6. 注入或清理 ECS 选项
	// ==========================================
	var resultStr string

	if finalIP == "0.0.0.0" {
		// 确定不需要 ECS 或开关被关，精准移除 OPT 记录中的 SUBNET 字段
		removeECSFromOpt(opt)
		resultStr = "0.0.0.0"
	} else {
		// 将提取到的 IP 规范化 (例如 1.2.3.4 转 1.2.0.0/16)，并生成 ECS 对象
		normalizedIP, ecsOption := generateECSOption(finalIP)
		if ecsOption != nil {
			updateOptWithECS(opt, ecsOption)
			resultStr = normalizedIP
		} else {
			// 如果解析 IP 失败 (极其罕见，可能是非法字符)，回退到无 ECS 状态
			removeECSFromOpt(opt)
			resultStr = "0.0.0.0"
		}
	}

	// ==========================================
	// 终态打印 (将不返回数据，仅打印)
	// ==========================================
	//fmt.Printf("[ProcessEDNS0] Final Subnet: %s\n", resultStr)
	qs.ChildInfo.SubNet = resultStr
	// 如果后续需要把 resultStr 传给别的变量，建议在外部通过日志钩子抓取，
	// 或者最好在 qs (QuerySource) 结构体里增加一个字段，例如 qs.FinalECS = resultStr，直接在这里赋值。
}

// --------------------------------------------------------------------------
// 以下为 Helper 函数群 (职责单一、避免冗余遍历)
// --------------------------------------------------------------------------

// generateECSOption 根据传入的 IP 字符串生成标准化的子网字符串 (x.x.0.0) 和对应的 ECS Option 对象
func generateECSOption(ipStr string) (string, *dns.EDNS0_SUBNET) {
	parsedIP := net.ParseIP(strings.TrimSpace(ipStr))
	if parsedIP == nil {
		return "0.0.0.0", nil
	}

	if ipv4 := parsedIP.To4(); ipv4 != nil {
		// IPv4: 隐私保护/CDN最佳实践，强制 /16 掩码，抹平 C、D 段信息
		maskedIP := ipv4.Mask(net.CIDRMask(16, 32))
		return maskedIP.String(), &dns.EDNS0_SUBNET{
			Code:          dns.EDNS0SUBNET,
			Family:        1,
			SourceNetmask: 16,
			Address:       maskedIP,
		}
	} else {
		// IPv6: 对应 v4 的 /16 级别保护，强制使用 /32 掩码
		maskedIP := parsedIP.Mask(net.CIDRMask(32, 128))
		return maskedIP.String(), &dns.EDNS0_SUBNET{
			Code:          dns.EDNS0SUBNET,
			Family:        2,
			SourceNetmask: 32,
			Address:       maskedIP,
		}
	}
}

// updateOptWithECS 精准更新已存在的 OPT 记录中的 ECS 选项。
// 避免了重新遍历 msg.Extra，提升高并发下的执行效率。
func updateOptWithECS(opt *dns.OPT, ecs *dns.EDNS0_SUBNET) {
	for i, o := range opt.Option {
		if o.Option() == dns.EDNS0SUBNET {
			// 已存在 ECS 字段，直接覆盖
			opt.Option[i] = ecs
			return
		}
	}
	// 不存在 ECS 字段，追加进去
	opt.Option = append(opt.Option, ecs)
}

// removeECSFromOpt 专门从指定的 OPT 记录中移除 ECS 选项。
func removeECSFromOpt(opt *dns.OPT) {
	if opt == nil || len(opt.Option) == 0 {
		return
	}

	// 分配时预估容量，减少内存重分配操作
	newOptions := make([]dns.EDNS0, 0, len(opt.Option))
	for _, option := range opt.Option {
		if option.Option() != dns.EDNS0SUBNET {
			newOptions = append(newOptions, option)
		}
	}
	opt.Option = newOptions
}

// removeAllOPT 从 DNS 报文的 Extra 区域中，彻底清除所有类型的 OPT 记录。
// 用于内网模式或需要强力清洗的场景。
func removeAllOPT(msg *dns.Msg) {
	if len(msg.Extra) == 0 {
		return
	}
	var newExtra []dns.RR
	for _, extra := range msg.Extra {
		// 只保留不是 OPT 类型的额外记录（比如 TSIG 签名记录等）
		if extra.Header().Rrtype != dns.TypeOPT {
			newExtra = append(newExtra, extra)
		}
	}
	msg.Extra = newExtra
}

// getECSSubnet 遍历消息抓取自带的 ECS 子网 IP 字符串。
// 原始逻辑已足够优秀，原样保留。
func getECSSubnet(msg *dns.Msg) string {
	for _, extra := range msg.Extra {
		if opt, ok := extra.(*dns.OPT); ok {
			for _, sub := range opt.Option {
				// 严格的类型断言，确保安全
				if s, ok := sub.(*dns.EDNS0_SUBNET); ok {
					return s.Address.String()
				}
			}
		}
	}
	return ""
}
