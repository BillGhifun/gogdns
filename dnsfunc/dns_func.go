package dnsfunc

import (
	"GOGDNS/dnsconfig"
	"GOGDNS/system"
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/miekg/dns"
)

// NXDOMAIN 时不返回InfoList
// 用来从dns.Msg中解析完整InfoList的函数

// 一些DNS辅助函数

//			if aRec, ok := tmpRR.(*dns.RRSIG); ok {
//				// 构建完整的RRSIG记录字符串
//				rrsigInfo := fmt.Sprintf("%s %d %d %d %d %d %d %s %s",
//					dns.TypeToString[aRec.TypeCovered], // 覆盖的记录类型
//					aRec.Algorithm,                     // 算法
//					aRec.Labels,                        // 标签数
//					aRec.OrigTtl,                       // 原始TTL
//					aRec.Expiration,                    // 过期时间
//					aRec.Inception,                     // 生效时间
//					aRec.KeyTag,                        // 密钥标签
//					aRec.SignerName,                    // 签名者名称
//					aRec.Signature)                     // 签名数据
//				backGetInfo = append(backGetInfo, "RRSIG: "+rrsigInfo)
//			}
//			if aRec, ok := tmpRR.(*dns.NSEC3); ok {
//				// 构建完整的RRSIG记录字符串
//				rrsigInfo := fmt.Sprintf("%s %d %d %d %d %d %d %s %s",
//					dns.TypeToString[aRec.TypeCovered], // 覆盖的记录类型
//					aRec.Algorithm,                     // 算法
//					aRec.Labels,                        // 标签数
//					aRec.OrigTtl,                       // 原始TTL
//					aRec.Expiration,                    // 过期时间
//					aRec.Inception,                     // 生效时间
//					aRec.KeyTag,                        // 密钥标签
//					aRec.SignerName,                    // 签名者名称
//					aRec.Signature)                     // 签名数据
//				backGetInfo = append(backGetInfo, "RRSIG: "+rrsigInfo)
//			}
//			if dnsconfig.SwitchRespHisOther != 0 { // 是否在历史记录中记录SOA\NS\MX\TXT等响应内容 0=不启用 1=启用 [默认0 不启用]
//				if aRec, ok := tmpRR.(*dns.SOA); ok {
//					soaInfo := fmt.Sprintf("%s %s %d %d %d %d %d",
//						aRec.Ns,      // 主NS服务器
//						aRec.Mbox,    // 负责人邮箱
//						aRec.Serial,  // 序列号
//						aRec.Refresh, // 刷新时间
//						aRec.Retry,   // 重试时间
//						aRec.Expire,  // 过期时间
//						aRec.Minttl)  // 最小TTL
//					backGetInfo = append(backGetInfo, "SOA: "+soaInfo)
//				}

// GetRecordInfo 2026-02-10 获取各项查询数据
func GetRecordInfo(dnsMsg *dns.Msg) string {
	var backGetInfo []string

	// 定义处理 RR 的匿名函数，方便复用
	processRR := func(tmpRR dns.RR) {
		switch aRec := tmpRR.(type) {
		case *dns.A:
			if aRec.A != nil {
				backGetInfo = append(backGetInfo, "A: "+aRec.A.String())
			}
		case *dns.AAAA:
			if aRec.AAAA != nil {
				backGetInfo = append(backGetInfo, "AAAA: "+aRec.AAAA.String())
			}
		case *dns.CNAME:
			if aRec.Target != "" {
				backGetInfo = append(backGetInfo, "CNAME: "+aRec.Target)
			}
		case *dns.PTR:
			if aRec.Ptr != "" {
				backGetInfo = append(backGetInfo, "PTR: "+aRec.Ptr)
			}
		case *dns.HTTPS:
			httpsInfo := fmt.Sprintf("%d %s %s", aRec.Priority, aRec.Target, formatHTTPSParams(aRec.Value))
			backGetInfo = append(backGetInfo, "HTTPS: "+httpsInfo)
		case *dns.NS:
			backGetInfo = append(backGetInfo, "NS: "+aRec.Ns)
		case *dns.RRSIG:
			// 建议：时间戳转为 DNS 标准字符串格式
			rrsigInfo := fmt.Sprintf("%s %d %d %d %s %s %d %s %s",
				dns.TypeToString[aRec.TypeCovered],
				aRec.Algorithm,
				aRec.Labels,
				aRec.OrigTtl,
				dns.TimeToString(aRec.Expiration),
				dns.TimeToString(aRec.Inception),
				aRec.KeyTag,
				aRec.SignerName,
				aRec.Signature)
			backGetInfo = append(backGetInfo, "RRSIG: "+rrsigInfo)
		case *dns.NSEC3:
			// 修正 NSEC3 的字段处理
			salt := "-"
			//if len(aRec.Salt) > 0 {
			//	salt = strings.ToUpper(hex.EncodeToString(aRec.Salt))
			//}
			if len(aRec.Salt) > 0 {
				salt = aRec.Salt
			}
			var types []string
			for _, t := range aRec.TypeBitMap {
				types = append(types, dns.TypeToString[t])
			}
			nsec3Info := fmt.Sprintf("%d %d %d %s %s %s",
				aRec.Hash,
				aRec.Flags,
				aRec.Iterations,
				salt,
				aRec.NextDomain,
				strings.Join(types, " "))
			backGetInfo = append(backGetInfo, "NSEC3: "+nsec3Info)
		case *dns.SOA:
			// SwitchRespHisOther 是否在历史记录中记录SOA\NS\MX\TXT等响应内容 0=不启用 1=启用 [默认0 不启用]
			if dnsconfig.SwitchRespHisOther != 0 {
				soaInfo := fmt.Sprintf("%s %s %d %d %d %d %d",
					aRec.Ns, aRec.Mbox, aRec.Serial, aRec.Refresh, aRec.Retry, aRec.Expire, aRec.Minttl)
				backGetInfo = append(backGetInfo, "SOA: "+soaInfo)
			}
		case *dns.MX:
			if dnsconfig.SwitchRespHisOther != 0 {
				backGetInfo = append(backGetInfo, "MX: "+aRec.Mx)
			}
		case *dns.TXT:
			if dnsconfig.SwitchRespHisOther != 0 {
				// 优化 TXT 拼接逻辑
				backGetInfo = append(backGetInfo, "TXT: "+strings.Join(aRec.Txt, "\r\nTXT: "))
			}
		case *dns.DS:
			// DS 记录在 DNSSEC 链中也非常重要
			backGetInfo = append(backGetInfo, "DS: "+aRec.String())
		}
	}
	// 处理 Answer 区域
	for _, rr := range dnsMsg.Answer {
		processRR(rr)
	}
	// 处理 Authority 区域 (通常包含 SOA 和 NSEC3)
	if dnsconfig.SwitchRespHisOther != 0 || len(dnsMsg.Answer) == 0 {
		for _, rr := range dnsMsg.Ns {
			processRR(rr)
		}
	}
	// 可选：处理 Additional 区域 (如 EDNS/OPT 记录)
	// for _, rr := range dnsMsg.Extra { ... }
	return strings.Join(backGetInfo, "\r\n")
}

// 辅助函数：格式化 HTTPS 参数
func formatHTTPSParams(params []dns.SVCBKeyValue) string {
	var parts []string
	for _, param := range params {
		switch p := param.(type) {
		case *dns.SVCBAlpn:
			if p != nil && len(p.Alpn) > 0 {
				var alpnList []string
				for _, alpn := range p.Alpn {
					alpnList = append(alpnList, "\""+alpn+"\"")
				}
				parts = append(parts, "alpn="+strings.Join(alpnList, ","))
			}
		case *dns.SVCBPort:
			if p != nil {
				parts = append(parts, fmt.Sprintf("port=%d", p.Port))
			}
		case *dns.SVCBIPv4Hint:
			if p != nil && len(p.Hint) > 0 {
				var hints []string
				for _, hint := range p.Hint {
					hints = append(hints, hint.String())
				}
				parts = append(parts, "ipv4hint="+strings.Join(hints, ","))
			}
		case *dns.SVCBIPv6Hint:
			if p != nil && len(p.Hint) > 0 {
				var hints []string
				for _, hint := range p.Hint {
					hints = append(hints, hint.String())
				}
				parts = append(parts, "ipv6hint="+strings.Join(hints, ","))
			}
		case *dns.SVCBMandatory:
			if p != nil && len(p.Code) > 0 {
				var codes []string
				for _, code := range p.Code {
					codes = append(codes, code.String())
				}
				parts = append(parts, "mandatory="+strings.Join(codes, ","))
			}
		case *dns.SVCBNoDefaultAlpn:
			parts = append(parts, "no-default-alpn")
		case *dns.SVCBECHConfig:
			if p != nil && len(p.ECH) > 0 {
				parts = append(parts, "ech=\""+base64.StdEncoding.EncodeToString(p.ECH)+"\"")
			}
		default:
			// 处理其他未识别的参数类型
			parts = append(parts, param.String())
		}
	}
	return strings.Join(parts, " ")
}

// GetRecordIP 2026-02-10 获得返回的IP列表
func GetRecordIP(dnsMsgBack []dns.RR) []string {
	var backGetIp []string

	if len(dnsMsgBack) == 0 {
		return backGetIp
	}

	for _, tmpRR := range dnsMsgBack {
		switch aRec := tmpRR.(type) {
		case *dns.A:
			if aRec.A != nil {
				backGetIp = append(backGetIp, aRec.A.String())
			}
		case *dns.AAAA:
			if aRec.AAAA != nil {
				backGetIp = append(backGetIp, aRec.AAAA.String())
			}
		case *dns.HTTPS:
			// HTTPS 记录可能包含多个参数
			for _, tmpKeyValue := range aRec.Value {
				// 使用常量或数值判断比字符串匹配更高效 (dns.SVCB_IPV4HINT = 4, dns.SVCB_IPV6HINT = 6)
				key := tmpKeyValue.Key()
				if key == dns.SVCB_IPV4HINT || key == dns.SVCB_IPV6HINT {
					// 提取 hint 中的 IP 列表
					ips := system.GetIPAddrWithComma(tmpKeyValue.String())
					if len(ips) > 0 {
						backGetIp = append(backGetIp, ips...)
					}
				}
			}
		}
	}
	return backGetIp
}

func ListRecordNS(dnsMsgBack []dns.RR) []string { // 获得返回的IP列表
	var backGetIp []string
	if len(dnsMsgBack) > 0 { // Holds the RR(s) of the answer section.
		for _, tmpRR := range dnsMsgBack {
			if aRec, ok := tmpRR.(*dns.NS); ok {
				backGetIp = append(backGetIp, system.DelLastPoint(aRec.Ns))
			}
		}
	}
	return backGetIp
}

func ListRecordCNAME(dnsMsgBack []dns.RR) []string { // 获得返回的IP列表
	var backGetIp []string
	if len(dnsMsgBack) > 0 { // Holds the RR(s) of the answer section.
		for _, tmpRR := range dnsMsgBack {
			if aRec, ok := tmpRR.(*dns.CNAME); ok {
				backGetIp = append(backGetIp, aRec.Target)
			}
		}
	}
	return backGetIp
}

func ListRecordPTR(dnsMsgBack []dns.RR) []string { //获得返回的IP列表
	var backGetIp []string
	if len(dnsMsgBack) > 0 { // Holds the RR(s) of the answer section.
		for _, tmpRR := range dnsMsgBack {
			if aRec, ok := tmpRR.(*dns.PTR); ok {
				backGetIp = append(backGetIp, aRec.Ptr)
			}
		}
	}
	return backGetIp
}
