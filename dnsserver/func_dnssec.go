package dnsserver

import (
	"GOGDNS/dnsconfig"

	"github.com/miekg/dns"
)

// 简化的DNSSEC检查 - 主要关注RRSIG
func hasDNSSECRecords(msg *dns.Msg) bool {
	// 主要检查RRSIG记录，这是最核心的DNSSEC记录
	for _, rr := range msg.Answer {
		//if _, ok := rr.(*dns.RRSIG); ok {
		//	return true
		//}
		if isCommonDNSSECRecord(rr) {
			return true
		}
	}
	for _, rr := range msg.Ns {
		//if _, ok := rr.(*dns.RRSIG); ok {
		//	return true
		//}
		if isCommonDNSSECRecord(rr) {
			return true
		}
	}
	return false
}

// *dns.NSEC 和 *dns.NSEC3 通常只在否定响应中出现，
// 而 *dns.DS 主要在上级域的委派中出现，
// 所以在常规查询响应中确实较少见到。
// 重点关注 *dns.RRSIG 和 *dns.DNSKEY 就足够了。
// 实际中最常见的DNSSEC记录
func isCommonDNSSECRecord(rr dns.RR) bool {
	switch rr.(type) {
	case *dns.RRSIG: // 最常见 - 资源记录签名
		return true
	case *dns.DNSKEY: // 公钥记录
		return true
	case *dns.DS: // 委派签名器
		return true
	case *dns.NSEC:
		return true
	case *dns.NSEC3:
		return true
	default:
		return false
	}
}

func (qs *QuerySource) VerifyDNSSEC() {
	//var CfgDnssecLevel = 0       // DNSSEC_OPEN_LEVEL 设置DNSSEC验证级别 0=禁用DNSSEC,1=信任上游,2=本地验证
	//var CfgDnssecStrictLevel = 0 // DNSSEC_STRICT_LEVEL 0=宽松,1=严格

	// 值为 1/true: 表示响应数据已通过 DNSSEC 验证，数据是可信的
	// 值为 0/false: 表示数据未通过 DNSSEC 验证或未启用 DNSSEC
	// 在响应中检查AD位

	//fmt.Println("调试:", "AuthenticatedData:", qs.ReturnDataOriginal.MsgHdr.AuthenticatedData, "IsDNSSECValid:", qs.ChildInfo.IsDNSSECValid)

	msgData := qs.BackOriginalData
	// 是否启用DNSSEC
	if dnsconfig.CfgDnssecLevel <= 0 { // 未启用DNSSEC
		qs.ChildInfo.IsDNSSECValid = -1 // 未启用
		return
	}
	if dnsconfig.CfgDnssecStrictLevel > 0 {
		// 逻辑需要重构
		// DNSSEC 被选中时的处理
		if msgData == nil { // DNSSEC: 无响应数据
			qs.ChildInfo.IsDNSSECValid = 0
			return
		}

		// 检查是否有DNSSEC相关记录
		hasRRSIG := false
		if hasDNSSECRecords(msgData) { // 检查是否包含DNSSEC相关的数据
			hasRRSIG = true
		}

		// 根据不同情况返回相应状态
		if hasRRSIG {
			if msgData.MsgHdr.AuthenticatedData { // DNSSEC: 验证通过
				// 2025-12-17 以后添加 当CfgDnssecLevel=2时需要进行本地根的加密链验证
				// 现在仅是确定返回AD标志
				qs.ChildInfo.IsDNSSECValid = 1
			} else if msgData.MsgHdr.CheckingDisabled { // DNSSEC: 检查已禁用
				//即使可能有 DNSSEC 记录，也不会进行验证
				//因此不能认为数据是经过 DNSSEC 验证的
				qs.ChildInfo.IsDNSSECValid = 0
			} else { // DNSSEC: 验证失败
				qs.ChildInfo.IsDNSSECValid = 0
			}
		} else {
			// 没有RRSIG记录
			if msgData.MsgHdr.AuthenticatedData { // DNSSEC: 通过(但无DNSSEC记录)
				// 只能通过确定返回AD标志来判断
				qs.ChildInfo.IsDNSSECValid = 1
			} else { // DNSSEC: 无DNSSEC记录
				qs.ChildInfo.IsDNSSECValid = 0
			}
		}
		// 当CfgDnssecLevel=2时需要进行本地根的加密链验证
	} else {
		// 逻辑需要重构
		if msgData.MsgHdr.AuthenticatedData { // DNSSEC: 验证通过
			// 2025-12-17 以后添加 当CfgDnssecLevel=2时需要进行本地根的加密链验证
			// 现在仅是确定返回AD标志
			qs.ChildInfo.IsDNSSECValid = 1
		} else {
			qs.ChildInfo.IsDNSSECValid = 0
		}
	}

	// 2025-12-19 保存DNSSEC数据
	var tmpDnssec []dns.RR
	for _, tmpRR := range msgData.Answer {
		if isCommonDNSSECRecord(tmpRR) {
			tmpDnssec = append(tmpDnssec, tmpRR)
		}
	}
	if len(tmpDnssec) > 0 {
		qs.Record.DnssecData = tmpDnssec
	}

	//// [例子] 2025-12-19 使用最终组装函数来组装最终数据
	//if qs.ChildInfo.IsDNSSECValid == 1 {
	//	qs.ReturnDataRewritten.AuthenticatedData = true
	//} else {
	//	qs.ReturnDataRewritten.AuthenticatedData = false
	//}
	//qs.ReturnDataRewritten.Answer = append(qs.ReturnDataRewritten.Answer, qs.DnssecData...) // 添加原始的DNSSEC
}
