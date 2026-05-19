package upstream

import (
	"GOGDNS/dnsconfig"
	"GOGDNS/system"
)

// TestPolluteIterateDNS 当使用迭代时的污染判断并决定是否使用CTCP方式查询
func TestPolluteIterateDNS(domain string, setDNS []string) []string {
	// 没有打开两种迭代使用的去污染方式
	if dnsconfig.CfgPolluteTailLevel != 1 && dnsconfig.CfgPolluteCTCPLevel != 1 {
		return setDNS // 没有受到污染
	}

	polluteState := TestIsPollute(domain, 1)
	switch polluteState {
	case 0, 1: // 0=未知状态 1=受到污染
		if dnsconfig.CfgPolluteTailLevel == 1 { // 如果使用Tail去污染逻辑 直接使用固定的上游 DNS 服务器，避免重复创建
			return system.UDPtoInternalProtocol("tail://", setDNS) // 受到污染 转换为自建TCP清洁逻辑
		}
		if dnsconfig.CfgPolluteCTCPLevel == 1 { // 如果使用CTCP去污染逻辑 直接使用固定的上游 DNS 服务器，避免重复创建
			return system.UDPtoInternalProtocol("ctcp://", setDNS) // 受到污染 转换为自建TCP清洁逻辑
		}
		return setDNS // 没有受到污染
	case 2: // 未受污染
		return setDNS // 没有受到污染
	default:
		return setDNS // 没有受到污染
	}
}
