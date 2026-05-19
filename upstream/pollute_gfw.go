package upstream

import "GOGDNS/nettools"

// IsPolluteGFWList GFW过滤列表
func IsPolluteGFWList(domain string) bool {
	return nettools.InGFWList(domain)
}
