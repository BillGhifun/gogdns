package dnsfunc

import (
	"github.com/miekg/dns"
)

func BuildUpstreamDNSQuery(RecursionDesired bool, nDomain string, nQueryType uint16) *dns.Msg { // 构造一个查询
	msg := new(dns.Msg)
	// 2025-12-20 是否添加RD=1标志需要视情况而定
	msg.RecursionDesired = RecursionDesired        // RD 递归期望   1 = 期望递归(代理查询)
	msg.SetQuestion(dns.Fqdn(nDomain), nQueryType) // 自动补全域名末尾的 `.`
	return msg
}
