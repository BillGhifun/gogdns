package upstream

import "github.com/miekg/dns"

type DNSUpstream struct { //自定义协程使用的上游DNS数据结构体
	RCode            int // RCode
	Status           int // 状态码 错误码
	ErrorDescription error
	UpstreamServer   string
	DnsData          *dns.Msg
}
