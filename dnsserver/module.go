package dnsserver

import (
	"GOGDNS/database"
	"GOGDNS/dnsrecord"
	"sync"
	"time"

	"github.com/labstack/echo/v4"
	"github.com/miekg/dns"
	xquic "github.com/quic-go/quic-go"
)

// querySourcePool 复用 QuerySource 对象，减少高频 DNS 请求下的堆分配压力
var querySourcePool = sync.Pool{
	New: func() interface{} {
		return &QuerySource{}
	},
}

// AcquireQuerySource 从池中获取一个 QuerySource 对象
func AcquireQuerySource() *QuerySource {
	return querySourcePool.Get().(*QuerySource)
}

// ReleaseQuerySource 将 QuerySource 归还到池中，重置字段防止数据泄漏
func ReleaseQuerySource(qs *QuerySource) {
	qs.reset()
	querySourcePool.Put(qs)
}

type QuerySource struct { // 请求模式 用来区分DNS、DoH、DoT等等
	TTMMTest TimeTest // 2026-02-14 调试用 - 移到开头以确保 64 位对齐

	Mod        uint8    // 0=UDP 1=TCP 2=DoH 3=DoT 4=DoQ
	SourceData *dns.Msg // 原始请求数据

	BackOriginalData *dns.Msg // 返回的数据 原始

	IsRewritten bool // 设置是否是改写的数据
	//BackAssembleData *dns.Msg // 返回的数据 改写后

	ServerIP         string // 服务器 IP
	ServerPort       uint16 // 服务器端口
	ClientIP         string // 客户端 IP
	ClientPort       uint16 // 客户端端口
	ClientID         string // 客户端名称
	ClientContext    echo.Context
	ClientTCPWriter  dns.ResponseWriter // TCP
	ClientQUICWriter *xquic.Stream      // QUIC
	NowTime          time.Time          // 精确的请求时间

	DontRecordHisDB bool // 不写入数据库

	UpstreamDNSList []string // 设置的 DNS 上游查询列表

	UpstreamQueryData *dns.Msg // 向上游查询数据

	InternalMod     int8                  // 内部请求模式类型
	InternalModName string                // 当使用内部请求模式时使用的名称
	HasClientCfg    bool                  // 是否存在客户端配置文件
	ClientCfg       database.ClientConfig // 客户端配置文件

	Record MsgRecord // 主数据结构 用来修改值、修改标志等所有操作

	DNSQueryData
}

// reset 重置 QuerySource 字段，归还对象池前调用
func (qs *QuerySource) reset() {
	qs.TTMMTest = TimeTest{}
	qs.Mod = 0
	qs.SourceData = nil
	qs.BackOriginalData = nil
	qs.IsRewritten = false
	qs.ServerIP = ""
	qs.ServerPort = 0
	qs.ClientIP = ""
	qs.ClientPort = 0
	qs.ClientID = ""
	qs.ClientContext = nil
	qs.ClientTCPWriter = nil
	qs.ClientQUICWriter = nil
	qs.NowTime = time.Time{}
	qs.DontRecordHisDB = false
	qs.UpstreamDNSList = nil
	qs.UpstreamQueryData = nil
	qs.InternalMod = 0
	qs.InternalModName = ""
	qs.HasClientCfg = false
	qs.ClientCfg = database.ClientConfig{}
	qs.Record = MsgRecord{}
	qs.DNSQueryData = DNSQueryData{}
}

type MsgRecord struct { // 对消息进行修改、拆分时用来保存数据的结构体
	SetRcode int // 设置的Rcode

	SetTTL int64 // 设置的TTL

	RewriteRecord []dns.RR // 改写的返回数据

	DnssecData []dns.RR // DNSSEC结构数据
}

type DNSQueryData struct { // 重新包装 自定义历史记录结构体
	*dnsrecord.DNSQueryHistory
}
