package upstream

import (
	"net"
	"sync"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/context"
)

//过滤掉头部的干扰，只留尾部的真相。
//传统的 DNS 污染（如 DNS 投毒）通常是攻击者抢先发送一个伪造的响应包。
//这段代码的策略是：
//重复采样： 代码在后台开启一个 Goroutine 持续监听 UDP 响应。
//阈值判断： 只有当同一个 Message ID 的响应包累计出现 3 次（PolluteTable[tmpMsg.Id].Count >= 3）时，程序才会认为这个结果是可信的。
//超时保底： 如果在规定时间内没有凑齐 3 次，它会退而求其次，直接返回最后收到的那个包。

// PolluteStore 使用结构体封装，保证并发安全
type PolluteStore struct {
	sync.Mutex
	data map[uint16]*polluteRecord
}

type polluteRecord struct {
	count int
	raw   []byte
}

var store = &PolluteStore{data: make(map[uint16]*polluteRecord)}

// 使用新的污染鉴别方法 dnsconfig.CfgPolluteTailLevel = 1

// IsPolluteTail 实验性去污染逻辑
func IsPolluteTail(nMsg *dns.Msg, nServer string, timeoutMs int) DNSUpstream {
	var resp DNSUpstream
	resp.UpstreamServer = "CleanPollute"

	msgID := nMsg.Id
	pack, err := nMsg.Pack()
	if err != nil {
		resp.Status = -2
		return resp
	}

	// 1. 创建连接
	conn, err := net.Dial("udp", net.JoinHostPort(nServer, "53"))
	if err != nil {
		resp.Status = -2
		return resp
	}
	defer conn.Close()

	// 2. 发送原始请求
	if _, err := conn.Write(pack); err != nil {
		resp.Status = -2
		return resp
	}

	// 3. 异步监听逻辑
	done := make(chan struct{})
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutMs)*time.Millisecond)
	defer cancel()

	go func() {
		defer close(done)
		buf := make([]byte, 1024)
		for {
			// 设置短读超时，以便能检查 ctx.Done
			_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			n, err := conn.Read(buf)

			select {
			case <-ctx.Done(): // 外部超时或取消
				return
			default:
				if err != nil {
					continue
				}
			}

			// 快速校验 ID
			if n < 2 || uint16(buf[0])<<8|uint16(buf[1]) != msgID {
				continue
			}

			// 锁定并更新状态
			store.Lock()
			rec, ok := store.data[msgID]
			// 必须执行硬拷贝，防止 buf 被后续 Read 覆盖
			newData := make([]byte, n)
			copy(newData, buf[:n])

			if !ok {
				store.data[msgID] = &polluteRecord{count: 1, raw: newData}
			} else {
				rec.count++
				rec.raw = newData // 始终更新为最新的包
				if rec.count >= 3 {
					store.Unlock()
					return // 凑够 3 个，提前结束协程
				}
			}
			store.Unlock()
		}
	}()

	// 4. 等待判定结果（凑够3个或超时）
	select {
	case <-done:
	case <-ctx.Done():
	}

	// 5. 提取并清理
	store.Lock()
	defer store.Unlock()

	if rec, exists := store.data[msgID]; exists {
		resMsg := new(dns.Msg)
		if err := resMsg.Unpack(rec.raw); err == nil {
			resp.DnsData = resMsg
			resp.Status = 0
		} else {
			resp.Status = -2
		}
		delete(store.data, msgID) // 必须删除，否则内存溢出
	} else {
		resp.Status = -2
	}

	return resp
}
