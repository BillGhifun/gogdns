package querydns

import (
	"GOGDNS/dnsconfig"
	"GOGDNS/nettools"
	"GOGDNS/system"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net/url"
	"strings"
	"time"

	"github.com/miekg/dns"
)

const (
	ErrorNone    = 0
	ErrorTimeout = -1
	ErrorUnknown = -2
	//ErrorRCode   = 1
)

type DNSUpstream struct { //自定义协程使用的上游DNS数据结构体
	RCode            int // RCode
	Status           int // 状态码 错误码
	ErrorDescription error
	UpstreamServer   string
	DnsData          *dns.Msg
}

func DNSQuery(nSendMsg dns.Msg, nDNSServer string, nServerProtocol string) DNSUpstream { //(bDNS string, bDNSMsg *dns.Msg, bkErr error, bkCode int) {
	//tDNSQuery := dns.Client{
	//	Net:     nServerProtocol,
	//	Timeout: time.Duration(QueryUpstreamDnsTimeout) * time.Millisecond,
	//}
	// 优化：使用连接池复用客户端
	tDNSQuery := getClient(nServerProtocol, nDNSServer)
	var tmpDNSData DNSUpstream

	tmpAddress, err := system.ParseAndFormatAddress(nDNSServer, 53)
	if err != nil {
		tmpDNSData.Status = ErrorUnknown // -2 = 数据错误
		tmpDNSData.ErrorDescription = err
		return tmpDNSData
	}

	tmpDNSData.UpstreamServer = nServerProtocol + "://" + tmpAddress
	rMsg, _, err := tDNSQuery.Exchange(&nSendMsg, tmpAddress) // 向上游发起请求
	if err != nil {                                           // 超时或其他错误
		if strings.Contains(err.Error(), "i/o timeout") { // 如果包含字符串	[超时]
			tmpDNSData.Status = ErrorTimeout // -1 = 超时
		} else {
			tmpDNSData.Status = ErrorUnknown // -2 = 数据错误
		}
		tmpDNSData.ErrorDescription = err
		return tmpDNSData // 超时
	}
	tmpDNSData.DnsData = rMsg
	return tmpDNSData
}

func DoTQuery(nSendMsg dns.Msg, nDNSServer string) DNSUpstream {
	// 优化：使用连接池复用DoT客户端，为不同服务器维护独立连接
	tDoTQuery := getDoTClient(nDNSServer)

	var tmpDNSData DNSUpstream
	tmpAddress, err := system.ParseAndFormatAddress(nDNSServer, 853)
	if err != nil {
		tmpDNSData.Status = ErrorUnknown // -2 = 数据错误
		tmpDNSData.ErrorDescription = err
		return tmpDNSData
	}

	tmpDNSData.UpstreamServer = "dot://" + tmpAddress
	rMsg, _, err := tDoTQuery.Exchange(&nSendMsg, tmpAddress) // 向上游发起请求
	if err != nil {                                           // 超时或其他错误
		if strings.Contains(err.Error(), "i/o timeout") { // 如果包含字符串	[超时]
			tmpDNSData.Status = ErrorTimeout // -1 = 超时
		} else {
			tmpDNSData.Status = ErrorUnknown // -2 = 数据错误
		}
		tmpDNSData.ErrorDescription = err
		return tmpDNSData // 返回超时或错误
	}
	tmpDNSData.DnsData = rMsg
	return tmpDNSData // 返回获取数据
}

func DoHQuery(nSendMsg dns.Msg, nProtocol string, nDNSServer string) DNSUpstream {
	// 生成-->/dns-query?dns=base63
	// https://taoshu.in/dns/diy-doh.html
	// DoH 支持 GET 和 POST 两种查询方式。多数实现会用 POST 提交查询请求，比如 Firefox/Chrome 等。
	// 也有部分实现使用 GET 请求提交，比如 Macos 系统。所以两种方式都得支持。
	// GET 方式会将查询数据先用 base64 编码，然后设置到 dns 查询参数中。
	// POST 请求比较直接，将原始查询数据放到 body 里就好了。

	var tmpDNSData DNSUpstream
	var tmpProtocol string
	if strings.ToUpper(nProtocol) == "HTTP3" {
		tmpProtocol = "HTTP3"
		tmpDNSData.UpstreamServer = strings.Replace(nDNSServer, "https://", "doh3://", 1)
	} else {
		tmpProtocol = "HTTP"
		tmpDNSData.UpstreamServer = nDNSServer
	}

	tmpPack, err := nSendMsg.Pack()
	if err != nil {
		tmpDNSData.Status = ErrorUnknown // -2 = 数据错误
		tmpDNSData.ErrorDescription = err
		return tmpDNSData
	}
	var tmpBase64 string
	tmpBase64 = base64.RawURLEncoding.EncodeToString(tmpPack)
	// nDNSServer + "?dns=" + tmpBase64
	// 如果指定为本机则会陷入死循环这点要注意!
	// 使用内置的223.6.6.6进行查询
	//tmpHTML := SimpleGetUrl("223.6.6.6:53", nDNSServer+"?dns="+tmpBase64, true, "")
	// 以后要加入一个解析DoH的专用IP

	tmpUrlRequest := nettools.NewGetURL()
	if strings.ToUpper(nProtocol) == "HTTP3" {
		tmpUrlRequest.Protocol = nettools.ProtocolHTTP3
	} else {
		tmpUrlRequest.Protocol = nettools.ProtocolHTTP
	}
	tmpUrlRequest.AllTimeout = time.Duration(dnsconfig.CfgUpstreamDnsTimeout) * time.Millisecond
	tmpUrlRequest.Headers = map[string]string{
		"Accept":       "application/dns-message", // 告诉服务器需要 DNS 响应
		"Content-Type": "application/dns-message", // POST时必须带上
		// 模拟浏览器
		"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/%version% Safari/537.36",
		//"Referer":    tmpRequestURL,
	}
	u, _ := url.Parse(nDNSServer)
	q := u.Query()
	// 获取 referer 参数的值
	refValue := q.Get("referer")
	if refValue != "" {
		// 如果值为 "true"，则按原逻辑使用当前的 nDNSServer
		// 如果值是其他字符串（如特定的域名），则使用该字符串
		if refValue == "true" {
			tmpUrlRequest.Headers["Referer"] = nDNSServer
		} else {
			tmpUrlRequest.Headers["Referer"] = refValue
		}
		// 从 URL 参数中删除 referer，避免发送给上游服务器
		q.Del("referer")
	}
	u.RawQuery = q.Encode()
	nDNSServer = u.String() // 得到纯净的 URL
	// 优化：复用DoH客户端
	tmpGetURL := getDoHClient(tmpProtocol, tmpUrlRequest, nDNSServer)
	var tmpRequestURL string
	if strings.Contains(nDNSServer, "?") {
		tmpRequestURL = nDNSServer + "&dns=" + tmpBase64
	} else {
		tmpRequestURL = nDNSServer + "?dns=" + tmpBase64
	}
	tmpHTML := tmpUrlRequest.DoURLRequest(tmpGetURL, tmpRequestURL)
	if tmpHTML.Error != nil { // 获得查询数据时错误
		tmpDNSData.Status = ErrorUnknown // -2 = 数据错误
		tmpDNSData.ErrorDescription = tmpHTML.Error
		return tmpDNSData
	}
	// 得到查询的数据
	var tmpMsg dns.Msg
	err = tmpMsg.Unpack(tmpHTML.HTML)
	if err != nil {
		tmpDNSData.Status = ErrorUnknown // -2 = 数据错误
		tmpDNSData.ErrorDescription = err
		return tmpDNSData
	}
	tmpDNSData.DnsData = &tmpMsg
	return tmpDNSData // 返回获取数据
}

func DoQQuery(nSendMsg dns.Msg, nDNSServer string) DNSUpstream {
	var tmpDNSData DNSUpstream
	tmpAddress, err := system.ParseAndFormatAddress(nDNSServer, 853)
	if err != nil {
		tmpDNSData.Status = ErrorUnknown // -2 = 数据错误
		tmpDNSData.ErrorDescription = err
		return tmpDNSData
	}

	tmpDNSData.UpstreamServer = "doq://" + tmpAddress
	// 获取或创建DoQ连接
	conn, err := getDoQClient(tmpAddress)
	if err != nil {
		//return fmt.Sprintf("连接失败: %v", err)
		tmpDNSData.Status = ErrorTimeout // -2 = 数据错误
		tmpDNSData.ErrorDescription = err
		return tmpDNSData
	}
	// 打开新的 QUIC 流（每个 DNS 查询需独立流）
	// 使用配置的超时值而不是固定的5秒
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(dnsconfig.CfgUpstreamDnsTimeout)*time.Millisecond)
	defer cancel()

	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		// 如果打开流失败，可能连接已失效，从连接池中移除
		doqMutex.Lock()
		delete(doqClients, tmpAddress)
		doqMutex.Unlock()
		//return fmt.Sprintf("打开流失败: %v", err)
		tmpDNSData.Status = ErrorTimeout // -2 = 数据错误
		tmpDNSData.ErrorDescription = err
		return tmpDNSData
	}
	defer stream.Close()

	nSendMsg.Id = 0 // DoQ的dns_id必须为0
	//ID 不为 0 也能工作（但违反 RFC）

	tmpPack, err := nSendMsg.Pack()
	if err != nil {
		//return fmt.Sprintf("数据错误[T300]: %s", err)
		tmpDNSData.Status = ErrorTimeout // -2 = 数据错误
		tmpDNSData.ErrorDescription = err
		return tmpDNSData
	}

	// 添加2字节长度前缀 (大端序)
	frame := make([]byte, 2+len(tmpPack))
	binary.BigEndian.PutUint16(frame, uint16(len(tmpPack))) // 写入长度
	copy(frame[2:], tmpPack)                                // 复制DNS数据

	// 发送 DNS 查询
	if _, err = stream.Write(frame); err != nil {
		//return fmt.Sprintf("发送查询失败: %v", err)
		tmpDNSData.Status = ErrorTimeout // -2 = 数据错误
		tmpDNSData.ErrorDescription = err
		return tmpDNSData
	}

	// 关闭写方向（通知服务器请求结束）
	if err = stream.Close(); err != nil {
		//return fmt.Sprintf("关闭流失败: %v", err)
		tmpDNSData.Status = ErrorTimeout // -2 = 数据错误
		tmpDNSData.ErrorDescription = err
		return tmpDNSData
	}

	// 完整读取流数据（直到EOF）
	var respBuf bytes.Buffer
	if _, err = io.Copy(&respBuf, stream); err != nil {
		//return fmt.Sprintf("读取响应失败: %v", err)
		tmpDNSData.Status = ErrorTimeout // -2 = 数据错误
		tmpDNSData.ErrorDescription = err
		return tmpDNSData
	}

	// 使用实际读取的数据
	rawResponse := respBuf.Bytes()
	// "实际数据大小:", len(rawResponse))

	if len(rawResponse) < 2 {
		//return fmt.Sprintf("数据太小: %v", len(rawResponse))
		tmpDNSData.Status = ErrorTimeout // -2 = 数据错误
		tmpDNSData.ErrorDescription = err
		return tmpDNSData
	}

	tmpBackData := rawResponse[2:] // DoQ协议前2个字节为数据本体大小的计算值

	// 解析 DNS 响应
	respMsg := new(dns.Msg)
	if err = respMsg.Unpack(tmpBackData); err != nil {
		//return fmt.Sprintf("解析响应失败: %v", err)
		tmpDNSData.Status = ErrorTimeout // -2 = 数据错误
		tmpDNSData.ErrorDescription = err
		return tmpDNSData
	}
	tmpDNSData.DnsData = respMsg
	return tmpDNSData // 返回获取数据
}
