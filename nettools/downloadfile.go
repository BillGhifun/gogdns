package nettools

import (
	"GOGDNS/dnsconfig"
	"GOGDNS/system"
	"net"
	"net/netip"
	"strconv"
	"time"
)

// OpenPage 打开指定URL并返回页面内容、状态码和错误信息
// internalMod: 是否为内部模式，内部模式下会优先使用本地DNS解析
// url: 要请求的URL地址
// Headers: HTTP请求头信息
// 返回: 页面HTML内容、HTTP状态码和错误信息
func OpenPage(internalMod bool, url string, Headers map[string]string) ([]byte, int, error) {
	tmpGetURL := NewGetURL()
	tmpGetURL.Headers = Headers
	tmpGetURL.AllTimeout = 15000 * time.Millisecond
	// 强制使用IPv4，避免IPv6网络不通导致连接失败
	//tmpGetURL.UseNet = "tcp4"
	// 外部规则刷新不使用本地DNS，避免解析到错误IP（如局域网IP）
	// 只有开启了BypassTool时才使用本地DNS，否则使用系统默认DNS
	if internalMod {
		if len(system.ActiveListeners) > 0 && len(dnsconfig.ServerListUDP) > 0 {
			tmpAddr, _ := netip.ParseAddrPort(dnsconfig.ServerListUDP[0])
			if tmpAddr.Addr().IsValid() {
				//tmpGetURL.DNSAddress = "127.0.0.1:53"
				tmpGetURL.DNSAddress = net.JoinHostPort("127.0.0.1", strconv.Itoa(int(tmpAddr.Port())))
			}
		}
	}
	tmpGetURL.ForceAttemptHTTP2 = true
	requestClient, err := tmpGetURL.CreateUrlRequest()
	if err != nil {
		return nil, 0, err
	}
	urlHTML := tmpGetURL.DoURLRequest(requestClient, url)
	if urlHTML.Error != nil {
		return nil, urlHTML.StatusCode, urlHTML.Error
	}
	// 进行校验
	return urlHTML.HTML, urlHTML.StatusCode, nil
}
