package webdoh

import (
	"GOGDNS/dnsconfig"
	"GOGDNS/dnsserver"
	"GOGDNS/system"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"strings"

	"github.com/labstack/echo/v4"
	"github.com/miekg/dns"
)

// 2026-02-02 以后需要支持JSON格式

func WebDoH(c echo.Context) error {
	// https://taoshu.in/dns/diy-doh.html
	// 2026-02-26 支持使用与WEB控制台聚合的DoH路由 但也需要打开相应的开关

	// 如果包含 text/html，说明是浏览器在访问
	if strings.Contains(c.Request().Header.Get("Accept"), "text/html") {
		return c.Redirect(http.StatusTemporaryRedirect, "/")
	}

	var tmpMod uint8
	var tmpProto string
	switch c.Request().Context().Value(http.LocalAddrContextKey).(net.Addr).Network() {
	case "tcp":
		if dnsconfig.SwitchDnsQueryDoH != 1 { // 如果允许使用DoH服务
			return c.Redirect(http.StatusTemporaryRedirect, "/")
		}
		tmpMod = system.DnsDoH
		tmpProto = "DoH:"
	case "udp":
		if dnsconfig.SwitchDnsQueryDoH3 != 1 { // 如果允许使用DoH3服务
			return c.Redirect(http.StatusTemporaryRedirect, "/")
		}
		tmpMod = system.DnsDoH3
		tmpProto = "DoH3:"
	}

	//URL:", c.QueryString()
	//客户端:", c.RealIP()
	// 0.0.0.0:7333 [fe80::e540:4de8:7693:3279]:7333
	// c.RealIP()
	var tmpQuery []byte
	//var tmpAddr netip.AddrPort
	var err error
	cIP, cPort := system.GetAddrPort(c.Request().RemoteAddr)
	switch c.Request().Method {
	case "GET":
		var tmpDNS string
		tmpDNS = c.QueryParam("dns")
		if tmpDNS == "" {
			return c.Redirect(http.StatusTemporaryRedirect, "/")
		}
		tmpQuery, err = base64.RawURLEncoding.DecodeString(tmpDNS)
		if err != nil {
			return c.Redirect(http.StatusTemporaryRedirect, "/")
		}
	case "POST":
		tmpQuery, err = io.ReadAll(c.Request().Body)
		if err != nil {
			return c.Redirect(http.StatusTemporaryRedirect, "/")
		}
	}
	var nData dns.Msg
	err = nData.Unpack(tmpQuery)
	if err != nil {
		return c.Redirect(http.StatusTemporaryRedirect, "/")
	}

	//protocol := "http"
	//// 如果是 HTTPS 请求，c.Request().TLS 会非空
	//if c.Request().TLS != nil {
	//	protocol = "https"
	//} else if forwardedProto := c.Request().Header.Get("X-Forwarded-Proto"); forwardedProto != "" {
	//	// 如果没有直接通过 TLS 加密，检查 X-Forwarded-Proto 头
	//	protocol = forwardedProto
	//}

	// !!2026-02-21 以后可以根绝参数来增加更多的个性化定制 比如按屏蔽列表的group来屏蔽等
	clientId := c.Param("clientId")
	if clientId == "" {
		clientId = c.QueryParam("clientId")
	}
	//// 简单校验：只允许字母和数字
	//if !isValidClientId(clientId) {
	//	// 可以设置默认 ID 或返回错误
	//	clientId = "default"
	//}

	if clientId == "" { // 必须要填充正确的ID	如果没有clientId参数则从域名获取
		hostRaw := c.Request().Host
		var body string
		body, _, err := net.SplitHostPort(hostRaw) // 尝试剥离端口号
		if err != nil {
			// 报错通常意味着 Host 字段里没有端口号 (例如 "example.com" 或 "[::1]")
			// 这时主体就是 hostRaw 本身，但如果是 IPv6 需去掉两端的 []
			body = strings.Trim(hostRaw, "[]")
		}
		// 判定 body 是 IP 还是域名
		ip := net.ParseIP(body)
		if ip != nil {
			// 情况 A: body 是合法的 IP (IPv4 或 IPv6)
			// 客户端通过 IP 访问 [%s], 原始 Host: %s\n", body, hostRaw)
		} else {
			// 情况 B: body 不是 IP，那它就是域名
			// 客户端通过域名访问 [%s], 原始 Host: %s\n", body, hostRaw)
			clientId = body
		}
	}

	sIP, sPort := system.GetAddrPort(c.Request().Context().Value(http.LocalAddrContextKey).(net.Addr).String())
	dohQuery := dnsserver.AcquireQuerySource()
	// ServerHosts: "http://" + c.Request().Host + "/dns-query",
	// protocol + "://" + c.Request().Host + c.Request().URL.Path
	// 获取底层连接的本地地址（监听地址）
	dohQuery.Mod = tmpMod
	dohQuery.SourceData = &nData
	dohQuery.ServerIP = tmpProto + sIP
	dohQuery.ServerPort = sPort
	//ClientID:      tmpProto + strings.TrimPrefix(c.Request().URL.Path, "/doh/"), // 定制化dns-query
	dohQuery.ClientID = tmpProto + clientId // 定制化dns-query
	dohQuery.ClientIP = cIP
	dohQuery.ClientPort = cPort
	dohQuery.ClientContext = c
	dohQuery.ServerDNS()
	dnsserver.ReleaseQuerySource(dohQuery)
	return nil
}
