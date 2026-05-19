package webdoh

import (
	"GOGDNS/rulefile"
	"fmt"
	"net"

	"github.com/labstack/echo/v4"
)

func IPCtlMiddleware(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		sIP, _, err := net.SplitHostPort(c.Request().RemoteAddr)
		if err != nil {
			return nil
		}
		if hasRule, _ := rulefile.IdControl("", sIP); hasRule { // 控制非法IP
			return nil
		}
		return next(c)
	}
}

func MainMiddleware(next echo.HandlerFunc) echo.HandlerFunc { // Alt-Svc HTTP3先决条件
	return func(c echo.Context) error {
		// 仅在QUIC服务器运行且端口有效时添加Alt-Svc头
		if DNSOverHTTP3IsStart {
			c.Response().Header().Set("Alt-Svc", fmt.Sprintf(`h3=":%s"; ma=60`, DNSOverHTTP3Port)) // 使用Set而不是Add，避免重复
		}
		return next(c)
	}
}
