package webctlserver

import (
	"GOGDNS/dnsconfig"
	"GOGDNS/rulefile"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"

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

//func SubIpControl(sIP string) (bool, string) { // IP控制
//	// 2025-07-25 添加CIDR system.MatchIPOrCIDR
//	if dnsconfig.SwitchBlockedIpList == 1 { // 使用IP黑名单列表
//		if hasRule, ruleStr := system.MatchIPOrCIDRList(sIP, rulefile.DnsQueryIpBlocked); hasRule { // 对比IP黑名单
//			return true, ruleStr // 匹配改写数据
//		}
//	}
//	if dnsconfig.SwitchAllowedIpList == 1 { // 使用IP白名单列表
//		if hasRule, _ := system.MatchIPOrCIDRList(sIP, rulefile.DnsQueryIpWhite); hasRule { // 对比IP黑名单
//			return false, "" // 匹配改写数据
//		}
//	}
//	if dnsconfig.SwitchBlockedIpList == 0 && dnsconfig.SwitchAllowedIpList == 0 {
//		return false, ""
//	} else {
//		return true, "IP规则"
//	}
//}

func MainMiddleware(next echo.HandlerFunc) echo.HandlerFunc { // Alt-Svc HTTP3先决条件
	return func(c echo.Context) error {
		// 仅在QUIC服务器运行且端口有效时添加Alt-Svc头
		if WebH3Start {
			c.Response().Header().Set("Alt-Svc", fmt.Sprintf(`h3=":%s"; ma=60`, WebH3Port)) // 使用Set而不是Add，避免重复
		}
		return next(c)
	}
}

func RouteRegistryNotFound() echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			err := next(c)
			if err != nil {
				// 检查是否为 404 错误
				if he, ok := errors.AsType[*echo.HTTPError](err); ok && he.Code == 404 {
					// 直接重定向到根路径 "/"
					// 这样浏览器会重新请求 "/"，从而触发注册的 Static("/") 路由
					return c.Redirect(http.StatusTemporaryRedirect, "/")
				}
			}
			return err
		}
	}
}

func AuthMiddleware(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		// 从请求中获取身份验证令牌或 Cookie
		var tmpAUTHBase64 string
		authCookie, err := c.Cookie("GDNS-AUTH")
		if err != nil {
			return c.String(http.StatusForbidden, "Failed") //登录验证失败!)
		}
		tmpAUTHBase64 = authCookie.Value

		// 首先尝试使用配置文件中的管理员账号（向后兼容）
		if tmpAUTHBase64 == dnsconfig.AdminUser {
			// 登录成功
			c.Response().Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
			c.Response().Header().Set("Pragma", "no-cache")
			c.Response().Header().Set("Expires", "0")
			return next(c)
		}

		// 账户错误 登陆失败
		return c.String(http.StatusForbidden, "Failed") //登录验证失败!)
	}
}

// InitialSetupMiddleware 初始设置中间件 - 检查是否已初始化，未初始化则只允许访问 setup.html
func InitialSetupMiddleware(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		// 检查配置文件中是否设置了管理员账号和密码
		if dnsconfig.CfgWebUser == "" || dnsconfig.CfgWebPass == "" {
			// 未初始化，只允许访问 setup.html 和必要的静态资源
			requestPath := c.Request().URL.Path
			// 允许访问 setup.html、API 和必要的静态资源
			allowedPrefixes := []string{
				"/setup.html",
				"/api/check_initial_setup",
				"/api/initial_setup",
				"/css/",
				"/js/",
				"/picture/",
				"/font/",
				"/config/",
				"/favicon.ico",
				"/webui/",
			}
			// 检查是否是允许的路径
			isAllowed := false
			for _, prefix := range allowedPrefixes {
				if strings.HasPrefix(requestPath, prefix) {
					isAllowed = true
					break
				}
			}
			if !isAllowed {
				// 重定向到 setup.html
				return c.Redirect(http.StatusTemporaryRedirect, "/setup.html")
			}
		}
		return next(c)
	}
}
