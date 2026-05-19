package webdoh

import (
	"GOGDNS/dnsconfig"
	"GOGDNS/system"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"sync"

	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"
)

var webDoHServ *echo.Echo //= echo.New()

var DNSOverHTTPIsStart bool
var DNSOverHTTPSIsStart bool
var DNSOverHTTP3IsStart bool
var DNSOverHTTP3Port string // DoH3端口

// RouteRegistryNotFound 当404时重定向到文档站首页的中间件函数
//func RouteRegistryNotFound() echo.MiddlewareFunc {
//	return func(next echo.HandlerFunc) echo.HandlerFunc {
//		return func(c echo.Context) error {
//			// 先执行下一个处理器
//			err := next(c)
//			// 如果返回404错误，则重定向到文档站
//			if err != nil {
//				var he *echo.HTTPError
//				ok := errors.As(err, &he)
//				if ok && he.Code == 404 {
//					// 重定向到文档站首页
//					return c.Redirect(302, "https://billghifun.github.io/gogdns-docs/")
//				}
//			}
//			// 如果不是404错误，直接返回原错误
//			return err
//		}
//	}
//}

//func RouteRegistryNotFound() echo.MiddlewareFunc {
//	return func(next echo.HandlerFunc) echo.HandlerFunc {
//		return func(c echo.Context) error {
//			err := next(c)
//			if err != nil {
//				var he *echo.HTTPError
//				if errors.As(err, &he) && he.Code == 404 {
//					// 保持地址栏不动：修改请求路径为根路径 "/"
//					c.Request().URL.Path = "/"
//					// 重新分发：再次调用 next，让 Echo 重新匹配 "/" 的处理器
//					// 这样浏览器看到的还是原来的 URL，但内容是首页的内容
//					return next(c)
//				}
//			}
//			return err
//		}
//	}
//}

func RouteRegistryNotFound() echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			err := next(c)
			if err != nil {
				// 检查是否为 404 错误
				if he, ok := errors.AsType[*echo.HTTPError](err); ok && he.Code == 404 {
					// --- 关键修改：防止死循环 ---
					// 如果已经是根路径，或者是静态资源目录下的文件，则不再重定向
					currentPath := c.Request().URL.Path
					if currentPath == "/" || currentPath == "/index.html" {
						return err // 直接返回原始 404，不再跳转
					}
					// 只有 GET 请求且不是根路径时，才跳转到首页
					if c.Request().Method == http.MethodGet {
						return c.Redirect(http.StatusTemporaryRedirect, "/")
					}
					//// 直接重定向到根路径 "/"
					//// 这样浏览器会重新请求 "/"，从而触发注册的 Static("/") 路由
					//return c.Redirect(http.StatusTemporaryRedirect, "/")
				}
			}
			return err
		}
	}
}

func DoHServHandle() {
	if dnsconfig.SwitchIntegratedDoH == 1 { // SERVER_DOH_INTEGRATED 是否集成到Web服务 [默认0 0=独立端口 1=集成到Web端口]
		return
	}

	v := reflect.ValueOf(webDoHServ)                            // 获取 mainWeb 的反射值
	if !v.IsValid() || (v.Kind() == reflect.Ptr && v.IsNil()) { // 首次启动
		// 初始化逻辑
	} else { // 如果已初始化
		err := webDoHServ.Close() // 关闭已初始化的服务
		if err != nil {
			return // 处理关闭错误
		}
		// 重新初始化 WEB 服务...
	}
	// 实例化 echo 对象
	webDoHServ = echo.New() // 重新创建 mainWeb 实例

	// 2026-02-10 可能以后要添加
	//pprof.Register(webDoHServ) // 调试监视器

	webDoHServ.HideBanner = true // 隐藏ECHO标题
	webDoHServ.HidePort = true   // 隐藏ECHO端口显示
	webDoHServ.Debug = false
	// 中间件将HTTP请求重定向到HTTPS
	//mainWeb.Pre(middleware.HTTPSRedirect())

	//// 添加 GZip 中间件
	//mainWeb.Use(middleware.Gzip()) // 压缩级别 (1-9)，默认为 5
	// 或者使用自定义配置

	// 2026-01-13 GZip压缩
	webDoHServ.Use(middleware.GzipWithConfig(middleware.GzipConfig{
		Level: 4, // 压缩级别 (1-9)，默认为 5
	}))

	webDoHServ.Use(MainMiddleware) // 不需要IP判断 因为更多的判断都在后面的请求中判断了?
	// 使用中间件函数RouteRegistryNotFound() 当404时直接隐式跳转到文档站首页 https://billghifun.github.io/gogdns-docs/
	webDoHServ.Use(RouteRegistryNotFound()) // 404时自动跳转到首页

	//https://taoshu.in/dns/diy-doh.html
	//DoH 支持 GET 和 POST 两种查询方式。多数实现会用 POST 提交查询请求，比如 Firefox/Chrome 等。也有部分实现使用 GET 请求提交，比如 MacOS 系统。所以两种方式都得支持。

	//// 注册主路由 注册DoH
	//RouteRegistryDoHA()

	// 注册主路由 注册DoH
	RouteRegistryDoH(webDoHServ)

	// 2026-02-26 如果设置了SwitchDoHMainWeb
	// SwitchDoHMainWeb = 0 不显示
	// SwitchDoHMainWeb = 1 显示  CfgDoHMainWebPath的值为工作空间路径
	dohRootWeb := webDoHServ.Group("/*")

	// 按顺序注册路由 最后注册根路由
	if dnsconfig.SwitchDoHMainWeb == 1 { // 当DoH分离时是否显示首页自定义内容
		var tmpDoHUI string
		if dnsconfig.CfgDoHMainWebPath == "" {
			tmpDoHUI = filepath.Join("www", "html") // 复用路径
		} else {
			tmpDoHUI = dnsconfig.CfgDoHMainWebPath
		}
		// 拼接完整路径
		fullDoHPath := filepath.Join(system.MainWorkstationPath, tmpDoHUI)
		// 检查路径是否存在且必须是一个目录 (避免用户配成了一个文件)
		if info, err := os.Stat(fullDoHPath); err == nil && info.IsDir() {
			dohRootWeb.Static("/", fullDoHPath) // 注册静态路由
		}
	}

	// 启动服务
	StartAllWebServer()
}

func StartAllWebServer() { // 启动控制台
	var wg sync.WaitGroup
	wg.Add(3)
	initDnsOverHTTP(webDoHServ, &wg)
	initDnsOverHTTPS(webDoHServ, &wg)
	initDnsOverHTTP3(webDoHServ, &wg) // 2025-09-13 QUIC
	wg.Wait()
}

// StopAllWebServers 停止所有 DoH 服务
func StopAllWebServers() {
	if webDoHServ != nil {
		_ = webDoHServ.Close()
	}
}

// 定义一个通用的路由接口

type Router interface {
	GET(path string, h echo.HandlerFunc, m ...echo.MiddlewareFunc) *echo.Route
	POST(path string, h echo.HandlerFunc, m ...echo.MiddlewareFunc) *echo.Route
}

func RouteRegistryDoH(doHServ Router) {
	doHServ.GET(dnsconfig.CfgDohUrl, WebDoH)               // DoH-GET
	doHServ.POST(dnsconfig.CfgDohUrl, WebDoH)              // DoH-POST
	doHServ.GET(dnsconfig.CfgDohUrl+"/:clientId", WebDoH)  // DoH-GET
	doHServ.POST(dnsconfig.CfgDohUrl+"/:clientId", WebDoH) // DoH-POST
}
