package webctlserver

import (
	"GOGDNS/dnsconfig"
	"GOGDNS/system"
	"GOGDNS/websource"
	"context"
	"fmt"
	"sync"
	"time"

	assetfs "github.com/elazarl/go-bindata-assetfs"
	"github.com/labstack/echo-contrib/pprof"
	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"
)

// https://pkg.go.dev/github.com/bayguh/echo-static#section-readme

//安装 go-bindata-assetfs
//这个需要和 go-bindata 一起安装，如果已经安装了 go-bindata 则不需要再次安装
//go get github.com/go-bindata/go-bindata/...
//go get github.com/elazarl/go-bindata-assetfs/...
//打包文件
//这里只需将 go-bindata 换成 go-bindata-assetfs 即可，两者的使用方式相同
//go-bindata-assetfs -o=asset/asset.go -pkg=asset template/... conf/...

var mainWeb *echo.Echo //= echo.New()

var WebHTTPIsStart bool
var WebHTTPSIsStart bool
var WebH3Start bool  // 是否运行了h3
var WebH3Port string // h3端口

func StaticAssets(root string) *assetfs.AssetFS {
	return &assetfs.AssetFS{
		Asset:     websource.Asset,
		AssetDir:  websource.AssetDir,
		AssetInfo: websource.AssetInfo,
		Prefix:    root,
	}
}

func WebHandleList() {
	//v := reflect.ValueOf(mainWeb)                               // 获取 mainWeb 的反射值
	//if !v.IsValid() || (v.Kind() == reflect.Ptr && v.IsNil()) { // 首次启动
	//	// 初始化逻辑
	//} else { // 如果已初始化
	//	err := mainWeb.Close() // 关闭已初始化的服务
	//	if err != nil {
	//		return // 处理关闭错误
	//	}
	//	// 重新初始化 WEB 服务...
	//}

	StopWebEngine() // 关闭echo引擎

	StopAllWebServers() // 关闭所有WEB服务

	// 实例化 echo 对象
	mainWeb = echo.New() // 重新创建 mainWeb 实例

	// 2026-02-10 需要修复
	//pprof.Register(mainWeb) // 调试监视器
	// 仅在debug模式启用pprof
	if dnsconfig.CfgLogLevel < 1 {
		pprof.Register(mainWeb) // 调试监视器
	}

	mainWeb.HideBanner = true // 隐藏ECHO标题
	mainWeb.HidePort = true   // 隐藏ECHO端口显示
	mainWeb.Debug = false
	// 中间件将HTTP请求重定向到HTTPS
	//mainWeb.Pre(middleware.HTTPSRedirect())

	//// 添加 GZip 中间件
	//mainWeb.Use(middleware.Gzip()) // 压缩级别 (1-9)，默认为 5
	// 或者使用自定义配置

	// 2026-01-13 GZip压缩
	mainWeb.Use(middleware.GzipWithConfig(middleware.GzipConfig{
		Level: 4, // 压缩级别 (1-9)，默认为 5
	}))

	// 注册主路由
	RouteRegistryMain()

	// 启动服务
	StartAllWebServer()
}

func StartAllWebServer() { // 启动控制台
	var wg sync.WaitGroup
	wg.Add(3)
	initGOGWebServerHTTP(mainWeb, &wg)
	initGOGWebServerHTTPS(mainWeb, &wg)
	initGOGWebServerHTTP3(mainWeb, &wg) // 2025-09-13 QUIC
	wg.Wait()
	AfterServerInit() // 在WEB初始化后进行一些后续工作
}

// StopWebEngine 优雅停止 Echo 引擎
func StopWebEngine() {
	if mainWeb != nil {
		system.DNSLog.Info("正在关闭WEB控制台...")

		// 创建一个 5 秒超时的上下文，防止某些长连接导致关闭阻塞
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		// Shutdown 会优雅地关闭服务器并停止所有监听器
		if err := mainWeb.Shutdown(ctx); err != nil {
			system.DNSLog.Error(fmt.Sprintf("关闭WEB控制台失败: %v", err))
		} else {
			system.DNSLog.Info("WEB控制台已安全停止")
		}

		// 彻底释放内存并标记为未初始化
		mainWeb = nil
	}
}
