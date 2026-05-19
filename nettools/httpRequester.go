package nettools

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	xquic "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

type HtmlFat struct { // 分流列表结构体
	HTML       []byte
	StatusCode int
	Error      error
}

// 自定义类型限制变量只能使用预定义的HTTP方法

type HTTPMethod string

type HTTPProtocol string

// 定义HTTP方法常量
const (
	GET     = "GET"
	POST    = "POST"
	PUT     = "PUT"
	DELETE  = "DELETE"
	PATCH   = "PATCH"
	HEAD    = "HEAD"
	OPTIONS = "OPTIONS"

	HTTP  = "HTTP"
	HTTP3 = "HTTP3"
)

// 为自定义类型定义常量值
const (
	MethodGet     HTTPMethod = GET
	MethodPost    HTTPMethod = POST
	MethodPut     HTTPMethod = PUT
	MethodDelete  HTTPMethod = DELETE
	MethodPatch   HTTPMethod = PATCH
	MethodHead    HTTPMethod = HEAD
	MethodOptions HTTPMethod = OPTIONS

	ProtocolHTTP  HTTPProtocol = HTTP
	ProtocolHTTP3 HTTPProtocol = HTTP3
)

type GetURL struct { // 分流列表结构体
	Protocol           HTTPProtocol
	Method             HTTPMethod
	DNSAddress         string
	UseNet             string // tcp4/tcp6
	Headers            map[string]string
	PostData           []byte
	AllTimeout         time.Duration // 整体超时
	InsecureSkipVerify bool          // 是否跳过证书验证
	ForceAttemptHTTP2  bool          // 是否强制使用HTTP/2
	DisableKeepAlives  bool          // 是否禁用长连接
	//MaxBodySize    int64         // 允许的最大响应体（5MB）
	//MaxAllowedSize int64         // 拒绝超过此大小的Content-Length（10MB）
	MaxSize int64 // 默认50M=50 * 1024 * 1024 拒绝超过此大小的Content-Length（10MB）
}

func NewGetURL() *GetURL {
	return &GetURL{
		Protocol:           ProtocolHTTP,
		Method:             GET,
		DNSAddress:         "",
		UseNet:             "tcp",
		Headers:            map[string]string{},
		PostData:           []byte{},
		AllTimeout:         15000 * time.Millisecond,
		InsecureSkipVerify: true,  // 是否允许跳过证书验证 True
		ForceAttemptHTTP2:  false, // 是否强制使用HTTP/2
		DisableKeepAlives:  true,  // 是否禁用长连接
		//MaxBodySize:    5 * 1024 * 1024,  // 允许的最大响应体（5MB）
		//MaxAllowedSize: 10 * 1024 * 1024, // 拒绝超过此大小的Content-Length（10MB）
		MaxSize: 50 * 1024 * 1024, // 默认50M=50 * 1024 * 1024 拒绝超过此大小的Content-Length（10MB）
	}
}

func (s *GetURL) CreateUrlRequest() (*http.Client, error) {
	dialerHTTP := &net.Dialer{
		Timeout:   5000 * time.Millisecond,
		KeepAlive: 8000 * time.Millisecond,
	}

	var tmpAddr netip.AddrPort
	if s.DNSAddress != "" { // 需要指定DNS地址
		tmpAddr, _ = netip.ParseAddrPort(s.DNSAddress)
		if tmpAddr.Addr().IsValid() == false {
			return nil, fmt.Errorf("指定了错误的DNS地址")
		}
		dialerHTTP.Resolver = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				//return dialerHTTP.DialContext(ctx, "udp", s.DNSAddress)
				// 强制使用底层 dialer 拨号，避免递归和 context 泄露
				return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "udp", s.DNSAddress)
			},
		}
	}

	dialContextHTTP := func(ctx context.Context, network, addr string) (net.Conn, error) {
		switch strings.ToLower(s.UseNet) {
		case "tcp4":
			return dialerHTTP.DialContext(ctx, "tcp4", addr)
		case "tcp6":
			return dialerHTTP.DialContext(ctx, "tcp6", addr)
		default:
			return dialerHTTP.DialContext(ctx, network, addr)
		}
	}

	//defer roundTripper.Close()                // 关闭传输层使其不可用
	//defer roundTripperHTTP3.CloseIdleConnections() // 关闭空连接不会影响其他连接
	//roundTripperHTTP.CloseIdleConnections()

	var roundTripper http.RoundTripper
	if s.Protocol == HTTP {
		roundTripper = &http.Transport{
			DialContext:           dialContextHTTP,
			DisableKeepAlives:     s.DisableKeepAlives,
			TLSHandshakeTimeout:   6000 * time.Millisecond, // 设置TLS握手超时时间为5秒
			ResponseHeaderTimeout: 8000 * time.Millisecond, // 设置响应头超时时间为5秒
			ExpectContinueTimeout: 1500 * time.Millisecond,
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: s.InsecureSkipVerify, // 允许跳过证书验证
			},
			//TLSClientConfig: &tls.Config{InsecureSkipVerify: false},
			//MaxIdleConns:        0, // 禁用连接池
			//MaxIdleConnsPerHost: 0,
			ForceAttemptHTTP2: s.ForceAttemptHTTP2, // [是否强制使用HTTP/2] 禁用 HTTP/2，使用 HTTP/1.1
		}
	} else {
		roundTripper = &http3.Transport{
			TLSClientConfig: &tls.Config{
				//RootCAs:            pool,
				InsecureSkipVerify: s.InsecureSkipVerify,
				//KeyLogWriter:       keyLog,
				NextProtos: []string{"h3", "h3-29", "h3-28", "h3-27"},
			},
			QUICConfig: &xquic.Config{
				MaxIdleTimeout:  20 * time.Second,
				KeepAlivePeriod: 10 * time.Second,
				Allow0RTT:       true, // 是否启用0RTT
			},
			//QUICConfig:             nil,
			//Dial:                   dialContextHTTP3,
			//EnableDatagrams:        false,
			//AdditionalSettings:     nil,
			//MaxResponseHeaderBytes: 0,
			//DisableCompression:     false,
			//StreamHijacker:         nil,
			//UniStreamHijacker:      nil,
			//Logger:                 nil,
		}
	}

	return &http.Client{
		Timeout:   s.AllTimeout,
		Transport: roundTripper,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 6 {
				return fmt.Errorf("too many redirects")
			}
			return nil
		},
	}, nil
}

func (s *GetURL) DoURLRequest(httpClient *http.Client, nURL string) HtmlFat {
	var sFat HtmlFat

	// 安全防护：首先检查客户端实例
	if httpClient == nil {
		sFat.Error = fmt.Errorf("建立请求失败")
		return sFat
	}

	//defer httpClient.CloseIdleConnections() // 关闭空连接

	var req *http.Request
	var cErr error

	// 转换方法名
	method := strings.ToUpper(string(s.Method))
	// 创建请求
	switch method {
	case "GET":
		req, cErr = http.NewRequestWithContext(context.Background(), "GET", nURL, nil)
	case "POST":
		req, cErr = http.NewRequestWithContext(context.Background(), "POST", nURL, bytes.NewReader(s.PostData))
		if cErr == nil && len(s.PostData) > 0 {
			req.ContentLength = int64(len(s.PostData)) // 显式告诉服务器长度
		}
		//if cErr == nil {
		//	req.Header.Set("Content-Type", "application/dns-message")
		//}
	default:
		sFat.Error = fmt.Errorf("不支持的请求: %s", string(s.Method))
		return sFat
	}

	if cErr != nil {
		sFat.Error = fmt.Errorf("创建请求失败: %w", cErr)
		return sFat
	}

	if len(s.Headers) > 0 {
		// 添加自定义头
		for key, value := range s.Headers {
			req.Header.Set(key, value)
		}
	}

	// 执行请求
	tResp, cErr := httpClient.Do(req)
	if cErr != nil {
		sFat.Error = fmt.Errorf("请求失败: %s", cErr.Error())
		return sFat
	}

	// 安全防护：检查nil再defer关闭
	defer func() {
		if tResp != nil && tResp.Body != nil {
			tResp.Body.Close()
		}
	}()

	sFat.StatusCode = tResp.StatusCode // 设置状态号

	// 防护：检查Content-Length头
	if contentLength := tResp.Header.Get("Content-Length"); contentLength != "" {
		size, err := strconv.ParseInt(contentLength, 10, 64)
		if err == nil && size > s.MaxSize {
			sFat.Error = fmt.Errorf("拒绝下载：Content-Length超过限制（%d > %d）", size, s.MaxSize)
			return sFat
		}
	}

	// 最终读取（强制限制）
	body, err := io.ReadAll(io.LimitReader(tResp.Body, s.MaxSize))
	if err != nil {
		sFat.Error = fmt.Errorf("读取响应失败: %w", err)
		return sFat
	}
	sFat.HTML = body
	return sFat
}
