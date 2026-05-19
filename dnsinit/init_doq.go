package dnsinit

import (
	"GOGDNS/dnsconfig"
	"GOGDNS/dnsserver"
	"GOGDNS/system"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/miekg/dns"
	xquic "github.com/quic-go/quic-go"

	//"golang.org/x/net/quic"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

type QUICServer struct {
	Addr       string
	Net        string
	Listener   *xquic.Listener
	TLSConfig  *tls.Config
	QUICConfig *xquic.Config
	//Domain     string
	//PacketConn   net.PacketConn
	Handler QUICHandlerFunc
	//UDPSize      int
	//ReadTimeout  time.Duration
	//WriteTimeout time.Duration
	//IdleTimeout  func() time.Duration
	////TsigProvider      TsigProvider
	//TsigSecret        map[string]string
	//NotifyStartedFunc func()
	////DecorateReader    DecorateReader
	////DecorateWriter    DecorateWriter
	//MaxTCPQueries int
	//ReusePort     bool
	//ReuseAddr     bool
	////MsgAcceptFunc     MsgAcceptFunc
	////MsgInvalidFunc    MsgInvalidFunc
	//lock     sync.RWMutex
	started  bool
	shutdown chan struct{}
	//conns    map[net.Conn]struct{}
	//udpPool  sync.Pool
}

func InitializationQUICServer(nAddress string) {
	//doqCert := dnsconfig.DoQCertFile
	//doqKey := dnsconfig.DoQCertKey
	//// 加载证书和私钥
	//tmpCert, err := system.LoadCertificate(doqCert, doqKey)
	//if err != nil {
	//	system.DNSLog.Error(fmt.Sprintf("(DoQ)服务启动失败: %s", err))
	//	return
	//}

	tmpCertFiles, tmpKeyFiles, tmpCertificates := system.LoadCerts(dnsconfig.DoQCertFile, dnsconfig.DoQCertKey)

	var clientDomain string
	// 配置 TLS
	tlsConfig := &tls.Config{
		//Certificates: []tls.Certificate{tmpCert},
		Certificates: tmpCertificates,
		MinVersion:   tls.VersionTLS12, // 推荐最低 TLS 1.2
		MaxVersion:   tls.VersionTLS13,
		CipherSuites: []uint16{
			tls.TLS_AES_256_GCM_SHA384,
			tls.TLS_CHACHA20_POLY1305_SHA256,
			tls.TLS_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		},
		InsecureSkipVerify: false, // 测试环境可用，生产环境应设为 false
		//InsecureSkipVerify: true,            // 测试环境可用，生产环境应设为 false
		NextProtos: []string{"doq", "h3"}, // ALPN 协议 RFC 9250 要求     兼容HTTP/3
		// 捕获 SNI 域名
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			clientDomain = hello.ServerName // 客户端连接的 DoT 域名（如 dot1.example.com）
			//if hello.Conn != nil {
			//	if tcpConn, ok := hello.Conn.(*net.TCPConn); ok {
			//		var LocalAddr *net.TCPAddr
			//		var RemoteAddr *net.TCPAddr
			//		if RemoteAddr, ok = tcpConn.RemoteAddr().(*net.TCPAddr); ok {
			//			fmt.Printf("Client %s connected to %s\n", RemoteAddr.IP, hello.ServerName)
			//		}
			//		if LocalAddr, ok = tcpConn.LocalAddr().(*net.TCPAddr); ok {
			//			fmt.Printf("Server for %s\n", LocalAddr.IP)
			//		}
			//	}
			//}
			return nil, nil // 返回默认配置
		},
		//VerifyConnection: func(cs tls.ConnectionState) error {
		//	system.DNSLog.Info(fmt.Sprintf("TLS connection established. ServerName: %s, Version: %x, CipherSuite: %x", cs.ServerName, cs.Version, cs.CipherSuite))
		//	// 这里可以检查连接状态，如果返回错误则终止连接
		//	return nil
		//},
	}

	var tmp0RTT bool
	if dnsconfig.DoQ0RTT == 0 {
		tmp0RTT = false
	} else {
		tmp0RTT = true
	}

	quicConfig := &xquic.Config{
		Allow0RTT:       tmp0RTT,          // 0-RTT开启
		MaxIdleTimeout:  time.Minute * 5,  // 空闲超时
		KeepAlivePeriod: time.Second * 30, // 保活间隔
		//EnableDatagrams: true, // 支持RFC9221 DATAGRAM帧
	}
	// clientDomain
	server := &QUICServer{
		Addr:       nAddress,
		TLSConfig:  tlsConfig,
		QUICConfig: quicConfig,
		Handler: QUICHandlerFunc(func(s *xquic.Stream, req *dns.Msg, remoteAddr string) {
			// 获取连接信息
			clientQUICID := s.StreamID()
			// QUIC_ID: clientQUICID
			cIP, cPort := system.GetAddrPort(remoteAddr)
			doqQuery := dnsserver.AcquireQuerySource()
			doqQuery.Mod = DnsDoQ // 4 = DoQ
			doqQuery.SourceData = req
			doqQuery.ServerIP = "DoQ:" + strconv.FormatInt(int64(clientQUICID), 10)
			doqQuery.ClientID = "DoQ:" + clientDomain
			doqQuery.ClientIP = cIP
			doqQuery.ClientPort = cPort
			doqQuery.ClientQUICWriter = s
			doqQuery.ServerDNS()
			dnsserver.ReleaseQuerySource(doqQuery)
		}),
	}

	MainDNSServer = append(MainDNSServer, server)

	system.DNSLog.Info(fmt.Sprintf("DoQ服务运行于: %s 证书: %s 密钥: %s", nAddress, tmpCertFiles, tmpKeyFiles))

	go func() {
		if err := server.ListenAndServeQUIC(); err != nil {
			system.DNSLog.Error(fmt.Sprintf("DoQ服务遇到错误: %s", err))
		}
	}()
}

type QUICHandlerFunc func(s *xquic.Stream, r *dns.Msg, remoteAddr string)

func (f QUICHandlerFunc) ServeDNS(s *xquic.Stream, r *dns.Msg, remoteAddr string) {
	// 最终执行
	f(s, r, remoteAddr)
}

func (srv *QUICServer) Shutdown() error { // 结束DoQ
	return srv.ShutdownContext(context.Background())
}

func (srv *QUICServer) init() {
	srv.shutdown = make(chan struct{})
}

func (srv *QUICServer) isStarted() bool {
	//srv.lock.RLock()
	started := srv.started
	//srv.lock.RUnlock()
	return started
}

type Error struct{ err string }

func (e *Error) Error() string {
	if e == nil {
		return "dns: <nil>"
	}
	return "dns: " + e.err
}

func (srv *QUICServer) ListenAndServeQUIC() error { // 关闭
	//defer srv.Listener.Close()

	//defer func() {
	//	//wg.Wait()
	//	close(srv.shutdown)
	//}()

	if srv.started {
		return &Error{err: "doq server already started"}
	}

	srv.init()

	// 创建 QUIC 监听器
	tmpListener, err := xquic.ListenAddr(srv.Addr, srv.TLSConfig, srv.QUICConfig)
	if err != nil {
		// "监听器创建失败", err.Error())
		//system.DNSLog.Error(fmt.Sprintf("DoQ 监听器创建失败: %s", err))
		return &Error{err: "bad address or config"}
	}

	srv.Listener = tmpListener
	srv.started = true

	return srv.serveDoQ(tmpListener)
}

func (srv *QUICServer) serveDoQ(l *xquic.Listener) error {

	var wg sync.WaitGroup
	defer func() {
		wg.Wait()
		close(srv.shutdown)
	}()

	// 接受连接并处理
	for {
		sess, err := l.Accept(context.Background())
		if err != nil {
			// "收到DoQ消息错误", err.Error())
			//continue
			if !srv.isStarted() {
				// "收到DoQ关闭消息", err.Error())
				return nil
			}
			if netErr, ok := errors.AsType[net.Error](err); ok && netErr.Temporary() {
				// "收到DoQ消息错误", err.Error())
				continue
			}
			return err
		}

		// 处理 QUIC 会话
		go func(tmpSess *xquic.Conn) { // 每个连接独立协程
			defer tmpSess.CloseWithError(0, "")
			for {
				stream, err := tmpSess.AcceptStream(context.Background())
				if err != nil {
					// "错误:", err.Error())
					// Application error 0x0 (remote) 客户端关闭 可忽略
					break
				}
				// 增加连接状态检查
				//sni := tmpSess.ConnectionState().TLS.ServerName
				//system.DNSLog.Info(fmt.Sprintf("DoQ connection from %s (SNI: %s)", tmpSess.RemoteAddr().String(), sni))
				//srv.Domain = tmpSess.RemoteAddr().String()
				//fmt.Println("调试:", "分析DoQ消息...", tmpSess.RemoteAddr().String())
				wg.Add(1)
				go srv.handleStream(&wg, stream, tmpSess.RemoteAddr().String()) // 每个查询独立协程
			}
		}(sess)
	}
}

// 处理 DNS 查询流
func (srv *QUICServer) handleStream(wg *sync.WaitGroup, stream *xquic.Stream, remoteAddr string) {
	// 先处理请求再关闭流（而不是 defer 立即关闭）
	//defer func() {
	//	// 优雅关闭：发送 FIN 标志
	//	stream.CancelRead(0)
	//	stream.CancelWrite(0)
	//	time.Sleep(100 * time.Millisecond) // 等待数据发送
	//	stream.Close()
	//}()

	defer func() {
		// 优雅关闭：发送 FIN 标志
		stream.CancelRead(0)
		//stream.CancelWrite(0)
		stream.Close()
	}()

	defer stream.Close()
	const maxDNSMessageSize = 65535 // DNS消息最大长度

	// 使用LimitReader防止过大消息
	limitedReader := io.LimitReader(stream, maxDNSMessageSize+1)
	data, err := io.ReadAll(limitedReader)
	if err != nil {
		system.DNSLog.Error(fmt.Sprintf("DoQ read error: %s", err))
		return
	}

	// 检查消息长度是否超过限制
	if len(data) > maxDNSMessageSize {
		system.DNSLog.Error("DoQ message too large")
		return
	}

	// 验证长度前缀
	if len(data) < 2 {
		system.DNSLog.Error("DoQ message too short")
		return
	}

	// 解析长度前缀 (big-endian)
	expectedLen := binary.BigEndian.Uint16(data[:2])
	if int(expectedLen) != len(data)-2 {
		system.DNSLog.Error("DoQ length prefix mismatch")
		return
	}

	tmpBackData := data[2:] // DoQ协议前2个字节为数据本体大小的计算值
	// 解析 DNS 请求
	req := new(dns.Msg)
	if err := req.Unpack(tmpBackData); err != nil {
		system.DNSLog.Error(fmt.Sprintf("DoQ unpack error: %s", err))
		return
	}

	//system.DNSLog.Debug(fmt.Sprintf("DoQ query: %s", req.Question[0].String()))

	srv.Handler.ServeDNS(stream, req, remoteAddr) // Writes back to the client
	wg.Done()
}

//根据RFC9250（DNS over QUIC）的特定要求：
//**消息ID必须置零**：在DoQ传输中，DNS消息头中的2字节标识符（ID）字段必须设置为0。
//**原因**：因为QUIC本身提供了可靠的传输和流隔离，不再需要DNS消息ID来匹配请求与响应。这样可以避免潜在的ID冲突问题。

//协议兼容性
//DoQ 规范要求支持 0-RTT 数据帧，处理时需考虑：
//
//go
//if streamContext.Is0RTT() {
//// 0-RTT数据可能有重放风险
//validateReplaySafety(rawDNS)
//}

func (srv *QUICServer) ShutdownContext(ctx context.Context) error {
	//srv.lock.Lock()
	if !srv.started {
		//srv.lock.Unlock()
		return &Error{err: "server not started"}
	}

	srv.started = false

	//if srv.PacketConn != nil {
	//	srv.PacketConn.SetReadDeadline(aLongTimeAgo) // Unblock reads
	//}

	if srv.Listener != nil {
		srv.Listener.Close()
	}

	//for rw := range srv.conns {
	//	rw.SetReadDeadline(aLongTimeAgo) // Unblock reads
	//}

	//srv.lock.Unlock()

	//if testShutdownNotify != nil {
	//	testShutdownNotify.Broadcast()
	//}

	var ctxErr error
	select {
	case <-srv.shutdown:
	case <-ctx.Done():
		ctxErr = ctx.Err()
	}

	//if srv.PacketConn != nil {
	//	srv.PacketConn.Close()
	//}

	return ctxErr
}
