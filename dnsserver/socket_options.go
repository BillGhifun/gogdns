//go:build !windows
// +build !windows

package dnsserver

import (
	"net"
	"syscall"
)

// Linux/ARM 等非 Windows 平台
func setSocketOptions(fd uintptr) {
	f := int(fd)
	// 允许快速重用地址
	_ = syscall.SetsockoptInt(f, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
	// 限制内核重试次数 TCP_RETRIES2 = 8
	// 设置用户层硬超时 TCP_USER_TIMEOUT = 18
	// 禁重传 & 硬超时 (针对阻断探测的核心)
	_ = syscall.SetsockoptInt(f, syscall.IPPROTO_TCP, 8, 1)
	_ = syscall.SetsockoptInt(f, syscall.IPPROTO_TCP, 18, 600)
	// 在 Control 函数内设置
	// 减少缓冲区可以减少内存压力，提高 ARM 处理小包的响应速度
	_ = syscall.SetsockoptInt(f, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 4096) // 4KB 足够握手使用
	_ = syscall.SetsockoptInt(f, syscall.SOL_SOCKET, syscall.SO_SNDBUF, 4096)
	// Linux 专用常量 TCP_FASTOPEN = 23
	// 如果探测目标支持 TFO（虽然阻断测试通常在握手早期就结束了），开启它可以减少一个 RTT。在 ARM 这种网络抖动较大的环境下，减少 RTT 对成功率提升很大。
	_ = syscall.SetsockoptInt(f, syscall.IPPROTO_TCP, 23, 1)
	// 性能优化：禁用 Nagle 算法，让 Client Hello 立即发出
	_ = syscall.SetsockoptInt(f, syscall.IPPROTO_TCP, syscall.TCP_NODELAY, 1)
	//// 4. 内存优化：针对 ARM 小内存/弱缓存，缩小缓冲区提升处理速度
	//_ = syscall.SetsockoptInt(f, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 8192)
	//_ = syscall.SetsockoptInt(f, syscall.SOL_SOCKET, syscall.SO_SNDBUF, 8192)

	// 2. 建议同时开启 KeepAlive，防止连接被中间防火墙过早静默切断
	_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_KEEPALIVE, 1)

	// 3. 如果在 Linux ARM 上，可以尝试设置极短的快速开启 (可选)
	_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_QUICKACK, 1)
}

func setSourceIP(ip string) string { // 使用服务器原始IP
	address := net.JoinHostPort(ip, "443")
	return address
}
