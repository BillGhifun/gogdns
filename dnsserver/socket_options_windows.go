//go:build windows
// +build windows

package dnsserver

import (
	"net"
	"syscall"
)

// Windows 平台
func setSocketOptions(fd uintptr) {
	h := syscall.Handle(fd)
	// Windows 只支持通用的 SO_REUSEADDR
	_ = syscall.SetsockoptInt(h, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
	// Windows 不支持 TCP_RETRIES2 和 TCP_USER_TIMEOUT，直接跳过即可
}

//rawConn, err := dialer.Dial("tcp", testIP+":443")
// 2026-03-05 使用一个极快的可访问可PING通的IP来进行SNI阻断测试的前部分的TCP链接，无关乎是否匹配，这一步仅是要可以正常链接即可
// 104.26.8.70		CF							229ms
// 13.107.21.200	(Bing)搜索的全球 Anycast IP	51ms
// 204.79.197.200	(Bing)搜索的全球 Anycast IP	82ms
// 150.171.28.10								65ms

// 13.107.21.2		微软							55ms
// 13.248.155.150	Amazon AWS 洛杉矶			78ms
// 69.147.80.15	69.147.80.15	Yahoo			177ms

//rawConn, err := dialer.Dial("tcp", "69.147.80.15:443")

//func setSourceIP(ip string) string { // 使用指定极速IP
//	address := net.JoinHostPort("13.107.21.200", "443")
//	return address
//}

func setSourceIP(ip string) string { // 使用服务器原始IP
	address := net.JoinHostPort(ip, "443")
	return address
}
