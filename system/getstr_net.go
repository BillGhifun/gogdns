package system

import (
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
)

const (
	DnsUnknown = -1
	DnsUDP     = 0
	DnsTCP     = 1
	DnsDoH     = 2
	DnsDoT     = 3
	DnsDoQ     = 4
	DnsDoH3    = 5
	DnsCTCP    = 128
	DnsTAIL    = 129
	DnsNone    = 255
)

func IsValidDomain(domain string) bool {
	// 将域名转换为小写
	domain = strings.ToLower(domain)
	// 匹配合法的域名的正则表达式，支持连字符
	regex := `^(?:(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)\.$`
	re := regexp.MustCompile(regex)
	return re.MatchString(domain) && len(domain) <= 253
}

func IsValidDomainWithAnyWildcard(domain string) bool { // 允许带通配符的域名
	if len(domain) == 0 || len(domain) > 253 {
		return false
	}
	// 定义允许的合法“合法字符池”
	const allowed = "abcdefghijklmnopqrstuvwxyz0123456789.-*"
	domain = strings.ToLower(domain)
	for _, r := range domain {
		if !strings.ContainsRune(allowed, r) {
			return false
		}
	}
	// 额外检查：不能以点或横杠开头（域名基本准则）
	if domain[0] == '.' || domain[0] == '-' {
		return false
	}
	return true
}

func GetAddrPort(address string) (addrIP string, addrPort uint16) { // 分解地址为ip与端口
	var tmpInfo netip.AddrPort
	var bErr error
	tmpInfo, bErr = netip.ParseAddrPort(address)
	if bErr != nil {
		return "", 0
	}
	return tmpInfo.Addr().String(), tmpInfo.Port()
}

func DelLastPoint(domain string) string { // 删除域名最后的点"."
	if len(domain) > 0 && domain[len(domain)-1] == '.' {
		domain = domain[:len(domain)-1]
	}
	return strings.ToLower(domain)
}

func GetAddrWithoutPort(address string) (ip string) { // 分解地址为ip与端口
	var tmpInfo netip.AddrPort
	var bErr error
	tmpInfo, bErr = netip.ParseAddrPort(address)
	if bErr != nil {
		return ""
	}
	return tmpInfo.Addr().String()
}

func LoadCerts(certs string, keys string) (certFiles, keyFiles []string, Certificates []tls.Certificate) {
	tmpCerts := strings.Split(certs, ",") // 拆分配置
	tmpKeys := strings.Split(keys, ",")   // 拆分配置
	if len(tmpCerts) != len(tmpKeys) {
		DNSLog.Error(fmt.Sprintf("证书数量 %d 与密钥数量 %d 不匹配", len(tmpCerts), len(tmpKeys)))
		return nil, nil, nil
	}
	//var correctCertFiles []string // 最终的Cert文件列表
	//var correctKeyFiles []string  // 最终的Key文件列表
	var certList []tls.Certificate
	for i := 0; i < len(tmpCerts); i++ {
		cPath := strings.TrimSpace(tmpCerts[i])
		kPath := strings.TrimSpace(tmpKeys[i])
		if cPath == "" || kPath == "" { // 空字符串验证
			DNSLog.Error(fmt.Sprintf("证书或密钥为空 证书:%s 密钥:%s", cPath, kPath))
			continue
		}
		pair, err := LoadCertificate(cPath, kPath) // 加载当前这对
		if err != nil {                            // 某一对失败了，记录错误但继续尝试加载下一对
			//DNSLog.Error(fmt.Sprintf("证书配对失败 证书:%s 密钥:%s 错误:%v", cPath, kPath, err))
			DNSLog.Error(fmt.Sprintf("证书:%s 密钥:%s 匹配失败,文件不存在或格式不正确", cPath, kPath))
			continue
		}
		certFiles = append(certFiles, cPath) // 最终的Cert文件列表
		keyFiles = append(keyFiles, kPath)   // 最终的Key文件列表
		certList = append(certList, pair)
	}
	if len(certList) == 0 {
		return nil, nil, nil
	}
	return certFiles, keyFiles, certList
}

func LoadCertificate(cFile, kFile string) (tls.Certificate, error) {
	certPath := filepath.Join(MainWorkstationPath, cFile) // 安全的路径拼接
	keyPath := filepath.Join(MainWorkstationPath, kFile)  // 安全的路径拼接
	// 直接加载 tls.LoadX509KeyPair 内部已包含读取文件的逻辑
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("读取或解析PEM失败: %w", err) // 脱敏
	}
	// 深度验证：确保证书没过期且解析正常
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("解析证书元数据失败: %w", err) // 脱敏
	}
	//// 检查有效期
	//now := time.Now()
	//if now.Before(leaf.NotBefore) {
	//	return tls.Certificate{}, fmt.Errorf("证书尚未生效 (NotBefore: %s)", leaf.NotBefore)
	//}
	//if now.After(leaf.NotAfter) {
	//	return tls.Certificate{}, fmt.Errorf("证书已过期 (NotAfter: %s)", leaf.NotAfter)
	//}

	CheckCertificateExpiry(cFile, leaf)

	cert.Leaf = leaf // 这是一个好习惯，方便后续获取证书信息
	return cert, nil
}

//func LoadCertificate(cFile, kFile string) (tls.Certificate, error) { // 加载证书和私钥（兼容 .crt/.key 或 .pem 文件）
//	// 尝试直接加载（适用于分开的 .crt + .key 或 .pem + .pem）
//	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
//	if err == nil {
//		return cert, nil
//	}
//	// 如果失败，尝试手动读取并解析 PEM 块（适用于合并的 .pem 文件）
//	certPEMBlock, err := os.ReadFile(certFile)
//	if err != nil {
//		if strings.Contains(err.Error(), "cannot find the file specified") {
//			return tls.Certificate{}, fmt.Errorf("无法读取证书文件: %s", cFile) // 防止暴露绝对路径
//		}
//		return tls.Certificate{}, fmt.Errorf("无法读取证书文件 %s : %s", cFile, err) // 防止暴露绝对路径
//	}
//	keyPEMBlock, err := os.ReadFile(keyFile)
//	if err != nil {
//		if strings.Contains(err.Error(), "cannot find the file specified") {
//			return tls.Certificate{}, fmt.Errorf("无法读取私钥文件: %s", kFile) // 防止暴露绝对路径
//		}
//		return tls.Certificate{}, fmt.Errorf("无法读取私钥文件 %s : %s", kFile, err) // 防止暴露绝对路径
//	}
//	// 尝试解析 PEM 块
//	cert, err = tls.X509KeyPair(certPEMBlock, keyPEMBlock)
//	if err != nil {
//		return tls.Certificate{}, fmt.Errorf("解析 PEM 失败: %v", err)
//	}
//	// 验证证书是否有效（可选）
//	if _, err = x509.ParseCertificate(cert.Certificate[0]); err != nil {
//		return tls.Certificate{}, fmt.Errorf("证书解析失败: %v", err)
//	}
//	return cert, nil
//}

// CheckCertificateExpiry 检查证书过期情况
// 返回剩余天数，如果已过期则返回负数
func CheckCertificateExpiry(file string, cert *x509.Certificate) {
	now := time.Now()
	days := int(cert.NotAfter.Sub(now).Hours() / 24)
	// 构造状态信息
	statusInfo := fmt.Sprintf("[%s] 有效期至: %s (剩余 %d 天)",
		cert.Subject.CommonName,
		cert.NotAfter.Local().Format("2006-01-02"), days)
	if days < 0 {
		// 如果是叶子证书过期，建议直接报错阻止加载
		// return tls.Certificate{}, fmt.Errorf("证书已过期: %s", statusInfo)
		// 中间证书过期也记录错误日志
		DNSLog.Warning(fmt.Sprintf("证书: %s %s", file, statusInfo))
	} else {
		// 调试模式下可以开启，平时 Info 即可
		//DNSLog.Info(fmt.Sprintf("证书: %s %s",file, statusInfo))
	}
	//return
}

func ParsePrivateKey(der []byte) (crypto.PrivateKey, error) { // 自动识别并解析多种格式的私钥 (PKCS#1, PKCS#8, SEC1)
	// 尝试解析 PKCS#8 (现代通用格式，OpenSSL 默认输出)
	if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		return k, nil
	}
	// 尝试解析 PKCS#1 (传统 RSA 格式)
	if k, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return k, nil
	}
	// 尝试解析 SEC1 (传统 EC 格式)
	if k, err := x509.ParseECPrivateKey(der); err == nil {
		return k, nil
	}
	return nil, fmt.Errorf("未能识别的私钥格式 (请确保是有效的 PKCS1/PKCS8/SEC1 编码)")
}

func CoverIPv4(ip string) string { // 转换IPv4为B类
	//ip := "192.168.1.10"
	parsedIP := net.ParseIP(ip)
	if parsedIP == nil {
		// Invalid IP address
		return ""
	}
	bSegment := parsedIP.Mask(net.IPv4Mask(255, 255, 0, 0))
	//fmt.Println("B segment:", bSegment)
	return bSegment.String()
}
func CoverIPv6(ip string) string { // 转换IPv6为B类
	//ip := "2001:0db8:85a3:0000:0000:8a2e:0370:7334"
	parsedIP := net.ParseIP(ip)
	if parsedIP == nil {
		// Invalid IP address
		return ""
	}
	bSegment := parsedIP[:8] // Extract the first two segments of IPv6 address
	//fmt.Println("B segment:", bSegment)
	return bSegment.String()
}

func IsWildcardIPv6(ipStr string) bool {
	// 替换通配符为 0，再用 net.ParseIP 验证
	testIP := strings.ReplaceAll(ipStr, "*", "0")
	if strings.Contains(testIP, "*") {
		return false // 仍有未处理的通配符（如 "2001:*:*::"）
	}

	ip := net.ParseIP(testIP)
	return ip != nil && strings.Contains(ipStr, ":") // 确保是 IPv6
}

//fmt.Println(IsWildcardIPv6("2001:db8:*::1"))      // true
//fmt.Println(IsWildcardIPv6("2001:db8::*"))        // true
//fmt.Println(IsWildcardIPv6("2001:db8:1*::"))      // false（`1*` 不合法）
//fmt.Println(IsWildcardIPv6("2001:db8::*:1"))      // true
//fmt.Println(IsWildcardIPv6("192.168.1.1"))        // false（IPv4 不合法）

func IsWildcardIPv4(ipStr string) bool {
	parts := strings.Split(ipStr, ".")
	if len(parts) != 4 {
		return false
	}

	for _, part := range parts {
		if part == "*" {
			continue // 通配符合法
		}

		// 检查是否是数字（0-255）
		num := 0
		_, err := fmt.Sscanf(part, "%d", &num)
		if err != nil || num < 0 || num > 255 {
			return false
		}
	}
	return true
}

//fmt.Println(IsWildcardIPv4("192.168.*.*"))    // true
//fmt.Println(IsWildcardIPv4("10.0.0.1"))       // true（无通配符也合法）
//fmt.Println(IsWildcardIPv4("192.168.1*.*"))   // false（`1*` 不合法）
//fmt.Println(IsWildcardIPv4("300.168.1.1"))    // false（300 > 255）

func UDPtoInternalProtocol(InternalProtocol string, dnsServers []string) []string { // 把UDP-dns格式转为TCP-dns格式
	var tmpBackTCPServers []string
	for _, tmpUDPServer := range dnsServers {
		var nDNSServer string
		tmpAddr, tmpPort, err := ParseIPOrIPPort(tmpUDPServer)
		if err != nil {
			if dns.IsFqdn(dns.Fqdn(tmpUDPServer)) { // 如果是域名的情况
				//nDNSServer = "ctcp://" + tmpUDPServer + ":53"
				nDNSServer = InternalProtocol + tmpUDPServer + ":53"
				tmpBackTCPServers = append(tmpBackTCPServers, nDNSServer)
			}
			continue
		}
		if IsIPv4(tmpAddr.String()) {
			//nDNSServer = "ctcp://" + tmpAddr.String()
			nDNSServer = InternalProtocol + tmpAddr.String()
		}
		if IsIPv6(tmpAddr.String()) {
			//nDNSServer = "ctcp://[" + tmpAddr.String() + "]"
			nDNSServer = InternalProtocol + "[" + tmpAddr.String() + "]"
		}

		if tmpPort != 0 {
			nDNSServer = nDNSServer + ":" + strconv.Itoa(int(tmpPort))
		} else {
			nDNSServer = nDNSServer + ":53"
		}
		tmpBackTCPServers = append(tmpBackTCPServers, nDNSServer)
	}
	return tmpBackTCPServers
}

func IsDomainName(s string) bool { // 使用正则表达式检查hostname是否是域名
	// 检查字符串是否为空
	if len(s) == 0 {
		return false
	}
	// 检查第一位和最后一位是否为符号
	firstChar := s[0]
	lastChar := s[len(s)-1]
	if firstChar == '-' || firstChar == '.' || lastChar == '-' || lastChar == '.' {
		return false
	}
	if !strings.Contains(s, ".") {
		return false
	}
	// 检查字符串中的每个字符是否符合要求
	for i := 0; i < len(s); i++ {
		c := s[i]
		// 只允许数字、字母、减号和点
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

func IsDomainNameWithWildcard(s string) bool { // 使用正则表达式检查hostname是否是域名[包含通配符]
	// 检查字符串是否为空
	if len(s) == 0 {
		return false
	}
	// 检查第一位和最后一位是否为符号
	firstChar := s[0]
	lastChar := s[len(s)-1]
	if firstChar == '-' || firstChar == '.' || lastChar == '-' || lastChar == '.' {
		return false
	}
	if !strings.Contains(s, ".") {
		return false
	}
	// 检查字符串中的每个字符是否符合要求
	for i := 0; i < len(s); i++ {
		c := s[i]
		// 只允许数字、字母、减号和点
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '?' || c == '*') {
			return false
		}
	}
	return true
}

func GetUpstreamServerType(nDNSServer *string) int { // 分析指定的上游dns字符串来确定服务器类型
	if strings.HasPrefix(strings.ToLower(*nDNSServer), "udp://") {
		*nDNSServer = strings.ReplaceAll(*nDNSServer, "udp://", "")
		*nDNSServer = strings.ReplaceAll(*nDNSServer, "/", "")
		return DnsUDP // 0 = UDP查询模式
	}
	if strings.HasPrefix(strings.ToLower(*nDNSServer), "tcp://") {
		*nDNSServer = strings.ReplaceAll(*nDNSServer, "tcp://", "")
		*nDNSServer = strings.ReplaceAll(*nDNSServer, "/", "")
		return DnsTCP // 1 = TCP查询模式
	}

	if strings.HasPrefix(strings.ToLower(*nDNSServer), "ctcp://") {
		*nDNSServer = strings.ReplaceAll(*nDNSServer, "ctcp://", "")
		*nDNSServer = strings.ReplaceAll(*nDNSServer, "/", "")
		return DnsCTCP // 128 = 自建TCP清洁模式
	}
	if strings.HasPrefix(strings.ToLower(*nDNSServer), "tail://") {
		*nDNSServer = strings.ReplaceAll(*nDNSServer, "tail://", "")
		*nDNSServer = strings.ReplaceAll(*nDNSServer, "/", "")
		return DnsTAIL // 129 = 自建TCP清洁模式
	}

	if strings.HasPrefix(strings.ToLower(*nDNSServer), "doh://") ||
		strings.HasPrefix(strings.ToLower(*nDNSServer), "http://") ||
		strings.HasPrefix(strings.ToLower(*nDNSServer), "https://") {
		*nDNSServer = strings.Replace(*nDNSServer, "doh://", "https://", -1)
		return DnsDoH // 2 = DoH查询模式
	}
	if strings.HasPrefix(strings.ToLower(*nDNSServer), "dot://") ||
		strings.HasPrefix(strings.ToLower(*nDNSServer), "tls://") {
		*nDNSServer = strings.Replace(*nDNSServer, "dot://", "", -1)
		*nDNSServer = strings.Replace(*nDNSServer, "tls://", "", -1)
		*nDNSServer = strings.Replace(*nDNSServer, "/", "", -1)
		return DnsDoT // 3 = DoT查询模式
	}
	if strings.HasPrefix(strings.ToLower(*nDNSServer), "doq://") ||
		strings.HasPrefix(strings.ToLower(*nDNSServer), "quic://") {
		*nDNSServer = strings.Replace(*nDNSServer, "doq://", "", -1)
		*nDNSServer = strings.Replace(*nDNSServer, "quic://", "", -1)
		*nDNSServer = strings.Replace(*nDNSServer, "/", "", -1)
		return DnsDoQ // 4 = DoQ查询模式
	}
	// DoH3
	if strings.HasPrefix(strings.ToLower(*nDNSServer), "doh3://") ||
		strings.HasPrefix(strings.ToLower(*nDNSServer), "http3://") ||
		strings.HasPrefix(strings.ToLower(*nDNSServer), "h3://") {
		*nDNSServer = strings.Replace(*nDNSServer, "doh3://", "https://", -1)
		*nDNSServer = strings.Replace(*nDNSServer, "http3://", "https://", -1)
		*nDNSServer = strings.Replace(*nDNSServer, "h3://", "https://", -1)
		return DnsDoH3 // 5 = DoH3查询模式
	}
	//if len(nDNSServer) <= 6 {
	//	return DnsUnknown // -1 = 非法DNS配置
	//} else {
	//	return DnsUDP // 0 = 常规dns查询模式
	//}
	return DnsUDP // 0 = 常规dns查询模式
}

func GetDNSServerFromString(tServer string) []string { // 从字符串中得到数组服务器列表 同时判断DNS合法性
	tmpStr := strings.Split(tServer, ",")
	var bakList []string
	for _, tmpServer := range tmpStr {
		var oriStr string
		oriStr = tmpServer
		GetUpstreamServerType(&tmpServer)
		_, err := ParseAndFormatAddress(tmpServer, 53)
		if err != nil {
			continue
		}
		bakList = append(bakList, oriStr)
	}
	return bakList
}

// ParseAndFormatAddress 2026-01-20 可能影响速度?
func ParseAndFormatAddress(address string, defaultPort uint16) (string, error) { // 格式化一个(IP:端口\IP地址)地址

	//// 先忽略HTTP和HTTPS
	//// 检查字符串是否以 "http://" 开头
	//if strings.HasPrefix(address, "http://") || strings.HasPrefix(address, "https://") {
	//	// 处理 HTTP 地址
	//	return address, nil // 已经是有效的HTTP或HTTPS
	//}

	// 验证默认端口范围
	if defaultPort < 1 {
		return "", fmt.Errorf("错误的端口号: %d", defaultPort)
	}
	// 检查是否已经是 IP:端口 格式
	if host, port, err := net.SplitHostPort(address); err == nil {
		// 验证IP地址格式
		if ip := net.ParseIP(host); ip != nil {
			// 验证端口范围
			portNum, err := strconv.Atoi(port)
			if err != nil {
				return "", fmt.Errorf("无效的端口号: %s", port)
			}
			if portNum < 1 || portNum > 65535 {
				return "", fmt.Errorf("端口号超出有效范围: %d", portNum)
			}
			return address, nil // 已经是有效的 IP:端口 格式
		}
		// 检查是否是域名
		if dns.IsFqdn(dns.Fqdn(host)) {
			// 验证端口范围
			portNum, err := strconv.Atoi(port)
			if err != nil {
				return "", fmt.Errorf("无效的端口号: %s", port)
			}
			if portNum < 1 || portNum > 65535 {
				return "", fmt.Errorf("端口号超出有效范围 (1-65535): %d", portNum)
			}
			return address, nil // 已经是有效的 域名:端口 格式
		}
	}
	// 不是 IP:端口 格式，尝试解析为纯IP地址
	if ip := net.ParseIP(address); ip != nil {
		// 是有效的IP地址，添加默认端口
		return net.JoinHostPort(address, strconv.Itoa(int(defaultPort))), nil
	}
	// 不是有效的IP地址，检查是否是有效的域名
	if IsDomainName(address) {
		// 是域名，添加默认端口
		return net.JoinHostPort(address, strconv.Itoa(int(defaultPort))), nil
	}
	// 既不是IP也不是有效域名
	return "", fmt.Errorf("无效的地址格式: %s", address)
}

// ParseToIPNet 将 IP 字符串或 CIDR 字符串统一转换为 *net.IPNet
func ParseToIPNet(s string) (*net.IPNet, error) {
	// 宽容处理通配符：只要看到 *，后面全当 0，掩码到此为止
	if strings.Contains(s, "*") {
		segments := strings.Split(s, ".")
		if len(segments) == 4 {
			newIPParts := make([]string, 4)
			maskLen := 0
			foundStar := false

			for i, seg := range segments {
				if seg == "*" || foundStar {
					newIPParts[i] = "0"
					if !foundStar {
						maskLen = i * 8 // 第一个星号出现的位置决定掩码
						foundStar = true
					}
				} else {
					newIPParts[i] = seg
				}
			}
			// 此时 114.*.0.0 会变成 114.0.0.0/8
			s = fmt.Sprintf("%s/%d", strings.Join(newIPParts, "."), maskLen)
		}
	}

	// 正常的 CIDR 解析
	if strings.Contains(s, "/") {
		_, n, err := net.ParseCIDR(s)
		return n, err
	}

	// 正常的单点 IP 解析
	ip := net.ParseIP(s)
	if ip == nil {
		return nil, fmt.Errorf("invalid ip")
	}
	mask := net.CIDRMask(32, 32)
	if ip.To4() == nil {
		mask = net.CIDRMask(128, 128)
	}
	return &net.IPNet{IP: ip, Mask: mask}, nil
}

func IsIPv6(ipAddr string) bool {
	// 去除可能的方括号（宽松处理）
	unbracketed := strings.Trim(ipAddr, "[]")
	ip := net.ParseIP(unbracketed)
	if ip == nil {
		return false
	}
	// 只需检查不是IPv4即可（因为ParseIP已保证是有效IP）
	return ip.To4() == nil
}

func IsIPv4(ipAddr string) bool {
	ip := net.ParseIP(ipAddr)
	if ip == nil {
		return false
	}
	// 检查是否是IPv4，或者IPv6的IPv4映射地址(如::ffff:192.168.1.1)
	return ip.To4() != nil
}

func ParseIPOrIPPort(s string) (netip.Addr, uint16, error) {
	// 尝试解析为 AddrPort（带端口）
	if addrPort, err := netip.ParseAddrPort(s); err == nil {
		return addrPort.Addr(), addrPort.Port(), nil
	}
	// 尝试解析为纯 Addr（不带端口）
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr, 0, nil // 端口默认为 0
	}
	return netip.Addr{}, 0, fmt.Errorf("不是有效的 IP 或 IP:Port")
}

// IsLocalOrLoopback 检查IP地址是否为本地地址或回环地址
func IsLocalOrLoopback(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}

	// 检查是否为未指定地址 (0.0.0.0 或 ::)
	if ip.IsUnspecified() {
		return true
	}

	// 检查是否为回环地址 (127.0.0.1/8 和 ::1)
	if ip.IsLoopback() {
		return true
	}

	// 检查是否为私有地址 (RFC 1918)
	if ip.IsPrivate() {
		return true
	}

	// 检查是否为链路本地地址
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}

	return false
}

// IsRemoteIPPort 检查IP:端口格式的地址是否为远程地址（非本地或回环）
// 如果所有地址都是本地或回环地址则返回true，如果有任何一个不是本地或回环地址则返回false
func IsRemoteIPPort(addrs []string) (bool, string) {
	for _, addr := range addrs {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return false, addr
			//continue // 格式错误的地址跳过
		}
		// 检查端口是否有效
		portNum, err := strconv.Atoi(port)
		if err != nil || portNum <= 0 || portNum > 65535 {
			return false, addr // 端口无效
		}
		// 如果存在任何一个地址不是本地或回环地址（即为远程地址），返回false
		if !IsLocalOrLoopback(host) {
			return false, addr
		}
	}
	// 所有地址都是本地或回环地址，返回true
	return true, ""
}

func IntToBool(n int) bool {
	return n != 0
}

// BoolToInt 将布尔值转换为整数
// true 转换为 1，false 转换为 0
func BoolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// IsIP 检查字符串是否为有效的IP地址
func IsIP(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil
}

// IsIPPort 检查字符串是否为有效的IP:端口格式
func IsIPPort(s string) (string, int, bool) {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return "", 0, false
	}
	ip := net.ParseIP(host) // 检查主机部分是否为有效IP
	if ip == nil {
		return "", 0, false
	}
	portNum, err := strconv.Atoi(port) // 检查端口是否在有效范围内
	if err != nil {
		return "", 0, false
	}
	if portNum <= 0 || portNum > 65535 {
		return "", 0, false
	}
	return ip.String(), portNum, true
}
