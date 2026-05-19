package system

import (
	"bufio"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

func MatchList(matchStr string, strList []string) (bool, string) { // 判断字符串通配符匹配某列表
	for _, tmpStr := range strList {
		isMatch, _ := filepath.Match(tmpStr, matchStr)
		if isMatch {
			return true, tmpStr
		}
	}
	return false, ""
}

func MatchIPOrCIDRList(matchIP string, CIDRs []string) (bool, string) { // 检查IP是否匹配IP列表（支持普通IP、通配符IP、CIDR）
	for _, tmpListAddr := range CIDRs {
		// 检查是否是CIDR（如 192.168.1.0/24）
		if strings.Contains(tmpListAddr, "/") {
			_, cidrNet, err := net.ParseCIDR(tmpListAddr)
			if err != nil {
				continue // 无效CIDR，跳过
			}
			parsedIP := net.ParseIP(matchIP)
			if parsedIP == nil {
				continue // 无效IP，跳过
			}
			if cidrNet.Contains(parsedIP) {
				return true, tmpListAddr // 匹配CIDR
			}
		} else {
			isMatch, _ := filepath.Match(tmpListAddr, matchIP)
			if isMatch {
				return true, tmpListAddr
			}
		}
	}
	return false, "" // 未匹配任何规则
}

func MatchIPOrCIDRSingle(matchIP string, CIDR string) bool { // 检查IP是否匹配IP列表（支持普通IP、通配符IP、CIDR）
	// 检查是否是CIDR（如 192.168.1.0/24）
	if strings.Contains(CIDR, "/") {
		_, cidrNet, err := net.ParseCIDR(CIDR)
		if err != nil {
			return false // 无效CIDR，跳过
		}
		parsedIP := net.ParseIP(matchIP)
		if parsedIP == nil {
			return false // 无效IP，跳过
		}
		if cidrNet.Contains(parsedIP) {
			return true // 匹配CIDR
		}
	} else {
		isMatch, _ := filepath.Match(CIDR, matchIP)
		if isMatch {
			return true
		}
	}
	return false // 未匹配任何规则
}

func MatchClient(matchID string, matchIP string, clientCfgID string) bool { // 检查IP、ID、CIDR是否匹配客户端文件中指定的客户端（支持普通IP、通配符IP、CIDR）
	// 检查是否是CIDR（如 192.168.1.0/24）
	// 优先级CIDR->客户端ID->客户端IP
	if strings.Contains(clientCfgID, "/") {
		_, cidrNet, err := net.ParseCIDR(clientCfgID)
		if err != nil {
			return false // 无效CIDR，跳过
		}
		parsedIP := net.ParseIP(matchIP)
		if parsedIP == nil {
			return false // 无效IP，跳过
		}
		return cidrNet.Contains(parsedIP) // 匹配CIDR
	} else {
		// 匹配客户端ID
		if idMatch, _ := filepath.Match(clientCfgID, matchID); idMatch {
			return true
		}
		if matchID != matchIP {
			// 匹配客户端IP
			if ipMatch, _ := filepath.Match(clientCfgID, matchIP); ipMatch {
				return true
			}
		}
	}
	return false // 未匹配任何规则
}

func IsValidString(s string) bool { // 检查字符串是否仅包含 a-z 和 '-'
	s = strings.ToLower(s)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

func GetIPAddrWithComma(strIPList string) (ipList []string) { // 分割有逗号的字符串
	tmpList := strings.Split(strIPList, ",")
	for _, tmpStr := range tmpList {
		if net.ParseIP(tmpStr) != nil { // 是IP地址
			ipList = append(ipList, tmpStr)
		}
	}
	return ipList
}

func FriendlyTimeFormat(TimeCreate time.Time, TimeEnd time.Time) string { // 计算时间差，并以"XXd XXh XXm XXs"返回
	SubTime := int(TimeEnd.Sub(TimeCreate).Seconds())
	if SubTime < 60 { // 秒
		return fmt.Sprintf("%ds", SubTime)
	}
	if SubTime < 60*60 { // 分钟
		minute := int(math.Floor(float64(SubTime / 60)))
		second := SubTime % 60
		return fmt.Sprintf("%d分 %d秒", minute, second)
	}
	if SubTime < 60*60*24 { // 小时
		hour := int(math.Floor(float64(SubTime / (60 * 60))))
		tail := SubTime % (60 * 60)
		minute := int(math.Floor(float64(tail / 60)))
		second := tail % 60
		return fmt.Sprintf("%d时 %d分 %d秒", hour, minute, second)
	}
	day := int(math.Floor(float64(SubTime / (60 * 60 * 24)))) // 天
	tail := SubTime % (60 * 60 * 24)
	hour := int(math.Floor(float64(tail / (60 * 60))))
	tail = SubTime % (60 * 60)
	minute := int(math.Floor(float64(tail / 60)))
	second := tail % 60
	return fmt.Sprintf("%d天 %d时 %d分 %d秒", day, hour, minute, second)
}

func GetRuleName(tIDorName string) (string, error) { // 以改写文件ID号来获得内容
	// 读取文本文件的内容
	var tmpName string
	switch tIDorName {
	case "1", "ipwhite": // IP白名单
		tmpName = "IPAllowed"
	case "2", "ipblack": // IP黑名单
		tmpName = "IPBlocked"
	case "3", "domainblocked": // 域名阻断
		tmpName = "BlockedDomain"
	case "4", "domainblack": // 域名黑名单
		tmpName = "BlackDomain"
	case "5", "roam": // 漫游
		tmpName = "Roam"
	case "6", "snibypass": // 域前置
		tmpName = "SNIBypass"
	case "7", "hosts": // Hosts
		tmpName = "Hosts"
	case "8", "cdn": // CDN优选
		tmpName = "CDNOptimization"
	case "9", "dnsshunt": // 查询分流
		tmpName = "DNSShunt"
	case "10", "cachettl": // 频繁缓存
		tmpName = "CacheTTL"
	case "11", "sniauto": // 自动化域前置
		tmpName = "CollectSNI"
	case "12", "roamauto": // 自动化漫游
		tmpName = "CollectBlocked"
	default:
		tmpName = ""
		return "", fmt.Errorf("规则名称非法")
	}
	return tmpName, nil
}

// GetRunCommand 执行指定路径的脚本文件
func GetRunCommand(scriptPath string) ([]byte, error) {
	var cmd *exec.Cmd
	// 检测操作系统类型
	if OSType == 0 {
		// Windows 系统
		ext := filepath.Ext(scriptPath)
		switch strings.ToLower(ext) {
		case ".bat", ".cmd":
			cmd = exec.Command("cmd", "/C", scriptPath)
		case ".ps1":
			cmd = exec.Command("powershell", "-ExecutionPolicy", "Bypass", "-File", scriptPath)
		case ".vbs", ".js":
			cmd = exec.Command("cscript", "/Nologo", scriptPath)
		default:
			// 尝试直接执行
			cmd = exec.Command(scriptPath)
		}
	} else {
		// Linux/Unix 系统
		ext := filepath.Ext(scriptPath)
		switch strings.ToLower(ext) {
		case ".sh":
			cmd = exec.Command("bash", scriptPath)
		case ".py":
			cmd = exec.Command("python3", scriptPath)
		case ".pl":
			cmd = exec.Command("perl", scriptPath)
		default:
			// 尝试直接执行
			cmd = exec.Command(scriptPath)
		}
	}
	return cmd.Output()
}

func RunCommandRealTime(scriptPath string) error {
	var cmd *exec.Cmd
	// 检测操作系统类型
	if OSType == 0 {
		// Windows 系统
		ext := filepath.Ext(scriptPath)
		switch strings.ToLower(ext) {
		case ".bat", ".cmd":
			cmd = exec.Command("cmd", "/C", scriptPath)
		case ".ps1":
			cmd = exec.Command("powershell", "-ExecutionPolicy", "Bypass", "-File", scriptPath)
		case ".vbs", ".js":
			cmd = exec.Command("cscript", "/Nologo", scriptPath)
		default:
			// 尝试直接执行
			cmd = exec.Command(scriptPath)
		}
	} else {
		// Linux/Unix 系统
		ext := filepath.Ext(scriptPath)
		switch strings.ToLower(ext) {
		case ".sh":
			cmd = exec.Command("bash", scriptPath)
		case ".py":
			cmd = exec.Command("python3", scriptPath)
		case ".pl":
			cmd = exec.Command("perl", scriptPath)
		default:
			// 尝试直接执行
			cmd = exec.Command(scriptPath)
		}
	}
	//// 将命令的输出直接连接到标准输出
	//cmd.Stdout = os.Stdout
	//cmd.Stderr = os.Stderr
	//// 执行命令并返回错误
	//return cmd.Run()

	// 获取输出管道
	stdout, _ := cmd.StdoutPipe()
	stderr, _ := cmd.StderrPipe()

	if err := cmd.Start(); err != nil {
		return err
	}

	//// 定义一个逐行加前缀的函数
	//printWithPrefix := func(r io.Reader, p string) {
	//	scanner := bufio.NewScanner(r)
	//	for scanner.Scan() {
	//		// 在每一行前打印前缀
	//		fmt.Printf("%s%s\n", p, scanner.Text())
	//	}
	//}
	////prefix := "[CMD] " // 前缀
	//// 实时读取并打印
	//go printWithPrefix(stdout, "STDOUT")
	//go printWithPrefix(stderr, "STDERR")

	// 定义一个逐行加前缀的函数
	printWithPrefix := func(r io.Reader, p string) {
		scanner := bufio.NewScanner(r)
		for scanner.Scan() {
			// 在每一行前打印前缀
			//fmt.Printf("%s%s\n", p, scanner.Text())
			DNSLog.Info(fmt.Sprintf("Command: %s -> %s", p, scanner.Text()))
		}
	}
	//prefix := "[CMD] " // 前缀
	// 实时读取并打印
	go printWithPrefix(stdout, "STDOUT")
	go printWithPrefix(stderr, "STDERR")

	return cmd.Wait()
}

func StringToUint16(s string) uint16 {
	// 将字符串转换为 uint16，转换失败或溢出时返回 0
	// 该函数在从数据库恢复缓存 key 时被调用
	// 使用 10 进制，16 位大小进行解析
	val, err := strconv.ParseUint(s, 10, 16)
	if err != nil {
		return 0
	}
	return uint16(val)
}

func CreateStrArray(str string, repeat int) []string {
	var tmpBorderColor []string
	for i := 0; i < repeat; i++ { //循环
		tmpBorderColor = append(tmpBorderColor, str)
	}
	return tmpBorderColor
}

func CreateIntArray(numberInt int, repeat int) []int {
	var tmpInt []int
	for i := 0; i < repeat; i++ { //循环
		tmpInt = append(tmpInt, numberInt)
	}
	return tmpInt
}

func StrPlus(sStr string, delimiter string, newStr string) string { // 使用指针修改原字符串
	// 处理空字符串情况
	if sStr == "" {
		if newStr == "" { // 如果添加的字符串是空字符串
			return ""
		} else {
			sStr = newStr
			return sStr
		}
	}
	var builder strings.Builder
	builder.WriteString(sStr)
	builder.WriteString(delimiter)
	builder.WriteString(newStr)
	return builder.String()
}

func CreateErrJson(code int, msg string) []byte {
	errMsg := map[string]interface{}{
		"code": code,
		"err":  msg,
	}
	jsonData, _ := json.Marshal(errMsg)
	return jsonData
}

// FormatString 处理字符串：超20位截取，不足20位补空格
func FormatString(input string, targetLength int) string {
	//const targetLength = 15

	// 将字符串转为 rune 切片，确保正确处理中文等多字节字符
	runes := []rune(input)

	if len(runes) >= targetLength {
		// 如果超过或等于20个字符，取前20个
		return string(runes[:targetLength])
	}

	// 如果不足20个字符，使用 fmt.Sprintf 的占位符功能补齐空格
	// %-20s 表示左对齐，宽度为20，不足补空格
	// 注意：Sprintf 处理补全时是基于字节的，所以要根据差值手动补全 rune
	padding := targetLength - len(runes)
	result := input
	for i := 0; i < padding; i++ {
		result += " "
	}
	return result
}

func ListToString(str []string) string {
	var bs string
	for _, tmpStr := range str {
		if strings.TrimSpace(tmpStr) != "" {
			if bs == "" {
				bs = tmpStr
			} else {
				bs = bs + "\r\n" + tmpStr
			}
		}
	}
	return bs
}

func SkipLine(s string) (string, bool) {
	s = strings.ToLower(strings.TrimSpace(s)) // 使用 TrimSpace 去除首尾空白字符
	if s == "" {                              // 空行直接跳过
		return s, true
	}
	if len(s) > 0 {
		// 如果本行第一个字符是#或!则跳过（注释行）
		if s[0] == '#' || s[0] == '!' {
			return s, true
		}
	}
	return s, false // 不是注释行或空行，不需要跳过
}

func MergeStringSetMaps(dst, src map[string]struct{}) { // 合并两个 map[string]struct{}
	for key := range src {
		dst[key] = struct{}{}
	}
}

func MapToStringSlice(m map[string]struct{}) []string { // map[string]struct{}转换为[]string
	result := make([]string, 0, len(m)) // 预分配容量提高性能
	for key := range m {
		result = append(result, key)
	}
	return result
}

func patternToRegex(p string) *regexp.Regexp {
	// 将通配符转为正则：点号转义，星号转 .*
	replacer := strings.NewReplacer(".", `\.`, "*", `.*`, "?", `.`)
	return regexp.MustCompile("^" + replacer.Replace(p) + "$")
}

func GenerateRandomRoute() string { // 生成随机字符路由 (a-z, A-Z, 0-9)
	const charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	const length = 8

	b := make([]byte, length)
	for i := range b {
		// 使用 crypto/rand 生成安全的随机索引
		n, _ := rand.Int(rand.Reader, big.NewInt(int64(len(charset))))
		b[i] = charset[n.Int64()]
	}
	return string(b)
}

//// GetHisCode 获取历史代码描述
//func GetHisCode(code int) string {
//	// 使用 map 存储映射关系
//	codes := map[int]string{
//		// -64-20 ~ -64-25 全局阻止查询类型
//		-89: "客户端规则 全局阻止查询类型",
//		-88: "客户端规则 全局阻止查询类型",
//		-87: "客户端规则 全局阻止查询类型",
//		-86: "客户端规则 全局阻止查询类型",
//		-85: "客户端规则 全局阻止查询类型",
//		-84: "客户端规则 全局阻止查询类型",
//		-77: "客户端规则 Hosts特殊改写",
//		-76: "客户端规则 Hosts特殊改写",
//		-75: "客户端规则 Hosts特殊改写",
//		-68: "客户端规则 自定义规则",
//		-67: "客户端规则 阻止查询类型",
//		-66: "客户端规则 全局黑名单",
//
//		-25: "禁止ANY记录查询",
//		-24: "禁止HTTPS记录查询",
//		-23: "禁止AAAA记录查询",
//		-22: "禁止A记录查询",
//		-21: "阻断列表",
//		-20: "客户端黑名单",
//		-13: "Hosts-None",
//		-12: "Hosts-Black",
//		-11: "Hosts-Blocked",
//		-8:  "不支持的查询类型",
//		-7:  "被禁止的查询类型",
//		-6:  "SERVFAIL错误",
//		-5:  "超时",
//		-2:  "域名黑名单",
//		-1:  "无状态",
//		1:   "转发",
//		2:   "缓存",
//		3:   "递归",
//		4:   "单规则改写",
//		5:   "漫游",
//		6:   "域前置",
//		7:   "Hosts",
//		8:   "外部Hosts",
//		11:  "HTTPSBypass",
//		14:  "HTTPS漫游",
//		15:  "PTR",
//		19:  "Hosts-Roam",
//		22:  "TXT",
//		25:  "实验性CNAME改写",
//
//		66: "客户端规则 缓存",
//		68: "客户端规则 单客户端改写",
//		69: "客户端规则 漫游",
//		70: "客户端规则 域前置",
//		71: "客户端规则 全局Hosts",
//		72: "客户端规则 全局外部Hosts",
//		75: "客户端规则 实验性HTTPS分流",
//		83: "客户端规则 Hosts特殊改写",
//	}
//
//	// 检查键是否存在
//	if desc, ok := codes[code]; ok {
//		return desc
//	}
//
//	return "未知代码" // 或者返回空字符串，取决于业务需求
//}

// GetHisCode 获取历史代码描述
func GetHisCode(code int) string {
	codes := map[int]string{
		// 格式：[前缀3位].[2汉字][5位英文]
		// 规则：不足5位英文的严格用半角空格补齐
		-89: "Cli.阻止Query",
		-88: "Cli.阻止Query",
		-87: "Cli.阻止Query",
		-86: "Cli.阻止Query",
		-85: "Cli.阻止Query",
		-84: "Cli.阻止Query",
		-77: "Cli.特制Hosts",
		-76: "Cli.特制Hosts",
		-75: "Cli.特制Hosts",
		-70: "Cli.超时Time",
		-68: "Cli.自定Rules",
		-67: "Cli.阻止Query",
		-66: "Cli.全黑Black",
		-25: "Den.禁止Any  ", // Any+2空格
		-24: "Den.禁止Https",
		-23: "Den.禁止Aaaa ", // Aaaa+1空格
		-22: "Den.禁止A    ", // A+4空格
		-21: "Den.阻断Lists",
		-20: "Cli.黑名Lists",
		-13: "Sta.空值None ", // None+1空格
		-12: "Sta.黑名Black",
		-11: "Sta.阻断Block",
		-8:  "Err.不支Type ", // Type+1空格
		-7:  "Err.被禁Type ", // Type+1空格
		-6:  "Err.失败Fail ", // Fail+1空格
		-5:  "Err.超时Time ", // Time+1空格
		-2:  "Dom.黑名Black",
		-1:  "Sta.无态State",

		1:  "Fwd.转发Relay",
		2:  "Cch.缓存Cache",
		3:  "Rec.递归Recur",
		4:  "Rwt.改写Rules",
		5:  "Rom.漫游Roam ", // Roam+1空格
		6:  "Frn.前置Front",
		7:  "Hst.本地Hosts",
		8:  "Hst.外部Hosts",
		11: "Byp.绕过Bypas", // Bypass截断为5位
		14: "Rom.安全Https",
		15: "Ptr.反向Ptr  ", // Ptr+2空格
		19: "Hst.漫游Hosts",
		22: "Txt.文本Txt  ", // Txt+2空格
		25: "Exp.改写Cname",
		65: "Cli.转发Relay",
		66: "Cli.缓存Cache",
		68: "Cli.改写Rules",
		69: "Cli.漫游Roam ", // Roam+1空格
		70: "Cli.前置Front",
		71: "Cli.本地Hosts",
		72: "Cli.外部Hosts",
		75: "Cli.实验Https",
		83: "Cli.特改Rules",
		89: "Cli.改写Cname",
	}
	// 检查键是否存在
	if desc, ok := codes[code]; ok {
		return desc
	}
	return "未知代码" + strconv.Itoa(code) // 或者返回空字符串，取决于业务需求
}

func AddStr(nSStr string, nTStr string) (nOStr string) {
	if nTStr == "" {
		nTStr = nSStr
	} else {
		nTStr = nTStr + "<br>" + nSStr
	}
	return nTStr
}
