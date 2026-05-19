package webctlserver

import (
	"GOGDNS/dnsconfig"
	"GOGDNS/dnsfunc"
	"GOGDNS/dnsserver"
	"GOGDNS/querydns"
	"GOGDNS/statistics"
	"GOGDNS/system"
	"GOGDNS/upstream"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/google/uuid"
	"github.com/miekg/dns"
)

type backPointJson struct {
	Str   string   `json:"str"`
	Dis   []bPoint `json:"dis"`
	Local bPoint   `json:"local"`
}

type bPoint struct {
	DNS    string `json:"dns"`
	Target string `json:"target"`
	Lat    string `json:"lat"`
	Lng    string `json:"lng"`
}

//type errMsg struct {
//	Err string `json:"err"`
//	Msg string `json:"msg"`
//}

func GetDnsInformation(cMod string, cDomainOrIP string, cType string, cClass string, cUpstreamDns string) (nInfo string) {
	// 2025-02-25 需要重写

	var tmpUpDns []string
	var tmpGetAllInfo string
	var tmpType uint64
	var tmpClass uint64
	var err error
	var wg sync.WaitGroup
	var tmpP = make(map[string]bPoint)
	var tmpPMutex sync.Mutex

	if cMod == "" {
		cMod = "0"
	}

	if cType == "" {
		cType = "1"
	}

	if cClass == "" {
		cClass = "1"
	}

	tmpType, err = strconv.ParseUint(cType, 10, 8)
	if err != nil {
		if tmpType = uint64(dns.StringToType[cType]); tmpType == 0 { // 非法type
			return `{"err":"1","msg":"非法Type"}`
		}
	} else {
		if dns.TypeToString[uint16(tmpType)] == "" {
			return `{"err":"1","msg":"非法Type"}`
		}
	}

	tmpClass, err = strconv.ParseUint(cClass, 10, 8)
	if err != nil {
		if tmpClass = uint64(dns.StringToClass[cClass]); tmpClass == 0 { // 非法Class
			return `{"err":"1","msg":"非法Class"}`
		}
	} else {
		if dns.ClassToString[uint16(tmpClass)] == "" {
			return `{"err":"1","msg":"非法Class"}`
		}
	}

	msg := buildDNSQuery(cDomainOrIP, uint16(tmpType)) // 自动补全域名末尾的 `.`
	// 进行污染探测 注:如果不使用污染探测功能则直接视为被污染 直接使用非标准53端口的上游dns服务器来请求数据
	PolluteGFW := upstream.IsPolluteGFWList(cDomainOrIP) // 使用GFWList方式鉴别污染
	PolluteBait := upstream.IsPolluteBait(msg, 2)        // 使用污染诱饵探测鉴别污染 dnsconfig.CfgPolluteBaitLevel=2
	PolluteIP := upstream.PolluteTestIP(msg, dnsconfig.DnsInternalList)
	if cUpstreamDns == "" { // 如果上游设置为空则使用程序设定的分组
		if PolluteGFW || PolluteBait || PolluteIP == 1 {
			// 被污染 使用标准53端口的上游DNS分组
			tmpUpDns = dnsconfig.DnsAbroadList //main.dnsAbroadList
		} else {
			// 未被污染 使用非标准端口的上游DNS分组
			tmpUpDns = dnsconfig.DnsInternalList //main.dnsInternalList
		}
	} else {
		// 这里返回的不关心数据是否污染
		tmpUpDns = strings.Split(cUpstreamDns, ",")
	}

	var tmpQueryDomain string
	if cDomainOrIP == "" {
		tmpQueryDomain = "<root>"
	} else {
		tmpQueryDomain = cDomainOrIP
	}

	// 2026-03-25 应转为JSON
	tmpGetAllInfo = system.AddStr("域名: "+tmpQueryDomain, tmpGetAllInfo)
	tmpGetAllInfo = system.AddStr("Type: "+dns.Type(uint16(tmpType)).String()+" ("+strconv.FormatUint(tmpType, 10)+")", tmpGetAllInfo)
	tmpGetAllInfo = system.AddStr("GFWList污染鉴别: "+Bool2YesNo(PolluteGFW), tmpGetAllInfo)
	tmpGetAllInfo = system.AddStr("污染诱饵鉴别: "+Bool2YesNo(PolluteBait), tmpGetAllInfo)
	tmpGetAllInfo = system.AddStr("污染IP鉴别: "+Int2State(PolluteIP), tmpGetAllInfo)
	switch cMod {
	case "0": // 一般测试 tmpUpDns里包含所有上游dns
		//fmt.Println(tmpUpDns)
	case "1": // CDN测试 tmpUpDns仅有一条上游dns循环获取数据
		//54.252.183.5 澳大利亚	190.216.56.107 阿根廷	195.46.39.39 德国
		//tmpUpDns = strings.Split("8.8.8.8,185.228.168.10:5353,208.67.222.222:5353,176.103.130.131:5353", ",") // 设定不同国家和地区的DNS
		tmpUpDns = strings.Split("8.8.8.8,101.101.101.101,208.67.222.222:443,114.114.114.114", ",") // 设定不同国家和地区的DNS
	case "2": // 内部查询
		tmpUpDns = []string{"Internal"}
	default:
		// 暂无
		tmpUpDns = []string{"127.0.0.1"}
	}

	if len(tmpUpDns) > 0 {
		for _, tDns := range tmpUpDns { // 上游DNS数
			wg.Add(1)
			go func(testDns string) {
				defer wg.Done()
				tmpBackInfo, tmpBackData, tmpBackIPList := getDNSData(cMod, testDns, cDomainOrIP, uint16(tmpType), uint16(tmpClass))
				getMapPoint(testDns, tmpBackIPList, tmpP, &tmpPMutex)
				tmpBackInfo = system.AddStr(strings.Replace(tmpBackData, "\n", "<br>", -1), tmpBackInfo)
				tmpGetAllInfo = system.AddStr(tmpBackInfo, tmpGetAllInfo)
			}(tDns)
		}
		wg.Wait()
	}

	return getDistance(tmpP, tmpGetAllInfo)
}

func Bool2YesNo(nABool bool) (bkStr string) {
	switch nABool {
	case false:
		bkStr = "<font color='Green'>NO</font>"
	case true:
		bkStr = "<font color='Red'>YES</font>"
	}
	return
}

func Int2State(nPollute int) (bkStr string) {
	// 0=未知
	// 1=受污染
	// 2=未受污染
	switch nPollute {
	case 0:
		bkStr = "<font color='Black'>未知</font>"
	case 1:
		bkStr = "<font color='Red'>YES</font>"
	case 2:
		bkStr = "<font color='Green'>NO</font>"
	}
	return
}

func getDistance(tmpP map[string]bPoint, tmpGetAllInfo string) string {
	// 获得本机IPv4地址
	var tmpLocal bPoint
	if dnsconfig.MainAutoIPv4Abroad != "" {
		lat, lng := statistics.GetSingleIPDistance(dnsconfig.MainAutoIPv4Abroad)
		tmpLocal.Lat = fmt.Sprintf("%v", lat)
		tmpLocal.Lng = fmt.Sprintf("%v", lng)
	}
	var ss []bPoint
	for reBuildJson := range tmpP {
		ss = append(ss, tmpP[reBuildJson])
	}
	var tt backPointJson
	tt.Str = tmpGetAllInfo
	tt.Local = tmpLocal
	tt.Dis = ss
	marshal, err := json.Marshal(tt)
	if err != nil {
		return ""
	}
	return string(marshal)
}

func getDNSData(testMod string, testDns string, cDomainName string, tmpType uint16, tmpClass uint16) (msgInfo string, msgData string, ipList string) {
	var tmpBackInfo string
	if strings.TrimSpace(testDns) == "" {
		tmpBackInfo = system.AddStr("未指定DNS", tmpBackInfo)
		return tmpBackInfo, "", ""
	}
	var tmpUpstreamInfo querydns.DNSUpstream
	tmpBackInfo = system.AddStr(strings.Repeat("=", 45), tmpBackInfo)
	switch testMod {
	case "0", "1": // 一般测试=0 CDN测试=1  tmpUpDns[tLoop])
		msg := buildDNSQuery(cDomainName, tmpType) // 自动补全域名末尾的 `.`
		msg.Question[0].Qclass = tmpClass
		tmpUpstreamInfo = querydns.DNSUpstream(upstream.DNSQueryUpstream(msg, []string{testDns}))
	case "2": // DEBUG测试
		//Internal
		tmpUpstreamInfo.UpstreamServer = "Internal"
		msg := dnsserver.InternalDNS(cDomainName, tmpType, tmpClass, []string{}, dnsserver.InternalBypass)
		if msg != nil {
			tmpUpstreamInfo.DnsData = msg
			tmpUpstreamInfo.RCode = msg.Rcode
		}
	default: // 未知的模式
		tmpBackInfo = system.AddStr("测试时发生错误: "+testDns, tmpBackInfo)
		return tmpBackInfo, "", ""
		//break
	}
	tmpBackInfo = system.AddStr("上游DNS: "+testDns, tmpBackInfo)
	//可能遭遇了超时
	switch tmpUpstreamInfo.Status { // 发生错误 1=超时 2=内容错误 3=数据错误
	case -2: // 数据错误
		tmpBackInfo = system.AddStr("状态["+strconv.Itoa(tmpUpstreamInfo.Status)+"]: Data Error", tmpBackInfo)
		return tmpBackInfo, "", ""
	case -1: // 超时
		tmpBackInfo = system.AddStr("状态[1]: 错误[查询超时]", tmpBackInfo)
		return tmpBackInfo, "", ""
	case 0: // 无错误\RCode 非 0
		tmpBackInfo = system.AddStr("状态 [0]: 正常", tmpBackInfo)
		if tmpUpstreamInfo.RCode != 0 {
			tmpBackInfo = system.AddStr("RCode Error:", tmpBackInfo)
		}
		// 检查 DnsData 是否为 nil
		if tmpUpstreamInfo.DnsData == nil {
			return tmpBackInfo, "", ""
		}
	}
	var tmpMsgIPList = system.ListToString(dnsfunc.GetRecordIP(tmpUpstreamInfo.DnsData.Answer))

	//if strings.TrimSpace(tmpMsgStr) == "" {
	//	return tmpBackInfo
	//}
	return tmpBackInfo, tmpUpstreamInfo.DnsData.String(), tmpMsgIPList
}

func getMapPoint(testDns string, ipList string, tmpP map[string]bPoint, mu *sync.Mutex) {
	var tmpIPList = strings.Split(ipList, "\r\n")
	if len(tmpIPList) > 0 {
		for _, tmpIL := range tmpIPList {
			var tmpC bPoint
			tmpLat, tmpLng := statistics.GetSingleIPDistance(tmpIL)
			if tmpLat == 0 || tmpLng == 0 {
				continue
			}
			//fmt.Println("调试:", "测距", tmpLat, tmpLng)
			// 检查 key 是否存在
			strLat := fmt.Sprintf("%v", tmpLat)
			strLng := fmt.Sprintf("%v", tmpLng)
			mu.Lock()
			_, ok := tmpP[strLat+","+strLng] // 根据 lng+lat 字符串判断
			if !ok {                         // 如果不存在，则添加 key-value 对
				tmpC = bPoint{
					DNS:    testDns,
					Target: tmpIL,
					Lat:    strLat,
					Lng:    strLng,
				}
				tmpP[strLat+","+strLng] = tmpC
			} else {
				var tmpDNS string
				var tmpIP string
				if strings.Contains(tmpP[strLat+","+strLng].DNS, testDns) {
					tmpDNS = tmpP[strLat+","+strLng].DNS
				} else {
					tmpDNS = tmpP[strLat+","+strLng].DNS + "<br>" + testDns
				}
				if strings.Contains(tmpP[strLat+","+strLng].Target, tmpIL) {
					tmpIP = tmpP[strLat+","+strLng].Target
				} else {
					tmpIP = tmpP[strLat+","+strLng].Target + "<br>" + tmpIL
				}
				tmpC = bPoint{
					DNS:    tmpDNS,
					Target: tmpIP,
					Lat:    strLat,
					Lng:    strLng,
				}
				tmpP[strLat+","+strLng] = tmpC
			}
			mu.Unlock()
		}
	}
}

type mJson struct {
	Status  bool   `json:"status"`
	Message string `json:"message"`
	Text    struct {
		Ip          string `json:"ip"`
		L           int64  `json:"l"` // l值取决于系统架构
		Chunzhen    string `json:"chunzhen"`
		Taobao      string `json:"taobao"`
		Ipip        string `json:"ipip"`
		Ip2Region   string `json:"ip2region"`
		Geolite     string `json:"geolite"`
		Dbip        string `json:"dbip"`
		IpDataCloud string `json:"ipDataCloud"`
	} `json:"text"`
}

// l值取决于系统架构
// 2024-09-02 GPT答案
// 在 Go 中，int 类型的大小依赖于系统架构（32 位或 64 位）。在您的 JSON 数据中，l 字段的值 3232235777 超出了 32 位整数的范围，因此 Go 无法将其解组为 int 类型。
// 要解决此问题，您可以将 l 字段的类型更改为 int64，因为 int64 可以容纳更大的整数。以下是一个示例结构体的定义：

func GetCookie() (getUUID string, getCookie string, err error) {
	url := "https://a.tool.lu/__tm.gif" // 替换为目标 URL
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return "", "", errors.New("未获取到读取数据所需的Cookie")
	}
	tmpUUID := uuid.New().String()                // 将 UUID 转换为字符串
	req.Header.Set("Cookie", "uuid="+tmpUUID+";") //req.Header.Set("Cookie", "uuid=ce037d86-f912-4e74-ba30-4224e0e1a5c9;")
	//"从:", "uuid="+str+";", "正在获取Cookie..."
	client := &http.Client{}
	resp, err := client.Do(req)
	if err != nil {
		return "", "", errors.New("未获取到读取数据所需的Cookie")
	}
	defer resp.Body.Close()
	// 获取 Set-Cookie 头部内容
	setCookie := resp.Header.Get("Set-Cookie")
	if setCookie == "" {
		return "", "", errors.New("未获取到读取数据所需的Cookie")
	}
	if resp.StatusCode == 200 {
		return tmpUUID, setCookie, nil
	} else {
		return "", "", errors.New("用于读取数据所需的API已失效")
	}
}

func GetHTTP(remoteIP string) string {
	tmpUUID, tmpCookie, err := GetCookie()
	if err != nil {
		return fmt.Sprintln("获取API数据失败!", err.Error())
	}
	url := "https://tool.lu/ip/ajax.html" // 替换为目标 URL
	payload := []byte("ip=" + remoteIP)   // 请求体内容

	req, err := http.NewRequest("POST", url, bytes.NewBuffer(payload))
	if err != nil {
		return fmt.Sprintln("创建请求失败:", err)
	}

	//fmt.Println("UUID:", tmpUUID, "Cookie:", tmpCookie)
	// 设置请求头
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8") // 设置内容类型

	//req.Header.Set("Cookie", "uuid=ce037d86-f912-4e74-ba30-4224e0e1a5c9; _session=%7B%22slim.flash%22%3A%5B%5D%7D; _access=ca58bd7428879e73f233f791cf5d08afbf7c6700a2c8655dd9db8e45178b8677")
	req.Header.Set("Cookie", "uuid="+tmpUUID+"; _session=%7B%22slim.flash%22%3A%5B%5D%7D; "+tmpCookie)

	req.Header.Set("Origin", "https://tool.lu")
	req.Header.Set("Referer", "https://tool.lu/ip/") // 设置 Referer 头
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36")
	//req.Header.Set("X-Requested-With", "XMLHttpRequest")

	client := &http.Client{}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Sprintln("请求失败:", err)
	}
	defer resp.Body.Close()
	tmpBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Sprintln("获取页面数据时发生错误:", err.Error())
	}
	if resp.StatusCode == 200 {

		var data mJson
		err := json.Unmarshal(tmpBody, &data)
		if err != nil {
			return fmt.Sprintln("编码json错误:", err.Error())
		}
		tmpBack := "高精归属定位: " + data.Text.IpDataCloud + "\r\n" +
			"纯真: " + data.Text.Chunzhen + "\r\n" +
			"ipip: " + data.Text.Ipip + "\r\n" +
			"淘宝: " + data.Text.Taobao + "\r\n" +
			"IP2REGION: " + data.Text.Ip2Region + "\r\n" +
			"GeoLite2: " + data.Text.Geolite + "\r\n" +
			"DbIp: " + data.Text.Dbip + "\r\n"
		return tmpBack
	} else {
		return fmt.Sprintln("获取页面数据时发生错误,响应状态:", resp.Status)
	}
}

func buildDNSQuery(nDomain string, nQueryType uint16) *dns.Msg { // 构造一个查询
	msg := new(dns.Msg)
	// 2025-12-20 是否添加RD=1标志需要视情况而定
	//msg.RecursionDesired = RecursionDesired        // RD 递归期望   1 = 期望递归(代理查询)
	msg.SetQuestion(dns.Fqdn(nDomain), nQueryType) // 自动补全域名末尾的 `.`
	//if dnsconfig.CfgDnssecLevel > 0 {              // DNSSEC_OPEN_LEVEL 设置DNSSEC验证级别 0=禁用DNSSEC,1=信任上游,2=本地验证
	//	// 添加DNSSEC支持
	//	msg.SetEdns0(4096, true) // 启用EDNS0并设置DO位
	//}
	return msg
}
