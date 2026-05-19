package nettools

import (
	"GOGDNS/dnsconfig"
	"GOGDNS/system"
	"fmt"
	"regexp"
	"time"
)

func GetAbroadIP(bIPType int) HtmlFat { //获取外网IP地址
	var dnsTestUrl string
	var tmpHTML HtmlFat
	tmpGetURL := NewGetURL()
	switch bIPType {
	case 0: // IPv4
		//dnsTestUrl = "https://ipv4.netarm.com"
		dnsTestUrl = dnsconfig.CfgGetIPv4 // "https://ipv4.seeip.org"
		tmpGetURL.UseNet = "tcp4"
	case 1: // IPv6
		//dnsTestUrl = "https://ipv6.netarm.com"
		dnsTestUrl = dnsconfig.CfgGetIPv6 // "https://ipv6.seeip.org"
		tmpGetURL.UseNet = "tcp6"
	}
	tmpGetURL.AllTimeout = 6 * time.Second
	requestClient, err := tmpGetURL.CreateUrlRequest()
	if err != nil {
		return tmpHTML
	}
	tmpHTML = tmpGetURL.DoURLRequest(requestClient, dnsTestUrl)
	if tmpHTML.Error != nil {
		switch bIPType {
		case 0: // IPv4
			system.DNSLog.Error(fmt.Sprintf("获得公网IPv4时错误:(" + tmpHTML.Error.Error() + ")"))
		case 1: // IPv6
			system.DNSLog.Error(fmt.Sprintf("获得公网IPv6时错误:(" + tmpHTML.Error.Error() + ")"))
		}
		return tmpHTML
	}

	// 得到公网IP: mainIpAbroad
	var tmpStr string
	tmpStr = string(tmpHTML.HTML)

	// 因为有些网站不是直接返回干净的ip地址导致提取失败，但一般都会返回较短的json其中包含ip地址，json结构虽然不固定，但是可以按正则提取
	// 尝试从响应中提取IP地址
	extractedIP := extractIPFromResponse(tmpStr, bIPType)
	if extractedIP != "" {
		tmpStr = extractedIP
	} else {
		var tmpErr string
		switch bIPType {
		case 0: // IPv4
			tmpErr = "获得公网IPv4时错误: 无法提取有效的IP地址"
		case 1: // IPv6
			tmpErr = "获得公网IPv6时错误: 无法提取有效的IP地址"
		}
		system.DNSLog.Error(tmpErr)
		return HtmlFat{
			HTML:       []byte(""),
			StatusCode: 0,
			Error:      fmt.Errorf(tmpErr),
		}
	}

	//sFat.HTML = tmpHTML.HTML //MainIpAbroad
	if system.IsIPv4(tmpStr) {
		system.DNSLog.Info(fmt.Sprintf("LocalIPv4: " + tmpStr))
		dnsconfig.MainAutoIPv4Abroad = tmpStr
	} else {
		if system.IsIPv6(tmpStr) {
			system.DNSLog.Info(fmt.Sprintf("LocalIPv6: [" + tmpStr + "]"))
			dnsconfig.MainAutoIPv6Abroad = tmpStr
		} else {
			system.DNSLog.Info(fmt.Sprintf("获得公网IP时返回数据不正确,请确定" + dnsTestUrl + "可以正常访问")) //MainIpAbroad
		}
	}
	return tmpHTML

	//https://ipv4.netarm.com/
	//http://myexternalip.com/raw
	//https://ip.netarm.com/
}

// extractIPFromResponse 从响应中提取IP地址
func extractIPFromResponse(response string, ipType int) string {
	var ipPattern *regexp.Regexp

	if ipType == 0 { // IPv4
		// 匹配IPv4地址: xxx.xxx.xxx.xxx
		ipPattern = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b`)
	} else { // IPv6
		// 匹配IPv6地址（简化版，匹配常见的格式）
		ipPattern = regexp.MustCompile(`(?i)(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:){1,7}:|(?:[0-9a-f]{1,4}:){1,6}:[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:){1,5}(?::[0-9a-f]{1,4}){1,2}|(?:[0-9a-f]{1,4}:){1,4}(?::[0-9a-f]{1,4}){1,3}|(?:[0-9a-f]{1,4}:){1,3}(?::[0-9a-f]{1,4}){1,4}|(?:[0-9a-f]{1,4}:){1,2}(?::[0-9a-f]{1,4}){1,5}|[0-9a-f]{1,4}:(?::[0-9a-f]{1,4}){1,6}|:(?::[0-9a-f]{1,4}){1,7}|::(?:[fF]{4}:)?(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)|(?:[0-9a-f]{1,4}:){1,4}:(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)`)
	}

	matches := ipPattern.FindString(response)
	return matches
}
