package webctlserver

import (
	"GOGDNS/database"
	"GOGDNS/system"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os/exec"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"
)

// 使用 RWMutex 保护全局切片，防止并发读写冲突
var (
	TableArp  []*STable
	TableIPv6 []*STable
	tableMu   sync.RWMutex
)

type STable struct {
	IP     string `json:"ip"`
	MAC    string `json:"mac"`
	Vendor string `json:"vendor"`
	Name   string `json:"name"`
	Type   int    `json:"type"`
}

// 提取通用的命令执行逻辑
func runCommand(name string, arg ...string) ([]byte, error) {
	return exec.Command(name, arg...).Output()
}

func GetArp4(osType int, refresh bool) {
	tableMu.Lock()
	defer tableMu.Unlock()

	if refresh && osType == 1 {
		runCommand("ip", "-4", "neigh", "flush", "all")
	} else if refresh {
		runCommand("netsh", "interface", "ip", "delete", "arpcache")
	}

	var cmdData []byte
	var err error
	if osType == 1 {
		cmdData, err = runCommand("ip", "-4", "neigh", "show")
	} else {
		cmdData, err = runCommand("arp", "-a")
	}

	if err != nil {
		system.DNSLog.Error(fmt.Sprintf("获取ARP4表失败: %s", err))
		return
	}

	TableArp = nil
	lines := strings.Split(string(cmdData), "\n")
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}

		var tmpIP, tmpMAC string
		if osType == 1 {
			// Linux (ip -4 neigh show) 格式解析
			// 例子: 192.168.1.1 dev br-lan lladdr 2c:b2:1a:56:08:c3 ...
			if len(fields) < 5 || fields[3] != "lladdr" {
				continue
			}
			tmpIP = fields[0]
			tmpMAC = fields[4]
		} else {
			// Windows (arp -a) 格式解析
			tmpIP = fields[0]
			tmpMAC = strings.ReplaceAll(fields[1], "-", ":")
		}

		ipParse := net.ParseIP(tmpIP)
		if ipParse == nil || !system.IsIPv4(tmpIP) {
			continue
		}

		// 这里的过滤逻辑要小心，192.168.x.x 属于私有地址，但 IsGlobalUnicast 会返回 true。
		// 如果保留局域网设备，保留此逻辑即可。
		if ipParse.IsGlobalUnicast() && ipParse.To4()[3] != 255 {
			TableArp = append(TableArp, &STable{
				IP:   tmpIP,
				MAC:  tmpMAC,
				Type: 1,
			})
		}
	}
}

func GetArp6(osType int, refresh bool) {
	tableMu.Lock()
	defer tableMu.Unlock()

	if refresh {
		if osType == 1 {
			runCommand("ip", "-6", "neigh", "flush", "all")
		} else {
			runCommand("netsh", "interface", "ipv6", "delete", "neighbors", "all")
		}
	}

	var cmdData []byte
	var err error
	if osType == 1 {
		cmdData, err = runCommand("ip", "-6", "neigh", "show")
	} else {
		cmdData, err = runCommand("netsh", "interface", "ipv6", "show", "neighbors")
	}

	if err != nil {
		system.DNSLog.Error(fmt.Sprintf("获取ARP6表失败: %s", err))
		return
	}

	TableIPv6 = nil
	lines := strings.Split(string(cmdData), "\n")
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}

		tmpIP := fields[0]
		var tmpMAC string
		if osType == 1 {
			if len(fields) < 5 {
				continue
			}
			tmpMAC = fields[4]
		} else {
			tmpMAC = strings.ReplaceAll(fields[1], "-", ":")
		}

		ipParse := net.ParseIP(tmpIP)
		if ipParse == nil || !system.IsIPv6(tmpIP) || ipParse.IsMulticast() {
			continue
		}

		//if strings.HasPrefix(tmpIP, "fe80::") || strings.HasPrefix(tmpIP, "2408:") {
		// 匹配链路本地地址或公网地址 (2000::/3)
		if strings.HasPrefix(tmpIP, "fe80::") || (len(tmpIP) > 0 && tmpIP[0] == '2') {
			if tmpMAC == "00:00:00:00:00:00" {
				tmpMAC = "Unknown"
			}
			TableIPv6 = append(TableIPv6, &STable{
				IP:   tmpIP,
				MAC:  tmpMAC,
				Type: 1,
			})
		}
	}
}

func GetARPTable(arpType int, refresh bool) string {
	// 1. 获取基础数据
	if arpType == 0 {
		if refresh || len(TableArp) == 0 {
			GetArp4(system.OSType, refresh)
		}
	} else {
		if refresh || len(TableIPv6) == 0 {
			GetArp6(system.OSType, refresh)
		}
	}

	// 准备并发环境
	tableMu.Lock() // 获取锁，准备修改 Vendor 和 Name
	defer tableMu.Unlock()

	var targetTable []*STable
	if arpType == 0 {
		targetTable = TableArp
	} else {
		targetTable = TableIPv6
	}

	if len(targetTable) == 0 {
		return `{"err":"1","msg":"没有数据"}`
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancel()

	var wg sync.WaitGroup
	isDBInit := isDatabaseValid()

	// 并发处理 Vendor 和反向 DNS 查询
	for i := range targetTable {
		// 处理 Vendor (同步处理，内存操作很快)
		if targetTable[i].Vendor == "" {
			if isDBInit {
				vendor := database.SearchMACVendor(targetTable[i].MAC)
				if vendor != "" {
					targetTable[i].Vendor = vendor
				} else {
					targetTable[i].Vendor = "NONE"
				}
			} else {
				targetTable[i].Vendor = "NONE"
			}
		}

		// 处理反向解析 (异步处理)
		if targetTable[i].Name == "" {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				resolver := net.Resolver{
					PreferGo: true,
					Dial:     (&net.Dialer{Timeout: 1800 * time.Millisecond}).DialContext,
				}
				ptr, err := resolver.LookupAddr(ctx, targetTable[idx].IP)
				if err != nil || len(ptr) == 0 {
					targetTable[idx].Name = "NONE"
					return
				}

				targetTable[idx].Name = strings.Join(ptr, ",")
			}(i)
		}
	}

	// 等待所有协程完成或超时
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-ctx.Done():
		// 超时后，未完成的 Name 会保持为空或原值
	}

	// 排序
	sort.Slice(targetTable, func(i, j int) bool {
		return bytesCompare(net.ParseIP(targetTable[i].IP), net.ParseIP(targetTable[j].IP)) < 0
	})

	// 序列化
	tmpMarshal, _ := json.Marshal(targetTable)
	return string(tmpMarshal)
}

func isDatabaseValid() bool {
	v := reflect.ValueOf(database.MainMACDatabase)
	return v.IsValid() && !(v.Kind() == reflect.Ptr && v.IsNil())
}

func bytesCompare(ip1, ip2 net.IP) int {
	return bytes.Compare(ip1.To16(), ip2.To16())
}
