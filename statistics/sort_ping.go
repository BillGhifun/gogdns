package statistics

import (
	"GOGDNS/system"
	"sort"
	"sync"
	"time"

	"github.com/go-ping/ping"
)

// 按IP的Ping值排序IP列表

// 用法
// var dList []string
// dList = append(dList, "1.1.1.1", "192.168.0.1", "154.40.54.135", "185.255.122.62")
// letPing(dList)

type sortPingInfo struct {
	ip   string
	time int64 // ping时间
}

func Ping(nString []string, pingTimeout int64) (bIpList []string) {
	var bPingList []sortPingInfo
	var mu sync.Mutex // 使用互斥锁保护共享数据

	// 限制并发数，避免创建过多goroutine
	const maxConcurrency = 50
	semaphore := make(chan struct{}, maxConcurrency)

	var wg sync.WaitGroup
	for _, ip := range nString {
		wg.Add(1)
		go func(cIp string) {
			defer wg.Done()
			semaphore <- struct{}{}        // 获取信号量
			defer func() { <-semaphore }() // 释放信号量

			tKey, tValue := ServerPing(cIp, pingTimeout)
			mu.Lock()
			bPingList = append(bPingList, sortPingInfo{ip: tKey, time: tValue})
			mu.Unlock()
		}(ip)
	}
	wg.Wait()

	return sortPingList(bPingList)
}

func ServerPing(ip string, timeout int64) (nIp string, nTime int64) {
	if !system.IsIPv4(ip) && !system.IsIPv6(ip) { // 不是IPv4也不是IPv6
		return ip, 999999
	}
	tmpPing, err := ping.NewPinger(ip)
	if err != nil {
		return ip, 999999
	}
	tmpPing.Count = 1
	tmpPing.Timeout = time.Millisecond * time.Duration(timeout) //cfgPingTimeout
	tmpPing.SetPrivileged(true)                                 // windows需要设置
	err = tmpPing.Run()
	if err != nil {
		return ip, 999999
	} // blocks until finished
	stats := tmpPing.Statistics()
	if stats.PacketsRecv >= 1 { // 有数据包判定ip为可用 PacketsRecv是接收到的数据包数
		//latency = float64(stats.AvgRtt)// 延迟
		//jitter = float64(stats.StdDevRtt)// 标准的往返总时间
		nTime = stats.Rtts[0].Microseconds()
	} else {
		nTime = 999999
	}
	return ip, nTime
}

func sortPingList(nList []sortPingInfo) (bList []string) {
	sort.SliceStable(nList, func(i, j int) bool { // 从小到大排序(稳定排序)
		if nList[i].time < nList[j].time {
			return true
		}
		return false
	})
	var tmpList []string
	for m := range nList {
		tmpList = append(tmpList, nList[m].ip)
	}
	return tmpList
}
