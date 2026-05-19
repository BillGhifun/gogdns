package dnscachedata

import (
	"GOGDNS/dnsconfig"
	"GOGDNS/system"
	"context"
	"fmt"
	"time"
)

// ///////////////////////////清理陈旧缓存/////////////////////////////////

var cleanupOldCache *time.Ticker // 创建一个定时器 采样间隔
var cleanupCancel context.CancelFunc
var cleanupDone chan struct{}

var Already bool

func nextHour() time.Duration { // 返回距离下一个整点小时的时间差
	now := time.Now()
	return time.Date(now.Year(), now.Month(), now.Day(), now.Hour()+1, 0, 0, 0, now.Location()).Sub(now)
}

func AutoCleanupCache() { // 自动清理缓存
	if Already { // 如果已经启动计时器则重启程序时不再启用新的计时器
		return
	}
	Already = true
	if cleanupOldCache != nil {
		cleanupOldCache.Stop()
	}
	ctx, cancel := context.WithCancel(context.Background())
	cleanupCancel = cancel
	cleanupOldCache = time.NewTicker(nextHour())
	cleanupDone = make(chan struct{})
	go func() {
		defer close(cleanupDone)
		defer cleanupOldCache.Stop()
		for {
			select {
			case <-cleanupOldCache.C:
				if uint8(time.Now().Hour()) == 1 { // 凌晨1点清理陈旧缓存
					CleanupCache()
				}
				cleanupOldCache.Reset(nextHour())
			case <-ctx.Done():
				return
			}
		}
	}()
}

func StopAutoCleanupCache() {
	if cleanupCancel != nil {
		cleanupCancel()
		<-cleanupDone // 等待 goroutine 退出
		cleanupCancel = nil
	}
	Already = false
}

func CleanupCache() { // 清理超过 dnsconfig.CfgCacheDatabaseDel 时间的无用缓存数据
	var tmpNowTime int64
	tmpNowTime = time.Now().Unix()
	originalCount := 0
	clearedCount := 0
	MainCache.Range(func(key, value interface{}) bool {
		originalCount++
		if cacheData, ok := value.(*DNSCache); ok {
			if tmpNowTime-cacheData.QueryTime > dnsconfig.CfgCacheDatabaseDel { // 一个星期=604800秒
				MainCache.Delete(key)
				clearedCount++
			}
		}
		return true // 继续遍历
	})
	system.DNSLog.Info(fmt.Sprintf("清理陈旧缓存%d个，%d -> %d", clearedCount, originalCount, originalCount-clearedCount))
}

func ClearCache() { // 清空现有缓存
	MainCache.Range(func(key, value interface{}) bool {
		MainCache.Delete(key)
		return true
	})
}
