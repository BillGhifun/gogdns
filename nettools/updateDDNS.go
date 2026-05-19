package nettools

import (
	"GOGDNS/dnsconfig"
	"context"
	"time"
)

// ///////////////////////////DDNS/////////////////////////////////

// ddnsTicker 管理DDNS更新定时器的生命周期
var ddnsTicker struct {
	ticker *time.Ticker
	cancel context.CancelFunc
	done   chan struct{}
}

var Already bool

func AutoUpdateDDNS() { // 自动更新DDNS
	if len(dnsconfig.CfgDDNSAutoURL) == 0 { // 未设置DDNS
		return
	}
	if dnsconfig.CfgDdnsAutoTime == 0 { // 0=不自动更新
		return
	}

	interval := 3600 * time.Second
	if dnsconfig.CfgDdnsAutoTime > 60 && dnsconfig.CfgDdnsAutoTime < 86400 {
		interval = time.Duration(dnsconfig.CfgDdnsAutoTime) * time.Second
	}

	if Already {
		// 已在运行，仅重置间隔
		if ddnsTicker.ticker != nil {
			ddnsTicker.ticker.Reset(interval)
		}
		return
	}
	Already = true

	ctx, cancel := context.WithCancel(context.Background())
	ddnsTicker.ticker = time.NewTicker(interval)
	ddnsTicker.cancel = cancel
	ddnsTicker.done = make(chan struct{})
	go func() {
		defer close(ddnsTicker.done)
		defer ddnsTicker.ticker.Stop()
		for {
			select {
			case <-ddnsTicker.ticker.C:
				if len(dnsconfig.CfgDDNSAutoURL) > 0 {
					// 应该先获取公网ip
					GetAbroadIP(0) // 0=Ipv4 1=ipv6
					GetAbroadIP(1) // 0=Ipv4 1=ipv6
					// 然后再更新ddns
					UpdateDDNS()
				}
			case <-ctx.Done():
				return
			}
		}
	}()
}

// StopDDNSTicker 停止DDNS更新定时器并等待 goroutine 退出
func StopDDNSTicker() {
	if ddnsTicker.cancel != nil {
		ddnsTicker.cancel()
		<-ddnsTicker.done
		ddnsTicker.cancel = nil
	}
	Already = false
}
