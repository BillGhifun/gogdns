package statistics

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

var CountQuery uint64 // 实时请求计数器
var PeakCount uint64  // 历史最高请求峰值
var PeakTime string   // 峰值发生时间
var AlreadyStart bool // 标记是否已启动

// countTicker 管理每秒QPS采样定时器的生命周期
var countTicker struct {
	ticker *time.Ticker
	cancel context.CancelFunc
	done   chan struct{}
}

// QPSTracker 用于跟踪最近 60 秒的 QPS 数据
type QPSTracker struct {
	mu      sync.RWMutex
	window  [60]uint64 // 固定 60 秒窗口
	index   int        // 当前写入位置 (0-59)
	lastSec int64      // 上次更新的秒数，用于检测跨秒
}

var QPSData = &QPSTracker{
	lastSec: time.Now().Unix(),
}

// GetQPSWindow 返回最近 60 秒的 QPS 数据（线程安全）
func (q *QPSTracker) GetQPSWindow() ([60]uint64, int) {
	q.mu.RLock()
	defer q.mu.RUnlock()
	return q.window, q.index
}

func initCountScheduler() { // 初始化定时器 每秒请求峰值
	if AlreadyStart {
		return
	}
	AlreadyStart = true
	ctx, cancel := context.WithCancel(context.Background())
	countTicker.ticker = time.NewTicker(1 * time.Second)
	countTicker.cancel = cancel
	countTicker.done = make(chan struct{})
	go func() {
		defer close(countTicker.done)
		defer countTicker.ticker.Stop()
		for {
			select {
			case <-countTicker.ticker.C:
				// 使用原子交换：读取当前值并瞬间清零，确保高并发下不丢计数
				currentCount := atomic.SwapUint64(&CountQuery, 0)

				// 更新 60 秒滚动窗口
				nowSec := time.Now().Unix()
				QPSData.mu.Lock()
				if nowSec-QPSData.lastSec >= 1 {
					QPSData.index = (QPSData.index + 1) % 60
					QPSData.window[QPSData.index] = currentCount
					QPSData.lastSec = nowSec
				}
				QPSData.mu.Unlock()

				// 只有在真的打破纪录时，才进行后续逻辑
				if currentCount > PeakCount {
					PeakCount = currentCount
					PeakTime = time.Now().Format("2006-01-02 15:04:05")
				}
			case <-ctx.Done():
				return
			}
		}
	}()
}

// StopCountScheduler 停止每秒QPS采样定时器并等待 goroutine 退出
func StopCountScheduler() {
	if countTicker.cancel != nil {
		countTicker.cancel()
		<-countTicker.done
		countTicker.cancel = nil
	}
	AlreadyStart = false
}
