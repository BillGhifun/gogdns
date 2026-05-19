package webctlserver

import (
	"GOGDNS/dnscachedata"
	"GOGDNS/dnsconfig"
	"GOGDNS/nettools"
	"GOGDNS/statistics"
	"GOGDNS/system"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/labstack/echo/v4"
)

type cs struct { // countStatus 不经常更新的值
	Name  string `json:"name"`
	Value string `json:"value"`
}

type xt struct { // countStatus 不经常更新的值
	Name  string `json:"name"`
	Value string `json:"value"`
}

type webChart struct {
	Labels   []string `json:"labels"`
	Datasets []struct {
		//Data            []string `json:"data"`
		Data            []int    `json:"data"`
		BackgroundColor []string `json:"backgroundColor"`
	} `json:"datasets"`
}

func counterStatus(c echo.Context) error { // 返回各项请求计数值
	return c.String(http.StatusOK, statistics.GetCounterJson())
}

func serverTime(c echo.Context) error { // 返回当前服务器时间与当前的请求协程数
	var tmpXT []xt
	pCount, pTime := getPeakData()
	// 协程数实时监控 性能实时监控
	tmpXT = append(tmpXT, xt{"SERVER_TIME", time.Now().Format("2006-01-02 15:04:05")})
	// 使用 LoadUint64 安全读取，FormatUint 转换速度比 Itoa 快
	tmpXT = append(tmpXT, xt{"COROUTINE_COUNT", strconv.FormatUint(atomic.LoadUint64(&statistics.CountQuery), 10)})
	tmpXT = append(tmpXT, xt{"MAIN_ELAPSED_TIME", system.FriendlyTimeFormat(time.Unix(dnsconfig.MainMonitorLoadTime, 0), time.Unix(time.Now().Unix(), 0))}) // 运行时间
	tmpXT = append(tmpXT, xt{"MONITOR_LOAD_TIME", time.Unix(dnsconfig.MainMonitorLoadTime, 0).Format("2006-01-02 15:04:05")})                               // 监控加载时间
	tmpXT = append(tmpXT, xt{"PEAK_COUNT", pCount})                                                                                                         // 获得请求峰值时的协程数
	tmpXT = append(tmpXT, xt{"PEAK_TIME", pTime})                                                                                                           // 获得请求峰值时的时间
	backJsonTXT, err := json.Marshal(tmpXT)
	if err != nil {
		return c.String(http.StatusOK, "[]") // 即使序列化失败，也返回一个代表空数组的字符串，防止接收端报错
	}
	if string(backJsonTXT) == "null" {
		return c.String(http.StatusOK, "[]") // 成功时，确保如果是 nil 切片也返回 "[]" 而不是 "null"
	}
	return c.String(http.StatusOK, string(backJsonTXT))
}

func countChart(c echo.Context) error { // 返回可视化统计圆环与进度条
	// 创建一个 csChart 实例
	tmpChart := webChart{
		Labels: []string{"直接转发", "解决污染", "改写", "缓存提取", "CDN优选", "阻止", "阻断", "错误"},
		Datasets: []struct {
			Data            []int    `json:"data"`
			BackgroundColor []string `json:"backgroundColor"`
		}{
			{
				Data:            statistics.GetCountIntArray(),
				BackgroundColor: []string{"orange", "green", "#00FA9A", "#32CD32", "#7FE817", "gray", "purple", "red"},
			},
		},
	}
	backJsonTXT, err := json.Marshal(tmpChart)
	if err != nil {
		return c.String(http.StatusOK, "[]") // 即使序列化失败，也返回一个代表空数组的字符串，防止接收端报错
	}
	if string(backJsonTXT) == "null" {
		return c.String(http.StatusOK, "[]") // 成功时，确保如果是 nil 切片也返回 "[]" 而不是 "null"
	}
	return c.String(http.StatusOK, string(backJsonTXT))
}

func serverStatus(c echo.Context) error {
	var tmpCS []cs
	cacheCount, memoryCount := dnscachedata.GetCacheCount()                                                 // 2026-01-10 以后要 dnscachedata.GetCacheCount() 减负
	tmpCS = append(tmpCS, cs{"QUERY_CacheDic", strconv.Itoa(cacheCount)})                                   // 缓存数量 先用queryCache 等以后再用数据库
	tmpCS = append(tmpCS, cs{"QUERY_CacheUsage", strconv.Itoa(memoryCount)})                                // 缓存占用内存大小
	tmpCS = append(tmpCS, cs{"MAIN_VERSION_STRING", system.GetVersion()})                                   // 版本信息
	tmpCS = append(tmpCS, cs{"MAIN_SERVICE_QUERY_PORT_UDP", strings.Join(dnsconfig.ServerListUDP, "<br>")}) // DNS UDP端口号
	tmpCS = append(tmpCS, cs{"MAIN_SERVICE_QUERY_PORT_TCP", strings.Join(dnsconfig.ServerListTCP, "<br>")}) // DNS TCP端口号
	tmpCS = append(tmpCS, cs{"MAIN_SERVICE_QUERY_PORT_DOT", strings.Join(dnsconfig.ServerListDoT, "<br>")})
	tmpCS = append(tmpCS, cs{"MAIN_SERVICE_QUERY_PORT_DOH", getDoHURL()})
	tmpCS = append(tmpCS, cs{"MAIN_SERVICE_QUERY_PORT_DOQ", strings.Join(dnsconfig.ServerListDoQ, "<br>")})
	tmpCS = append(tmpCS, cs{"MAIN_MONITOR_WEB_HTTP_ADDR", dnsconfig.CfgHttpAddr})                  // DNS WEB控制台HTTP服务地址
	tmpCS = append(tmpCS, cs{"MAIN_MONITOR_WEB_HTTPS_ADDR", dnsconfig.CfgHttpsAddr})                // DNS WEB控制台HTTPS服务地址
	tmpCS = append(tmpCS, cs{"MAIN_MONITOR_WEB_HTTP3_ADDR", dnsconfig.CfgHttp3Addr})                // DNS WEB控制台HTTP3服务地址
	tmpCS = append(tmpCS, cs{"MAIN_ROAM_WEB_API", dnsconfig.CfgRoamWEBAPI})                         // Roam插件的API MAIN_ROAM_WEB_API
	tmpCS = append(tmpCS, cs{"MAIN_IP_INTERNAL", strings.Join(nettools.GetLoopBackAddr(), "<br>")}) // 服务器使用的本地地址
	tmpCS = append(tmpCS, cs{"MAIN_IP_ABROAD", strings.Join(getAllAbroadIP(), "<br>")})             // 公网IP地址 getAllAbroadIP
	tmpCS = append(tmpCS, cs{"MAIN_IP_WRITETURN", getRomaIP()})                                     // 漫游IP
	tmpCS = append(tmpCS, cs{"MAIN_SYSTEM_OS", system.OSVersion})                                   // 系统
	tmpCS = append(tmpCS, cs{"MAIN_SYSTEM_DOCKER", string(system.DockerInfo)})                      // Docker
	tmpCS = append(tmpCS, cs{"MAIN_POWERED_BY", "BillGhifun"})                                      // Powered By
	backJsonTXT, err := json.Marshal(tmpCS)
	if err != nil {
		return c.String(http.StatusOK, string(backJsonTXT)) //err.Error()
	}
	return c.String(http.StatusOK, string(backJsonTXT))
}

// SystemConfig 系统配置结构体
type SystemConfig struct {
	LogLevel int8 `json:"log_level"` // 日志级别
}

func getSystemConfig(c echo.Context) error {
	config := SystemConfig{
		LogLevel: dnsconfig.CfgLogLevel,
	}
	return c.JSON(http.StatusOK, config)
}

// ============ QPS 趋势 API ============
// QPS 数据池化结构（用于 sync.Pool）
type qpsDataPoolItem struct {
	Labels    []string
	QPSValues []uint64
}

// 预分配容量常量
const qpsDataCapacity = 60

// 使用 sync.Pool 复用数据结构，减少内存分配和 GC 压力
var qpsDataPool = sync.Pool{
	New: func() interface{} {
		return &qpsDataPoolItem{
			Labels:    make([]string, 0, qpsDataCapacity),
			QPSValues: make([]uint64, 0, qpsDataCapacity),
		}
	},
}

// 从池中获取 QPS 数据容器
func getQPSDataFromPool() *qpsDataPoolItem {
	return qpsDataPool.Get().(*qpsDataPoolItem)
}

// 归还 QPS 数据容器到池中（并重置长度）
func putQPSDataToPool(data *qpsDataPoolItem) {
	data.Labels = data.Labels[:0]       // 重置长度但保留容量
	data.QPSValues = data.QPSValues[:0] // 重置长度但保留容量
	qpsDataPool.Put(data)
}

type QPSTrendResponse struct {
	Code    int      `json:"code"`
	Message string   `json:"message"`
	Data    QPSTrend `json:"data"`
}

type QPSTrend struct {
	Labels    []string `json:"labels"`     // 时间标签（如 "14:32:15"）
	QPSValues []uint64 `json:"qps_values"` // QPS 值
	MaxQPS    uint64   `json:"max_qps"`    // 60 秒内最大值
	AvgQPS    float64  `json:"avg_qps"`    // 60 秒内平均值
	PeakQPS   uint64   `json:"peak_qps"`   // 历史峰值
}

func getQPSTrend(c echo.Context) error {
	window, currentIndex := statistics.QPSData.GetQPSWindow()

	// 从对象池获取复用的数据结构（零内存分配）
	pooledData := getQPSDataFromPool()
	defer putQPSDataToPool(pooledData) // 函数返回时归还到池中

	// 预分配容量并追加数据（避免重新分配）
	labels := append(pooledData.Labels, make([]string, qpsDataCapacity)...)
	qpsValues := append(pooledData.QPSValues, make([]uint64, qpsDataCapacity)...)
	var total uint64 = 0
	var maxQPS uint64 = 0

	now := time.Now()
	baseTime := now.Add(time.Duration(-59) * time.Second) // 60 秒前的时间

	for i := 0; i < 60; i++ {
		// 计算索引：从当前索引的下一个开始（最旧的）
		idx := (currentIndex + 1 + i) % 60
		qpsValues[i] = window[idx]

		// 计算时间点（i=0 是 60 秒前，i=59 是刚刚）
		labelTime := baseTime.Add(time.Duration(i) * time.Second)
		labels[i] = labelTime.Format("15:04:05")

		total += qpsValues[i]
		if qpsValues[i] > maxQPS {
			maxQPS = qpsValues[i]
		}
	}

	avgQPS := float64(total) / 60.0
	peakCount := atomic.LoadUint64(&statistics.PeakCount)

	return c.JSON(http.StatusOK, QPSTrendResponse{
		Code:    200,
		Message: "success",
		Data: QPSTrend{
			Labels:    labels,
			QPSValues: qpsValues,
			MaxQPS:    maxQPS,
			AvgQPS:    avgQPS,
			PeakQPS:   peakCount,
		},
	})
}
