package statistics

import (
	"GOGDNS/dnscachedata"
	"GOGDNS/dnsconfig"
	"GOGDNS/system"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ip2location/ip2location-go"
	"github.com/oschwald/geoip2-golang"
)

// 统一的统计结构
// 使用 sync.Map 消除全局锁竞争，每个客户端独立操作无需互相阻塞

// type ClientData struct {
// 	QueryCount   uint64           `json:"count"`         // 当前小时查询计数
// 	Country      string           `json:"country"`       // 国家信息
// 	AvgTime      float64          `json:"avg_time"`      // 当前小时查询计数
// 	HourlyCounts map[uint8]uint64 `json:"hourly_counts"` // 历史小时计数
// }

type ClientData struct {
	QueryCount    uint64     `json:"count"`          // 总查询计数
	BlockedCount  uint64     `json:"blocked_count"`  // 总屏蔽计数
	Country       string     `json:"country"`        // 国家信息
	AvgTime       float64    `json:"avg_time"`       // 平均响应时间（毫秒/秒）
	HourlyCounts  [24]uint64 `json:"hourly_counts"`  // 0-23 小时的分布计数（数组比 map 快得多）
	HourlyBlocked [24]uint64 `json:"hourly_blocked"` // 0-23 小时的屏蔽计数
	mu            sync.Mutex // 仅保护 AvgTime 读写和 Country 写入（非热路径）
}

// ClientStatistics 使用 sync.Map 存储客户端统计，消除全局锁竞争
var ClientStatistics sync.Map // map[string]*ClientData

// getOrCreateClientData 原子获取或创建 ClientData（热路径优化）
func getOrCreateClientData(nClientID string) *ClientData {
	if v, ok := ClientStatistics.Load(nClientID); ok {
		return v.(*ClientData)
	}
	data := &ClientData{}
	actual, loaded := ClientStatistics.LoadOrStore(nClientID, data)
	if loaded {
		return actual.(*ClientData)
	}
	return data
}

var Already bool

type RemoteCount struct { //自定义漫游列表结构体
	RemoteIP   string `json:"ip"`
	QueryCount uint64 `json:"count"` //ignore 或 0
	Country    string `json:"country"`
}

// ClientLocation 用于 3D 地球可视化的客户端位置信息
type ClientLocation struct {
	Name string  `json:"name"` // 客户端名称（IP）
	City string  `json:"city"` // 城市信息
	IP   string  `json:"ip"`   // IP 地址
	Lat  float64 `json:"lat"`  // 纬度
	Lng  float64 `json:"lng"`  // 经度
}

func AppendIpQueryCount(nClientID string) { // 添加IP请求数统计
	data := getOrCreateClientData(nClientID)
	atomic.AddUint64(&data.QueryCount, 1)
	h := time.Now().Hour()
	atomic.AddUint64(&data.HourlyCounts[h], 1)
}

// func AppendIpQueryTime(nClientID string, nResponseTime float64) { // 传来IP与请求响应时间，计算平均值
// 	// 全部查询 上游查询 探测污染
// 	// 对于特殊统计项，也使用统一结构
// 	ClientStatistics.Lock()
// 	if clientData, exists := ClientStatistics.Data[nClientID]; exists {
// 		// Update average time using: new_avg = old_avg + (new_value - old_avg) / (n+1)
// 		//clientData.AvgTime = clientData.AvgTime + (nResponseTime-clientData.AvgTime)/(float64(clientData.QueryCount)+1)
// 		// 使用原子操作安全地更新平均时间
// 		oldCount := atomic.LoadUint64(&clientData.QueryCount)
// 		oldAvg := clientData.AvgTime
// 		newAvg := oldAvg + (nResponseTime-oldAvg)/(float64(oldCount)+1)
// 		clientData.AvgTime = newAvg
// 	}
// 	ClientStatistics.Unlock()
// }

func AppendIpQueryTime(nClientID string, nResponseTime float64) {
	v, ok := ClientStatistics.Load(nClientID)
	if !ok {
		return
	}
	data := v.(*ClientData)
	if atomic.LoadUint64(&data.QueryCount) == 0 {
		return
	}
	data.mu.Lock()
	count := atomic.LoadUint64(&data.QueryCount)
	data.AvgTime += (nResponseTime - data.AvgTime) / float64(count)
	data.mu.Unlock()
}

// AppendIpBlockedCount 添加 IP 屏蔽数统计
func AppendIpBlockedCount(nClientID string) {
	data := getOrCreateClientData(nClientID)
	atomic.AddUint64(&data.BlockedCount, 1)
	h := time.Now().Hour()
	atomic.AddUint64(&data.HourlyBlocked[h], 1)
}

// IPStat 定义排序对象的列表
type IPStat []RemoteCount

// 每 1 小时执行一次
// chartTicker 管理整点统计清零定时器的生命周期
var chartTicker struct {
	ticker *time.Ticker
	cancel context.CancelFunc
	done   chan struct{}
}

type ClientList struct { // 包含client列表与areaData
	Clients []ClientInfo `json:"clients"`
}

type ClientInfo struct { // 包含client列表与areaData
	ClientID   string `json:"id"`
	ClientName string `json:"name"`
}

type ClientChartData struct {
	Labels          []string         `json:"labels"`
	Datasets        []ClientDatasets `json:"datasets"`
	AvgTime         float64          `json:"avg_time"`         // 平均返回时间
	DNSAvailability string           `json:"dns_availability"` // 可用率
	CacheCount      string           `json:"cache_count"`      // 缓存数量
}

type ClientDatasets struct {
	Label           string  `json:"label"`
	Data            []int   `json:"data"`
	BorderColor     string  `json:"borderColor"`
	BackgroundColor string  `json:"backgroundColor"`
	BorderWidth     int     `json:"borderWidth"`
	Tension         float64 `json:"tension"`
	Fill            bool    `json:"fill"`

	PointRadius      int `json:"pointRadius"`      // 显示节点
	PointHoverRadius int `json:"pointHoverRadius"` // 悬停时显示节点
	PointHitRadius   int `json:"pointHitRadius"`   // 大幅增加点击/悬停检测半径
}

func GetIPCount(mod int) (string, error) {
	type tempItem struct {
		ip   string
		data *ClientData
	}
	var snapshot []tempItem

	// --- 快速拍照 ---
	ClientStatistics.Range(func(key, value interface{}) bool {
		ip := key.(string)
		if ip == "全部查询" || ip == "上游查询" || ip == "探测污染" || ip == "错误" {
			return true
		}
		snapshot = append(snapshot, tempItem{ip, value.(*ClientData)})
		return true
	})

	// --- 锁外处理耗时逻辑 (查库) ---
	var tmpCountList []RemoteCount
	for _, item := range snapshot {
		// 如果 Country 为空，则进行查询。因为 item.data 是指针，结果会自动写回缓存
		item.data.mu.Lock()
		if item.data.Country == "" || item.data.Country == "--" {
			item.data.Country = queryCountry(item.ip)
		}
		country := item.data.Country
		queryCount := atomic.LoadUint64(&item.data.QueryCount)
		item.data.mu.Unlock()

		tmpCountList = append(tmpCountList, RemoteCount{
			RemoteIP:   item.ip,
			QueryCount: queryCount,
			Country:    country,
		})
	}

	// 添加特殊统计项（这些数据直接通过已有的 RLock 函数获取即可）
	specialKeys := []string{"全部查询", "上游查询", "探测污染", "错误"}
	for _, key := range specialKeys {
		tmpCountList = append(tmpCountList, RemoteCount{
			RemoteIP:   "今日" + key,
			QueryCount: getDailyCountData(key),
			Country:    "--",
		})
	}

	// --- 排序 ---
	switch mod {
	case 0: // 按请求数排序（降序）
		sort.Slice(tmpCountList, func(i, j int) bool {
			return tmpCountList[i].QueryCount > tmpCountList[j].QueryCount
		})
	case 1: // 按 IP 数值排序
		sort.Slice(tmpCountList, func(i, j int) bool {
			ip1 := net.ParseIP(tmpCountList[i].RemoteIP)
			ip2 := net.ParseIP(tmpCountList[j].RemoteIP)
			if ip1 == nil || ip2 == nil { // 处理非 IP 字符串（如"今日总查询"）
				return tmpCountList[i].RemoteIP < tmpCountList[j].RemoteIP
			}
			return bytesCompare(ip1, ip2) < 0
		})
	}

	backTable, err := json.Marshal(tmpCountList)
	if err != nil {
		return "", errors.New("json marshal failed")
	}
	return string(backTable), nil
}

// 比较两个 IP 地址的字节序
func bytesCompare(ip1, ip2 net.IP) int {
	return bytes.Compare(ip1.To16(), ip2.To16())
}

// 提取地理位置查询逻辑，方便复用
func queryCountry(ipStr string) string {
	if MainDistanceDB == nil {
		return "--"
	}

	// 尝试 IP2Location
	if tmpIp2locationDB, ok := MainDistanceDB.(*ip2location.DB); ok {
		tmpAllInfo, err := tmpIp2locationDB.Get_all(ipStr)
		if err == nil && system.IsIPv4(ipStr) {
			return tmpAllInfo.Country_short + " " + tmpAllInfo.City
		}
	}

	// 尝试 GeoIP2
	if tmpGeoip2DB, ok := MainDistanceDB.(*geoip2.Reader); ok {
		ip := net.ParseIP(ipStr)
		ipRecord, err := tmpGeoip2DB.City(ip)
		if err == nil {
			return ipRecord.Country.IsoCode + " " + ipRecord.City.Names["en"]
		}
	}

	return "--"
}

// GetClientLocations 获取客户端位置信息（用于 3D 地球可视化）
func GetClientLocations() string {
	type tempItem struct {
		ip   string
		data *ClientData
	}
	var snapshot []tempItem

	// --- 快速拍照 ---
	ClientStatistics.Range(func(key, value interface{}) bool {
		ip := key.(string)
		if ip == "全部查询" || ip == "上游查询" || ip == "探测污染" || ip == "错误" {
			return true
		}
		snapshot = append(snapshot, tempItem{ip, value.(*ClientData)})
		return true
	})

	// --- 锁外处理耗时逻辑 (查库) ---
	var locationList []ClientLocation
	for _, item := range snapshot {
		// 如果 Country 为空，则进行查询。因为 item.data 是指针，结果会自动写回缓存
		item.data.mu.Lock()
		if item.data.Country == "" || item.data.Country == "--" {
			item.data.Country = queryCountry(item.ip)
		}
		if item.data.Country == "- -" {
			item.data.Country = ""
		}
		country := item.data.Country
		item.data.mu.Unlock()

		// 获取经纬度
		lat, lng := getIPLocation(item.ip)

		locationList = append(locationList, ClientLocation{
			Name: item.ip,
			City: country,
			IP:   item.ip,
			Lat:  lat,
			Lng:  lng,
		})
	}

	// 构建返回结构，包含服务器位置信息
	type ServerInfo struct {
		Lat float64 `json:"lat"`
		Lng float64 `json:"lng"`
	}

	type ResponseData struct {
		Server  ServerInfo       `json:"server"`
		Clients []ClientLocation `json:"clients"`
	}

	// 获取服务器所在经纬度
	var serverLat, serverLng float64
	if dnsconfig.MainAutoIPv4Abroad != "" {
		serverLat, serverLng = getIPLocation(dnsconfig.MainAutoIPv4Abroad)
	} else {
		// 如果没有配置自动获取的 IP，则使用配置的本地经纬度
		serverLat = dnsconfig.MainLocalLatitude
		serverLng = dnsconfig.MainLocalLongitude
	}

	responseData := ResponseData{
		Server: ServerInfo{
			Lat: serverLat,
			Lng: serverLng,
		},
		Clients: locationList,
	}

	backJSON, err := json.Marshal(responseData)
	if err != nil {
		return `{"error":"json marshal failed"}`
	}
	return string(backJSON)
}

// getIPLocation 获取 IP 的经纬度
func getIPLocation(ipStr string) (float64, float64) {
	if MainDistanceDB == nil {
		return 0, 0
	}

	// 尝试 IP2Location
	if tmpIp2locationDB, ok := MainDistanceDB.(*ip2location.DB); ok {
		tmpAllInfo, err := tmpIp2locationDB.Get_all(ipStr)
		if err == nil && system.IsIPv4(ipStr) {
			return float64(tmpAllInfo.Latitude), float64(tmpAllInfo.Longitude)
		}
	}

	// 尝试 GeoIP2
	if tmpGeoip2DB, ok := MainDistanceDB.(*geoip2.Reader); ok {
		ip := net.ParseIP(ipStr)
		ipRecord, err := tmpGeoip2DB.City(ip)
		if err == nil {
			return ipRecord.Location.Latitude, ipRecord.Location.Longitude
		}
	}

	return 0, 0
}

func GetClient() string {
	var ipList []string

	// --- 只提取 Key ---
	ClientStatistics.Range(func(key, _ interface{}) bool {
		name := key.(string)
		if name == "全部查询" || name == "探测污染" || name == "上游查询" || name == "错误" {
			return true
		}
		ipList = append(ipList, name)
		return true
	})

	// --- 按 IP 数值排序 ---
	sort.Slice(ipList, func(i, j int) bool {
		ip1 := net.ParseIP(ipList[i])
		ip2 := net.ParseIP(ipList[j])
		return bytesCompare(ip1, ip2) < 0
	})

	// --- 构建 JSON 结构 ---
	backClients := ClientList{
		Clients: []ClientInfo{
			{"0", "全部查询"},
			{"0", "探测污染"},
			{"0", "上游查询"},
			{"0", "错误"},
		},
	}

	for _, ip := range ipList {
		backClients.Clients = append(backClients.Clients, ClientInfo{
			ClientID:   "0",
			ClientName: ip,
		})
	}

	backJsonTXT, err := json.Marshal(backClients)
	if err != nil {
		return `{"error":"json failed"}`
	}
	return string(backJsonTXT)
}

func GetData(clientName string) string {
	// 添加未统计完成的数值StatisticsChart
	mainChartData := &ClientChartData{} // 总
	tmpTime := make([]string, 24)       // 生成24小时label列表
	for i := 0; i < 24; i++ {
		tmpTime[i] = strconv.Itoa(i) + ":00"
	}
	mainChartData.Labels = tmpTime // []string{"0:00", "1:00", "2:00", "3:00", "4:00", "5:00", "6:00", "7:00", "8:00", "9:00", "10:00", "11:00", "12:00", "13:00", "14:00", "15:00", "16:00", "17:00", "18:00", "19:00", "20:00", "21:00", "22:00", "23:00"}

	var clientTmpChartData []ClientDatasets // 每个

	//	红色：
	//borderColor: "#ef4444"
	//backgroundColor: "rgba(239, 68, 68, 0.2)"
	//	绿色：
	//borderColor: "#22c55e"
	//backgroundColor: "rgba(34, 197, 94, 0.2)"
	//	蓝色（使用示例）：
	//borderColor: "#3b82f6"
	//backgroundColor: "rgba(59, 130, 246, 0.2)"
	//	黄色：
	//borderColor: "#eab308"
	//backgroundColor: "rgba(234, 179, 8, 0.2)"
	//	紫色：
	//borderColor: "#8b5cf6"
	//backgroundColor: "rgba(139, 92, 246, 0.2)"

	var tmpClientData ClientDatasets
	var tmpAvgTime float64
	switch clientName {
	case "全部查询":
		tmpClientData, tmpAvgTime = makeArrayCountData("全部查询", "rgba(34, 197, 94, 0.2)", "#22c55e")
		clientTmpChartData = append(clientTmpChartData, tmpClientData)
		// 添加全部查询的屏蔽数（红色）
		tmpClientData = makeBlockedArrayCountData("全部查询", "rgba(239, 68, 68, 0.2)", "#ef4444")
		clientTmpChartData = append(clientTmpChartData, tmpClientData)

		tmpClientData, _ = makeArrayCountData("探测污染", "rgba(139, 92, 246, 0.2)", "#8b5cf6")
		clientTmpChartData = append(clientTmpChartData, tmpClientData)
		tmpClientData, _ = makeArrayCountData("上游查询", "rgba(59, 130, 246, 0.2)", "#3b82f6")
		clientTmpChartData = append(clientTmpChartData, tmpClientData)
		tmpClientData, _ = makeArrayCountData("错误", "rgba(239, 68, 68, 0.2)", "#ef4444")
		clientTmpChartData = append(clientTmpChartData, tmpClientData)
	case "探测污染":
		tmpClientData, tmpAvgTime = makeArrayCountData("探测污染", "rgba(139, 92, 246, 0.2)", "#8b5cf6")
		clientTmpChartData = append(clientTmpChartData, tmpClientData)
	case "上游查询":
		tmpClientData, tmpAvgTime = makeArrayCountData("上游查询", "rgba(59, 130, 246, 0.2)", "#3b82f6")
		clientTmpChartData = append(clientTmpChartData, tmpClientData)
	case "错误":
		tmpClientData, tmpAvgTime = makeArrayCountData("错误", "rgba(239, 68, 68, 0.2)", "#ef4444")
		clientTmpChartData = append(clientTmpChartData, tmpClientData)
	default:
		//tmpClientData, tmpAvgTime = makeArrayCountData(clientName, "rgba(255, 127, 39, 0.2)", "#10b981")
		tmpClientData, tmpAvgTime = makeArrayCountData(clientName, "rgba(249, 115, 22, 0.2)", "#f97316")
		clientTmpChartData = append(clientTmpChartData, tmpClientData)
		// 添加该 IP 的屏蔽数
		tmpClientData = makeBlockedArrayCountData(clientName, "rgba(239, 68, 68, 0.2)", "#ef4444")
		clientTmpChartData = append(clientTmpChartData, tmpClientData)
	}

	mainChartData.Datasets = clientTmpChartData
	mainChartData.AvgTime = tmpAvgTime
	mainChartData.DNSAvailability = calculateDNSAvailability(GetAllCount(), CountDnsTimeout)
	mainChartData.CacheCount = strconv.Itoa(dnscachedata.GetCacheCountOld())
	backJsonTXT, err := json.Marshal(mainChartData)
	if err != nil {
		return err.Error()
	}
	return string(backJsonTXT)
}

// 计算DNS可用率
func calculateDNSAvailability(totalRequests uint64, failedRequests uint64) string {
	if totalRequests == 0 {
		return "100%"
	}
	availability := float64(totalRequests-failedRequests) / float64(totalRequests) * 100
	// 直接保留两位小数并拼上 %
	return fmt.Sprintf("%.2f%%", availability)
}

func makeArrayCountData(seeName string, backgroundColor string, borderColor string) (ClientDatasets, float64) {
	v, ok := ClientStatistics.Load(seeName)
	if !ok { // 数据不存在
		return ClientDatasets{
			Label:           seeName,
			Data:            make([]int, 24), // 返回全 0 切片而不是 nil，前端画图更稳
			BackgroundColor: backgroundColor,
			BorderColor:     borderColor,
			BorderWidth:     2,
			Tension:         0.6,
			Fill:            true,
		}, 0
	}

	clientData := v.(*ClientData)

	hourlyData := make([]int, 24) // 创建一个包含 24 小时数据的数组，初始化为 0
	for i := range clientData.HourlyCounts {
		hourlyData[i] = int(atomic.LoadUint64(&clientData.HourlyCounts[i]))
	}

	clientData.mu.Lock()
	avgTime := clientData.AvgTime
	clientData.mu.Unlock()

	return ClientDatasets{
		Label:            seeName,
		Data:             hourlyData,
		BackgroundColor:  backgroundColor,
		BorderColor:      borderColor,
		BorderWidth:      3,
		Tension:          0.4,
		PointRadius:      0,  // 显示节点
		PointHoverRadius: 5,  // 悬停时显示节点
		PointHitRadius:   12, // 悬停检测半径
		Fill:             true,
	}, math.Round(avgTime*10) / 10
}

// makeBlockedArrayCountData 生成屏蔽数的图表数据
func makeBlockedArrayCountData(seeName string, backgroundColor string, borderColor string) ClientDatasets {
	v, ok := ClientStatistics.Load(seeName)
	if !ok { // 数据不存在
		label := "屏蔽"
		if seeName != "全部查询" {
			label = seeName + "-屏蔽"
		}
		return ClientDatasets{
			Label:           label,
			Data:            make([]int, 24),
			BackgroundColor: backgroundColor,
			BorderColor:     borderColor,
			BorderWidth:     2,
			Tension:         0.6,
			Fill:            true,
		}
	}

	clientData := v.(*ClientData)

	hourlyBlockedData := make([]int, 24)
	for i := range clientData.HourlyBlocked {
		hourlyBlockedData[i] = int(atomic.LoadUint64(&clientData.HourlyBlocked[i]))
	}

	label := "屏蔽"
	if seeName != "全部查询" {
		label = seeName + "-屏蔽"
	}

	return ClientDatasets{
		Label:            label,
		Data:             hourlyBlockedData,
		BackgroundColor:  backgroundColor,
		BorderColor:      borderColor,
		BorderWidth:      3,
		Tension:          0.4,
		PointRadius:      0,
		PointHoverRadius: 5,
		PointHitRadius:   12,
		Fill:             true,
	}
}

// getDailyCountData 生成一个请求的值的统计数据
func getDailyCountData(seeName string) uint64 {
	v, ok := ClientStatistics.Load(seeName)
	if !ok {
		return 0
	}
	return atomic.LoadUint64(&v.(*ClientData).QueryCount)
}

func hasChart(sList IPStat, sName string) bool {
	for _, tmpClient := range sList {
		if tmpClient.RemoteIP == sName {
			return true
		}
	}
	return false
}

func nextHour() time.Duration { // 返回距离下一个整点小时的时间差
	now := time.Now()
	return time.Date(now.Year(), now.Month(), now.Day(), now.Hour()+1, 0, 0, 0, now.Location()).Sub(now)
}

func StartTicker() { // 启动各项计时器
	initCountScheduler()            // 每秒并发请求计数器
	startCountChart()               // 可视化统计面板 启动清空统计计时器	2025-12-24 修改为只检测1次而不是24次
	dnscachedata.AutoCleanupCache() // 自动清理陈旧缓存
}

func startCountChart() {
	if Already {
		return
	}
	Already = true
	ctx, cancel := context.WithCancel(context.Background())
	chartTicker.ticker = time.NewTicker(nextHour()) // 创建一个定时器 采样间隔 下一个整点
	chartTicker.cancel = cancel
	chartTicker.done = make(chan struct{})
	go func() {
		defer close(chartTicker.done)
		defer chartTicker.ticker.Stop()
		for {
			select {
			case <-chartTicker.ticker.C:
				// 凌晨零点需要清空所有统计数据
				if uint8(time.Now().Hour()) == 0 {
					ClearClientStatistics()
				}
				chartTicker.ticker.Reset(nextHour())
			case <-ctx.Done():
				return
			}
		}
	}()
}

// StopCountChart 停止整点统计清零定时器并等待 goroutine 退出
func StopCountChart() {
	if chartTicker.cancel != nil {
		chartTicker.cancel()
		<-chartTicker.done
		chartTicker.cancel = nil
	}
	Already = false
}

func ClearClientStatistics() { // 清空统计数据
	// 遍历 sync.Map 重置所有计数和时间，保留国家信息等其他数据
	ClientStatistics.Range(func(key, value interface{}) bool {
		data := value.(*ClientData)
		data.mu.Lock()
		atomic.StoreUint64(&data.QueryCount, 0)
		atomic.StoreUint64(&data.BlockedCount, 0)
		data.AvgTime = 0
		for i := range data.HourlyCounts {
			atomic.StoreUint64(&data.HourlyCounts[i], 0)
		}
		for i := range data.HourlyBlocked {
			atomic.StoreUint64(&data.HourlyBlocked[i], 0)
		}
		// 保留 Country 字段
		data.mu.Unlock()
		return true
	})
}
