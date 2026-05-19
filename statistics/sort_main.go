package statistics

import (
	"GOGDNS/dnsconfig"
	"GOGDNS/system"
	"fmt"
	"math"
	"net"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/ip2location/ip2location-go"
	"github.com/oschwald/geoip2-golang"
)

// 按IP的比对经纬度值排序IP列表

// 坐标拾取器: https://api.map.baidu.com/lbsapi/getpoint/index.html
// 参考文档: https://www.renfei.net/posts/1003512
// https://github.com/ip2location/ip2location-go
// https://pkg.go.dev/github.com/ip2location/ip2location-go@v8.3.0+incompatible
// ipsort.Ping(strings.Split(sourceQuery.BackIPList, "\r\n")

//var MainDistanceDB *ip2location.DB

var MainDistanceDB interface{}

// 添加数据库类型的枚举常量
const (
	DBTypeUnknown = iota
	DBTypeIP2Location
	DBTypeGeoIP2
)

// 全局变量用于缓存数据库类型
var cachedDBType = DBTypeUnknown

type sortDistanceInfo struct {
	ip       string
	distance float64 // 两点间距离
}

func LoadDistanceDB() { // 装载IP距离查询数据库
	startRunTime := time.Now()

	// 检查开关
	if dnsconfig.SwitchIPSortDistance != 1 { // 如果启用了功能则尝试加载数据库
		system.DNSLog.Warning("已禁用IP定位数据库")
		return
	}

	// 检查配置路径是否为空
	if dnsconfig.MainDistanceDBFile == "" {
		system.DNSLog.Warning(fmt.Sprintf("加载IP定位数据库失败: %s",
			"未指定ip2location或geoip2数据库文件,请前往官网下载: "+
				"https://github.com/ip2location/ip2location-go 或 "+
				"https://dev.maxmind.com/geoip/geolite2-free-geolocation-data"))
		return
	}

	// 统一路径处理
	fullPath := filepath.Join(system.MainWorkstationPath, dnsconfig.MainDistanceDBFile)
	if !system.IsExist(fullPath) {
		//"https://lite.ip2location.com/ip2location-lite"
		system.DNSLog.Warning(fmt.Sprintf("未找到数据库文件: %s", fullPath))
		return
	}

	// 使用小写后缀进行判断，减少冗余代码
	ext := strings.ToLower(filepath.Ext(fullPath))
	var tmpDBName string
	var err error

	switch ext {
	case ".bin":
		// 注意：这里也要传入 fullPath，而不是手动拼接
		MainDistanceDB, err = ip2location.OpenDB(fullPath)
		tmpDBName = "ip2location"
		cachedDBType = DBTypeIP2Location

	case ".mmdb":
		MainDistanceDB, err = geoip2.Open(fullPath)
		tmpDBName = "geoip2"
		cachedDBType = DBTypeGeoIP2

	default:
		system.DNSLog.Warning(fmt.Sprintf("不支持的数据库格式: %s (仅支持 .bin 或 .mmdb)", ext))
		return
	}

	// 统一处理加载错误
	if err != nil {
		system.DNSLog.Warning(fmt.Sprintf("加载 %s 数据库失败: %v,仅支持ip2location或geoip2数据库", tmpDBName, err))
		// system.DNSLog.Warning("无法加载ip2location或geoip2数据库")
		// 加载失败时建议清空类型，防止旧数据干扰
		cachedDBType = 0
		return
	}

	system.DNSLog.Info(fmt.Sprintf("IP定位数据库[%s]已加载", tmpDBName),
		system.DNSLog.PDebug(fmt.Sprintf("...耗时: %s", time.Since(startRunTime))))
}

func Distance(nString []string) []string { // Latitude 纬度 Longitude 经度
	var bDistanceList []sortDistanceInfo
	for _, tmpIP := range nString {
		var localLat float64
		var localLng float64
		var remoteLat float64
		var remoteLng float64
		remoteLat, remoteLng = GetSingleIPDistance(tmpIP) // 计算IP列表中IP经纬度
		// 如果有自动获取的外网IP则不使用指定IP
		if dnsconfig.MainAutoIPv4Abroad != "" {
			localLat, localLng = GetSingleIPDistance(dnsconfig.MainAutoIPv4Abroad)
		} else {
			localLat = dnsconfig.MainLocalLatitude
			localLng = dnsconfig.MainLocalLongitude
		}
		// "IP:", tmpIPDistance.ip, "距离:", tmpIPDistance.distance
		bDistanceList = append(bDistanceList, sortDistanceInfo{
			ip:       tmpIP,
			distance: GetDistance(remoteLat, localLat, remoteLng, localLng),
		})
	}
	return sortDistanceList(bDistanceList)
}

func GetSingleIPDistance(nIP string) (lat float64, long float64) { // 根据单IP获得经纬坐标 1=Lng 2=Lat
	tmpIP := net.ParseIP(nIP)
	if tmpIP == nil {
		return 0, 0
	}

	if !system.IsIPv4(tmpIP.String()) { // 仅对IPv4生效
		return 0, 0
	}

	v := reflect.ValueOf(MainDistanceDB) // 数据库指针未初始化实体
	if !v.IsValid() || (v.Kind() == reflect.Ptr && v.IsNil()) {
		return 0, 0
	}
	// 使用缓存的数据库类型，避免重复类型检查
	switch cachedDBType {
	case DBTypeIP2Location:
		tmpDB := MainDistanceDB.(*ip2location.DB) // 安全类型转换，因为已经知道类型
		tmpRecordInfo, err := tmpDB.Get_all(tmpIP.String())
		if err != nil {
			return 0, 0
		}
		return float64(tmpRecordInfo.Latitude), float64(tmpRecordInfo.Longitude)
	case DBTypeGeoIP2:
		tmpGeoip2DB := MainDistanceDB.(*geoip2.Reader) // 安全类型转换，因为已经知道类型
		tmpRecordInfo, err := tmpGeoip2DB.City(tmpIP)
		if err != nil {
			return 0, 0
		}
		return tmpRecordInfo.Location.Latitude, tmpRecordInfo.Location.Longitude
	default: // 类型断言失败
		return 0, 0
	}
	//fmt.Println("IP:", tmpIPDistance.ip, "距离:", tmpIPDistance.distance)
}

func GetDistance(lat1, lat2, lng1, lng2 float64) float64 { // 返回单位为：千米
	radius := 6371000.0 //6378137.0
	rad := math.Pi / 180.0
	lat1 = lat1 * rad
	lng1 = lng1 * rad
	lat2 = lat2 * rad
	lng2 = lng2 * rad
	theta := lng2 - lng1
	dist := math.Acos(math.Sin(lat1)*math.Sin(lat2) + math.Cos(lat1)*math.Cos(lat2)*math.Cos(theta))
	return dist * radius / 1000
}

func sortDistanceList(nList []sortDistanceInfo) (bList []string) {
	sort.SliceStable(nList, func(i, j int) bool { // 从小到大排序(稳定排序)
		if nList[i].distance < nList[j].distance {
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
