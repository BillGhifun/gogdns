package statistics

import (
	"GOGDNS/system"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"path/filepath"
	"time"

	"go.etcd.io/bbolt"
)

var countersDB *bbolt.DB

var CountDnsRetransmission uint64 // 直接转发数计数
var CountDnsRewrite uint64        // 改写数计数
var CountDnsUseCache uint64       // 缓存提取数计数
var CountDnsTimeout uint64        // 超时数据计数
var CountDNSError uint64          // 纠错计数
var CountDnsBlack uint64          // 黑名单(阻止)计数
var CountDnsBlocked uint64        // 不接受(阻断)计数
var CountDnsCDNOptimize uint64    // CDN优选计数
var CountDnsWriteTurn uint64      // 转向计数
var CountDnsPollute uint64        // 污染计数
var CountSNIBypass uint64         // 域前置计数

func InitDBCounters() {
	system.DNSLog.Info(fmt.Sprintf("正在初始化计数器..."))
	startRunTime := time.Now()

	CloseDBCounters()

	var err error
	dsn := filepath.Join(system.MainWorkstationPath, "db", "counters.db")
	countersDB, err = bbolt.Open(dsn, 0600, nil)
	if err != nil {
		system.DNSLog.Error(fmt.Sprintf("bbolt.Open %s", err))
	}

	system.DNSLog.Info(fmt.Sprintf("初始化计数器完毕%s",
		system.DNSLog.PDebug(fmt.Sprintf(" ...耗时: %s", time.Since(startRunTime)))))
}

func CloseDBCounters() {
	// 关闭数据库
	if countersDB != nil {
		err := countersDB.Close()
		if err != nil {
			system.DNSLog.Error(fmt.Sprintf("关闭计数数据库失败: %v", err))
		} else {
			system.DNSLog.Info(fmt.Sprintf("计数数据库已安全关闭"))
		}
	}
}

func IncrementCounter(typeName string) error { // 增加指定类型的计数
	return countersDB.Update(func(tx *bbolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists([]byte("counters"))
		if err != nil {
			return err
		}
		// 获取当前值
		current := b.Get([]byte(typeName))
		var count uint64
		if current != nil {
			count = btoi(current)
		}
		// 增加并存储
		count++
		return b.Put([]byte(typeName), itob(count))
	})
}

func ClearCounter(typeName string) error {
	return countersDB.Update(func(tx *bbolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists([]byte("counters"))
		if err != nil {
			return err
		}
		return b.Put([]byte(typeName), itob(0))
	})
}

func GetCounter(typeName string) uint64 { // 获取指定类型的计数
	var count uint64
	countersDB.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte("counters"))
		if b == nil {
			return nil
		}

		val := b.Get([]byte(typeName))
		if val != nil {
			count = btoi(val)
		}
		return nil
	})
	return count
}

// 辅助函数：字节转整数
func btoi(val []byte) uint64 {
	return binary.BigEndian.Uint64(val)
}

// 辅助函数：整数转字节
func itob(v uint64) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, v)
	return b
}

type tm struct { // countStatus 实时更新的值
	Name  string `json:"name"`
	Value int    `json:"value"`
}

func GetCounterJson() string {
	var tmpTM []tm
	tmpTM = append(tmpTM, tm{"QUERY_TOTAL", int(GetAllCount())})                   // 全部
	tmpTM = append(tmpTM, tm{"QUERY_RETRANSMISSION", int(CountDnsRetransmission)}) // 直接转发
	tmpTM = append(tmpTM, tm{"QUERY_DNS_REWRITE", int(CountDnsRewrite)})           // 改写
	tmpTM = append(tmpTM, tm{"QUERY_USE_CACHE", int(CountDnsUseCache)})            // 缓存提取
	tmpTM = append(tmpTM, tm{"QUERY_BLACK", int(CountDnsBlack)})                   // 黑名单
	tmpTM = append(tmpTM, tm{"QUERY_BLOCKED", int(CountDnsBlocked)})               // 阻断(不接受)
	tmpTM = append(tmpTM, tm{"QUERY_ERROR", int(CountDNSError)})                   // 错误
	tmpTM = append(tmpTM, tm{"QUERY_CDN_OPTIMIZE", int(CountDnsCDNOptimize)})      // CDN优选
	tmpTM = append(tmpTM, tm{"QUERY_WRITE_TURN", int(CountDnsWriteTurn)})          // 漫游
	tmpTM = append(tmpTM, tm{"QUERY_TIMEOUT", int(CountDnsTimeout)})               // 超时
	tmpTM = append(tmpTM, tm{"QUERY_Pollute", int(CountDnsPollute)})               // 解决污染
	backJsonTXT, err := json.Marshal(tmpTM)
	if err != nil {
		return "[]" // 即使序列化失败，也返回一个代表空数组的字符串，防止接收端报错
	}
	if string(backJsonTXT) == "null" {
		return "[]" // 成功时，确保如果是 nil 切片也返回 "[]" 而不是 "null"
	}
	return string(backJsonTXT)
}

///////////////////////////////////////////////////////////////////////////////////

func InitCount() { // 各项计数器清零
	CountDnsRetransmission = 0 // 直接转发数计数
	CountDnsRewrite = 0        // 改写数计数
	CountDnsUseCache = 0       // 缓存提取数计数
	CountDnsTimeout = 0        // 超时数据计数
	CountDNSError = 0          // 纠错计数
	CountDnsBlack = 0          // 黑名单(阻止)计数
	CountDnsBlocked = 0        // 不接受(阻断)计数
	CountDnsCDNOptimize = 0    // CDN优选计数
	CountDnsWriteTurn = 0      // 转向计数
	CountDnsPollute = 0        // 污染计数
	CountSNIBypass = 0         // 域前置计数
}

func GetAllCount() uint64 { // 总查询计数
	return CountDnsBlocked +
		CountDNSError +
		CountDnsTimeout +
		CountDnsRetransmission +
		CountDnsRewrite +
		CountDnsBlack +
		CountDnsWriteTurn +
		CountDnsUseCache +
		CountDnsCDNOptimize + CountDnsPollute
}

func PlusCount(hisStatus int8) {
	// hisCode 用来记录源路径 记录具体规则出处
	switch hisStatus {
	case -3: // 阻断 (不接受) 计数统计
		CountDnsBlocked++ // 阻断 (不接受) 计数统计
	case -2: // 错误计数统计
		CountDNSError++ // 错误计数统计
	case -1: // 超时计数统计
		CountDnsTimeout++ // 超时计数统计
	case 0: // 直接发送数据统计计数
		CountDnsRetransmission++ // 直接发送数据统计计数
	case 1: // 改写计数统计
		CountDnsRewrite++ // 改写计数统计
	case 2: // 黑名单计数统计
		CountDnsBlack++ // 黑名单计数统计
	case 3: // 漫游查询统计
		CountDnsWriteTurn++ // 漫游查询统计
	case 4: // 缓存提取计数统计
		CountDnsUseCache++ // 缓存提取计数统计
	case 5: // CDN 优选
		CountDnsCDNOptimize++ // CDN 优选统计计数
	case 7: // 解决污染计数统计
		CountDnsPollute++ // 解决污染计数
	case 8: // 解决污染计数统计
		CountSNIBypass++ // 域前置计数
	}
}

func GetCountIntArray() []int {
	return []int{
		int(CountDnsRetransmission),
		int(CountDnsPollute),
		int(CountDnsRewrite),
		int(CountDnsUseCache),
		int(CountDnsCDNOptimize),
		int(CountDnsBlack),
		int(CountDnsBlocked),
		int(CountDNSError),
	}
}

func GetDBCount() { // 可以考虑为每种查询建立一个统计 当重启时得到数据库中旧的统计数据
	CountDnsBlocked += GetCounter("-3")
	CountDNSError += GetCounter("-2")
	CountDnsTimeout += GetCounter("-1")
	CountDnsRetransmission += GetCounter("0")
	CountDnsRewrite += GetCounter("1")
	CountDnsBlack += GetCounter("2")
	CountDnsWriteTurn += GetCounter("3")
	CountDnsUseCache += GetCounter("4")
	CountDnsCDNOptimize += GetCounter("5")
	CountDnsPollute += GetCounter("7")
	//DBCountDebug()
}

func ClearDBCount() { // 可以考虑为每种查询建立一个统计 当重启时得到数据库中旧的统计数据
	ClearCounter("-3")
	ClearCounter("-2")
	ClearCounter("-1")
	ClearCounter("0")
	ClearCounter("1")
	ClearCounter("2")
	ClearCounter("3")
	ClearCounter("4")
	ClearCounter("5")
	ClearCounter("7")
	//DBCountDebug()
}

func DBCountDebug() { // 用于打印测试
	// -3=阻断(不接受)计数统计
	fmt.Println("阻断:", CountDnsBlocked)
	// -2=错误计数统计
	fmt.Println("错误:", CountDNSError)
	// -1=超时
	fmt.Println("超时:", CountDnsTimeout)
	// 0=直发
	fmt.Println("首发:", CountDnsRetransmission)
	// 1=改写
	fmt.Println("改写:", CountDnsRewrite)
	// 2=黑名单计数统计
	fmt.Println("黑名单:", CountDnsBlack)
	// 3=漫游查询统计
	fmt.Println("漫游:", CountDnsWriteTurn)
	// 4=缓存提取计数统计
	fmt.Println("缓存提取:", CountDnsUseCache)
	// 5=CDN优选
	fmt.Println("CDN优选:", CountDnsCDNOptimize)
	// 6=首次+CDN优选
	//dnsconfig.CountDnsCDNOptimize
	// 7=污染
	fmt.Println("污染:", CountDnsPollute)
	fmt.Println("总查询数:", GetAllCount())
}
