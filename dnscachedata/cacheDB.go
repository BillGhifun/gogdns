package dnscachedata

import (
	"GOGDNS/dnsconfig"
	"GOGDNS/dnsfunc"
	"GOGDNS/system"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jmoiron/sqlx"
	"github.com/miekg/dns"
)

var MainCacheDatabase *sqlx.DB

var isFirstBuilt = true

var muCacheWrite sync.RWMutex

type cacheData struct {
	cacheKey   string
	firstQuery int64
	hit        uint64
	cacheData  []byte
	childInfo  string
}

type ChildInfo struct { // 子项信息
	IsRoam int8 `json:"R"` // Roam
	IsSNI  int8 `json:"S"` // SNI

	// 污染类型
	// PolluteNone    = -2
	// PolluteDont    = -1
	// PolluteUnknown = 0
	// PolluteMust    = 1
	IsPollute     int8     `json:"P"` // Pollute
	IsDNSSECValid int8     `json:"B"` // DNSSEC验证
	RCode         int      `json:"C"` // RCode
	Upstream      string   `json:"U"` // 上游DNS
	Weight        int8     `json:"W"` // 权重
	Delay         uint64   `json:"D"` // 查询耗时
	SubNet        string   `json:"-"` // 子网
	HisCode       int8     `json:"H"` // 规则路径号
	IPList        []string `json:"A"` // IP列表
	RewriteRule   string   `json:"F"` // 改写匹配的规则字符串
}

type DNSCache struct { //自定义缓存结构体
	//CacheKey  string
	ChildInfo ChildInfo // Roam\SNI\Pollute
	QueryTime int64     // 首次请求时间 以此来计算TTL
	Hit       *uint64   // 命中次数 使用指针配合 atomic 保证并发安全
	CacheData dns.Msg   // 也可以考虑用 *dns.Msg 进一步减小拷贝
}

var MainCache sync.Map // DNS 缓存

// cacheKeyPool 用于复用 bytes.Buffer，减少内存分配
var cacheKeyPool = sync.Pool{
	New: func() interface{} {
		return bytes.NewBuffer(make([]byte, 0, 256))
	},
}

// buildCacheKey 构建缓存 Key 字符串，使用 sync.Pool 优化内存分配
func buildCacheKey(k CacheKey) string {
	buf := cacheKeyPool.Get().(*bytes.Buffer)
	buf.Reset()
	defer cacheKeyPool.Put(buf)

	buf.WriteString(k.Domain)
	buf.WriteByte('!')

	// 手动转换 uint16 为字符串，避免 fmt.Sprintf 开销
	var typeBuf [5]byte // 最大 65535
	typeStr := strconv.AppendUint(typeBuf[:0], uint64(k.Type), 10)
	buf.Write(typeStr)
	buf.WriteByte('!')

	var classBuf [5]byte
	classStr := strconv.AppendUint(classBuf[:0], uint64(k.Class), 10)
	buf.Write(classStr)
	buf.WriteByte('!')

	buf.WriteString(k.SubNet)

	return buf.String()
}

type CacheKey struct {
	Domain string
	Type   uint16
	Class  uint16
	SubNet string
}

func GetCacheCountOld() int { // 缓存数量
	var cacheCount int
	MainCache.Range(func(key, value interface{}) bool {
		cacheCount++
		return true // 继续遍历
	})
	return cacheCount
}

//func GetCacheCount() (cacheCount int, memoryCount int) { // 计算缓存在内存中的大小
//	MainCache.Range(func(key, value interface{}) bool {
//		// 使用反射来检查值的类型并获取相关信息
//		v := reflect.ValueOf(value)
//		if v.Kind() == reflect.Ptr && v.Elem().Kind() == reflect.Struct {
//			elem := v.Elem()
//			cacheDataField := elem.FieldByName("CacheData") // 查找 CacheData 字段（dns.Msg 类型）
//			if cacheDataField.IsValid() && cacheDataField.Type().Name() == "Msg" {
//				// 获取 Len() 方法来估算大小
//				if cacheDataField.CanInterface() {
//					if msg, ok := cacheDataField.Interface().(dns.Msg); ok {
//						memoryCount += msg.Len()
//					}
//				}
//			}
//		}
//		cacheCount++
//		return true // 继续遍历
//	})
//	return cacheCount, memoryCount
//}

func GetCacheCount() (cacheCount int, memoryCount int) {
	MainCache.Range(func(key, value interface{}) bool {
		// 直接类型断言，跳过反射
		// 假设存入 Sync.Map 的是 *CacheItem 类型
		if entry, ok := value.(*DNSCache); ok {
			// 2. 直接访问字段，而不是通过 FieldByName 查找
			// 假设 CacheData 就是 dns.Msg 类型
			memoryCount += entry.CacheData.Len()
		}
		cacheCount++
		return true
	})
	return cacheCount, memoryCount
}

func LoadCacheDB() { // 建立一个默认的数据库
	startRunTime := time.Now()

	// 删除文件 os.Remove("./gog.db")
	v := reflect.ValueOf(MainCacheDatabase) // 数据库指针未初始化实体
	if !v.IsValid() || (v.Kind() == reflect.Ptr && v.IsNil()) {
		// 历史记录数据库未初始化
		//return
	} else {
		err := MainCacheDatabase.Close()
		if err != nil {
			system.DNSLog.Error(fmt.Sprintf("重载程序主数据库时发生错误: %s\n", err.Error()))
			return
		}
	}

	dbFile := filepath.Join(system.MainWorkstationPath, "db", "cachedb.db")
	dsn := fmt.Sprintf("file:%s?cache=shared&_journal_mode=WAL", dbFile) // 拼接 SQLite 的 URI 协议前缀和参数 注意：SQLite 要求使用 "file:" 前缀来启用高级参数

	var err error
	MainCacheDatabase, err = sqlx.Open("sqlite", dsn) // 打开数据库
	if err != nil {
		system.DNSLog.Error(fmt.Sprintf("打开程序主数据库时发生错误: %s\n", err.Error()))
		os.Exit(2000)
	}

	//============================================================================
	//// 启用 WAL 模式
	//_, err := MainDatabase.Exec("PRAGMA journal_mode=WAL;")
	////_, err := MainDatabase.Exec("PRAGMA busy_timeout = 5000;")
	//if err != nil {
	//	system.DNSLog.Warning(fmt.Sprintf("无法设置数据库WAL: %s\n", err.Error()))
	//}

	// 启用 WAL 模式
	err = EnsureWALMode(MainCacheDatabase)
	if err != nil {
		system.DNSLog.Warning(fmt.Sprintf("无法设置数据库WAL模式: %s\n", err.Error()))
	}

	// WAL模式性能优化配置
	// 设置同步模式为NORMAL以提高性能
	_, err = MainCacheDatabase.Exec("PRAGMA synchronous=NORMAL;")
	if err != nil {
		system.DNSLog.Warning(fmt.Sprintf("无法设置数据库同步模式: %s\n", err.Error()))
	}

	// 设置WAL自动检查点
	_, err = MainCacheDatabase.Exec("PRAGMA wal_autocheckpoint=100;")
	if err != nil {
		system.DNSLog.Warning(fmt.Sprintf("无法设置WAL自动检查点: %s\n", err.Error()))
	}

	// 限制WAL文件大小为32MB
	_, err = MainCacheDatabase.Exec("PRAGMA journal_size_limit=33554432;")
	if err != nil {
		system.DNSLog.Warning(fmt.Sprintf("无法设置WAL文件大小限制: %s\n", err.Error()))
	}

	// 设置连接池
	// SetMaxIdleConns 设置空闲连接池中连接的最大数量
	//MainHisDatabase.SetMaxIdleConns(10)
	// SetMaxOpenConns 设置打开数据库连接的最大数量。
	//MainHisDatabase.SetMaxOpenConns(100)
	MainCacheDatabase.SetMaxOpenConns(30)

	//MainHisDatabase.SetConnMaxLifetime(5 * time.Minute) // 连接的最大生命周期
	//============================================================================

	createCacheTable() // 建立Cache缓存表

	go LoadCacheFromDB() // 把数据库中DNS缓存记录遍历并加入到缓存变量中

	system.DNSLog.Info(fmt.Sprintf("初始化数据库完毕%s",
		system.DNSLog.PDebug(fmt.Sprintf(" ...耗时: %s", time.Since(startRunTime)))))
}

func createCacheTable() {
	startRunTime := time.Now()

	muCacheWrite.Lock()
	defer muCacheWrite.Unlock()
	sqlStmt := `CREATE TABLE IF NOT EXISTS gogCache (
		CacheKey TEXT PRIMARY KEY,
		ChildInfo TEXT,
		FirstQuery INTEGER,
		Hit BIGINT,
		CacheData BLOB
	);
	CREATE INDEX IF NOT EXISTS idx_firstquery ON gogCache(FirstQuery);` // 建立索引
	_, err := MainCacheDatabase.Exec(sqlStmt)
	if err != nil {
		if !strings.Contains(err.Error(), "already exists") {
			system.DNSLog.Error(fmt.Sprintf("建立缓存数据库时发生错误: %s\n", err.Error()))
			os.Exit(2005)
		}
		isFirstBuilt = false
	}

	system.DNSLog.Info(fmt.Sprintf("创建缓存表完毕%s",
		system.DNSLog.PDebug(fmt.Sprintf(" ...耗时: %s", time.Since(startRunTime)))))
}

// 2026-02-24
func LoadCacheFromDB() {
	startRunTime := time.Now()

	var tmpCountByte int
	var tmpCount int

	ClearCache() // 清空现有缓存

	// 只查询需要的字段，并添加索引条件
	rows, err := MainCacheDatabase.Query(`
		SELECT 
		CacheKey,
		ChildInfo,
		FirstQuery,
		Hit,
		CacheData
		FROM gogCache
		WHERE FirstQuery > ?
		`, time.Now().Unix()-dnsconfig.CfgCacheDatabaseDel) // 不加载陈旧缓存 仅加载以指定时间内的未过期缓存
	if err != nil {
		system.DNSLog.Error("打开数据库缓存表时发生错误")
		return
	}
	defer rows.Close()

	// 并发处理，使用 Goroutines 和 Channel
	numWorkers := runtime.NumCPU() * 2 // 使用所有可用的 CPU 核心  // 增加worker数量 *4
	if numWorkers > 6 {
		numWorkers = 6 // 最多8个，防止资源耗尽
	}
	jobs := make(chan cacheData, 2000) // 设置合理的缓冲区大小  // 增加缓冲区大小从1000->10000

	// 启动 worker Goroutines
	for w := 0; w < numWorkers; w++ {
		go func() {
			for job := range jobs {
				processRow(job)
			}
		}()
	}

	// 读取数据库数据并传递给 Goroutines
	muCacheWrite.Lock()
	rowsData := make([]cacheData, 0, 1000) // 减少锁的持有时间
	for rows.Next() {
		var cacheRow cacheData
		err = rows.Scan(
			&cacheRow.cacheKey,
			&cacheRow.childInfo,
			&cacheRow.firstQuery,
			&cacheRow.hit,
			&cacheRow.cacheData,
		)
		if err != nil {
			system.DNSLog.Error(fmt.Sprintf("循环读取数据库缓存表时发生错误: %s", err.Error()))
			continue
		}
		rowsData = append(rowsData, cacheRow)
	}
	muCacheWrite.Unlock()

	for _, row := range rowsData { // 装载缓存
		jobs <- row
		tmpCountByte += len(row.cacheData)
		tmpCount++
	}
	close(jobs)

	// 检查是否有错误
	if rows.Err() != nil {
		system.DNSLog.Error(fmt.Sprintf("读取数据库缓存表数据时发生错误: %s", rows.Err().Error()))
		return
	}

	if !isFirstBuilt { // 首次建立数据库无需压缩
		_, err = MainCacheDatabase.Exec("VACUUM;") // 执行 VACUUM 命令
		if err != nil {
			system.DNSLog.Error(fmt.Sprintf("执行VACUUM优化时发生错误: %s\n", err.Error()))
			return
		}
	}

	system.DNSLog.Info(fmt.Sprintf("装载缓存数据:[%d]条", tmpCount),
		system.DNSLog.PDebug(fmt.Sprintf("...耗时: %s", time.Since(startRunTime))))
	system.DNSLog.Info(fmt.Sprintf("装载缓存数据大小:[%d]字节", tmpCountByte))

}

func processRow(row cacheData) {
	tmpMsg := &dns.Msg{}
	if err := tmpMsg.Unpack(row.cacheData); err != nil {
		return
	}
	// 从字符串还原 CacheKey
	// 假设存储格式是 domain:type:class:subnet
	parts := strings.Split(row.cacheKey, "!") // !!2026-02-24 按叹号分割
	if len(parts) < 4 {
		return
	}

	key := CacheKey{
		Domain: parts[0], // 是否有域名带叹号的问题?
		Type:   system.StringToUint16(parts[1]),
		Class:  system.StringToUint16(parts[2]),
		SubNet: parts[3],
	}

	var childInfo ChildInfo
	err := json.Unmarshal([]byte(row.childInfo), &childInfo)
	if err != nil {
		return
	}
	tmpMsg.Compress = true // 启用压缩
	// 存储到缓存中
	MainCache.Store(key, &DNSCache{
		ChildInfo: childInfo,
		QueryTime: row.firstQuery,
		Hit:       new(row.hit),
		CacheData: *tmpMsg.Copy(), // 使用复制的数据
	})
}

func UpdateCache(key CacheKey, sDontRecordHisDB bool, sChildInfo ChildInfo) bool {
	// 处理不记录数据的情况
	if dnsconfig.SwitchDnsCache == 0 || sDontRecordHisDB { // 仅更新ChildInfo内容
		if oldCacheData, ok := MainCache.Load(key); ok {
			if oldCache, ok := oldCacheData.(*DNSCache); ok {
				MainCache.Store(key, &DNSCache{
					ChildInfo: sChildInfo,
					QueryTime: oldCache.QueryTime, // 保持原有时间
					Hit:       oldCache.Hit,       // 保持原子指针
					CacheData: oldCache.CacheData,
				})
			}
		} else {
			// 新建占位符缓存
			MainCache.Store(key, &DNSCache{
				ChildInfo: sChildInfo,
				Hit:       new(uint64(0)),
			})
		}
		return true
	}
	return false
}

func UpsertCacheData(key CacheKey, sMsg *dns.Msg, sChildInfo ChildInfo, sQueryTime int64) {
	// 使用结构体Key避免字符串分配
	// key := CacheKey{Domain: qDomain, Type: qType, Class: qClass, SubNet: qSubNet}
	tmpMsg := *sMsg.Copy() // 准备 DNS 数据
	tmpMsg.Compress = true
	msgPackByte, dErr := tmpMsg.Pack() // 把dns.mag数据转为[]byte
	if dErr != nil {
		return
	}
	// 预计算 IP 列表：这一步最关键，用“写”时的计算换取“读”时的 0 耗时
	// 注意：这里需要根据实际的包名调整
	sChildInfo.IPList = dnsfunc.GetRecordIP(tmpMsg.Answer)
	// 获取并更新命中数指针
	var sHitPtr *uint64
	if oldData, ok := MainCache.Load(key); ok {
		sHitPtr = oldData.(*DNSCache).Hit
	} else {
		sHitPtr = new(uint64(0))
	}
	// 写入内存缓存
	MainCache.Store(key, &DNSCache{
		ChildInfo: sChildInfo,
		QueryTime: sQueryTime,
		Hit:       sHitPtr,
		CacheData: tmpMsg,
	})
	// 异步持久化到数据库
	// 将 json.Marshal 和 fmt.Sprintf 全部移入协程，不阻塞当前查询请求
	go func(k CacheKey, ci ChildInfo, qt int64, hitPtr *uint64, data []byte) {
		// 在协程内部获取当前命中值（快照）
		currentHit := atomic.LoadUint64(hitPtr)
		jsonChildInfo, err := json.Marshal(ci) // 把 ChildInfo 转为 []byte
		if err != nil {
			system.DNSLog.Error(fmt.Sprintf("序列化 ChildInfo 失败：%s", err.Error()))
			return
		}
		// 只有数据库需要这个拼接字符串作为主键
		keyStr := buildCacheKey(k)
		muCacheWrite.Lock()
		defer muCacheWrite.Unlock()
		query := `INSERT OR REPLACE INTO gogCache (CacheKey, ChildInfo, FirstQuery, Hit, CacheData) VALUES (?, ?, ?, ?, ?)`
		_, err = MainCacheDatabase.Exec(query, keyStr, jsonChildInfo, qt, currentHit, data)
		if err != nil {
			system.DNSLog.Error(fmt.Sprintf("异步写入缓存数据库失败：%s", err.Error()))
		}
	}(key, sChildInfo, sQueryTime, sHitPtr, msgPackByte)
}

func EnsureWALMode(db *sqlx.DB) error {
	var mode string
	err := db.QueryRow("PRAGMA journal_mode;").Scan(&mode)
	if err != nil {
		return fmt.Errorf("查询日志模式失败: %w", err)
	}
	if mode == "wal" {
		return nil // 已经是WAL模式，直接返回
	}

	// 尝试切换到WAL模式
	_, err = db.Exec("PRAGMA journal_mode=WAL;")
	if err != nil {
		return fmt.Errorf("设置WAL模式失败: %w", err)
	}

	// 验证切换结果
	err = db.QueryRow("PRAGMA journal_mode;").Scan(&mode)
	if err != nil {
		return fmt.Errorf("验证WAL模式失败: %w", err)
	}

	if mode != "wal" {
		return fmt.Errorf("切换到WAL模式失败，当前模式: %s", mode)
	}

	return nil
}
