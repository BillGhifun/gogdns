package database

import (
	"GOGDNS/dnscachedata"
	"GOGDNS/dnsrecord"
	"GOGDNS/statistics"
	"GOGDNS/system"
	"context"
	"path/filepath"

	//sqlx "database/sql"
	"encoding/json"
	"fmt"

	"github.com/jmoiron/sqlx"
	_ "github.com/logoove/sqlite"
	//_ "modernc.org/sqlite"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

var HisWriteDB *sqlx.DB // 使用单独的写入器连接，避免读写冲突
var HisReadDB *sqlx.DB

var muWrite sync.RWMutex

type BackList struct {
	MatchList []dnsrecord.DNSQueryHistory
	NextLine  uint64
}

func loadHisFromDB() { // 初始化历史记录文件 加载历史记录数据
	startRunTime := time.Now()

	statistics.InitCount() // 各项计数器清零

	// 优雅关闭旧连接
	safeCloseDB(HisWriteDB, "历史记录写入库")
	safeCloseDB(HisReadDB, "历史记录读取库")
	// 清空变量，确保初始化失败时不会留下野指针
	HisWriteDB = nil
	HisReadDB = nil

	dbFile := filepath.Join(system.MainWorkstationPath, "db", "goghisdb.db") // 先安全地生成纯文件路径
	dsn := fmt.Sprintf("file:%s?cache=shared&mode=rwc", dbFile)              // 拼接 SQLite 的 URI 协议前缀和参数 注意：SQLite 要求使用 "file:" 前缀来启用高级参数

	var bErr error
	// 创建读取连接池
	HisReadDB, bErr = sqlx.Open("sqlite", dsn)
	if bErr != nil {
		system.DNSLog.Error(fmt.Sprintf("打开历史记录数据库时发生错误: %s\n", bErr.Error()))
		os.Exit(2000)
	}

	// 创建专用的写入连接
	HisWriteDB, bErr = sqlx.Open("sqlite", dsn)
	if bErr != nil {
		system.DNSLog.Error(fmt.Sprintf("打开写入数据库连接时发生错误: %s\n", bErr.Error()))
		os.Exit(2000)
	}

	//============================================================================
	// 设置连接池
	HisReadDB.SetMaxIdleConns(5) // 读取连接池可以设置多一些
	HisReadDB.SetMaxOpenConns(10)
	HisReadDB.SetConnMaxLifetime(8 * time.Minute)

	// 写入连接只需要1个连接
	HisWriteDB.SetMaxIdleConns(1)
	HisWriteDB.SetMaxOpenConns(1)
	HisWriteDB.SetConnMaxLifetime(8 * time.Minute)
	//============================================================================

	// 启用 WAL 模式 (两个连接都需要设置)
	_, err := HisReadDB.Exec("PRAGMA journal_mode=WAL;")
	if err != nil {
		system.DNSLog.Warning(fmt.Sprintf("无法设置读取数据库WAL: %s\n", err.Error()))
	}

	_, err = HisWriteDB.Exec("PRAGMA journal_mode=WAL;")
	if err != nil {
		system.DNSLog.Warning(fmt.Sprintf("无法设置写入数据库WAL: %s\n", err.Error()))
	}

	// 设置 synchronous 模式为 NORMAL
	_, err = HisWriteDB.Exec("PRAGMA synchronous = NORMAL;")
	if err != nil {
		system.DNSLog.Warning(fmt.Sprintf("设置synchronous失败: %s", err.Error()))
	}

	// 设置更大的缓存
	//_, err = HisWriteDB.Exec("PRAGMA cache_size = 20000;")
	_, err = HisWriteDB.Exec("PRAGMA cache_size = 2000;")
	if err != nil {
		system.DNSLog.Warning(fmt.Sprintf("设置cache_size失败: %s", err.Error()))
	}

	// 设置写入临时数据的模式
	_, err = HisWriteDB.Exec("PRAGMA temp_store = MEMORY;")
	if err != nil {
		system.DNSLog.Warning(fmt.Sprintf("设置temp_store失败: %s", err.Error()))
	}

	// 设置锁定模式为 NORMAL
	_, err = HisWriteDB.Exec("PRAGMA locking_mode = NORMAL;")
	if err != nil {
		system.DNSLog.Warning(fmt.Sprintf("设置locking_mode失败: %s", err.Error()))
	}

	// 对于顺序写入优化：设置较大的页面大小
	_, err = HisWriteDB.Exec("PRAGMA page_size = 8192;")
	if err != nil {
		system.DNSLog.Warning(fmt.Sprintf("设置page_size失败: %s", err.Error()))
	}

	// 禁用自动清理，提高顺序写入性能
	_, err = HisWriteDB.Exec("PRAGMA auto_vacuum = NONE;")
	if err != nil {
		system.DNSLog.Warning(fmt.Sprintf("设置auto_vacuum失败: %s", err.Error()))
	}

	createHistoryTable() // 建立历史记录表

	StopHistoryWorker() // 先停止
	InitHistoryWorker() // 记录历史记录

	statistics.GetDBCount() // 得到程序启动之前已固化的统计数据

	system.DNSLog.Info(fmt.Sprintf("初始化历史记录数据库完毕%s",
		system.DNSLog.PDebug(fmt.Sprintf(" ...耗时: %s", time.Since(startRunTime)))))
}

// 辅助函数：安全关闭数据库连接
func safeCloseDB(db *sqlx.DB, name string) {
	if db != nil {
		err := db.Close()
		if err != nil {
			system.DNSLog.Error(fmt.Sprintf("关闭%s失败: %v", name, err))
		} else {
			// 重要：关闭后置为 nil，防止被重复关闭或误用
			system.DNSLog.Info(fmt.Sprintf("%s 已关闭", name))
		}
	}
}

// 建立历史记录表
var createHisTable = `create table if not exists gogHistory (
        ID integer not null primary key AUTOINCREMENT,
        LocalAddr text,
        CID text, 
        CIP text, 
        QueryMod tinyint unsigned,
        QueryDomain text,
        QueryType int unsigned,
        QueryClass int unsigned,
        QueryStatus tinyint,
        QueryInfoList text,
        ChildInfo text,
        QueryTime bigint unsigned
    );`

// 建立历史记录表的索引
var indexHisTable = []string{
	"CREATE INDEX IF NOT EXISTS idx_query_domain ON gogHistory(QueryDomain);",
	"CREATE INDEX IF NOT EXISTS idx_domain_status ON gogHistory(QueryDomain, QueryStatus);",
	"CREATE INDEX IF NOT EXISTS idx_cid_status ON gogHistory(CID, QueryStatus);",
	"CREATE INDEX IF NOT EXISTS idx_cid_domain_status ON gogHistory(CID, QueryDomain, QueryStatus);",
}

func createHistoryTable() {
	_, err := HisWriteDB.Exec(createHisTable) // 使用写入连接创建表
	if err != nil {
		system.DNSLog.Error(fmt.Sprintf("建立数据库历史记录时发生错误: %s\n", err.Error()))
		os.Exit(2003)
	}
	createHistoryIndexes() // 创建索引
}

// createHistoryIndexes 创建历史记录表的索引
func createHistoryIndexes() {
	for _, stmt := range indexHisTable {
		HisWriteDB.Exec(stmt)
	}
}

// 2026-01-13 新的历史记录清空函数 (已修复死锁 & 性能优化)
func DeleteHistoryTableA() error {
	// 解开死锁
	// 必须在获取 `muWrite.Lock()` 之前停止 Worker。
	// 这样 Worker 在收尾写入时才能正常获取到锁并退出。
	StopHistoryWorker()

	// 确保无论操作成功与否，退出时都能重启 Worker，继续记录新数据
	defer InitHistoryWorker()

	// 安全加锁
	// Worker 彻底退出后，现在可以安全地锁定写入流，禁止新的并发写入
	muWrite.Lock()
	defer muWrite.Unlock()

	// 开启事务执行所有的 DDL 操作，在 SQLite 中极其高效
	tx, err := HisWriteDB.Begin()
	if err != nil {
		return fmt.Errorf("开启事务失败: %v", err)
	}

	// 删除旧表（SQLite 中事务内 DROP TABLE 只是标记操作，非常快）
	if _, err = tx.Exec("DROP TABLE IF EXISTS gogHistory;"); err != nil {
		tx.Rollback()
		return fmt.Errorf("删除旧表失败: %v", err)
	}

	// 创建新表
	if _, err = tx.Exec(createHisTable); err != nil {
		tx.Rollback()
		return fmt.Errorf("创建新表失败: %v", err)
	}

	// 创建索引
	// 在空表上创建索引耗时约等于 0。放在同一个事务里保证了一致性和绝对速度。
	for _, sql := range indexHisTable {
		if _, err = tx.Exec(sql); err != nil {
			// 索引失败不中断回滚，记录错误即可
			system.DNSLog.Error(fmt.Sprintf("重建索引失败 [%s]: %v", sql, err))
		}
	}

	// 提交所有变更，旧表瞬间消亡，新表立即上位
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("提交基础表事务失败: %v", err)
	}

	return nil
}

// 2026-01-13 性能诊断版

var isCleaning bool // 增加一个简单的状态位
var muClean sync.Mutex

func DeleteHistoryTable() error {
	// 防重入保护
	muClean.Lock()
	if isCleaning {
		muClean.Unlock()
		return fmt.Errorf("已有清理任务在运行中")
	}
	isCleaning = true
	muClean.Unlock()

	defer func() {
		muClean.Lock()
		isCleaning = false
		muClean.Unlock()
	}()

	StopHistoryWorker()
	defer InitHistoryWorker()

	muWrite.Lock()
	defer muWrite.Unlock()

	tx, err := HisWriteDB.Begin()
	if err != nil {
		return fmt.Errorf("开启事务失败: %v", err)
	}

	// 在事务开启后立即对该事务所在的连接生效
	tx.Exec("PRAGMA synchronous = OFF;")

	// DELETE 触发截断优化，且保留索引结构
	if _, err = tx.Exec("DELETE FROM gogHistory;"); err != nil {
		tx.Rollback()
		return err
	}

	// 重置 ID
	tx.Exec("DELETE FROM sqlite_sequence WHERE name='gogHistory';")

	if err = tx.Commit(); err != nil {
		return fmt.Errorf("提交事务失败: %v", err)
	}

	// 恢复同步级别 (如果全局是 NORMAL)
	HisWriteDB.Exec("PRAGMA synchronous = NORMAL;")

	return nil
}

// VacuumHistoryDB 执行 SQLite VACUUM 命令，压缩整个历史数据库文件。
// VACUUM 会重建数据库文件，回收空闲空间，减小文件体积。
// 执行期间会暂停历史记录写入，确保没有其他连接在写入，以保证安全。
func VacuumHistoryDB() error { // 压缩数据库
	// 停止后台写入协程，防止 VACUUM 期间有写入操作
	StopHistoryWorker()
	// 确保函数退出时重新启动写入协程
	defer InitHistoryWorker()

	// 加写锁，禁止其他并发写入（包括可能的手动写入）
	muWrite.Lock()
	defer muWrite.Unlock()

	// 执行 VACUUM
	// 注意：VACUUM 不能在事务内执行，直接使用数据库连接执行即可
	if _, err := HisWriteDB.Exec("VACUUM;"); err != nil {
		return fmt.Errorf("VACUUM 失败: %v", err)
	}
	system.DNSLog.Info("压缩历史记录数据库完毕")
	return nil
}

// 保持数据库只有最新的 300 万条数据
func AutoCleanupHistory() {
	muWrite.Lock()
	defer muWrite.Unlock()
	query := `DELETE FROM gogHistory WHERE ID < (SELECT MAX(ID) - 3000000 FROM gogHistory);`
	start := time.Now()
	_, err := HisWriteDB.Exec(query)
	if err != nil {
		system.DNSLog.Warning(fmt.Sprintf("自动清理旧数据失败: %v", err))
		return
	}
	system.DNSLog.Info(fmt.Sprintf("自动清理完成, 耗时: %v", time.Since(start)))
}

// 2026-01-13 新的历史记录搜索函数
func SearchHistory(nIP string, nDomain string, nType string, nStatus string, nStart int) BackList {
	var conditions []string
	var args []interface{}

	if nStart > 1 {
		conditions = append(conditions, "ID < ?")
		args = append(args, nStart)
	}

	addCondition := func(field string, value string) {
		if value == "" || value == "%" {
			return
		}
		if strings.Contains(value, "%") {
			conditions = append(conditions, field+" LIKE ?")
		} else {
			conditions = append(conditions, field+" = ?")
		}
		args = append(args, value)
	}

	addCondition("CID", nIP)
	addCondition("QueryDomain", nDomain)

	if nType != "%" {
		conditions = append(conditions, "QueryType = ?")
		args = append(args, nType)
	}

	if nStatus != "%" {
		conditions = append(conditions, "QueryStatus = ?")
		args = append(args, nStatus)
	}

	query := `SELECT ID,LocalAddr,CID,CIP,QueryMod,QueryDomain,QueryType,QueryClass,QueryStatus,QueryInfoList,ChildInfo,QueryTime FROM gogHistory`
	if len(conditions) > 0 {
		query += " WHERE " + strings.Join(conditions, " AND ")
	}
	query += ` ORDER BY ID DESC LIMIT 51`

	muWrite.RLock() // 读取锁，允许并发读取
	stmt, err := HisReadDB.Prepare(query)
	if err != nil {
		muWrite.RUnlock()
		system.DNSLog.Error(fmt.Sprintf("查询历史记录准备失败: %s", err))
		return BackList{}
	}

	rows, err := stmt.Query(args...)
	// 查询已启动，现在可以安全释放读锁
	muWrite.RUnlock()

	if err != nil {
		stmt.Close()
		system.DNSLog.Error(fmt.Sprintf("查询历史记录执行失败: %s", err))
		return BackList{}
	}
	defer stmt.Close()
	defer rows.Close()

	var hisList = make([]dnsrecord.DNSQueryHistory, 0, 50)
	var tmpNextLine uint64
	count := 0

	for rows.Next() {
		count++
		if count > 50 {
			var tmpID uint64
			err = rows.Scan(&tmpID, new(interface{}), new(interface{}), new(interface{}), new(interface{}), new(interface{}), new(interface{}), new(interface{}), new(interface{}), new(interface{}), new(interface{}), new(interface{}))
			if err == nil {
				tmpNextLine = tmpID
			}
			break
		}

		var tmpID uint64
		var tmpInfoList string
		var tmpQueryTime int64
		var tmpChildInfo string
		var record dnsrecord.DNSQueryHistory

		err := rows.Scan(
			&tmpID, &record.ServerAddr, &record.ClientID, &record.ClientIP,
			&record.QueryMod, &record.QueryDomain, &record.QueryType, &record.QueryClass,
			&record.QueryStatus, &tmpInfoList, &tmpChildInfo, &tmpQueryTime,
		)
		if err != nil {
			system.DNSLog.Error(fmt.Sprintf("解析行数据失败: %s", err))
			continue
		}

		var tmpGetChildInfo dnscachedata.ChildInfo
		if tmpChildInfo != "" && tmpChildInfo != "{}" {
			if err := json.Unmarshal([]byte(tmpChildInfo), &tmpGetChildInfo); err != nil {
				system.DNSLog.Error(fmt.Sprintf("解析ChildInfo失败: %s", err))
			}
		}

		record.BackInfoList = tmpInfoList
		record.ChildInfo = tmpGetChildInfo
		record.QueryTime = tmpQueryTime

		hisList = append(hisList, record)

		if tmpNextLine == 0 && count == 50 {
			tmpNextLine = tmpID - 1
		}
	}

	return BackList{
		MatchList: hisList,
		NextLine:  tmpNextLine,
	}
}

var (
	HistoryQueue  = make(chan *dnsrecord.DNSQueryHistory, 1000)
	historyCancel context.CancelFunc
	historyDone   chan struct{}
)

// 启动处理函数
func InitHistoryWorker() {
	ctx, cancel := context.WithCancel(context.Background())
	historyCancel = cancel
	historyDone = make(chan struct{})

	go func() {
		defer close(historyDone)
		batch := make([]*dnsrecord.DNSQueryHistory, 0, 100)
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				// 收到停止信号后，清理队列残余
				remaining := true
				for remaining {
					select {
					case q := <-HistoryQueue:
						batch = append(batch, q)
					default:
						remaining = false
					}
				}
				if len(batch) > 0 {
					insertBatchHistoryData(batch)
				}
				return

			case query := <-HistoryQueue:
				batch = append(batch, query)
				if len(batch) >= 100 {
					insertBatchHistoryData(batch)
					batch = batch[:0]
				}

			case <-ticker.C:
				if len(batch) > 0 {
					insertBatchHistoryData(batch)
					batch = batch[:0]
				}
			}
		}
	}()
}

// StopHistoryWorker 停止函数
func StopHistoryWorker() {
	if historyCancel != nil {
		historyCancel() // 触发 ctx.Done()
		<-historyDone   // 阻塞等待协程把数据存完并彻底关闭
		historyCancel = nil
	}
}

// 2026-02-11
func insertBatchHistoryData(queries []*dnsrecord.DNSQueryHistory) {
	if len(queries) == 0 {
		return
	}

	var lastErr error
	for retry := 0; retry < 3; retry++ {
		if retry > 0 {
			time.Sleep(time.Duration(retry) * 50 * time.Millisecond)
		}

		muWrite.Lock()

		tx, err := HisWriteDB.Begin()
		if err != nil {
			muWrite.Unlock()
			lastErr = fmt.Errorf("开启写入事务失败: %w", err)
			continue
		}

		query := `
			INSERT INTO gogHistory (
				LocalAddr, CID, CIP, QueryMod, QueryDomain, 
				QueryType, QueryClass, QueryStatus, QueryInfoList, 
				ChildInfo, QueryTime
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

		stmt, err := tx.Prepare(query)
		if err != nil {
			tx.Rollback()
			muWrite.Unlock()
			lastErr = fmt.Errorf("准备事务预编译语句失败: %w", err)
			continue
		}

		successCount := 0
		var currentRetryNeeded bool

		for _, sourceQuery := range queries {
			tmpQueryDomain := sourceQuery.QueryDomain
			if tmpQueryDomain == "" {
				tmpQueryDomain = "<root>"
			}

			jsonChildInfo, err := json.Marshal(sourceQuery.ChildInfo)
			if err != nil {
				jsonChildInfo = []byte("{}")
			}

			_, err = stmt.Exec(
				sourceQuery.ServerAddr,
				sourceQuery.ClientID,
				sourceQuery.ClientIP,
				sourceQuery.QueryMod,
				tmpQueryDomain,
				sourceQuery.QueryType,
				sourceQuery.QueryClass,
				sourceQuery.QueryStatus,
				sourceQuery.BackInfoList,
				jsonChildInfo,
				sourceQuery.QueryTime,
			)

			if err != nil {
				if strings.Contains(err.Error(), "database is locked") {
					currentRetryNeeded = true
					break
				}
				system.DNSLog.Error(fmt.Sprintf("插入单条记录失败: %v", err))
				continue
			}
			successCount++
		}

		stmt.Close()

		if currentRetryNeeded {
			tx.Rollback()
			muWrite.Unlock()
			continue
		}

		if err := tx.Commit(); err != nil {
			muWrite.Unlock()
			lastErr = fmt.Errorf("提交写入事务失败: %w", err)
			continue
		}

		muWrite.Unlock()
		for i := 0; i < successCount; i++ {
			statistics.IncrementCounter(strconv.Itoa(int(queries[i].QueryStatus)))
		}
		return
	}

	if lastErr != nil {
		system.DNSLog.Error(fmt.Sprintf("批量插入历史记录最终失败: %v", lastErr))
	}
}
