package database

import (
	"GOGDNS/dnscachedata"
	"GOGDNS/rulefilter"
	"GOGDNS/statistics"
	"GOGDNS/system"

	"fmt"

	_ "github.com/logoove/sqlite"

	"time"
)

func LoadDatabase() {
	startRunTime := time.Now()

	LoadMainDB()          // 建立默认主数据库
	go LoadExternalInfo() // 加载外部Hosts 列表

	dnscachedata.LoadCacheDB() // 建立缓存数据库

	InitClientCfg() // 初始化客户端配置文件自定义规则过滤器

	statistics.InitDBCounters() // 初始化计数器数据库
	loadHisFromDB()             // 建立一个历史记录数据库

	system.DNSLog.Info(fmt.Sprintf("数据库初始化完毕%s",
		system.DNSLog.PDebug(fmt.Sprintf(" ...耗时：%s", time.Since(startRunTime)))))
}

// 关闭所有数据库连接
// 用于程序重启或退出前优雅地释放数据库资源
func CloseAllDatabases() {
	system.DNSLog.Info("正在关闭所有数据库连接...")
	startTime := time.Now()

	var hasError bool

	// 关闭客户端配置数据库 (MainClientDatabase)
	if MainClientDatabase != nil {
		_ = MainClientDatabase.Close() // 忽略错误，因为即将退出
		system.DNSLog.Info("已关闭客户端配置数据库")
	}

	// 关闭主数据库 (MainDatabase) - 外部Hosts 数据库
	if MainDatabase != nil {
		_ = MainDatabase.Close() // 忽略错误，因为即将退出
		system.DNSLog.Info("已关闭主数据库")
	}

	// 关闭缓存数据库 (MainCacheDatabase)
	if dnscachedata.MainCacheDatabase != nil {
		_ = dnscachedata.MainCacheDatabase.Close() // 忽略错误，因为即将退出
		system.DNSLog.Info("已关闭缓存数据库")
	}

	// 6. 停止历史记录写入器 (如果正在运行)
	StopHistoryWorker()
	// 历史库
	safeCloseDB(HisWriteDB, "历史记录写入库")
	safeCloseDB(HisReadDB, "历史记录读取库")
	// 清空变量，确保初始化失败时不会留下野指针
	HisWriteDB = nil
	HisReadDB = nil

	rulefilter.CloseDBGroup()    // 关闭阻止服务
	statistics.CloseDBCounters() // 关闭计数数据库

	// 等待短暂时间确保 WAL 文件检查点完成
	time.Sleep(500 * time.Millisecond)

	elapsed := time.Since(startTime)
	if hasError {
		system.DNSLog.Warning(fmt.Sprintf("数据库关闭完成（有错误）%s",
			system.DNSLog.PDebug(fmt.Sprintf(" ...耗时：%s", elapsed))))
	} else {
		system.DNSLog.Info(fmt.Sprintf("所有数据库连接已关闭%s",
			system.DNSLog.PDebug(fmt.Sprintf(" ...耗时：%s", elapsed))))
	}
}
