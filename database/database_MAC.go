package database

import (
	"GOGDNS/dnsconfig"
	"GOGDNS/system"
	"path/filepath"

	//sqlx "database/sql"
	"fmt"

	"github.com/jmoiron/sqlx"
	_ "github.com/logoove/sqlite"

	//"github.com/jmoiron/sqlx"
	//_ "github.com/ncruces/go-sqlite3/driver"
	//_ "github.com/ncruces/go-sqlite3/embed"
	//_ "github.com/logoove/sqlite"
	//_ "modernc.org/sqlite"
	//_ "github.com/glebarez/sqlite"
	"os"
	"reflect"
	"strings"
)

var MainMACDatabase *sqlx.DB

func LoadMACDB() {
	if dnsconfig.MacVendorDBPath == "" {
		system.DNSLog.Warning("未指定MAC供应商数据库")
		return
	}
	dbFile := filepath.Join(system.MainWorkstationPath, dnsconfig.MacVendorDBPath)
	if !system.IsExist(dbFile) {
		system.DNSLog.Warning(fmt.Sprintf("未找到MAC供应商数据库,详情: %s", "https://github.com/WH-2099/macdb?tab=readme-ov-file"))
		return
	}
	v := reflect.ValueOf(MainMACDatabase) // 数据库指针未初始化实体
	if !v.IsValid() || (v.Kind() == reflect.Ptr && v.IsNil()) {
		// MAC数据库未初始化
		// return
	} else {
		err := MainMACDatabase.Close()
		if err != nil {
			system.DNSLog.Error(fmt.Sprintf("重载MAC数据库时发生错误: %s\n", err.Error()))
			return
		}
	}

	dsn := fmt.Sprintf("file:%s", dbFile) // 拼接 SQLite 的 URI 协议前缀和参数 注意：SQLite 要求使用 "file:" 前缀来启用高级参数
	var err error
	MainMACDatabase, err = sqlx.Open("sqlite", dsn)
	if err != nil {
		system.DNSLog.Error(fmt.Sprintf("加载MAC数据库时发生错误: %s\n", err.Error()))
		os.Exit(2006)
	}
	system.DNSLog.Info("MAC供应商数据库已加载")
}

func SearchMACVendor(sMAC string) string { // 查询记录位置
	stmt, err := MainMACDatabase.Prepare("select organization_name from mac where assignment = ?")
	if err != nil { //log.Fatal(err)
		return ""
	}
	defer stmt.Close()
	var tmpVendorName string
	err = stmt.QueryRow(formatMAC(sMAC)).Scan(&tmpVendorName)
	if err != nil { //log.Fatal(err)
		return ""
	}
	return tmpVendorName
}

func formatMAC(sMAC string) string { // 格式化MAC
	var tmpMAC string
	if len(sMAC) < 6 {
		return ""
	}
	tmpMAC = strings.Replace(sMAC, ":", "", -1)
	tmpMAC = strings.Replace(tmpMAC, "-", "", -1)
	if len(tmpMAC) < 6 {
		return ""
	}
	return strings.ToUpper(tmpMAC[:6])
}
