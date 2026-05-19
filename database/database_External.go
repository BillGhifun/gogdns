package database

import (
	"GOGDNS/dnsconfig"
	"GOGDNS/nettools"
	"GOGDNS/rulefile"
	"GOGDNS/rulefilter"
	"GOGDNS/system"
	"crypto/sha1"
	"database/sql"
	"log/slog"
	"path/filepath"

	"github.com/jmoiron/sqlx"
	_ "github.com/logoove/sqlite"

	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

var MainDatabase *sqlx.DB

// ==================== 接口定义 ====================

// ExternalRuleStorage 外部规则存储接口（数据访问层）
type ExternalRuleStorage interface {
	GetAll() ([]ExternalRule, error)
	GetByURL(url string) (*ExternalRule, error)
	Insert(rule *ExternalRule) error
	UpdateState(url string, state int8) error
	Delete(url string) error
	UpdateTime(url string) error
}

// RuleFilterAccessor 规则过滤器访问接口
type RuleFilterAccessor interface {
	AddRuleGroup(filter rulefilter.MainFilter) (int, error)
	RemoveRuleGroupFromURL(url string) error
	ToggleRuleGroupFromURL(url string, enable bool) error
	UpdateRuleGroupFromURL(url string, filter *rulefilter.MainFilter) error
	GetRuleGroupFromURL(url string) (*rulefilter.MainFilter, error)
}

// FileDataFetcher 文件数据获取/保存接口
type FileDataFetcher interface {
	FetchFile(url string) (string, error)
	SaveFile(url string, data []byte) error
}

// ==================== 数据模型 ====================

// ExternalRule 外部规则数据模型
type ExternalRule struct {
	ID         int64  `json:"id"`
	ListName   string `json:"hostsName"`
	URL        string `json:"url"`
	UpdateTime int64  `json:"updateTime"`
	State      int8   `json:"state"`
}

// ExternalHostsJson 前端JSON输出结构
type ExternalHostsJson struct {
	Index      int64  `json:"index"`
	ID         int64  `json:"id"`
	HostsName  string `json:"hostsName"`
	URL        string `json:"url"`
	Line       int    `json:"line"`
	UpdateTime int64  `json:"updateTime"`
	State      int64  `json:"state"`
}

// ==================== 存储层实现 ====================

// sqliteExternalStorage SQLite存储实现
type sqliteExternalStorage struct {
	db *sqlx.DB
}

func newSQLiteExternalStorage(db *sqlx.DB) *sqliteExternalStorage {
	return &sqliteExternalStorage{db: db}
}

func (s *sqliteExternalStorage) GetAll() ([]ExternalRule, error) {
	rows, err := s.db.Query("SELECT ID,ListName,URL,UpdateTime,State FROM gogExternal ORDER BY ID")
	if err != nil {
		return nil, fmt.Errorf("查询外部规则列表失败: %w", err)
	}
	defer rows.Close()

	var rules []ExternalRule
	for rows.Next() {
		var r ExternalRule
		err := rows.Scan(&r.ID, &r.ListName, &r.URL, &r.UpdateTime, &r.State)
		if err != nil {
			return nil, fmt.Errorf("读取外部规则行失败: %w", err)
		}
		rules = append(rules, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("迭代外部规则结果失败: %w", err)
	}
	return rules, nil
}

func (s *sqliteExternalStorage) GetByURL(url string) (*ExternalRule, error) {
	var r ExternalRule
	err := s.db.QueryRow("SELECT ID,ListName,URL,UpdateTime,State FROM gogExternal WHERE URL = ?", url).
		Scan(&r.ID, &r.ListName, &r.URL, &r.UpdateTime, &r.State)
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *sqliteExternalStorage) Insert(rule *ExternalRule) error {
	stmt, err := s.db.Prepare("SELECT ListName FROM gogExternal WHERE URL = ?")
	if err != nil {
		return err
	}
	defer stmt.Close()

	var tmpName string
	err = stmt.QueryRow(rule.URL).Scan(&tmpName)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			// URL不存在，插入新记录
			tmpSql := `replace into gogExternal (ListName,URL, UpdateTime,State) values(?,?,?,?)`
			stmt2, err := s.db.Prepare(tmpSql)
			if err != nil {
				return err
			}
			defer stmt2.Close()
			_, err = stmt2.Exec(rule.ListName, rule.URL, rule.UpdateTime, rule.State)
			return err
		}
		return err
	}
	return fmt.Errorf("已存在的过滤列表")
}

func (s *sqliteExternalStorage) UpdateState(url string, state int8) error {
	stmt, err := s.db.Prepare("update gogExternal set State=? where URL=?")
	if err != nil {
		return err
	}
	defer stmt.Close()
	res, err := stmt.Exec(state, url)
	if err != nil {
		return err
	}
	_, err = res.RowsAffected()
	return err
}

func (s *sqliteExternalStorage) Delete(url string) error {
	stmt, err := s.db.Prepare("delete from gogExternal where URL=?")
	if err != nil {
		return err
	}
	defer stmt.Close()
	res, err := stmt.Exec(url)
	if err != nil {
		return err
	}
	_, err = res.RowsAffected()
	return err
}

func (s *sqliteExternalStorage) UpdateTime(url string) error {
	rule, err := s.GetByURL(url)
	if err != nil {
		return err
	}
	tmpSql := `replace into gogExternal (ID,ListName,URL, UpdateTime,State) values(?,?,?,?,?)`
	stmt, err := s.db.Prepare(tmpSql)
	if err != nil {
		return err
	}
	defer stmt.Close()
	_, err = stmt.Exec(rule.ID, rule.ListName, url, time.Now().Unix(), 1)
	return err
}

// ==================== 文件操作实现 ====================

// localFileDataFetcher 本地文件数据获取/保存实现
type localFileDataFetcher struct{}

func newLocalFileDataFetcher() *localFileDataFetcher { return &localFileDataFetcher{} }

func (f *localFileDataFetcher) FetchFile(url string) (string, error) {
	sha1Hash := sha1.Sum([]byte(url))
	return rulefile.ReadCfgFile(system.MainListsPath, fmt.Sprintf("%x", sha1Hash), system.KeepCRLF, "")
}

func (f *localFileDataFetcher) SaveFile(url string, data []byte) error {
	sha1Hash := sha1.Sum([]byte(url))
	tmpFileName := fmt.Sprintf("%x", sha1Hash)
	return system.SaveToLists(tmpFileName, data, 0644)
}

// ==================== 服务层 ====================

// ExternalRuleService 外部规则服务（协调存储、过滤器、文件操作）
type ExternalRuleService struct {
	storage ExternalRuleStorage
	filter  RuleFilterAccessor
	fetcher FileDataFetcher
}

// 全局服务实例，保持向后兼容
var GlobalExternalRuleService *ExternalRuleService

// NewExternalRuleService 创建外部规则服务
func NewExternalRuleService(storage ExternalRuleStorage, filter RuleFilterAccessor, fetcher FileDataFetcher) *ExternalRuleService {
	return &ExternalRuleService{
		storage: storage,
		filter:  filter,
		fetcher: fetcher,
	}
}

// InitExternalRuleService 初始化全局外部规则服务实例
func InitExternalRuleService() error {
	GlobalExternalRuleService = NewExternalRuleService(
		newSQLiteExternalStorage(MainDatabase),
		&ruleFilterAdapter{},
		newLocalFileDataFetcher(),
	)
	return nil
}

// GetList 获取所有外部规则列表（返回JSON字符串供前端使用）
func (s *ExternalRuleService) GetList() (string, error) {
	rules, err := s.storage.GetAll()
	if err != nil {
		return "", err
	}

	var tmpExternalList []ExternalHostsJson
	for i, r := range rules {
		tmpGroup, err := s.filter.GetRuleGroupFromURL(r.URL)
		if err != nil {
			continue
		}
		tmpExternalList = append(tmpExternalList, ExternalHostsJson{
			Index:      int64(i + 1),
			ID:         r.ID,
			HostsName:  r.ListName,
			URL:        r.URL,
			Line:       tmpGroup.Line,
			UpdateTime: r.UpdateTime,
			State:      int64(r.State),
		})
	}

	if len(tmpExternalList) == 0 {
		return `{"err":"1","msg":"没有数据"}`, fmt.Errorf("no data")
	}

	sort.Slice(tmpExternalList, func(i, j int) bool {
		return tmpExternalList[i].Index < tmpExternalList[j].Index
	})

	marshal, err := json.Marshal(tmpExternalList)
	if err != nil {
		return `{"err":"1","msg":"格式化Json错误"}`, fmt.Errorf("json data error")
	}
	return string(marshal), nil
}

// Add 新增一条外部规则
func (s *ExternalRuleService) Add(name, url string) error {
	rule := &ExternalRule{
		ListName: name,
		URL:      url,
		State:    0,
	}
	if err := s.storage.Insert(rule); err != nil {
		return err
	}

	// 添加空的规则组
	nFilter := rulefilter.MainFilter{}
	_, err := s.filter.AddRuleGroup(rulefilter.MainFilter{
		Switch:       false,
		Name:         name,
		URL:          url,
		Line:         nFilter.Line,
		AllowFilters: nFilter.AllowFilters,
		BlockFilters: nFilter.BlockFilters,
	})
	return err
}

// SetState 设置规则启用/禁用状态
func (s *ExternalRuleService) SetState(url string, state int8) error {
	if err := s.storage.UpdateState(url, state); err != nil {
		return err
	}

	tmpSwitch := state == 1

	// 设置开关状态
	if err := s.filter.ToggleRuleGroupFromURL(url, tmpSwitch); err != nil {
		return err
	}

	// 如果有文件则填充原始数据
	externalData, err := s.fetcher.FetchFile(url)
	if err == nil {
		nFilter := parseExternalHostsData(externalData)
		return s.filter.UpdateRuleGroupFromURL(url, nFilter)
	}
	return nil
}

// Delete 删除一条外部规则
func (s *ExternalRuleService) Delete(url string) error {
	if err := s.storage.Delete(url); err != nil {
		return err
	}
	return s.filter.RemoveRuleGroupFromURL(url)
}

// Refresh 刷新外部规则数据源（从网络拉取）
func (s *ExternalRuleService) Refresh(url string) error {
	rule, err := s.storage.GetByURL(url)
	if err != nil {
		return err
	}

	if rule.State != 1 {
		return fmt.Errorf("请先启用规则")
	}

	// 从网络下载文件
	htmlPage, sCode, err := nettools.OpenPage(true, url, map[string]string{})
	if err != nil {
		if strings.Contains(err.Error(), "timeout") {
			return fmt.Errorf("超时")
		}
		if strings.Contains(err.Error(), "actively refused") || strings.Contains(err.Error(), "no route to host") {
			return fmt.Errorf("网络连接失败，请检查网络或尝试禁用IPv6: %s", err.Error())
		}
		return err
	}
	if sCode != 200 || len(htmlPage) == 0 {
		return fmt.Errorf("拉取数据失败 状态码: %d", sCode)
	}

	// 保存到本地
	if err := s.fetcher.SaveFile(url, htmlPage); err != nil {
		return err
	}

	// 解析并更新规则组
	nFilter := parseExternalHostsData(string(htmlPage))
	if err := s.filter.UpdateRuleGroupFromURL(url, nFilter); err != nil {
		return fmt.Errorf("装载外部规则失败: %s", err.Error())
	}

	// 更新数据库时间戳
	return s.storage.UpdateTime(url)
}

// LoadAll 加载所有数据库中的规则到过滤器（程序启动时调用）
func (s *ExternalRuleService) LoadAll() string {
	// 先初始化过滤器，防止 GlobalHostsFilter 为 nil
	if err := s.InitFilter(); err != nil {
		return ""
	}

	if dnsconfig.SwitchExternalHosts == 0 {
		return system.DNSLog.Info("已禁用装载外部Hosts数据")
	}

	rules, err := s.storage.GetAll()
	if err != nil {
		return system.DNSLog.Error(fmt.Sprintf("设置外部Hosts状态时发生错误: %s\n", err.Error()))
	}

	type rowData struct {
		Name  string
		URL   string
		State int8
	}
	var rowDataList []rowData
	for _, r := range rules {
		rowDataList = append(rowDataList, rowData{
			Name:  r.ListName,
			URL:   r.URL,
			State: r.State,
		})
	}

	var totalLines int
	for _, r := range rowDataList {
		switched := r.State == 1
		var nFilter *rulefilter.MainFilter

		if switched {
			externalData, err := s.fetcher.FetchFile(r.URL)
			if err != nil {
				nFilter = &rulefilter.MainFilter{} // 空列表
			} else {
				nFilter = parseExternalHostsData(externalData)
			}
		} else {
			nFilter = &rulefilter.MainFilter{}
		}

		s.filter.AddRuleGroup(rulefilter.MainFilter{
			Switch:       switched,
			Name:         r.Name,
			URL:          r.URL,
			Line:         nFilter.Line,
			AllowFilters: nFilter.AllowFilters,
			BlockFilters: nFilter.BlockFilters,
		})
		totalLines += nFilter.Line
	}

	return system.DNSLog.Info(fmt.Sprintf("装载外部Hosts数据共[%d]条", totalLines))
}

// InitFilter 初始化规则过滤器
func (s *ExternalRuleService) InitFilter() error {
	warnLogger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelWarn + 1}))
	slog.SetDefault(warnLogger)

	var err error
	rulefilter.GlobalHostsFilter, err = rulefilter.NewRuleFilter(warnLogger)
	if err != nil {
		return fmt.Errorf(system.DNSLog.Error(fmt.Sprintf("初始化外部过滤器时错误: %s", err.Error())))
	}
	return nil
}

// ==================== 辅助函数 =================---

// parseExternalHostsData 解析外部Hosts文本数据为规则过滤器
func parseExternalHostsData(data string) *rulefilter.MainFilter {
	splitCfgStr := strings.Split(data, "\n")
	allowFilters, blockFilters, tmpLines, _ := rulefilter.LoadAndProcessRulesFromStringArray(splitCfgStr)
	system.DNSLog.Info(fmt.Sprintf("装载外部Hosts:[%d]条", tmpLines))
	return &rulefilter.MainFilter{
		Line:         tmpLines,
		AllowFilters: allowFilters,
		BlockFilters: blockFilters,
	}
}

// ruleFilterAdapter 将全局 rulefilter.GlobalHostsFilter 适配到 RuleFilterAccessor 接口
type ruleFilterAdapter struct{}

func (a *ruleFilterAdapter) AddRuleGroup(f rulefilter.MainFilter) (int, error) {
	return rulefilter.GlobalHostsFilter.AddRuleGroup(f)
}
func (a *ruleFilterAdapter) RemoveRuleGroupFromURL(url string) error {
	return rulefilter.GlobalHostsFilter.RemoveRuleGroupFromURL(url)
}
func (a *ruleFilterAdapter) ToggleRuleGroupFromURL(url string, enable bool) error {
	return rulefilter.GlobalHostsFilter.ToggleRuleGroupFromURL(url, enable)
}
func (a *ruleFilterAdapter) UpdateRuleGroupFromURL(url string, filter *rulefilter.MainFilter) error {
	return rulefilter.GlobalHostsFilter.UpdateRuleGroupFromURL(url, filter)
}
func (a *ruleFilterAdapter) GetRuleGroupFromURL(url string) (*rulefilter.MainFilter, error) {
	return rulefilter.GlobalHostsFilter.GetRuleGroupFromURL(url)
}

// ==================== 向后兼容的包级函数 ====================
// 这些函数保留原签名不变，内部委托给 GlobalExternalRuleService，
// 确保 webctlserver/gogHTTPServer.go 和 database/database_func.go 无需修改即可编译通过。

func GetExternalHostsList() (string, error) {
	return GlobalExternalRuleService.GetList()
}

func SetExternalState(sURL string, sState int8) error {
	return GlobalExternalRuleService.SetState(sURL, sState)
}

func GetExternalFile(URL string) (string, error) {
	return GlobalExternalRuleService.fetcher.FetchFile(URL)
}

func SaveExternalFile(URL string, data []byte) error {
	return GlobalExternalRuleService.fetcher.SaveFile(URL, data)
}

func UpdateExternalData(sURL string) error {
	return GlobalExternalRuleService.Refresh(sURL)
}

func InsertExternalData(sName string, sURL string) error {
	return GlobalExternalRuleService.Add(sName, sURL)
}

func DeleteExternal(sURL string) error {
	return GlobalExternalRuleService.Delete(sURL)
}

func InitMainHostsFilter() error {
	return GlobalExternalRuleService.InitFilter()
}

func LoadExternalInfo() string {
	return GlobalExternalRuleService.LoadAll()
}

// ==================== 数据库初始化 ====================

func LoadMainDB() {
	startRunTime := time.Now()

	if MainDatabase != nil {
		_ = MainDatabase.Close()
	}

	dbFile := filepath.Join(system.MainWorkstationPath, "db", "gogdb.db")
	dsn := fmt.Sprintf("file:%s?cache=shared&_journal_mode=WAL", dbFile)

	var err error
	MainDatabase, err = sqlx.Open("sqlite", dsn)
	if err != nil {
		system.DNSLog.Error(fmt.Sprintf("打开程序主数据库时发生错误: %s\n", err.Error()))
		os.Exit(2000)
	}

	createExternalTable()
	InitExternalRuleService() // 初始化全局服务实例

	system.DNSLog.Info(fmt.Sprintf("初始化外部Hosts数据库完毕%s",
		system.DNSLog.PDebug(fmt.Sprintf(" ...耗时: %s", time.Since(startRunTime)))))
}

func createExternalTable() {
	startRunTime := time.Now()

	sqlStmt := `create table gogExternal (ID integer PRIMARY KEY AUTOINCREMENT,
   									ListName TEXT,
										URL TEXT UNIQUE,
										UpdateTime INTEGER,
										State INT8);`
	_, err := MainDatabase.Exec(sqlStmt)
	if err != nil {
		if !strings.Contains(err.Error(), "already exists") {
			system.DNSLog.Error(fmt.Sprintf("建立外部Hosts数据库时发生错误: %s\n", err.Error()))
			os.Exit(2002)
		}
	}

	system.DNSLog.Info(fmt.Sprintf("初始化外部过滤器列表完毕%s",
		system.DNSLog.PDebug(fmt.Sprintf(" ...耗时: %s", time.Since(startRunTime)))))
}
