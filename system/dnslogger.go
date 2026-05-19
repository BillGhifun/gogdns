package system

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// GOGLogger 日志结构体
type GOGLogger struct {
	ID             string
	Name           string
	ShowPrint      bool       // 是否在命令行中显示
	LogPath        string     // 日志路径
	LogFileName    string     // 日志文件名
	LogOpen        bool       // 是否启用日志
	LogWriteLevel  int8       // 日志记录级别
	LogContent     string     // 完整的日志数据
	PrintDebugInfo bool       // 用于调试输出
	mu             sync.Mutex // 添加互斥锁
	file           *os.File   // 保存打开的文件句柄
}

// SetLogPath 设置日志存储路径并初始化文件句柄
func (logger *GOGLogger) SetLogPath(folder string, fileName string) {
	if !logger.LogOpen { // 没有启用写入日志
		return
	}

	logger.LogFileName = fileName

	// 使用 filepath.Join 确保跨平台安全
	tmpLogPath := filepath.Join(MainWorkstationPath, folder)
	logger.LogPath = tmpLogPath

	// 确保目录存在
	if err := os.MkdirAll(tmpLogPath, 0755); err != nil {
		fmt.Printf("无法创建日志目录: %v\n", err)
		return
	}

	// 优化：如果之前已经打开过文件，先关闭旧的，防止句柄泄漏
	logger.mu.Lock()
	if logger.file != nil {
		logger.file.Close()
	}

	// 提前打开文件句柄 (关键改动)
	fullPath := filepath.Join(logger.LogPath, fileName)
	f, err := os.OpenFile(fullPath, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0644)
	if err != nil {
		fmt.Printf("无法打开日志文件: %v\n", err)
		logger.mu.Unlock()
		return
	}
	logger.file = f // 存入结构体
	logger.mu.Unlock()
}

// Clear 清空内存中的日志内容
func (logger *GOGLogger) Clear() {
	logger.mu.Lock()
	defer logger.mu.Unlock()
	logger.LogContent = ""
}

// GetLogContent 线程安全地获取内存日志内容
func (logger *GOGLogger) GetLogContent() string {
	logger.mu.Lock()
	defer logger.mu.Unlock()
	return logger.LogContent
}

// formatLog 内部统一格式化工具，减少重复代码，提升性能
func (logger *GOGLogger) formatLog(levelTag string, msg string, v ...interface{}) string {
	var sb strings.Builder
	// 预分配空间：时间(20) + 名称(10) + 标签(10) + 消息内容
	sb.Grow(len(msg) + 50)

	if levelTag != "" {
		sb.WriteString(getTime())
		sb.WriteString(logger.getName())
		sb.WriteString(" [")
		sb.WriteString(levelTag)
		sb.WriteString("] ")
	}

	sb.WriteString(msg)
	if len(v) > 0 {
		sb.WriteString(" ")
		fmt.Fprint(&sb, v...)
	}
	return sb.String()
}

// createLogFile 核心写入方法
func (logger *GOGLogger) createLogFile(logLevel int8, logStr string) bool {
	// 级别过滤 (放在锁外，提高性能)
	if logLevel < logger.LogWriteLevel {
		return false
	}

	logger.mu.Lock()
	defer logger.mu.Unlock()

	// 内存日志管理 (LogContent)
	if len(logger.LogContent) > 131072 { // 128K 自动清理
		logger.LogContent = ""
	}

	if logger.LogContent == "" {
		logger.LogContent = logStr
	} else {
		logger.LogContent += "\r\n" + logStr
	}

	// 控制台打印
	if logger.ShowPrint {
		fmt.Println(logStr)
	}

	// 磁盘日志写入
	if logger.LogOpen {
		if logger.file == nil {
			if err := logger.initFileHandle(); err != nil {
				return false
			}
		}
		// 使用 Fprintln 自动处理换行
		_, err := fmt.Fprintln(logger.file, logStr)
		return err == nil
	}
	return true
}

// initFileHandle 辅助方法：初始化文件句柄
func (logger *GOGLogger) initFileHandle() error {
	fullPath := filepath.Join(logger.LogPath, logger.LogFileName)
	if err := os.MkdirAll(logger.LogPath, 0755); err != nil {
		return err
	}
	f, err := os.OpenFile(fullPath, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0644)
	if err != nil {
		return err
	}
	logger.file = f
	return nil
}

// getTime 获取当前时间 (东八区)
func getTime() string {
	var cstZone = time.FixedZone("CST", 8*3600) // 修正命名为CST
	return time.Now().In(cstZone).Format("2006-01-02 15:04:05.000000")
}

// See 仅记录不带格式的原始信息
func (logger *GOGLogger) See(msg string, v ...interface{}) string {
	formattedMsg := logger.formatLog("", msg, v...)
	logger.createLogFile(-1, formattedMsg)
	return formattedMsg
}

// Debug 输出 Debug 级别的日志
func (logger *GOGLogger) Debug(msg string, v ...interface{}) string {
	tmpStr := logger.formatLog("Debug", msg, v...)
	logger.createLogFile(0, tmpStr)
	return tmpStr
}

// PDebug 仅在 PrintDebugInfo 为 true 时返回格式化后的内容
// 注意：为了避免双重时间戳，这里不再调用 formatLog
func (logger *GOGLogger) PDebug(msg string, v ...interface{}) string {
	if logger.PrintDebugInfo {
		var sb strings.Builder
		sb.WriteString(msg)
		if len(v) > 0 {
			sb.WriteString(" ")
			fmt.Fprint(&sb, v...)
		}
		return sb.String()
	}
	return ""
}

// Info 输出 Info 级别的日志
func (logger *GOGLogger) Info(msg string, v ...interface{}) string {
	tmpStr := logger.formatLog("Info", msg, v...)
	logger.createLogFile(1, tmpStr)
	return tmpStr
}

// Warning 输出 Warning 级别的日志
func (logger *GOGLogger) Warning(msg string, v ...interface{}) string {
	tmpStr := logger.formatLog("Warning", msg, v...)
	logger.createLogFile(2, tmpStr)
	return tmpStr
}

// Error 输出 Error 级别的日志
func (logger *GOGLogger) Error(msg string, v ...interface{}) string {
	tmpStr := logger.formatLog("Error", msg, v...)
	logger.createLogFile(3, tmpStr)
	return tmpStr
}

// getName 获取日志实例名称
func (logger *GOGLogger) getName() string {
	if logger.Name == "" {
		return ""
	}
	return " " + logger.Name
}
