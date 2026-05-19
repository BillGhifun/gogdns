package system

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
)

var MainRootPath string // 程序所在目录

var MainWorkstationPath string // 除程序二进制文件外的所有配置文件以及其他文件都在这个文件夹中

var WorkstationName = "workstation" // 设置Workstation文件夹名称 默认=Workstation

var OSType int // windows=0 linux=1

var MainBinaryPath string // 获取当前二进制文件的路径
var MainListsPath string  // 配置文件目录
var MainUpdatePath string // 更新目录

var DNSLog GOGLogger
var BypassLog GOGLogger

// 错误码
// 8001 初始化设置服务器地址时错误
// 8002 加载指定的配置文件时发生错误

func confirmOS() { // 判断操作系统
	sysType := runtime.GOOS
	sysArch := runtime.GOARCH // 架构 Architecture

	if sysType == "linux" { // LINUX系统
		OSType = 1
	}
	if sysType == "windows" { // windows系统
		OSType = 0
	}

	// 获取系统版本信息
	OSVersion = GetOSVersion()
	DNSLog.Info(fmt.Sprintf("OS: %s (%s)", OSVersion, sysArch))

	// 获取Docker版本信息
	GetDockerInfo()
	err := getDockerVersionFromDockerInfo()
	if err == nil {
		if DockerVersion != "" {
			DNSLog.Info(fmt.Sprintf("Docker: %s", DockerVersion))
		}
	}
	DNSLog.Info(fmt.Sprintf("Version: %s", GetVersion()))
}

func GetRootPath() { // 获得程序所在的目录
	var err error
	MainBinaryPath, err = os.Executable() // 二进制文件本身的绝对路径。	寻找与程序放在一起的资源文件（如 conf/、db/）。
	if err != nil {
		fmt.Println("无法确认程序所在路径:", err)
		os.Exit(1001)
		return
	}

	_ = os.Remove(MainBinaryPath + ".old") // 删除旧程序

	if os.Getenv("DEBUG") == "" { // 非调试环境
		MainRootPath = filepath.Dir(MainBinaryPath) // 获得程序所在目录 filepath.Dir用来回退最后一部分
	} else {
		MainRootPath, err = os.Getwd() // 当前工作目录 (Working Directory)。	处理用户在命令行中输入的相关路径（如 ls .）。
	}
	if err != nil {
		fmt.Println("无法确认工作目录:", err)
		os.Exit(1002)
		return
	}

	tmpPath := filepath.Join(MainRootPath, WorkstationName)
	MainWorkstationPath = tmpPath + string(os.PathSeparator) // 强制加上系统对应的路径分隔符

	tmpPath = filepath.Join(MainWorkstationPath, "config")
	MainListsPath = tmpPath + string(os.PathSeparator)

	// 将update目录放在Workstation内，确保所有可写目录都在Workstation控制范围内
	tmpPath = filepath.Join(MainWorkstationPath, "update")
	MainUpdatePath = tmpPath + string(os.PathSeparator)

	displayPath := filepath.Join(".", WorkstationName) + string(os.PathSeparator)

	DNSLog.Info(fmt.Sprintf("程序目录: %s", MainRootPath))
	DNSLog.Info(fmt.Sprintf("工作目录: %s", displayPath))

	//cfgPath := filepath.Join(".", "config") + string(os.PathSeparator)
	//DNSLog.Info(fmt.Sprintf("规则目录: %s", cfgPath))
}

func RunScript(scriptPath string) { // dnsconfig.CfgInitScript
	// 程序启动时运行的脚本
	if scriptPath != "" {
		if PathExists("", scriptPath) { // 先判断文件存在
			DNSLog.Info(fmt.Sprintf("启动前执行脚本: %s", scriptPath))
			DNSLog.Info("===========初始化脚本===========")
			err := RunCommandRealTime(scriptPath)
			if err != nil {
				DNSLog.Warning(fmt.Sprintf("启动前执行脚本失败: %s", err.Error()))
			}
			DNSLog.Info("===============================")
		} else {
			DNSLog.Warning(fmt.Sprintf("无法执行启动脚本: %s 文件不存在", scriptPath))
		}
	}
}

func Start() { // 程序初始化
	DNSLog = GOGLogger{
		ID: "0",
		//Name:      "GOGDNS", // 留空
		ShowPrint: true,
		//LogPath:          "",
		//LogFileName:      "",
		//LogOpen:          false,
		//LogWriteLevel:    0,
		//LogContent:       "",
	}
	BypassLog = GOGLogger{
		ID:        "1",
		Name:      "Bypass", // 留空
		ShowPrint: false,
		//LogPath:          "",
		//LogFileName:      "",
		//LogOpen:          false,
		//LogWriteLevel:    0,
		//LogContent:       "",
	}
	bannerShow() // Banner信息 先打印GOGDNS的LOGO
	confirmOS()  // 判断当前操作系统
	loadCMD()    // 加载命令行参数
}

func GetVersion() string {
	//var MainVersion = "0.6.88"                // 主版本
	//var MainVersionServer = "20260313-215915" // 程序版本
	//var MainVersionSystem = "Beta"            // 程序类型
	return fmt.Sprintf("%s_%s_%s%s", MainVersion, MainVersionServer, MainVersionSystem, getBypassSuffix())
}

func Restart() {
	// ========================================
	// 完全重启：启动新进程并退出当前进程
	// 注意：调用此函数前必须先调用 mainserver.ShutdownAll()
	// ========================================

	// 开发环境（GoLand go run / dlv 调试）下 os.Executable() 返回临时编译文件
	// 退出后临时文件可能被 IDE 清理，无法启动新进程
	if os.Getenv("DEBUG") != "" {
		DNSLog.Info("检测到开发环境（DEBUG），跳过进程重启，仅关闭所有服务")
		return
	}

	// 获取当前二进制文件的绝对路径
	path, err := os.Executable()
	if err != nil {
		DNSLog.Warning(fmt.Sprintf("获取程序路径失败: %v", err))
		return
	}

	// 准备新进程
	cmd := exec.Command(path, os.Args[1:]...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin
	cmd.Env = os.Environ() // 保留环境变量

	// 使用 Start 而不是 Run（非阻塞）
	if err := cmd.Start(); err != nil {
		DNSLog.Error(fmt.Sprintf("启动新进程失败: %v", err))
		return
	}

	DNSLog.Info("新进程已启动 (PID: %d)，当前进程即将退出", cmd.Process.Pid)

	// 优雅退出当前进程（操作系统会回收所有残留资源）
	os.Exit(0)
}

func bannerShow() {
	fmt.Printf(" ______  _____   ______ ______  __   _ _______\n")
	fmt.Printf("|  ____ |     | |  ____ |     \\ | \\  | |______\n")
	fmt.Printf("|_____| |_____| |_____| |_____/ |  \\_| ______|\n")
	fmt.Printf("----------------------------------------------\n")
}
