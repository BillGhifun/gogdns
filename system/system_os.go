package system

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
)

var OSVersion string  // 系统版本
var DockerInfo []byte // Docker信息元数据
var DockerVersion string

// WindowsVersion 用于表示 Windows 版本
type WindowsVersion struct {
	Major int
	Minor int
	Build int
	Name  string
}

func GetOSVersion() string { // 获取系统版本信息
	switch runtime.GOOS {
	case "windows":
		return getWindowsVersion()
	case "linux":
		return getLinuxVersion()
	default:
		return "Unknown"
	}
}

func getWindowsVersion() string { // 获取Windows版本信息
	// 使用WMIC命令获取详细的Windows版本信息
	cmd := exec.Command("wmic", "os", "get", "Caption,Version,BuildNumber", "/value")
	output, err := cmd.Output()
	if err != nil {
		// 如果WMIC命令失败，尝试使用ver命令
		cmd := exec.Command("cmd", "/c", "ver")
		output, err := cmd.Output()
		if err != nil {
			// 如果所有命令都失败，返回基本架构信息
			return "Windows " + runtime.GOARCH
		}
		// 解析ver命令输出，例如: Microsoft Windows [版本 10.0.19045.3448]
		versionStr := strings.TrimSpace(string(output))
		// 提取版本号部分
		start := strings.Index(versionStr, "[")
		end := strings.LastIndex(versionStr, "]")
		if start != -1 && end != -1 && end > start {
			versionInfo := versionStr[start+1 : end] // 提取括号内的内容
			parts := strings.Split(versionInfo, " ")
			if len(parts) >= 2 {
				// 返回 "Windows" 版本号
				return "Windows " + parts[1]
			}
		}
		return "Windows " + runtime.GOARCH
	}

	// 解析WMIC输出
	scanner := bufio.NewScanner(strings.NewReader(string(output)))
	var caption, version, buildNumber string
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "Caption=") {
			caption = strings.TrimPrefix(line, "Caption=")
		} else if strings.HasPrefix(line, "Version=") {
			version = strings.TrimPrefix(line, "Version=")
		} else if strings.HasPrefix(line, "BuildNumber=") {
			buildNumber = strings.TrimPrefix(line, "BuildNumber=")
		}
	}

	// 从Caption中提取主要版本信息
	var mainVersion string
	if strings.Contains(caption, "Windows 10") {
		mainVersion = "Windows 10"
	} else if strings.Contains(caption, "Windows 11") {
		mainVersion = "Windows 11"
	} else if strings.Contains(caption, "Windows 8.1") {
		mainVersion = "Windows 8.1"
	} else if strings.Contains(caption, "Windows 8") {
		mainVersion = "Windows 8"
	} else if strings.Contains(caption, "Windows 7") {
		mainVersion = "Windows 7"
	} else if strings.Contains(caption, "Windows Server") {
		mainVersion = "Windows Server"
	} else if strings.Contains(caption, "Windows Vista") {
		mainVersion = "Windows Vista"
	} else if strings.Contains(caption, "Windows XP") {
		mainVersion = "Windows XP"
	} else {
		mainVersion = "Windows"
	}

	// 构建返回字符串: Windows版本 + 内部版本号
	result := mainVersion
	if buildNumber != "" {
		result += fmt.Sprintf(" (Build %s)", buildNumber)
	} else if version != "" {
		// 如果没有单独的buildNumber，从Version中提取
		result += fmt.Sprintf(" (%s)", version)
	}

	return result
}

// GetWindowsVersion 获取详细的 Windows 版本信息
func GetWindowsVersion() WindowsVersion {
	// 默认值
	winVer := WindowsVersion{
		Major: 0,
		Minor: 0,
		Build: 0,
		Name:  "Unknown",
	}

	// 使用 systeminfo 命令获取详细版本信息
	cmd := exec.Command("systeminfo")
	output, err := cmd.Output()
	if err != nil {
		// 使用 WMIC 命令作为备选方案
		cmd := exec.Command("wmic", "os", "get", "Version", "/value")
		output, err := cmd.Output()
		if err != nil {
			return winVer
		}

		scanner := bufio.NewScanner(strings.NewReader(string(output)))
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if strings.HasPrefix(line, "Version=") {
				version := strings.TrimPrefix(line, "Version=")
				parts := strings.Split(version, ".")
				if len(parts) >= 1 {
					winVer.Major, _ = strconv.Atoi(parts[0])
				}
				if len(parts) >= 2 {
					winVer.Minor, _ = strconv.Atoi(parts[1])
				}
				if len(parts) >= 3 {
					winVer.Build, _ = strconv.Atoi(parts[2])
				}
				break
			}
		}
	} else {
		// 解析 systeminfo 输出
		scanner := bufio.NewScanner(strings.NewReader(string(output)))
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if strings.HasPrefix(line, "OS Version:") {
				versionPart := strings.TrimPrefix(line, "OS Version:")
				versionPart = strings.TrimSpace(versionPart)
				parts := strings.Split(versionPart, ".")
				if len(parts) >= 1 {
					winVer.Major, _ = strconv.Atoi(parts[0])
				}
				if len(parts) >= 2 {
					winVer.Minor, _ = strconv.Atoi(parts[1])
				}
				if len(parts) >= 3 {
					winVer.Build, _ = strconv.Atoi(parts[2])
				}
				break
			}
		}
	}

	// 根据版本号确定版本名称
	switch {
	case winVer.Major == 5 && winVer.Minor == 1:
		winVer.Name = "Windows XP"
	case winVer.Major == 5 && winVer.Minor == 2:
		winVer.Name = "Windows Server 2003"
	case winVer.Major == 6 && winVer.Minor == 0:
		winVer.Name = "Windows Vista"
	case winVer.Major == 6 && winVer.Minor == 1:
		winVer.Name = "Windows 7"
	case winVer.Major == 6 && winVer.Minor == 2:
		winVer.Name = "Windows 8"
	case winVer.Major == 6 && winVer.Minor == 3:
		winVer.Name = "Windows 8.1"
	case winVer.Major == 10 && winVer.Minor == 0:
		if winVer.Build >= 22000 {
			winVer.Name = "Windows 11"
		} else {
			winVer.Name = "Windows 10"
		}
	}

	return winVer
}

// IsOldWindows 检查是否为旧版 Windows (Windows 7 及更早版本)
func IsOldWindows() bool {
	winVer := GetWindowsVersion()
	// Windows 7 的版本号是 6.1
	return winVer.Major < 6 || (winVer.Major == 6 && winVer.Minor <= 1)
}

func getLinuxVersion() string { // 获取Linux版本信息
	// 尝试读取/etc/os-release文件获取系统版本信息
	if data, err := os.ReadFile("/etc/os-release"); err == nil {
		scanner := bufio.NewScanner(strings.NewReader(string(data)))
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(line, "PRETTY_NAME=") {
				// 移除引号和前缀
				version := strings.TrimPrefix(line, "PRETTY_NAME=")
				version = strings.Trim(version, "\"")
				return version
			}
		}
	}

	// 如果无法读取/etc/os-release，则尝试其他方式
	if _, err := os.Stat("/proc/version"); err == nil {
		if data, err := os.ReadFile("/proc/version"); err == nil {
			// 只返回前64个字符，避免过长
			content := strings.TrimSpace(string(data))
			if len(content) > 64 {
				content = content[:64] + "..."
			}
			return content
		}
	}
	return "Linux " + runtime.GOARCH
}

func GetDockerInfo() { // 获取Docker版本信息，如果不在Docker环境中则返回空字符串
	// 尝试通过Docker Socket获取版本信息（如果挂载了Docker Socket）
	tmpInfo, err := getDockerInfoFromSocket()
	if err == nil && len(tmpInfo) > 0 {
		DockerInfo = tmpInfo
		return
	}
	return
}

// 通过Docker Socket获取版本信息
func getDockerInfoFromSocket() ([]byte, error) {
	// 检查Docker Socket是否存在
	dockerSocket := "/var/run/docker.sock"
	if _, err := os.Stat(dockerSocket); os.IsNotExist(err) {
		return []byte{}, fmt.Errorf("docker socket not found")
	}

	// 创建HTTP客户端，通过Unix Socket连接
	client := http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return net.Dial("unix", dockerSocket)
			},
		},
	}

	// 发送请求获取版本信息
	resp, err := client.Get("http://localhost/version")
	if err != nil {
		return []byte{}, err
	}
	defer resp.Body.Close()

	// 检查响应状态
	if resp.StatusCode != http.StatusOK {
		return []byte{}, fmt.Errorf("HTTP error: %d", resp.StatusCode)
	}

	// 解析响应
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return []byte{}, err
	}

	return body, nil
}

func getDockerVersionFromDockerInfo() error {
	if len(DockerInfo) <= 0 {
		return fmt.Errorf("cant get docker info")
	}
	var versionInfo struct {
		Version       string `json:"Version"`
		APIVersion    string `json:"ApiVersion"`
		MinAPIVersion string `json:"MinAPIVersion"`
		GitCommit     string `json:"GitCommit"`
		GoVersion     string `json:"GoVersion"`
		Os            string `json:"Os"`
		Arch          string `json:"Arch"`
		KernelVersion string `json:"KernelVersion"`
		BuildTime     string `json:"BuildTime"`
	}
	if err := json.Unmarshal(DockerInfo, &versionInfo); err != nil {
		return err
	}
	if versionInfo.Version != "" {
		DockerVersion = versionInfo.Version
		return nil
	}
	return fmt.Errorf("unable to parse version from response")
}

// GetDependenciesInfo 打印当前程序使用的依赖库及其版本信息
func GetDependenciesInfo() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "无法读取构建信息"
	}
	// 第一轮遍历：计算 Path 列所需的最小宽度
	maxPathLen := 4 // "路径" 这两个字的视觉宽度或基础长度
	for _, dep := range info.Deps {
		if len(dep.Path) > maxPathLen {
			maxPathLen = len(dep.Path)
		}
	}
	var sb strings.Builder
	// 写入基础信息
	sb.WriteString(fmt.Sprintf("主模块: %s\n", info.Path))
	//sb.WriteString(fmt.Sprintf("版本:   %s\n", info.Main.Version))
	sb.WriteString(fmt.Sprintf("程序版本: %s\n", GetVersion()))
	sb.WriteString(fmt.Sprintf("Go 版本: %s\n\n", info.GoVersion)) // 加入 Go 版本
	sb.WriteString(fmt.Sprintf("--- 依赖列表 (共 %d 个) --- \n", len(info.Deps)))
	// 构造动态格式化字符串
	// 例如 maxPathLen 是 35，生成的格式就是 "%-37s %s\n" (加 2 是为了留出间距)
	padding := 2
	format := fmt.Sprintf("%%-%ds %%s\n", maxPathLen+padding)
	// 写入表头
	sb.WriteString(fmt.Sprintf(format, "路径", "版本"))
	// 第二轮遍历：按计算出的宽度格式化
	for _, dep := range info.Deps {
		version := dep.Version
		if dep.Replace != nil {
			version = fmt.Sprintf("%s => %s %s", dep.Version, dep.Replace.Path, dep.Replace.Version)
		}
		sb.WriteString(fmt.Sprintf(format, dep.Path, version))
	}
	return sb.String()
}
