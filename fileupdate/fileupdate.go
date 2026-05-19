package fileupdate

import (
	"GOGDNS/nettools"
	"GOGDNS/system"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	UpdateOwner = "BillGhifun"
	UpdateRepo  = "gogdns-update"
)

//type GitHubRelease struct {
//	TagName string `json:"tag_name"` // 对应 GitHub 上的 Tag
//	Assets  []struct {
//		Name string `json:"name"`
//
//		Size   int    `json:"size"`
//		Digest string `json:"digest"`
//
//		CreatedAt time.Time `json:"created_at"`
//		UpdatedAt time.Time `json:"updated_at"`
//
//		BrowserDownloadUrl string `json:"browser_download_url"`
//	} `json:"assets"`
//}

type GitHubRelease struct {
	TagName string   `json:"tag_name"` // 对应 GitHub 上的 Tag
	Body    string   `json:"body"`     // 更新日志
	Assets  []Assets `json:"assets"`
}

type Assets struct {
	Name string `json:"name"`

	Size   int    `json:"size"`
	Digest string `json:"digest"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`

	BrowserDownloadUrl string `json:"browser_download_url"`
}

// 检查更新
// 返回值: 是否需要更新, 下载链接, 新版本号, 错误信息
// https://api.github.com/repos/BillGhifun/gogdns-update/releases/latest

//func CheckForUpdate() (string, string, bool, error) {
//	apiURL := fmt.Sprintf("https://api.github.com/repos/%s/%s/releases/latest", UpdateOwner, UpdateRepo)
//
//	client := &http.Client{Timeout: 10 * time.Second}
//	req, _ := http.NewRequest("GET", apiURL, nil)
//	req.Header.Set("User-Agent", "GOGDNS-Updater") // 必须设置，否则 GitHub 会拒绝访问
//
//	resp, err := client.Do(req)
//	if err != nil {
//		return "", "", false, err
//	}
//	defer resp.Body.Close()
//
//	if resp.StatusCode == 404 {
//		//return false, "", "", fmt.Errorf("未找到 Release，请确保已经发布了版本")
//		return "", "", false, fmt.Errorf("未找到 Release")
//	}
//
//	var release GitHubRelease
//	if err := json.NewDecoder(resp.Body).Decode(&release); err != nil {
//		return "", "", false, err
//	}
//
//	// --- 版本判断逻辑 ---
//	remoteTag := release.TagName // 例如 "0.6.89_20260315-100000_Beta"
//
//	currentTag := system.GetVersion()
//
//	//// 测试用
//	//currentTag = "0.6.86_20260315-100000_Beta"
//
//	// 拆分字符串提取时间戳 (第二部分)
//	remoteParts := strings.Split(remoteTag, "_")
//	currentParts := strings.Split(currentTag, "_")
//
//	if len(remoteParts) < 2 || len(currentParts) < 2 {
//		return "", "", false, fmt.Errorf("版本号格式错误，无法比对")
//	}
//
//	// 比较时间戳 (字符串直接比对即可，如 "20260315-100000" > "20260313-215915")
//	if remoteParts[1] <= currentParts[1] {
//		return "", remoteTag, false, nil // 没有新版本
//	}
//
//	// --- 寻找适配当前架构的二进制文件 ---
//	// 假设上传的文件名包含如 "linux_amd64" 或 "arm64"
//	targetAssetUrl := ""
//	for _, asset := range release.Assets {
//		name := strings.ToLower(asset.Name)
//		if strings.Contains(name, runtime.GOOS) && strings.Contains(name, runtime.GOARCH) {
//			targetAssetUrl = asset.BrowserDownloadUrl
//			break
//		}
//	}
//
//	if targetAssetUrl == "" {
//		return "", remoteTag, true, fmt.Errorf("有新版本但未找到适配 %s_%s 的文件", runtime.GOOS, runtime.GOARCH)
//	}
//
//	return targetAssetUrl, remoteTag, true, nil
//}

// 检查更新
// 返回值: asset信息, 新版本号, 更新日志, 是否有更新, 错误信息
func CheckForUpdate() (Assets, string, string, bool, error) {
	apiURL := fmt.Sprintf("https://api.github.com/repos/%s/%s/releases/latest", UpdateOwner, UpdateRepo)

	// 必须设置，否则 GitHub 会拒绝访问
	htmlPage, sCode, err := nettools.OpenPage(true, apiURL, map[string]string{"User-Agent": "GOGDNS-Updater"})
	if err != nil {
		return Assets{}, "", "", false, err
	}

	if sCode != 200 {
		return Assets{}, "", "", false, fmt.Errorf("未找到 Release: %s 状态码: %d", apiURL, sCode)
	}

	var release GitHubRelease
	//if err := json.NewDecoder(bytes.NewReader(htmlPage)).Decode(&release); err != nil {
	//	return "", "", false, err
	//}
	// 直接解析字节数组
	if err = json.Unmarshal(htmlPage, &release); err != nil {
		return Assets{}, "", "", false, err
	}

	// --- 版本判断逻辑 ---
	remoteTag := release.TagName // 例如 "0.6.89_20260315-100000_Beta"

	currentTag := system.GetVersion()

	//// 测试用
	//currentTag = "0.6.86_20260315-100000_Beta"

	// 拆分字符串提取时间戳 (第二部分)
	remoteParts := strings.Split(remoteTag, "_")
	currentParts := strings.Split(currentTag, "_")

	if len(remoteParts) < 2 || len(currentParts) < 2 {
		return Assets{}, "", "", false, fmt.Errorf("版本号格式错误，无法比对")
	}

	// 比较时间戳 (字符串直接比对即可，如 "20260315-100000" > "20260313-215915")
	if remoteParts[1] <= currentParts[1] {
		return Assets{}, remoteTag, release.Body, false, nil // 没有新版本
	}

	// --- 寻找适配当前架构的二进制文件 ---
	// 假设上传的文件名包含如 "linux_amd64" 或 "arm64"
	targetAsset := Assets{}
	for _, asset := range release.Assets {
		name := strings.ToLower(asset.Name)
		if strings.Contains(name, runtime.GOOS) && strings.Contains(name, runtime.GOARCH) {
			targetAsset = asset
			break
		}
	}

	if targetAsset.BrowserDownloadUrl == "" {
		return Assets{}, remoteTag, release.Body, true, fmt.Errorf("有新版本但未找到适配 %s_%s 的文件", runtime.GOOS, runtime.GOARCH)
	}

	return targetAsset, remoteTag, release.Body, true, nil
}

// 执行下载并替换，下载过程在 update 文件夹中进行
//func ApplyUpdate(downloadUrl string) error {
//	// 准备 update 文件夹
//	updateDir := system.MainUpdatePath
//	if _, err := os.Stat(updateDir); os.IsNotExist(err) {
//		if err = os.MkdirAll(updateDir, 0755); err != nil {
//			return fmt.Errorf("无法创建更新目录: %v", err)
//		}
//	}
//
//	// 准备临时下载路径
//	tempUpdateFile := filepath.Join(updateDir, "gogdns.tmp")
//	_ = os.Remove(tempUpdateFile) // 删掉旧的残余
//
//	// 执行下载
//	system.DNSLog.Info(fmt.Sprintf("正在下载新版本: %s", downloadUrl))
//	resp, err := http.Get(downloadUrl)
//	if err != nil {
//		return fmt.Errorf("下载失败: %v", err)
//	}
//	defer resp.Body.Close()
//
//	if resp.StatusCode != http.StatusOK {
//		return fmt.Errorf("服务器错误: %d", resp.StatusCode)
//	}
//
//
//	// 对比字节数大小与对比哈希值
//
//	// 将下载的数据写入临时文件
//	out, err := os.OpenFile(tempUpdateFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
//	if err != nil {
//		return fmt.Errorf("无法创建临时文件: %v", err)
//	}
//	_, err = io.Copy(out, resp.Body)
//	out.Close() // 【关键】下载完必须立即关闭，否则 Windows 绝不移动它
//	if err != nil {
//		return err
//	}
//
//	// 【核心兼容逻辑】开始替换
//	targetPath := system.MainBinaryPath // 程序绝对路径
//	backupPath := targetPath + ".old"   // 备份路径
//
//	// 先删掉可能存在的旧备份
//	_ = os.Remove(backupPath)
//
//	// 备份当前运行的程序 (Windows 和 Linux 都允许重命名正在运行的文件)
//	//system.DNSLog.Info(fmt.Sprintf("备份旧版本: %s -> %s", targetPath, backupPath))
//	system.DNSLog.Info("备份旧版本")
//	if err = os.Rename(targetPath, backupPath); err != nil {
//		return fmt.Errorf("重命名旧程序失败: %v", err) // 被锁定
//	}
//
//	// 将新程序移动到目标位置
//	//system.DNSLog.Info(fmt.Sprintf("应用新版本: %s -> %s", tempUpdateFile, targetPath))
//	system.DNSLog.Info("应用新版本")
//	if err := os.Rename(tempUpdateFile, targetPath); err != nil {
//		// 如果失败了，把旧版本还原回来
//		_ = os.Rename(backupPath, targetPath)
//		return fmt.Errorf("移动新文件失败: %v", err)
//	}
//
//	// D. 赋予权限 (对 Linux 是必须的，Windows 无影响)
//	_ = os.Chmod(targetPath, 0755)
//
//	system.DNSLog.Info(fmt.Sprintf("更新成功"))
//	return nil
//}

func ApplyUpdate(fileAssets Assets, progressCallback func(downloaded, total int)) error {
	// 准备 update 文件夹
	updateDir := system.MainUpdatePath
	if _, err := os.Stat(updateDir); os.IsNotExist(err) {
		if err = os.MkdirAll(updateDir, 0755); err != nil {
			return fmt.Errorf("无法创建更新目录: %v", err)
		}
	}

	// 准备临时下载路径
	tempUpdateFile := filepath.Join(updateDir, "gogdns.tmp")
	_ = os.Remove(tempUpdateFile) // 删掉旧的残余

	// 执行下载
	system.DNSLog.Info(fmt.Sprintf("正在下载新版本: %s", fileAssets.BrowserDownloadUrl))

	// 创建HTTP请求，使用 nettools.GetURL 以保持与 CheckForUpdate 一致的 TLS 配置
	tmpGetURL := nettools.NewGetURL()
	tmpGetURL.AllTimeout = 30000 * time.Millisecond // 下载更新包超时设为30秒
	tmpGetURL.ForceAttemptHTTP2 = true
	client, err := tmpGetURL.CreateUrlRequest()
	if err != nil {
		return fmt.Errorf("创建HTTP客户端失败: %v", err)
	}

	// 创建HTTP请求
	req, err := http.NewRequest("GET", fileAssets.BrowserDownloadUrl, nil)
	if err != nil {
		return fmt.Errorf("创建请求失败: %v", err)
	}
	req.Header.Set("User-Agent", "GOGDNS-Updater")

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("下载失败: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("服务器错误: %d", resp.StatusCode)
	}

	// 获取文件大小
	totalSize := resp.ContentLength
	if totalSize <= 0 {
		totalSize = int64(fileAssets.Size)
	}

	// 创建临时文件
	out, err := os.OpenFile(tempUpdateFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
	if err != nil {
		return fmt.Errorf("无法创建临时文件: %v", err)
	}
	defer out.Close()

	// 流式下载并跟踪进度
	var downloaded int64
	buf := make([]byte, 32*1024) // 32KB 缓冲区
	lastProgressTime := time.Now()

	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			_, writeErr := out.Write(buf[:n])
			if writeErr != nil {
				return fmt.Errorf("写入文件失败: %v", writeErr)
			}
			downloaded += int64(n)

			// 每100ms或每次读取后更新进度
			now := time.Now()
			if progressCallback != nil && (now.Sub(lastProgressTime) > 100*time.Millisecond || downloaded >= totalSize) {
				progressCallback(int(downloaded), int(totalSize))
				lastProgressTime = now
			}
		}

		if err != nil {
			if err == io.EOF {
				break
			}
			return fmt.Errorf("下载中断: %v", err)
		}
	}

	// 确保所有数据都写入磁盘
	if err = out.Sync(); err != nil {
		return fmt.Errorf("磁盘同步失败: %v", err)
	}
	out.Close() // 同步到磁盘后，立即手动释放写入句柄
	// 对比字节数大小与对比哈希值
	system.DNSLog.Info(fmt.Sprintf("正在校验文件: %s", fileAssets.Name))

	hashType, hexValue, found := strings.Cut(fileAssets.Digest, ":")
	if !found {
		return fmt.Errorf("文件哈希校验失败: [%s]", fileAssets.Digest)
	}

	// 重新打开文件进行哈希校验
	checkFile, err := os.Open(tempUpdateFile)
	if err != nil {
		return fmt.Errorf("打开文件失败: %v", err)
	}

	hasher := sha256.New()
	_, err = io.Copy(hasher, checkFile)
	checkFile.Close() // 无论成功还是失败，都立即关闭文件
	if err != nil {
		return fmt.Errorf("计算哈希失败: %v", err)
	}
	actualHex := hex.EncodeToString(hasher.Sum(nil))

	checkFile.Close() // <--- 哈希计算完成后，立即手动释放读取句柄

	// 校验程序大小
	fileInfo, _ := os.Stat(tempUpdateFile)
	if fileInfo.Size() != int64(fileAssets.Size) {
		return fmt.Errorf("下载的程序大小与预期不符: %d vs %d", fileInfo.Size(), fileAssets.Size)
	}

	// 校验程序哈希
	switch hashType {
	case "sha256":
		if actualHex == hexValue {
			system.DNSLog.Info("文件哈希校验通过")
		} else {
			system.DNSLog.Warning("验证失败: 哈希不匹配")
			return fmt.Errorf("文件哈希校验失败")
		}
	default:
		return fmt.Errorf("不支持的哈希算法[%s][%s],请手动更新程序", hashType, fileAssets.Digest)
	}

	// 【核心兼容逻辑】开始替换
	targetPath := system.MainBinaryPath // 程序绝对路径
	backupPath := targetPath + ".old"   // 备份路径

	// Windows下需要多次尝试删除旧备份，因为可能被占用
	if runtime.GOOS == "windows" {
		for i := 0; i < 3; i++ {
			err = os.Remove(backupPath)
			if err == nil || os.IsNotExist(err) {
				break
			}
			system.DNSLog.Info(fmt.Sprintf("等待删除旧备份... 尝试 %d/3", i+1))
			time.Sleep(500 * time.Millisecond)
		}
	} else {
		_ = os.Remove(backupPath)
	}

	// 备份当前运行的程序 (Windows 和 Linux 都允许重命名正在运行的文件)
	system.DNSLog.Info("备份旧版本")

	// 检查目标文件是否存在（防止路径错误导致更新失败）
	if _, err := os.Stat(targetPath); os.IsNotExist(err) {
		system.DNSLog.Warning(fmt.Sprintf("当前程序文件不存在: %s，尝试使用 os.Executable() 获取正确路径", targetPath))
		if exePath, exeErr := os.Executable(); exeErr == nil {
			targetPath = exePath
			system.DNSLog.Info(fmt.Sprintf("已自动修正路径: %s", targetPath))
		} else {
			return fmt.Errorf("无法定位当前程序文件，请手动更新: %v", err)
		}
	}

	if err = os.Rename(targetPath, backupPath); err != nil {
		// Windows下可能需要等待文件释放
		if runtime.GOOS == "windows" {
			system.DNSLog.Info("文件被占用，等待后重试...")
			time.Sleep(1 * time.Second)
			err = os.Rename(targetPath, backupPath)
		}
		if err != nil {
			return fmt.Errorf("重命名旧程序失败: %v", err) // 被锁定
		}
	}

	// 将新程序移动到目标位置
	// 注意：os.Rename 在跨文件系统（不同挂载点）时会失败（invalid cross-device link）
	// 因此需要用 copy + remove 代替
	system.DNSLog.Info("应用新版本")
	if err := moveFileCrossDevice(tempUpdateFile, targetPath); err != nil {
		// 如果失败了，把旧版本还原回来
		_ = os.Rename(backupPath, targetPath)
		return fmt.Errorf("移动新文件失败: %v", err)
	}

	// D. 赋予权限 (对 Linux 是必须的，Windows 无影响)
	_ = os.Chmod(targetPath, 0755)

	system.DNSLog.Info("应用成功")
	return nil
}

// moveFileCrossDevice 兼容跨文件系统移动文件（解决 invalid cross-device link 错误）
// 优先尝试 os.Rename，失败则降级为 io.Copy + Remove
func moveFileCrossDevice(src, dst string) error {
	// 先尝试直接 rename（同设备时最快）
	if err := os.Rename(src, dst); err == nil {
		return nil
	}

	// 跨设备，使用复制+删除
	srcFile, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("打开源文件失败: %w", err)
	}
	defer srcFile.Close()

	// 获取源文件权限
	srcInfo, err := srcFile.Stat()
	if err != nil {
		return fmt.Errorf("获取源文件信息失败: %w", err)
	}

	dstFile, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, srcInfo.Mode())
	if err != nil {
		return fmt.Errorf("创建目标文件失败: %w", err)
	}
	defer dstFile.Close()

	if _, err := io.Copy(dstFile, srcFile); err != nil {
		// 清理不完整的目标文件
		os.Remove(dst)
		return fmt.Errorf("复制文件内容失败: %w", err)
	}

	// 确保数据写入磁盘
	if err := dstFile.Sync(); err != nil {
		os.Remove(dst)
		return fmt.Errorf("同步文件到磁盘失败: %w", err)
	}
	dstFile.Close()
	srcFile.Close()

	// 复制成功，删除源文件
	if err := os.Remove(src); err != nil {
		system.DNSLog.Warning(fmt.Sprintf("删除临时文件失败: %v", err))
	}

	return nil
}

// 优雅重启核心逻辑
//func GracefulRestart() {
//	fmt.Println("-------------------------------------------")
//	fmt.Println("程序正在准备重启，应用新版本...")
//
//	// 资源回收 (关键！)
//	// 在这里调用 DNS 服务器停止函数，例如:
//	// dnsServer.Shutdown()
//	// 这一步必须确保 53 端口不再被占用。
//	fmt.Println("正在释放网络端口与资源...")
//	time.Sleep(800 * time.Millisecond) // 稍微停顿，确保操作系统内核完成句柄回收
//
//	// 2. 获取启动参数
//	// os.Args[0] 是程序路径，Args[1:] 是传给程序的参数
//	execPath, _ := os.Executable()
//	args := os.Args[1:]
//
//	if runtime.GOOS == "windows" {
//		// --- Windows 策略：延迟拉起 ---
//		// 因为 Windows 释放端口和文件锁较慢，直接 start 可能会冲突。
//		// 使用 cmd /C 开启一个独立进程：先等 2 秒，再启动新版程序。
//		// 注意：\"%s\" 用引号包裹路径，防止路径中有空格导致失败。
//		winCmd := fmt.Sprintf("timeout /T 2 /NOBREAK && start \"\" \"%s\"", system.MainBinaryPath)
//		for _, arg := range args {
//			winCmd += " " + arg // 继承原始参数
//		}
//
//		cmd := exec.Command("cmd", "/C", winCmd)
//		if err := cmd.Start(); err != nil {
//			fmt.Printf("Windows 重启失败: %v\n", err)
//			return
//		}
//		fmt.Println("重启指令已发送，进程即将退出。")
//		os.Exit(0)
//
//	} else {
//		// --- Linux/Unix 策略 ---
//		// 如果是在 Systemd 下运行，最优雅的做法是直接退出，让 Systemd 拉起新文件。
//		// 如果是手动运行（如 ./gogdns），则使用下面的逻辑：
//
//		cmd := exec.Command(execPath, args...)
//		cmd.Stdout = os.Stdout
//		cmd.Stderr = os.Stderr
//		cmd.Env = os.Environ()
//		cmd.Dir = filepath.Dir(execPath) // 确保工作目录一致
//
//		if err := cmd.Start(); err != nil {
//			fmt.Printf("Linux 启动新进程失败: %v\n", err)
//			return
//		}
//
//		fmt.Printf("新进程已启动 (PID: %d)，旧进程退出。\n", cmd.Process.Pid)
//		os.Exit(0)
//	}
//}

func Restart() { // PQC开关
	execPath := system.MainBinaryPath // 绝对路径
	// 核心逻辑：检查并注入 GODEBUG
	// 重新启动当前程序
	//cmd := exec.Command(os.Args[0], os.Args[1:]...)
	cmd := exec.Command(execPath, os.Args[1:]...)
	cmd.Env = os.Environ() //newEnv
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin

	if os.Getenv("DEBUG") != "" { // 开发调试环境
		if err := cmd.Run(); err != nil {
			system.DNSLog.Warning(fmt.Sprintf("程序重启失败: %v", err))
		}
	} else {
		// 使用 Start 而不是 Run
		if err := cmd.Start(); err != nil {
			system.DNSLog.Error(fmt.Sprintf("程序重启失败: %v", err))
			return
		}
	}

	// 打印“完毕”或“成功分身”的提示
	// 注意：此时新进程已经跑起来了，老进程完成了它的使命
	//system.DNSLog.Info("新进程已成功启动，原始进程即将退出。")
	system.DNSLog.Info(fmt.Sprintf("程序更新完毕"))
	os.Exit(0) // 退出原始进程
}
