package releasefile

import (
	"fmt"
	"os"
	"path/filepath"
)

// 注: 静态数据包含releasefile库中的Workstation与websource库中的Web两部分

// 自定义释放函数，带进度显示和文件存在检查
func restoreAssetsWithProgress(targetDir string, block map[string]bool, prefix string, assetDir func(string) ([]string, error), asset func(string) ([]byte, error)) error {
	// 获取所有资源文件列表
	files, err := getAssetFiles(prefix, assetDir)
	if err != nil {
		return fmt.Errorf("获取资源文件列表失败: %v", err)
	}
	//fmt.Println(files)

	// 创建目标目录
	if err := os.MkdirAll(targetDir, 0755); err != nil {
		return fmt.Errorf("创建目录失败: %v", err)
	}

	// 逐个处理文件
	for _, file := range files {
		if ok := block[file]; ok { // 跳过不释放的文件
			continue
		}

		targetPath := filepath.Join(targetDir, file)
		// 检查文件是否已存在
		if fileExists(targetPath) {
			//fmt.Printf("文件已存在，跳过: %s\n", file)
			continue
		}

		// 确保目标目录存在
		dir := filepath.Dir(targetPath)
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("创建子目录失败: %s, 错误: %v", dir, err)
		}

		// 读取资源文件内容
		//data, err := Asset(file)
		data, err := asset(file)
		if err != nil {
			return fmt.Errorf("读取资源文件失败: %s, 错误: %v", file, err)
		}

		// 写入目标文件
		if err := os.WriteFile(targetPath, data, 0644); err != nil {
			return fmt.Errorf("写入文件失败: %s, 错误: %v", targetPath, err)
		}
		//fmt.Printf("已释放: %s\n", file)
	}

	return nil
}

// 2026-01-30 增强匹配其他静态数据版
// 获取所有资源文件列表（改进版本，接受函数作为参数）
func getAssetFiles(prefix string, assetDir func(string) ([]string, error)) ([]string, error) {
	var files []string

	// 首先尝试获取当前前缀下的条目
	entries, err := assetDir(prefix)
	if err != nil {
		// 如果出错，可能这是一个文件而不是目录
		if prefix != "" {
			return []string{prefix}, nil
		}
		return nil, fmt.Errorf("获取资源目录失败: %v", err)
	}

	// 遍历所有条目
	for _, entry := range entries {
		fullPath := entry
		if prefix != "" {
			fullPath = filepath.Join(prefix, entry)
		}

		// 检查是否是目录
		subEntries, err := assetDir(fullPath)
		if err == nil && len(subEntries) > 0 {
			// 如果是目录且包含内容，按级获取子目录中的文件
			subFiles, err := getAssetFiles(fullPath, assetDir)
			if err != nil {
				return nil, err
			}
			files = append(files, subFiles...)
		} else {
			// 如果是文件或空目录，添加到列表
			files = append(files, fullPath)
		}
	}

	return files, nil
}

// 检查资源是否为目录
func isAssetDir(path string) (bool, error) {
	// 尝试获取目录内容，如果成功则是目录
	_, err := AssetDir(path)
	if err == nil {
		return true, nil
	}

	// 如果错误是"不是目录"，则这是一个文件
	if err.Error() == "not a directory" {
		return false, nil
	}

	// 其他错误
	return false, err
}

// 检查文件是否存在
func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// 可选择是否覆盖已存在文件的释放函数
func restoreAssetsWithOverride(targetDir, prefix string, assetDir func(string) ([]string, error), override bool) error {
	// 获取所有资源文件列表
	files, err := getAssetFiles(prefix, assetDir)
	if err != nil {
		return fmt.Errorf("获取资源文件列表失败: %v", err)
	}

	// 创建目标目录
	if err := os.MkdirAll(targetDir, 0755); err != nil {
		return fmt.Errorf("创建目录失败: %v", err)
	}

	// 逐个处理文件
	for _, file := range files {
		targetPath := filepath.Join(targetDir, file)

		// 检查文件是否已存在
		if fileExists(targetPath) && !override {
			//fmt.Printf("文件已存在，跳过: %s\n", file)
			continue
		}

		// 确保目标目录存在
		dir := filepath.Dir(targetPath)
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("创建子目录失败: %s, 错误: %v", dir, err)
		}

		// 读取资源文件内容
		data, err := Asset(file)
		if err != nil {
			return fmt.Errorf("读取资源文件失败: %s, 错误: %v", file, err)
		}

		// 写入目标文件
		if err := os.WriteFile(targetPath, data, 0644); err != nil {
			return fmt.Errorf("写入文件失败: %s, 错误: %v", targetPath, err)
		}

		if override && fileExists(targetPath) {
			//fmt.Printf("已覆盖: %s\n", file)
		} else {
			//fmt.Printf("已释放: %s\n", file)
		}
	}

	return nil
}

//func main() {
//targetDir := "./runtime_configs"
//
//fmt.Println("开始释放配置文件...")
//
//// 使用不覆盖已存在文件的版本
//err := restoreAssetsWithProgress(targetDir, "")
//if err != nil {
//	log.Fatalf("释放配置文件失败: %v", err)
//}
//
//fmt.Println("配置文件释放完成!")

// 如果需要覆盖已存在的文件，可以使用以下代码:
/*
   fmt.Println("开始释放配置文件(覆盖模式)...")
   err := restoreAssetsWithOverride(targetDir, "", true)
   if err != nil {
       log.Fatalf("释放配置文件失败: %v", err)
   }
   fmt.Println("配置文件释放完成!")
*/
//}
