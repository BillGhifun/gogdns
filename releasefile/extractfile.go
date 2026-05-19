package releasefile

import (
	"GOGDNS/system"
	"GOGDNS/websource"
	"os"
	"path/filepath"
)

// 首次运行先向指定文件夹释放运行所需配置文件
// 先检查文件或文件夹是否存在
// Config.ini ./group ./config ./www ./cert ./db

func CheckFolders() error { // 检查程序所需文件与文件夹是否存在
	tmpCheckList := []string{"group", "config", "update", "www", "cert", "db"}
	// 创建一个新切片，用于存储添加前缀后的名称
	prefixedFolders := make([]string, len(tmpCheckList))
	// 遍历原始切片，为每个元素添加"123"前缀
	for i, folder := range tmpCheckList {
		prefixedFolders[i] = folder
	}
	err := MkFolderAll(system.MainWorkstationPath, prefixedFolders)
	if err != nil {
		return err
	}
	return nil
}

//func Extract() error { // 释放运行所需文件
//	// 目标目录 - 将配置文件释放到此目录
//	targetDir := "./"
//
//	// 确保目标目录存在
//	if err := os.MkdirAll(targetDir, 0755); err != nil {
//		//log.Fatalf("创建目录失败: %v", err)
//		return fmt.Errorf("创建目录失败: %v", err)
//	}
//
//	// 释放所有配置文件到目标目录
//	err := RestoreAssets(targetDir, "")
//	if err != nil {
//		//log.Fatalf("释放配置文件失败: %v", err)
//		return fmt.Errorf("释放配置文件失败: %v", err)
//	}
//
//	//fmt.Printf("配置文件已成功释放到: %s\n", targetDir)
//
//	// 验证文件是否已释放
//	files, err := filepath.Glob(filepath.Join(targetDir, "*"))
//	if err != nil {
//		//log.Fatalf("读取释放的文件失败: %v", err)
//		return fmt.Errorf("读取释放的文件失败: %v", err)
//	}
//
//	fmt.Println("释放的文件:")
//	for _, file := range files {
//		fmt.Printf("  - %s\n", file)
//	}
//
//	// 现在可以使用这些配置文件了
//	// ...
//	return nil
//}

func ExtractWorkstation() error { // 释放运行所需文件
	//targetDir := "./" + system.WorkstationName + "/" // 释放到程序目录
	tmpBlockList := map[string]bool{ // 不释放的文件
		"group.json": true,
	}
	// 使用不覆盖已存在文件的版本
	err := restoreAssetsWithProgress(system.MainWorkstationPath, tmpBlockList, "", AssetDir, Asset)
	if err != nil {
		//log.Fatalf("释放配置文件失败: %v", err)
		return err
	}
	//fmt.Println("配置文件释放完成!")
	//fmt.Errorf("释放配置文件失败: %v", err)
	return nil
}

func ExtractWeb() error { // 释放Web所需文件
	//targetDir := "./" + system.WorkstationName + "/" // 释放到程序目录
	// 使用不覆盖已存在文件的版本
	err := restoreAssetsWithProgress(system.MainWorkstationPath, map[string]bool{}, "", websource.AssetDir, websource.Asset)
	if err != nil {
		return err
	}
	return nil
}

func ExtractGroup(file string) ([]byte, error) { // 释放分组阻止列表所需文件
	//targetDir := "./" + system.WorkstationName + "/" // 释放到程序目录
	// 使用不覆盖已存在文件的版本
	tmpFile, err := Asset(file)
	if err != nil {
		return nil, err
	}
	return tmpFile, nil
}

func MkFolder(path string) error {
	err := os.MkdirAll(path, 0755)
	if err != nil {
		//fmt.Printf("创建目录失败: %v\n", err)
		return err
	}
	return nil //fmt.Printf("成功创建目录: %s\n", singleDir)
}

func MkFolderAll(workstation string, path []string) error {
	for _, tmpFolder := range path {
		if !system.PathExists(workstation, tmpFolder) {
			fullPath := filepath.Join(workstation, tmpFolder)
			err := MkFolder(fullPath)
			if err != nil {
				return err
			}
		}
	}
	return nil
}
