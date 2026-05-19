package system

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/miekg/dns"
)

const DelCRLF = 0  // 替换换行符
const KeepCRLF = 1 // 保留换行

func LoadCfgTXTFile(tmpName string) (string, error) {
	ContentHosts, err := os.ReadFile(MainListsPath + tmpName + ".txt")
	if err != nil { // 读取文件错误
		return "", errors.New("文件读取错误")
	}
	content := string(ContentHosts) // 将字节流转换为字符串
	return content, nil             // 输出文本内容
}

func ReadFile(cfgPath string, nMod int) (string, error) { // 读取文本文件
	// 必须指定一个目录 否则无法建立配置文本文档
	ContentCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		return "", err
	}
	//文件已存在则读取
	// 解码文件内容为 UTF-8 格式
	//decodedContent, _ := utf8.DecodeRune(ContentCfg)
	// 去除 BOM
	ContentCfg = RemoveBOM(ContentCfg)

	var bakTXT string
	switch nMod {
	case 0:
		bakTXT = strings.Replace(string(ContentCfg), "\r", "", -1) // 先去掉回车符
	default:
		bakTXT = string(ContentCfg)
	}
	return bakTXT, err
}

func DeleteIfExists(filename string) error {
	// 检查文件是否存在
	_, err := os.Stat(filename)
	if err != nil {
		if os.IsNotExist(err) {
			// 文件不存在，直接返回nil（无需删除）
			return nil
		}
		// 其他类型的错误（如权限问题）
		return fmt.Errorf("检查文件失败: %w", err)
	}
	// 文件存在，执行删除
	if err := os.Remove(filename); err != nil {
		return fmt.Errorf("删除文件失败: %w", err)
	}
	return nil
}

func RemoveBOM(content []byte) []byte {
	if utf8.Valid(content) {
		if len(content) >= 3 {
			if content[0] == 239 && content[1] == 187 && content[2] == 191 {
				_, size := utf8.DecodeRune(content)
				return content[size:]
			}
		}
	}
	return content
}

func GetMsgFromString(msgStr string) *dns.Msg {
	// 文件存在时从本地加载 不存在时从网络中获取并保存到本地
	// 按行拆分（`\n` 换行符）
	lines := strings.Split(msgStr, "\n")
	// 创建一个 DNS 消息
	tmpMsg := new(dns.Msg)

	//tmpMsg.Answer = make([]dns.RR, 0)
	tmpMsg.Ns = make([]dns.RR, 0)
	tmpMsg.Extra = make([]dns.RR, 0)

	// 遍历每一行
	for _, line := range lines {
		rr, err := dns.NewRR(line)
		if err != nil || rr == nil {
			//fmt.Printf("解析失败: %v (记录: %s)\n", err, line)
			continue
		}

		if rr.Header().Rrtype == dns.TypeNS {
			tmpMsg.Ns = append(tmpMsg.Ns, rr)
		}
		if rr.Header().Rrtype == dns.TypeA || rr.Header().Rrtype == dns.TypeAAAA {
			tmpMsg.Extra = append(tmpMsg.Extra, rr)
		}

	}
	return tmpMsg
}

func IsExist(path string) bool { // 判断所给路径文件/文件夹是否存在(返回true是存在)
	_, err := os.Stat(path) //os.Stat获取文件信息
	if err != nil {
		if os.IsExist(err) {
			return true
		}
		return false
	}
	return true
}

func PathExists(workstation string, path string) bool {
	fullPath := filepath.Join(workstation, path)
	_, err := os.Stat(fullPath)
	if err == nil {
		return true // 路径存在
	}
	if os.IsNotExist(err) {
		return false // 路径不存在
	}
	return false // 其他错误（如权限问题）
}

func PathsExists(workstation string, paths []string) (string, error) { // 多文件判断是否存在
	if len(paths) == 0 {
		return "", &os.PathError{Op: "stat", Path: "paths", Err: os.ErrNotExist} // 使用真实的路径错误
	}
	for _, path := range paths {
		cleanPath := strings.TrimSpace(path)
		if cleanPath == "" {
			return "", &os.PathError{Op: "stat", Path: "paths", Err: os.ErrNotExist} // 使用真实的路径错误
		}
		// 使用 filepath.Join 安全拼接
		fullPath := filepath.Join(workstation, cleanPath)
		_, err := os.Stat(fullPath)
		if err != nil {
			return cleanPath, err // 其他错误（如权限问题）也返回false
		}
	}
	return "", nil // 所有路径都存在
}

// ==================== 通用文件保存函数 ====================

// SaveFileToMainPath 通用文件保存函数
// useListsPath: true表示保存到MainListsPath，false表示保存到MainWorkstationPath
// fileName: 文件名（可以包含子目录，如"subdir/file.txt"）
// data: 文件内容
// perm: 文件权限（建议：数据文件用0644，可执行文件用0755）
func SaveFileToMainPath(useListsPath bool, fileName string, data []byte, perm os.FileMode) error {
	var basePath string
	if useListsPath {
		basePath = MainListsPath
	} else {
		basePath = MainWorkstationPath
	}
	filePath := filepath.Join(basePath, fileName)
	return os.WriteFile(filePath, data, perm)
}

// SaveToWorkstation 保存文件到MainWorkstationPath（包装函数，调用更简洁）
func SaveToWorkstation(fileName string, data []byte, perm os.FileMode) error {
	return SaveFileToMainPath(false, fileName, data, perm)
}

// SaveToLists 保存文件到MainListsPath（包装函数，调用更简洁）
func SaveToLists(fileName string, data []byte, perm os.FileMode) error {
	return SaveFileToMainPath(true, fileName, data, perm)
}
