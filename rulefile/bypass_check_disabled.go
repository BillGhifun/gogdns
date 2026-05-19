//go:build nobypass
// +build nobypass

package rulefile

// shouldSkipBypassFile 检查是否应该跳过bypass相关文件（未启用bypass编译选项时始终跳过）
func shouldSkipBypassFile(fileName string) bool {
	// Bypass功能未编译，CollectSNI.txt和CollectBlocked.txt文件应该被跳过
	switch fileName {
	case "CollectSNI.txt", "CollectBlocked.txt":
		return true
	default:
		return false
	}
}
