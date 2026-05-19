//go:build nobypass
// +build nobypass

package dnsconfig

// afterSettingBypass Bypass相关初始化（未启用bypass编译选项时为空操作）
func afterSettingBypass() {
	// Bypass功能未编译，空操作
}
