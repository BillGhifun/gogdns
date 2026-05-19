//go:build nobypass
// +build nobypass

package webctlserver

// stopBypassForUpdate 为更新停止Bypass服务（未启用bypass编译选项时为空操作）
func stopBypassForUpdate(sendMessage func(string)) {
	// Bypass功能未编译，空操作
}
