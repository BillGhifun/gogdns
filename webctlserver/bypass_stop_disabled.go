//go:build nobypass
// +build nobypass

package webctlserver

// stopBypassService 停止Bypass服务（未启用bypass编译选项时为空操作）
func stopBypassService() {
	// Bypass功能未编译，空操作
}
