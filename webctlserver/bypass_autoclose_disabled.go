//go:build nobypass
// +build nobypass

package webctlserver

// autoCloseBypassConnections 自动关闭Bypass连接（未启用bypass编译选项时为空操作）
func autoCloseBypassConnections() {
	// Bypass功能未编译，空操作
}
