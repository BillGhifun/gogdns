//go:build nobypass
// +build nobypass

package webctlserver

// getBypassPorts 获取Bypass端口列表（未启用bypass编译选项时返回空列表）
func getBypassPorts() []uint16 {
	return []uint16{}
}
