//go:build nobypass
// +build nobypass

package dnsconfig

import "gopkg.in/ini.v1"

// loadBypassConfig 加载Bypass相关配置（未启用bypass编译选项时为空操作）
func loadBypassConfig(Cfg *ini.File) {
	// Bypass功能未编译，不加载相关配置
}
