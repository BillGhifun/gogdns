//go:build nobypass
// +build nobypass

package dnsconfig

import "gopkg.in/ini.v1"

// saveBypassConfig 保存Bypass相关配置（未启用bypass编译选项时为空操作）
func saveBypassConfig(optionsSection *ini.Section) error {
	// Bypass功能未编译，不保存相关配置
	return nil
}
