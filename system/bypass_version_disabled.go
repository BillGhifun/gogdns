//go:build nobypass
// +build nobypass

package system

// getBypassSuffix 返回bypass编译状态后缀（未启用bypass时返回_nobypass）
func getBypassSuffix() string {
	return "_nobypass"
}
