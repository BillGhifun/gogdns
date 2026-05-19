//go:build nobypass
// +build nobypass

package webctlserver

// IsBypassEnabled 返回bypass功能是否已编译启用（未启用时返回false）
func IsBypassEnabled() bool {
	return false
}
