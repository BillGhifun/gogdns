//go:build nobypass
// +build nobypass

package webctlserver

import "github.com/labstack/echo/v4"

// registerBypassRoutes 注册Bypass相关路由（未启用bypass编译选项时为空操作）
func registerBypassRoutes(b *echo.Group) {
	// Bypass功能未编译，不注册相关路由
}
