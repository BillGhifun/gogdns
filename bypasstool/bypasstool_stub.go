//go:build nobypass
// +build nobypass

package bypasstool

import (
	"github.com/labstack/echo/v4"
)

// Start 当未启用bypass时，此函数为空操作
func Start() {
	// Bypass功能未编译，空操作
}

// Stop 当未启用bypass时，此函数为空操作
func Stop() {
	// Bypass功能未编译，空操作
}

// RunBypassPort 当未启用bypass时，返回空端口列表
var RunBypassPort []uint16

// GetActiveLinksHandler 当未启用bypass时，返回空列表
func GetActiveLinksHandler(c echo.Context) error {
	return c.JSON(200, []interface{}{})
}

// GetBypassStatsHandler 当未启用bypass时，返回空统计
func GetBypassStatsHandler(c echo.Context) error {
	return c.JSON(200, map[string]interface{}{
		"total_connections": 0,
		"total_upload":      0,
		"total_download":    0,
	})
}

// CloseBypassConnectionHandler 当未启用bypass时，返回错误
func CloseBypassConnectionHandler(c echo.Context) error {
	return c.String(200, "Bypass功能未启用")
}

// AutoCloseConnectionsByDomain 当未启用bypass时，此函数为空操作
func AutoCloseConnectionsByDomain() {
	// Bypass功能未编译，空操作
}
