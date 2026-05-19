package main

import (
	"GOGDNS/mainserver"
	"GOGDNS/webctlserver"
)

// 程序使用说明与速记

func main() {
	mainserver.ProgramStart()    // 程序启动
	webctlserver.WebHandleList() // 注册WEB路径并启动WEB服务
	select {}
}
