package system

import "flag"

var MainCmdFlags *CmdFlags

type CmdFlags struct {
	Cfg      *string
	DebugWeb *bool
}

func loadCMD() {
	MainCmdFlags = &CmdFlags{
		Cfg:      flag.String("cfg", "", "Config File"),      // 配置文件名称 **可以指定Config配置文件名称
		DebugWeb: flag.Bool("debug-web", false, "Debug Web"), // 配置文件名称 **可以指定Config配置文件名称
	}
	// -cfg 配置文件
	// 其他参数 flag.Args()
	if !flag.Parsed() { // 防止重复解析命令行
		flag.Parse()
	}
}
