package rulefilter

import (
	"log/slog"
	"os"
)

func InitMainClientFilter() error { // 初始化客户端配置文件自定义规则过滤器
	//warnLogger := slog.Default()
	warnLogger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelWarn + 1}))
	slog.SetDefault(warnLogger)

	// 创建过滤器
	var err error
	GlobalClientFilter, err = NewRuleFilter(warnLogger)
	if err != nil {
		//panic(err)
		return err
	}
	return nil
}
