package rulefilter

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
)

// 从URL加载规则列表

type RuleLoader struct { // 从URL加载规则列表的加载器
	logger     *slog.Logger
	httpClient *http.Client
	maxRetries int
	retryDelay time.Duration
	userAgent  string
}

func NewRuleLoader(logger *slog.Logger) *RuleLoader { // 创建一个新的 RuleLoader
	return &RuleLoader{
		logger: logger,
		httpClient: &http.Client{
			Timeout: 30 * time.Second, // 默认超时时间
		},
		maxRetries: 3,               // 默认最大重试次数
		retryDelay: 2 * time.Second, // 默认重试延迟
		userAgent:  "RuleLoader/1.0",
	}
}

// SetTimeout 设置HTTP请求超时时间
func (rl *RuleLoader) SetTimeout(timeout time.Duration) {
	rl.httpClient.Timeout = timeout
}

// SetMaxRetries 设置最大重试次数
func (rl *RuleLoader) SetMaxRetries(retries int) {
	rl.maxRetries = retries
}

// SetUserAgent 设置User-Agent
func (rl *RuleLoader) SetUserAgent(ua string) {
	rl.userAgent = ua
}

// LoadFromURL 从单个URL加载规则列表
func (rl *RuleLoader) LoadFromURL(url string) ([]string, error) {
	var lastErr error

	for attempt := 0; attempt < rl.maxRetries; attempt++ {
		if attempt > 0 {
			rl.logger.Info("重试请求", "url", url, "attempt", attempt, "delay", rl.retryDelay)
			time.Sleep(rl.retryDelay)
		}

		rules, err := rl.fetchRules(url)
		if err == nil {
			rl.logger.Info("成功加载规则", "url", url, "rules_count", len(rules))
			return rules, nil
		}

		lastErr = err
		rl.logger.Warn("加载规则失败", "url", url, "attempt", attempt+1, "error", err)
	}

	return nil, fmt.Errorf("经过 %d 次尝试后仍无法从 %s 加载规则: %w", rl.maxRetries, url, lastErr)
}

// fetchRules 从URL获取规则
func (rl *RuleLoader) fetchRules(url string) ([]string, error) {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, fmt.Errorf("创建请求失败: %w", err)
	}

	req.Header.Set("User-Agent", rl.userAgent)

	resp, err := rl.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("HTTP请求失败: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP错误: %s", resp.Status)
	}

	// 根据Content-Type决定如何解析
	contentType := resp.Header.Get("Content-Type")
	if strings.Contains(contentType, "application/json") {
		return rl.parseJSONRules(resp.Body)
	}

	// 默认按文本处理（每行一条规则）
	return rl.parseTextRules(resp.Body)
}

// parseTextRules 解析文本格式的规则（每行一条）
func (rl *RuleLoader) parseTextRules(body io.Reader) ([]string, error) {
	var rules []string
	scanner := bufio.NewScanner(body)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		// 跳过空行和注释
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") {
			continue
		}
		rules = append(rules, line)
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("读取响应失败: %w", err)
	}

	return rules, nil
}

// parseJSONRules 解析JSON格式的规则
func (rl *RuleLoader) parseJSONRules(body io.Reader) ([]string, error) {
	// 简单的JSON解析示例，实际结构可能不同
	var jsonData struct {
		Rules []string `json:"rules"`
		// 可以根据实际JSON结构添加更多字段
	}

	if err := json.NewDecoder(body).Decode(&jsonData); err != nil {
		return nil, fmt.Errorf("JSON解析失败: %w", err)
	}

	return jsonData.Rules, nil
}

// LoadFromURLs 从多个URL并发加载规则列表:cite[3]:cite[8]
func (rl *RuleLoader) LoadFromURLs(urls []string) (map[string][]string, error) {
	var wg sync.WaitGroup
	var mu sync.Mutex
	results := make(map[string][]string)
	errors := make(map[string]error)

	for _, url := range urls {
		wg.Add(1)
		go func(u string) {
			defer wg.Done()

			rules, err := rl.LoadFromURL(u)
			mu.Lock()
			defer mu.Unlock()

			if err != nil {
				errors[u] = err
			} else {
				results[u] = rules
			}
		}(url)
	}

	wg.Wait()

	if len(errors) > 0 {
		// 构建错误信息
		var errStrs []string
		for url, err := range errors {
			errStrs = append(errStrs, fmt.Sprintf("%s: %v", url, err))
		}
		return results, fmt.Errorf("部分URL加载失败: %s", strings.Join(errStrs, "; "))
	}

	return results, nil
}

// MergeRules 合并从多个URL加载的规则
func (rl *RuleLoader) MergeRules(ruleSets map[string][]string) []string {
	seen := make(map[string]bool)
	var merged []string

	for _, rules := range ruleSets {
		for _, rule := range rules {
			if !seen[rule] {
				seen[rule] = true
				merged = append(merged, rule)
			}
		}
	}

	rl.logger.Info("合并规则完成", "unique_rules", len(merged))
	return merged
}
