package rulefile

import (
	"GOGDNS/system"
	"strings"
	"sync"

	"github.com/gobwas/glob"
)

var CollectPollute4 sync.Map       // 污染IP列表收集器
var CollectPollute4Lock sync.Mutex // 定义一个互斥锁

var CollectPollute6 sync.Map       // 污染IP列表收集器
var CollectPollute6Lock sync.Mutex // 定义一个互斥锁

func IsInCollectPollute4(mStr string) (isHas bool) { // 污染IP列表收集器
	CollectPollute4Lock.Lock()         // 加锁
	defer CollectPollute4Lock.Unlock() // 解锁
	if _, ok := CollectPollute4.Load(mStr); ok {
		return true
	}
	return false
}

func AddToCollectPollute4(mIP string) {
	CollectPollute4Lock.Lock()         // 加锁
	defer CollectPollute4Lock.Unlock() // 解锁
	CollectPollute4.Store(mIP, "")     // 添加到 CollectPollute4
}

func IsInCollectPollute6(mStr string) (isHas bool) { // 污染IP列表收集器
	CollectPollute6Lock.Lock()         // 加锁
	defer CollectPollute6Lock.Unlock() // 解锁
	if _, ok := CollectPollute6.Load(mStr); ok {
		return true
	}
	return false
}

func AddToCollectPollute6(mIP string) {
	CollectPollute6Lock.Lock()         // 加锁
	defer CollectPollute6Lock.Unlock() // 解锁
	CollectPollute6.Store(mIP, "")     // 添加到 CollectPollute6
}

// 性能优化版：不再接收 GOGRule，而是接收预编译好的 *OptimizedRule

//func MatchListWithIgnore(matchStr string, opt *OptimizedRule) (hasRule bool, rule string) {
//	if opt == nil {
//		return false, ""
//	} // 极其方便的空值判断
//	// 逻辑已经封装在 OptimizedRule 的 Match 方法中了
//	//return opt.Match(matchStr)
//	tmpState, tmpRule := opt.Match(matchStr)
//	switch tmpState {
//	case -1:
//		return false, tmpRule
//	case 0:
//		return false, ""
//	case 1:
//		return true, tmpRule
//	default:
//		return false, ""
//	}
//}

func (opt *OptimizedRule) MatchListWithIgnore(matchStr string) (rule string, hasRule bool) {
	if opt == nil || matchStr == "" {
		return "", false
	} // 极其方便的空值判断
	// 逻辑已经封装在 OptimizedRule 的 Match 方法中了
	//return opt.Match(matchStr)
	tmpState, tmpRule := opt.Match(matchStr)
	switch tmpState {
	case -1:
		return tmpRule, false
	case 0:
		return "", false
	case 1:
		return tmpRule, true
	default:
		return "", false
	}
}

//func (opt *OptimizedRule) AddDomain(domain string) { // 向OptimizedRule添加域名到规则列表
//	if opt == nil || domain == "" {
//		return
//	}
//	// 标准化域名
//	domain = strings.TrimSpace(strings.ToLower(domain))
//	if domain == "" {
//		return
//	}
//	// 验证域名格式
//	if !system.IsValidDomainWithAnyWildcard(domain) {
//		return
//	}
//	// 分类处理不同类型的域名模式
//	starCount := strings.Count(domain, "*")
//	hasOtherWildcard := strings.ContainsAny(domain, "?[]")
//	// 处理 *google.* (包含关系: 首尾星号，中间无星号)
//	if starCount == 2 && strings.HasPrefix(domain, "*") && strings.HasSuffix(domain, "*") && !hasOtherWildcard {
//		opt.containsRule = append(opt.containsRule, domain[1:len(domain)-1])
//		return
//	}
//	// 处理 *.google.com (后缀匹配: 首星号，后面没星号)
//	if starCount == 1 && strings.HasPrefix(domain, "*") && !hasOtherWildcard {
//		opt.suffixRule = append(opt.suffixRule, domain[1:])
//		return
//	}
//	// 处理 adserver.* (前缀匹配: 尾星号，前面没星号)
//	if starCount == 1 && strings.HasSuffix(domain, "*") && !hasOtherWildcard {
//		opt.prefixRule = append(opt.prefixRule, domain[:len(domain)-1])
//		return
//	}
//	// 处理复杂通配符 (如 wudgui*2ds9h.com)
//	if starCount > 0 || hasOtherWildcard {
//		g := glob.MustCompile(domain, '.')
//		opt.complexRule = append(opt.complexRule, itemGlob{
//			original: domain,
//			g:        g,
//			first:    domain[0],
//			last:     domain[len(domain)-1],
//		})
//		return
//	}
//	// 静态规则 (完全匹配)
//	opt.staticRule[domain] = struct{}{}
//}

func (opt *OptimizedRule) AddDomain(domain string) {
	if opt == nil || domain == "" {
		return
	}
	// 标准化域名
	domain = strings.TrimSpace(strings.ToLower(domain))
	if domain == "" {
		return
	}
	// 验证域名格式
	if !system.IsValidDomainWithAnyWildcard(domain) {
		return
	}

	starCount := strings.Count(domain, "*")
	hasOtherWildcard := strings.ContainsAny(domain, "?[]")

	// --- 分类处理，采用替换指针的方式确保并发安全 ---

	if starCount == 2 && strings.HasPrefix(domain, "*") && strings.HasSuffix(domain, "*") && !hasOtherWildcard {
		// 包含关系：创建新切片并替换
		newContains := make([]string, len(opt.containsRule), len(opt.containsRule)+1)
		copy(newContains, opt.containsRule)
		opt.containsRule = append(newContains, domain[1:len(domain)-1])
		return
	}

	if starCount == 1 && strings.HasPrefix(domain, "*") && !hasOtherWildcard {
		// 后缀匹配：创建新切片并替换
		newSuffix := make([]string, len(opt.suffixRule), len(opt.suffixRule)+1)
		copy(newSuffix, opt.suffixRule)
		opt.suffixRule = append(newSuffix, domain[1:])
		return
	}

	if starCount == 1 && strings.HasSuffix(domain, "*") && !hasOtherWildcard {
		// 前缀匹配：创建新切片并替换
		newPrefix := make([]string, len(opt.prefixRule), len(opt.prefixRule)+1)
		copy(newPrefix, opt.prefixRule)
		opt.prefixRule = append(newPrefix, domain[:len(domain)-1])
		return
	}

	if starCount > 0 || hasOtherWildcard {
		// 复杂通配符
		g := glob.MustCompile(domain, '.')
		newComplex := make([]itemGlob, len(opt.complexRule), len(opt.complexRule)+1)
		copy(newComplex, opt.complexRule)
		opt.complexRule = append(newComplex, itemGlob{
			original: domain,
			g:        g,
			first:    domain[0],
			last:     domain[len(domain)-1],
		})
		return
	}

	// --- 静态规则 Map 处理 ---
	// 确保 opt.staticRule 已初始化
	if opt.staticRule == nil {
		opt.staticRule = make(map[string]struct{})
	}
	// --- 关键点：静态规则 (Map) 的并发安全更新 ---
	// 必须创建一个新 Map，否则正在 Match 的协程会直接 Panic
	newStatic := make(map[string]struct{})
	for k, v := range opt.staticRule {
		newStatic[k] = v
	}
	newStatic[domain] = struct{}{}
	opt.staticRule = newStatic // 原子级的指针替换
}

// AddDomainIgnore 向OptimizedRule添加域名到忽略列表
func (opt *OptimizedRule) AddDomainIgnore(domain string) {
	if opt == nil || domain == "" {
		return
	}

	// 标准化域名
	domain = strings.TrimSpace(strings.ToLower(domain))
	if domain == "" {
		return
	}

	// 验证域名格式
	if !system.IsValidDomainWithAnyWildcard(domain) {
		return
	}

	// 目前忽略列表不支持通配符，只支持静态匹配
	if strings.Contains(domain, "*") || strings.ContainsAny(domain, "?[]") {
		return
	}

	// 添加到静态忽略列表
	opt.staticIgnore[domain] = struct{}{}
}

func (opt *OptimizedRule) Match(matchStr string) (int, string) {
	if opt == nil || matchStr == "" {
		return 0, ""
	}

	// --- 第一阶段：匹配 Ignore (顺序：静态 -> 后缀 -> 前缀 -> 包含 -> 复杂) ---

	if _, ok := opt.staticIgnore[matchStr]; ok {
		return -1, matchStr
	}
	for _, s := range opt.suffixIgnore {
		if strings.HasSuffix(matchStr, s) {
			return -1, "*" + s
		}
	}
	for _, s := range opt.prefixIgnore {
		if strings.HasPrefix(matchStr, s) {
			return -1, s + "*"
		}
	}
	for _, s := range opt.containsIgnore {
		if strings.Contains(matchStr, s) {
			return -1, "*" + s + "*"
		}
	}
	for _, cg := range opt.complexIgnore {
		// 只有首尾匹配才进 glob (如果规则以*开头则跳过预判)
		if (cg.first == '*' || cg.first == matchStr[0]) &&
			(cg.last == '*' || cg.last == matchStr[len(matchStr)-1]) {
			if cg.g.Match(matchStr) {
				return -1, cg.original
			}
		}
	}

	// --- 第二阶段：匹配 Rule (逻辑同上) ---

	if _, ok := opt.staticRule[matchStr]; ok {
		return 1, matchStr
	}
	for _, s := range opt.suffixRule {
		if strings.HasSuffix(matchStr, s) {
			return 1, "*" + s
		}
	}
	for _, s := range opt.prefixRule {
		if strings.HasPrefix(matchStr, s) {
			return 1, s + "*"
		}
	}
	for _, s := range opt.containsRule {
		if strings.Contains(matchStr, s) {
			return 1, "*" + s + "*"
		}
	}
	for _, cg := range opt.complexRule {
		if (cg.first == '*' || cg.first == matchStr[0]) &&
			(cg.last == '*' || cg.last == matchStr[len(matchStr)-1]) {
			if cg.g.Match(matchStr) {
				return 1, cg.original
			}
		}
	}

	return 0, ""
}

func NewOptimizedRule(src GOGRule) *OptimizedRule {
	dest := &OptimizedRule{
		staticIgnore: make(map[string]struct{}),
		staticRule:   make(map[string]struct{}),
	}
	// 内部工具函数：将原始规则分类分发到对应的优化桶中
	classify := func(rules []string,
		static map[string]struct{},
		suffix *[]string,
		prefix *[]string,
		contains *[]string,
		complex *[]itemGlob) {
		for _, s := range rules {
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			// 统计星号数量
			starCount := strings.Count(s, "*")
			hasOtherWildcard := strings.ContainsAny(s, "?[]")
			// 处理 *google.* (包含关系: 首尾星号，中间无星号)
			if starCount == 2 && strings.HasPrefix(s, "*") && strings.HasSuffix(s, "*") && !hasOtherWildcard {
				*contains = append(*contains, s[1:len(s)-1])
				continue
			}
			// 处理 *.google.com (后缀匹配: 首星号，后面没星号)
			if starCount == 1 && strings.HasPrefix(s, "*") && !hasOtherWildcard {
				*suffix = append(*suffix, s[1:])
				continue
			}
			// 处理 adserver.* (前缀匹配: 尾星号，前面没星号)
			if starCount == 1 && strings.HasSuffix(s, "*") && !hasOtherWildcard {
				*prefix = append(*prefix, s[:len(s)-1])
				continue
			}
			// 处理复杂通配符 (如 wudgui*2ds9h.com)
			if starCount > 0 || hasOtherWildcard {
				g := glob.MustCompile(s, '.')
				*complex = append(*complex, itemGlob{
					original: s,
					g:        g,
					first:    s[0],
					last:     s[len(s)-1],
				})
				continue
			}
			// 静态规则 (完全匹配)
			static[s] = struct{}{}
		}
	}

	classify(src.RuleIgnore, dest.staticIgnore, &dest.suffixIgnore, &dest.prefixIgnore, &dest.containsIgnore, &dest.complexIgnore)
	classify(src.Rule, dest.staticRule, &dest.suffixRule, &dest.prefixRule, &dest.containsRule, &dest.complexRule)

	return dest
}
