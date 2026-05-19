/* 查看IP信息 */
function check_ip(ip) {
    window.open(`http://www.cip.cc/${ip}`, '_blank');
}

/**
 * 将 DNS Type 数字转换为标准字符串
 * @param {number} type - DNS 查询类型数值
 * @returns {string} - 返回对应的类型名称
 */
function getDnsTypeStr(type) {
    const typeMap = {
        1: "A",           // IPv4 地址记录
        2: "NS",          // 权威名称服务器记录
        5: "CNAME",       // 规范名称记录
        6: "SOA",         // 起始授权记录
        12: "PTR",        // 指针记录 (反向 DNS)
        15: "MX",         // 邮件交换记录
        16: "TXT",        // 文本记录
        28: "AAAA",       // IPv6 地址记录
        33: "SRV",        // 服务定位记录
        35: "NAPTR",      // 命名授权指针记录
        43: "DS",         // 委派签名记录
        46: "RRSIG",      // RRSIG 签名记录
        47: "NSEC",       // 下一条安全记录
        48: "DNSKEY",     // DNS 密钥记录
        52: "TLSA",       // TLSA 证书关联记录
        64: "SVCB",       // 服务绑定记录
        65: "HTTPS",      // HTTPS 绑定记录
        99: "SPF",        // SPF 发件人策略框架
        255: "ANY",       // 所有记录类型
        256: "URI",       // URI 记录
        257: "CAA",       // 证书颁发机构授权
        32768: "TA",      // TA 记录
        32769: "DLV"      // DLV 记录
    };

    return typeMap[type] || `TYPE${type}`;
}

/* <span className="label-normal" style="color:${getDnsTypeColor(record.type)};font-weight:bold;">${getDnsTypeStr(record.type)}</span> */

/**
 * 获取 DNS Type 对应的颜色
 * @param {number} type - DNS 查询类型数值
 * @returns {string} - 返回颜色值
 */
function getDnsTypeColor(type) {
    // A/AAAA - 绿色
    if (type === 1 || type === 28) return "#28a745";
    // CNAME - 蓝色
    if (type === 5) return "#17a2b8";
    // MX/TXT - 紫色
    if (type === 15 || type === 16) return "#6f42c1";
    // NS/SOA - 橙色
    if (type === 2 || type === 6) return "#fd7e14";
    // HTTPS/SVCB - 青色
    if (type === 64 || type === 65) return "#20c997";
    // PTR/SRV - 粉色
    if (type === 12 || type === 33) return "#e83e8c";
    // DNSSEC 相关 - 黄色
    if (type >= 43 && type <= 48) return "#ffc107";
    // ANY - 红色
    if (type === 255) return "#dc3545";

    return "#6c757d"; // 默认灰色
}

/**
 * 将 DNS RCode 数字转换为标准字符串
 * @param {number} rcode - DNS 响应报文头部的 RCode 数值
 * @returns {string} - 返回对应的状态名
 */
function getRCodeStr(rcode) {
    const rcodeMap = {
        0: "NOERROR",    // 成功：DNS 查询成功完成
        1: "FORMERR",    // 格式错误：服务器无法解析请求
        2: "SERVFAIL",   // 服务器失败：解析出错，常用于 DNSSEC 验证失败
        3: "NXDOMAIN",   // 名字错误：域名不存在
        4: "NOTIMP",     // 未实现：服务器不支持该查询类型
        5: "REFUSED",    // 拒绝：服务器因策略原因拒绝提供结果
        6: "YXDOMAIN",   // 域名本不该存在：但实际上存在
        7: "YXRRSET",    // 记录集本不该存在：但实际上存在
        8: "NXRRSET",    // 记录集不存在：本该存在但没找到
        9: "NOTAUTH",    // 无权：服务器对该区域没有权威权限
        10: "NOTZONE",   // 区域外：名称不在区域内
        11: "DSOTYPENI", // DSO 类型未实现
        16: "BADVERS",   // 同时也是 BADSIG (TSIG 签名错误)
        17: "BADKEY",    // 密钥无效
        18: "BADTIME",   // 时间错位 (服务器与客户端时钟不同步)
        19: "BADMODE",   // 模式错误
        20: "BADNAME",   // 名字错误
        21: "BADALG",    // 算法不支持
        22: "BADTRUNC",  // 截断错误
        23: "BADCOOKIE"  // DNS Cookie 验证失败
    };
    // 如果找不到定义的 RCode，则返回原始数值
    return rcodeMap[rcode] || `RCODE_${rcode}`;
}

function getRCodeColor(rcode) {
    // 成功
    if (rcode === 0) return "#28a745";
    // 域名问题
    if (rcode === 3 || rcode === 8) return "#ffc107";
    // 权限与安全问题 (BADCOOKIE, BADKEY 等)
    if (rcode >= 16 || rcode === 5 || rcode === 9) return "#6f42c1"; // 紫色：表示安全/鉴权失败
    // 严重服务器错误
    return "#dc3545"; // 红色
}

// 获取历史代码描述
function getHisCode(code) {
    const codes = {
        // -64-20 ~ -64-25 全局阻止查询类型
        "-89": "客户端规则 全局阻止查询类型",
        "-88": "客户端规则 全局阻止查询类型",
        "-87": "客户端规则 全局阻止查询类型",
        "-86": "客户端规则 全局阻止查询类型",
        "-85": "客户端规则 全局阻止查询类型",
        "-84": "客户端规则 全局阻止查询类型",
        "-77": "客户端规则 Hosts特殊改写",
        "-76": "客户端规则 Hosts特殊改写",
        "-75": "客户端规则 Hosts特殊改写",
        "-70": "客户端规则 超时",
        "-68": "客户端规则 自定义规则",
        "-67": "客户端规则 阻止查询类型",
        "-66": "客户端规则 全局黑名单",

        "-25": "禁止ANY记录查询",
        "-24": "禁止HTTPS记录查询",
        "-23": "禁止AAAA记录查询",
        "-22": "禁止A记录查询",
        "-21": "阻断列表",
        "-20": "客户端黑名单",
        "-13": "Hosts-None",
        "-12": "Hosts-Black",
        "-11": "Hosts-Blocked",
        "-8": "不支持的查询类型",
        "-7": "被禁止的查询类型",
        "-6": "SERVFAIL错误",
        "-5": "超时",
        "-2": "域名黑名单",
        "-1": "无状态",
        "1": "转发",
        "2": "缓存",
        "3": "迭代",
        "4": "单规则改写",
        "5": "漫游",
        "6": "域前置",
        "7": "Hosts",
        "8": "外部Hosts",
        "11": "HTTPSBypass",
        "14": "HTTPS漫游",
        "15": "PTR",
        "19": "Hosts-Roam",
        "22": "TXT",
        "25": "实验性CNAME改写",

        "65": "客户端规则 转发",
        "66": "客户端规则 缓存",
        "68": "客户端规则 单客户端改写",
        "69": "客户端规则 漫游",
        "70": "客户端规则 域前置",
        "71": "客户端规则 全局Hosts",
        "72": "客户端规则 全局外部Hosts",
        "75": "客户端规则 实验性HTTPS分流",
        "83": "客户端规则 Hosts特殊改写",
    };

    return codes[code] || `Unknown(${code})`;
}

// 转换微秒为毫秒
function convertMicroToMilli(microseconds) {
    if (microseconds < 1000) {
        return microseconds + " \u03BCs";  // µs 微秒符号
    } else {
        return (microseconds / 1000).toFixed(1) + " ms";
    }
}

/**
 * 主题初始化 - 防止亮色主题闪烁
 * 必须在CSS加载前同步执行
 */
(function() {
    // 从Cookie读取主题设置（优化版本）
    function getThemeFromCookie() {
        const match = document.cookie.match(/(?:^|;\s*)gogdns_theme=([^;]*)/);
        return match ? match[1] === 'true' : false;
    }
    
    // 立即应用主题类名到html元素，防止闪烁
    if (getThemeFromCookie()) {
        document.documentElement.classList.add('light-theme-ready');
    }
})();