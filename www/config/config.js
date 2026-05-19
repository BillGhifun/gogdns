/* config.js */

// 全局变量定义
let CLICK_OUTSIDE_MENU_CLOSE = true;
let SHOW_DONUT_CHART_ON_LOAD = true;

const THEME_COOKIE_NAME = 'gogdns_theme';

/**
 * 切换主题动作 (按钮点击调用)
 */
function toggleThemeMain() {
    // 1. 获取当前状态并取反
    const isLight = isLightThemeActive();
    const newStatus = !isLight;

    // 2. 更新 Cookie
    const expires = new Date();
    expires.setTime(expires.getTime() + (365 * 24 * 60 * 60 * 1000));
    document.cookie = `${THEME_COOKIE_NAME}=${newStatus};expires=${expires.toUTCString()};path=/`;

    // 2. 清理当前页面的内联样式
    document.documentElement.removeAttribute('style');
    document.body.removeAttribute('style');

    // 3. 触发跨页面广播！
    // 写入一个带有时间戳的新值，通知其他标签页
    localStorage.setItem('theme_sync_signal', Date.now().toString());

    // 3. 立即重新执行初始化函数 (重新 Fetch JSON 并覆盖样式)
    console.log(`正在切换至 ${newStatus ? '白色' : '深色'} 主题...`);
    initConfig();
}

/**
 * 更新主题按钮图标
 */
function updateThemeButtonIcon(isLight) {
    const themeIcon = document.getElementById('themeIcon');
    if (themeIcon) {
        themeIcon.className = isLight ? 'fas fa-sun' : 'fas fa-moon';
    }
}

/**
 * 初始化配置：读取 JSON 并应用到 JS 和 CSS
 */
async function initConfig() {
    const isLight = isLightThemeActive();
    const themeMode = isLight ? 'light' : 'dark';

    // 移除临时的light-theme-ready类名，应用正式的light-theme类名
    document.documentElement.classList.remove('light-theme-ready');
    document.body.classList.toggle('light-theme', isLight);

    try {
        // 请求 config.json (不带缓存请求)
        const response = await fetch(`./config/config.json?v=${Date.now()}`);
        if (!response.ok) throw new Error('无法读取配置文件');

        const config = await response.json();

        // 应用系统参数
        if (config.system) {
            CLICK_OUTSIDE_MENU_CLOSE = config.system.CLICK_OUTSIDE_MENU_CLOSE;
            SHOW_DONUT_CHART_ON_LOAD = config.system.SHOW_DONUT_CHART_ON_LOAD;
        }

        // 核心：应用皮肤参数到 CSS 变量
        // 必须应用到 document.documentElement (:root)，这样优先级最高
        const skinParams = config.skin[themeMode];
        if (skinParams) {
            Object.entries(skinParams).forEach(([key, value]) => {
                // 关键：强制设置到根节点
                document.documentElement.style.setProperty(key, value);
            });
            console.log(`${themeMode} 背景与皮肤变量应用成功`);
        }

        // 同步 UI 状态
        if (typeof updateThemeButtonIcon === 'function') updateThemeButtonIcon(isLight);
        if (typeof syncToIframe === 'function') syncToIframe(isLight);

    } catch (e) {
        // console.error('配置加载失败，使用 CSS 默认值:', e);
        console.error('配置加载失败，使用 CSS 默认值');
    } finally {
        // 关键新增：无论成功还是失败，都告诉页面配置阶段结束了
        document.dispatchEvent(new Event('ConfigLoaded'));
    }
}

/**
 * 从 Cookie 获取当前主题状态
 */
function isLightThemeActive() {
    const value = `; ${document.cookie}`;
    const parts = value.split(`; ${THEME_COOKIE_NAME}=`);
    if (parts.length === 2) return parts.pop().split(';').shift() === 'true';
    return false;
}

// 自动初始化
if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initConfig);
} else {
    initConfig();
}

// --- 事件监听器 ---

// // 页面加载完成时
// document.addEventListener('DOMContentLoaded', initConfig);
//
// // 监听同源其他页面的更改 (LocalStorage)
// window.addEventListener('storage', (e) => {
//     if (e.key === 'themeChanged') {
//         initConfig();
//     }
// });
//
// // 监听来自父页面的消息 (Message 事件，通常在 iframe 内部被触发)
// window.addEventListener('message', (event) => {
//     if (event.data && event.data.type === 'themeChange') {
//         initConfig();
//     }
// });

// --- 跨页面广播监听器 ---
window.addEventListener('storage', function(event) {
    // 只有当 'theme_sync_signal' 这个键被其他页面修改时，才执行操作
    if (event.key === 'theme_sync_signal') {
        console.log('📢 接收到广播：其他页面切换了主题，正在同步...');
        // 同步清理当前页面的内联样式残留
        document.documentElement.removeAttribute('style');
        document.body.removeAttribute('style');
        // 重新初始化配置
        // initConfig 会自动读取最新的 Cookie 状态并应用对应的皮肤
        initConfig();
    }
});