/**
 * DNS 地球可视化 - 原生组件版
 * 修复：使用 maplibregl.Popup 代替自定义 DOM，移除冗余层，禁止手型
 */

let loadingElement = null; // 必须定义在全局，供 handleLoading 内部使用
let mapInstance = null;
let currentOptions = {};
let activePopup = null; // 存储当前打开的原生弹窗

// // 1. 数据聚类
function clusterPoints(points, serverLat, serverLng) {
    if (!points || points.length === 0) return [];
    const clustersMap = new Map();

    points.forEach(point => {
        const lat = parseFloat(point.lat), lng = parseFloat(point.lng);
        if (isNaN(lat) || isNaN(lng) || lat === 0) return;

        // 使用 城市名+经纬度(取1位小数) 作为固定 Key
        // 取1位小数是为了让极近的点依然能合并，但位置固定
        const clusterKey = `${point.city || 'Unknown'}_${lat.toFixed(1)}_${lng.toFixed(1)}`;

        if (clustersMap.has(clusterKey)) {
            const c = clustersMap.get(clusterKey);
            c.count++;
            c.rawNodes.push(point);
        } else {
            clustersMap.set(clusterKey, {
                ...point,
                lat, lng,
                count: 1,
                rawNodes: [point]
            });
        }
    });

    return Array.from(clustersMap.values()).map(c => {
        // 判断此聚类是否是服务器所在中心点（容差0.5度）
        const isServerLocation = serverLat && serverLng && 
            Math.abs(c.lat - serverLat) < 0.5 && 
            Math.abs(c.lng - serverLng) < 0.5;
        
        return {
            ...c,
            displayCity: isServerLocation ? '服务器节点' : (c.city || '未知位置'),
            isServerCenter: isServerLocation, // 标记是否为服务器中心
            ipListHtml: c.rawNodes.map(n => `<div style="color:#00ffff;margin-bottom:2px;font-size:13px;">• ${n.ip}</div>`).join('')
        };
    }).sort((a, b) => {
        // 服务器中心节点排在首位
        if (a.isServerCenter && !b.isServerCenter) return -1;
        if (!a.isServerCenter && b.isServerCenter) return 1;
        return 0;
    });
}

// 2. 数据更新
async function refreshMapData(options = currentOptions) {
    if (!mapInstance) return;

// 如果加载器还没显示，用 show；如果已在屏幕上，用 update
    if (!document.getElementById('globeLoadingMsg')) {
        handleLoading('show', '📡 正在同步实时位置数据...');
    } else {
        handleLoading('update', '📡 正在同步实时位置数据...');
    }

    try {
        const apiUrl = options.apiUrl || '/api/client_locations';
        const response = await fetch(apiUrl);
        const remoteData = await response.json();
        const clientData = Array.isArray(remoteData) ? remoteData : (remoteData.clients || []);
        
        // 获取服务器坐标
        const sLat = parseFloat(remoteData?.server?.lat);
        const sLng = parseFloat(remoteData?.server?.lng);
        
        // 如果服务器坐标不存在或为(0, 0)，则不显示任何内容
        if (isNaN(sLat) || isNaN(sLng) || (sLat === 0 && sLng === 0)) {
            console.log('服务器坐标无效，清空地图数据');
            mapInstance.getSource('dns-points').setData({
                type: 'FeatureCollection',
                features: []
            });
            mapInstance.getSource('dns-arcs').setData({
                type: 'FeatureCollection',
                features: []
            });
            handleLoading('hide');
            return;
        }
        
        // 聚类客户端数据（传入服务器坐标用于识别）
        const clustered = clusterPoints(clientData, sLat, sLng);
        const limited = clustered.slice(0, 200);

        // 构建点数据：包含所有客户端点
        const pointFeatures = limited.map(c => {
            // 如果是服务器中心节点，使用特殊样式
            const title = c.isServerCenter ? `🖥️ ${c.displayCity} (${c.count})` : 
                         (c.count > 1 ? `${c.displayCity} (${c.count})` : c.displayCity);
            
            return {
                type: 'Feature',
                geometry: { type: 'Point', coordinates: [Number(c.lng), Number(c.lat)] },
                properties: {
                    title: title,
                    ipList: c.isServerCenter ? 
                        `<div style="color:#60a5fa;font-weight:bold;margin-bottom:4px;">📍 服务器节点</div>${c.ipListHtml}` : 
                        c.ipListHtml
                }
            };
        });
        
        // 检查是否已经有服务器中心节点
        const hasServerNode = limited.some(c => c.isServerCenter);
        
        // 如果没有客户端在服务器位置，但服务器坐标有效，则添加独立的服务器节点
        if (!hasServerNode && !(sLat === 0 && sLng === 0)) {
            pointFeatures.unshift({
                type: 'Feature',
                geometry: { type: 'Point', coordinates: [sLng, sLat] },
                properties: {
                    title: '🖥️ 服务器节点',
                    ipList: '<div style="color:#60a5fa;font-weight:bold;">📍 服务器节点</div>'
                }
            });
        }
        
        // 更新点数据源
        mapInstance.getSource('dns-points').setData({
            type: 'FeatureCollection',
            features: pointFeatures
        });

        // 构建飞线数据：仅当有客户端时才绘制飞线
        const arcFeatures = limited.map(c => ({
            type: 'Feature',
            geometry: { type: 'LineString', coordinates: [[Number(c.lng), Number(c.lat)], [sLng, sLat]] }
        }));
        
        mapInstance.getSource('dns-arcs').setData({
            type: 'FeatureCollection',
            features: arcFeatures
        });

// 成功后隐藏
//         handleLoading('hide');
        setTimeout(() => handleLoading('hide'), 2000);
    // } catch (e) { console.error("Data Sync Error:", e); }
    } catch (err) {
        console.error("数据同步失败:", err);
        handleLoading('update', '❌ 数据同步失败，请检查网络');
        setTimeout(() => handleLoading('hide'), 2000);
    }
}

// 3. 主启动函数
async function openGlobeViz(options = {}) {
    currentOptions = options;

    handleLoading('show', '📡 正在启动3D视图...');

    let container = document.getElementById('globeVizContainer');
    if (!container) {
        container = document.createElement('div');
        container.id = 'globeVizContainer';
        container.style.cssText = 'position:fixed; top:0; left:0; width:100%; height:100%; z-index:99999; background:#000;';
        container.innerHTML = `
            <div id="globeViz" style="width:100%; height:100%;"></div>
            <div style="position:absolute; top:15px; right:10px; z-index:100001; display:flex; gap:6px;">
                <button class="g-btn" id="g-refresh">🔄 刷新</button>
                <button class="g-btn" id="g-reset">🧩 归位</button>
                <button class="g-btn" id="g-toggle-mode">🌐 视图</button>
                
<!--                <button class="g-btn" id="g-skin-dark">🌙 暗黑</button>-->
<!--                <button class="g-btn" id="g-skin-sat">🛰️ 卫星</button>-->
                
                <button class="g-btn" id="g-skin-satellite">🛰️ 卫星</button>
                <button class="g-btn" id="g-skin-dark">🌙 暗黑</button>
                
                <button class="g-btn" style="background:rgba(220,38,38,0.6)" onclick="closeGlobeViz()">✕ 关闭</button>
            </div>
            
            <div id="globe-loader" style="position:absolute; top:50%; left:50%; transform:translate(-50%, -50%); z-index:100002; display:none; flex-direction:column; align-items:center; pointer-events:none;">
        <div class="spinner"></div>
        <div style="color:#00ffff; margin-top:12px; font-family:monospace; letter-spacing:1px; text-shadow:0 0 10px #00ffff;">SYNCING GLOBAL DATA...</div>
    </div>
    
    <style>
        .spinner {
            width: 40px; height: 40px;
            border: 2px solid rgba(0, 255, 255, 0.1);
            border-top: 2px solid #00ffff;
            border-radius: 50%;
            animation: spin 0.8s linear infinite;
        }
        @keyframes spin { from { transform: rotate(0deg); } to { transform: rotate(360deg); } }
    </style>
    
            <style>
                #globeViz canvas { cursor: default !important; } /* 强制禁用手型 */
                .g-btn { padding:2px 5px; background:rgba(255,255,255,0.5); color:#fff; border:1px solid rgba(255,255,255,0.2); border-radius:4px; cursor:default; font-size:11px; }
                
                /* 自定义原生 Popup 样式 */
                .maplibregl-popup {
                    z-index: 100000 !important;
                }
                .maplibregl-popup-content {
                    background: rgba(15, 23, 42, 0.3) !important;
                    backdrop-filter: blur(3px);
                    -webkit-backdrop-filter: blur(3px);
                    color: #e2e8f0 !important;
                    border: 1px solid rgba(96, 165, 250, 0.6);
                    box-shadow: 0 4px 16px rgba(0, 0, 0, 0.3), 0 0 12px rgba(96, 165, 250, 0.2);
                    padding: 15px;
                    border-radius: 8px;
                    font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
                    font-size: 13px;
                    min-width: 180px;
                }
                .maplibregl-popup-tip { 
                    border-top-color: rgba(96, 165, 250, 0.5) !important; 
                    border-bottom-color: rgba(96, 165, 250, 0.5) !important; 
                }
                .maplibregl-popup-close-button { 
                    color: #60a5fa; 
                    font-size: 16px; 
                    padding: 5px; 
                    cursor: default;
                    transition: color 0.2s;
                    background: transparent !important;
                }
                .maplibregl-popup-close-button:hover {
                    color: #3b82f6;
                }
            </style>
        `;
        document.body.appendChild(container);

        document.getElementById('g-refresh').onclick = () => refreshMapData();
        document.getElementById('g-reset').onclick = () => mapInstance.flyTo({ center: [108, 34], zoom: 3 });
        // 在 JS 逻辑中绑定（写在 openGlobeViz 内部）
        // document.getElementById('g-skin-dark').onclick = () => changeGlobeSkin('dark');
        // document.getElementById('g-skin-sat').onclick = () => changeGlobeSkin('satellite');
        // 绑定到切换按钮上
        document.getElementById('g-skin-satellite').onclick = () => {
            const satelliteUrl = 'https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/{z}/{y}/{x}';
            changeMapSkin(satelliteUrl);
        };

        document.getElementById('g-skin-dark').onclick = () => {
            const darkUrl = 'https://a.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}.png';
            changeMapSkin(darkUrl);
        };
        // 在 JS 逻辑中绑定事件
        let isGlobe = true;
        document.getElementById('g-toggle-mode').onclick = () => {
            isGlobe = !isGlobe;
            const mode = isGlobe ? 'globe' : 'mercator';
            switchMapMode(mode);

            // 如果切回平面，通常需要调整缩放级别，否则平面地图可能显示不全
            if (!isGlobe) {
                mapInstance.flyTo({ zoom: 3, duration: 1000 });
            }
        };

    }
    container.style.display = 'block';

    if (!window.maplibregl) {
        const v5_js = 'https://cdn.jsdelivr.net/npm/maplibre-gl@5.0.0-pre.4/dist/maplibre-gl.js';
        const v5_css = 'https://cdn.jsdelivr.net/npm/maplibre-gl@5.0.0-pre.4/dist/maplibre-gl.css';
        // const v5_js = './js/maplibre-gl.js';
        // const v5_css = './css/maplibre-gl.css';
        const link = document.createElement('link'); link.rel = 'stylesheet'; link.href = v5_css;
        document.head.appendChild(link);
        const script = document.createElement('script'); script.src = v5_js;
        await new Promise(res => { script.onload = res; document.head.appendChild(script); });
    }

    if (mapInstance) { mapInstance.resize(); refreshMapData(); return; }

    mapInstance = new maplibregl.Map({
        container: 'globeViz',
        style: {
            version: 8,
            glyphs: "https://demotiles.maplibre.org/font/{fontstack}/{range}.pbf",
            sources: { 'base': { type: 'raster', tiles: ['https://a.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}.png'], tileSize: 256 } },
            layers: [{ id: 'base-layer', type: 'raster', source: 'base' }]
        },
        attributionControl: false, // 1. 禁用右下角的版权信息链接
        center: [108, 34], zoom: 3, projection: 'globe'
    });

    mapInstance.on('style.load', () => {
        const map = mapInstance;
        if (typeof map.setProjection === 'function') map.setProjection({ type: 'globe' });

        map.addSource('dns-arcs', { type: 'geojson', data: { type: 'FeatureCollection', features: [] } });
        map.addSource('dns-points', { type: 'geojson', data: { type: 'FeatureCollection', features: [] } });

        map.addLayer({ id: 'arcs-layer', type: 'line', source: 'dns-arcs', paint: { 'line-color': '#00ffff', 'line-width': 1, 'line-opacity': 0.3 } });

        //'circle-radius': 2 坐标点大小
        map.addLayer({
            id: 'points-layer', type: 'circle', source: 'dns-points',
            paint: { 'circle-radius': 2, 'circle-color': '#00ff00', 'circle-stroke-width': 1, 'circle-stroke-color': '#fff' }
        });

        map.addLayer({
            id: 'labels-layer', type: 'symbol', source: 'dns-points',
            layout: { 'text-field': ['get', 'title'], 'text-size': 11, 'text-offset': [0, 1.2], 'text-anchor': 'top' },
            paint: { 'text-color': '#ffffff', 'text-halo-color': '#000', 'text-halo-width': 1 }
        });

        // --- 使用 MapLibre 原生 Popup 点击逻辑 ---

        // map.on('click', 'points-layer', (e) => {
        //     const coordinates = e.features[0].geometry.coordinates.slice();
        //     const props = e.features[0].properties;
        //
        //     // 确保在 3D/球体模式下弹窗位置正确
        //     while (Math.abs(e.lngLat.lng - coordinates[0]) > 180) {
        //         coordinates[0] += e.lngLat.lng > coordinates[0] ? 360 : -360;
        //     }
        //
        //     // 如果已有弹窗则关闭
        //     if (activePopup) activePopup.remove();
        //
        //     // 创建原生弹窗
        //     activePopup = new maplibregl.Popup({
        //         closeButton: true,
        //         closeOnClick: true,
        //         maxWidth: '300px',
        //         offset: 10
        //     })
        //         .setLngLat(coordinates)
        //         .setHTML(`
        //             <div style="border-bottom:1px solid #444; margin-bottom:8px; padding-bottom:4px;">
        //                 <strong style="color:#00ffff;">${props.title}</strong>
        //             </div>
        //             <div style="max-height:200px; overflow-y:auto; font-size:11px;">
        //                 ${props.ipList}
        //             </div>
        //         `)
        //         .addTo(map);
        // });

        map.on('click', (e) => {
            // 1. 设置一个点击判定区域（10x10 像素），提高命中率
            const bbox = [
                [e.point.x - 5, e.point.y - 5],
                [e.point.x + 5, e.point.y + 5]
            ];

            // 2. 在这个区域内寻找 'points-layer' 的特征
            const features = map.queryRenderedFeatures(bbox, {
                layers: ['points-layer']
            });

            // 3. 如果没点中点，尝试关闭现有弹窗并退出
            if (!features.length) {
                if (activePopup) activePopup.remove();
                return;
            }

            // 4. 点中了！获取第一个特征
            const feature = features[0];
            const coordinates = feature.geometry.coordinates.slice();
            const props = feature.properties;

            // 5. 处理球体跨经度线复制点的问题（MapLibre 标准做法）
            while (Math.abs(e.lngLat.lng - coordinates[0]) > 180) {
                coordinates[0] += e.lngLat.lng > coordinates[0] ? 360 : -360;
            }

            // 6. 弹出原生 Popup
            if (activePopup) activePopup.remove();

            activePopup = new maplibregl.Popup({
                closeButton: true,
                closeOnClick: false, // 设为 false，防止点击弹窗内部时地图误判导致关闭
                maxWidth: '300px',
                offset: 12
            })
                .setLngLat(coordinates)
                .setHTML(`
        <div style="border-bottom:1px solid #444; margin-bottom:8px; padding-bottom:4px;">
            <strong style="color:#00ffff;">${props.title}</strong>
        </div>
        <div style="max-height:200px; overflow-y:auto; font-size:12px;">
            ${props.ipList}
        </div>
    `)
                .addTo(map);
        });

        handleLoading('update', '📡 初始化完毕...');
        setTimeout(() => handleLoading('hide'), 2000);

        // refreshMapData();
        // --- 初始化业务图层 ---
        setupBusinessLayers();

        // 加载数据
        refreshMapData();
    });
}

/**
 * 加载提示管理
 */
// async function handleLoading(action, customMsg = '🌍 正在启动 3D 地球引擎...') {
//     if (action === 'show') {
//         if (document.getElementById('globeLoadingMsg')) return;
//         loadingElement = document.createElement('div');
//         loadingElement.id = 'globeLoadingMsg';
//         loadingElement.style.cssText = `
//             position: fixed; top: 50%; left: 50%; transform: translate(-50%, -50%);
//             background: rgba(0, 0, 0, 0.85) color: #fff; padding: 16px 32px;
//             border-radius: 10px; z-index: 100000; font-size: 14px;
//             font-family: sans-serif; backdrop-filter: blur(4px);
//             box-shadow: 0 4px 15px rgba(0,0,0,0.5); transition: opacity 0.3s;
//             white-space: nowrap; max-width: 90vw; overflow: hidden; text-overflow: ellipsis;
//         `;
//         loadingElement.innerHTML = customMsg;
//         document.body.appendChild(loadingElement);
//     } else if (action === 'update') {
//         // 更新加载提示文字
//         if (loadingElement) {
//             loadingElement.innerHTML = customMsg;
//         }
//     } else if (action === 'hide') {
//         const msg = document.getElementById('globeLoadingMsg');
//         if (msg) {
//             msg.style.opacity = '0';
//             setTimeout(() => msg.remove(), 300);
//         }
//         loadingElement = null;
//     }
// }

async function handleLoading(action, customMsg = '🌍 正在启动 3D 地球引擎...') {
    if (action === 'show') {
        if (document.getElementById('globeLoadingMsg')) return;
        loadingElement = document.createElement('div');
        loadingElement.id = 'globeLoadingMsg';
        loadingElement.style.cssText = `
            position: fixed; top: 50%; left: 50%; transform: translate(-50%, -50%);
            background: rgba(var(--card-bg-rgb), var(--card-alpha));
            color: #3b82f6;
            padding: 16px 32px;
            border-radius: 10px;
            z-index: 100000;
            font-size: 14px;
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            backdrop-filter: blur(var(--card-blur));
            border: 1px solid rgba(96, 165, 250, 0.3);
            box-shadow: 0 6px 20px rgba(2, 8, 20, 0.4);
            transition: opacity 0.3s;
            white-space: nowrap;
            max-width: 90vw;
            overflow: hidden;
            text-overflow: ellipsis;
        `;
        loadingElement.innerHTML = customMsg;
        document.body.appendChild(loadingElement);
    } else if (action === 'update') {
        if (loadingElement) {
            loadingElement.innerHTML = customMsg;
        }
    } else if (action === 'hide') {
        const msg = document.getElementById('globeLoadingMsg');
        if (msg) {
            msg.style.opacity = '0';
            setTimeout(() => msg.remove(), 300);
        }
        loadingElement = null;
    }
}

/**
 * 切换地图显示模式
 * @param {string} mode - 'globe' (球体) 或 'mercator' (平面)
 */
function switchMapMode(mode = 'globe') {
    if (!mapInstance) return;

    // 使用 setProjection 进行平滑过渡
    mapInstance.setProjection({
        type: mode // 可选值: 'globe', 'mercator'
    });

    // 提示用户当前状态（可选）
    console.log(`🗺️ 当前模式已切换为: ${mode === 'globe' ? '3D 球体' : '2D 平面'}`);
}

/**
 * 切换地球皮层（底图）
 * @param {string} theme - 'dark', 'light', 'satellite'
 */
function changeGlobeSkin(theme) {
    if (!mapInstance) return;

    const styles = {
        'dark': 'https://a.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}.png',
        'light': 'https://a.basemaps.cartocdn.com/light_all/{z}/{x}/{y}.png',
        'satellite': 'https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/{z}/{y}/{x}'
    };

    const newStyle = {
        version: 8,
        sources: {
            'base-tiles': {
                type: 'raster',
                tiles: [styles[theme]],
                tileSize: 256,
                attribution: '© OpenStreetMap'
            }
        },
        layers: [
            { id: 'base-layer', type: 'raster', source: 'base-tiles' }
        ]
    };

    mapInstance.setStyle(newStyle);

    // 注意：setStyle 会清空所有图层，所以切换后必须重新运行数据加载逻辑
    mapInstance.once('style.load', () => {
        setupMapLayers(); // 重新添加 dns-points 和 dns-arcs 图层
        // refreshMapData();

        // --- 初始化业务图层 ---
        setupBusinessLayers();

        // 加载数据
        refreshMapData();
    });
}

/**
 * 重新加载所有业务图层（点、线、文字）
 * 确保它们始终在底图之上
 */
function setupBusinessLayers() {
    const map = mapInstance;

    // 如果 Source 不存在，则添加
    if (!map.getSource('dns-points')) {
        map.addSource('dns-arcs', { type: 'geojson', data: { type: 'FeatureCollection', features: [] } });
        map.addSource('dns-points', { type: 'geojson', data: { type: 'FeatureCollection', features: [] } });
    }

    // 1. 飞线层 (最下层)
    if (!map.getLayer('arcs-layer')) {
        map.addLayer({
            id: 'arcs-layer', type: 'line', source: 'dns-arcs',
            paint: { 'line-color': '#00ffff', 'line-width': 1, 'line-opacity': 0.3 }
        });
    }

    // 2. 坐标点层 (中间层)
    if (!map.getLayer('points-layer')) {
        map.addLayer({
            id: 'points-layer', type: 'circle', source: 'dns-points',
            paint: { 'circle-radius': 4, 'circle-color': '#00ff00', 'circle-stroke-width': 1, 'circle-stroke-color': '#fff' }
        });
    }

    // 3. 文字标签层 (最顶层)
    if (!map.getLayer('labels-layer')) {
        map.addLayer({
            id: 'labels-layer', type: 'symbol', source: 'dns-points',
            layout: {
                'text-field': ['get', 'title'],
                'text-size': 11,
                'text-offset': [0, 1.2],
                'text-anchor': 'top'
            },
            paint: {
                'text-color': '#ffffff',
                'text-halo-color': '#000',
                'text-halo-width': 1
            }
        });
    }
}

function changeMapSkin(tilesUrl) {
    if (!mapInstance) return;

    // 1. 移除旧底图
    if (mapInstance.getLayer('base-layer')) mapInstance.removeLayer('base-layer');
    if (mapInstance.getSource('base')) mapInstance.removeSource('base');

    // 2. 添加新底图 Source
    mapInstance.addSource('base', {
        type: 'raster',
        tiles: [tilesUrl],
        tileSize: 256
    });

    // 3. 关键：将底图插入到业务图层最下方
    // 第二个参数 'arcs-layer' 表示将新层放在 arcs-layer 之下
    mapInstance.addLayer({
        id: 'base-layer',
        type: 'raster',
        source: 'base'
    }, 'arcs-layer');

    // 4. 刷新数据确保显示
    refreshMapData();
}

/**
 * 关闭地球可视化
 */
function closeGlobeViz() {
    const container = document.getElementById('globeVizContainer');
    if (container) {
        container.style.display = 'none';
        // 触发地球关闭事件
        window.dispatchEvent(new CustomEvent('globeClosed'));
    }
}

// 在 openGlobeViz 函数中，当地球容器显示时触发事件
const originalOpenGlobeViz = openGlobeViz;
openGlobeViz = async function(options = {}) {
    await originalOpenGlobeViz(options);
    // 触发地球打开事件
    window.dispatchEvent(new CustomEvent('globeOpened'));
};