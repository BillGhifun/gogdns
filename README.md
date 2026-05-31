<p align="center">
  <img src="https://raw.githubusercontent.com/BillGhifun/gogdns-docs/refs/heads/main/docs/public/logo.svg" width="300" alt="GOGDNS Logo">
</p>

> ⚡ 轻量级私有 DNS 服务器 | 🔒 快速、安全、可管理的 DNS 解析服务

GOGDNS 是一款使用 Go 语言构建的轻量级私有 DNS 服务器软件，旨在为用户提供快速、安全且可管理的 DNS 解析服务。

### 📖 详情请参见: https://billghifun.github.io/gogdns-docs/

---

## 📌 项目概述

GOGDNS 是一款功能强大的私人 DNS 服务器，专注于提供高质量的 DNS 解析服务。它通过智能污染检测机制自动规避网络干扰，选择可信赖的上游 DNS 服务器，确保解析结果的准确性和安全性。

---

## 🖼️ 功能展示

### 首页概览
![首页概览](pic/docs-index.png)

### 仪表盘
![仪表盘](pic/docs-chartpanel.png)

### 客户端管理
![客户端管理](pic/docs-client.png)

### 分组管理
![分组管理](pic/docs-group.png)

### 历史记录
![历史记录](pic/docs-his.png)

### IP统计
![IP统计](pic/docs-ipstatistics.png)

### 规则配置
![规则配置](pic/docs-rules.png)

### 工具箱
![工具箱](pic/docs-tools.png)

---

## ✨ 核心特性

### 🌐 多协议支持
- **UDP/TCP**: 传统 DNS 协议，快速响应
- **DoT (DNS over TLS)**: 加密传输，保护隐私
- **DoH (DNS over HTTPS)**: 通过 HTTPS 隧道传输 DNS 查询
- **DoQ (DNS over QUIC)**: 基于 QUIC 协议的现代 DNS 传输
- **DoH3 (DNS over HTTP/3)**: 基于 HTTP/3 的最新 DNS 传输技术
- **PQC 后量子加密**: 支持实验性的后量子加密技术

### 🛡️ 智能污染检测与绕过
- **自动污染检测**: 智能识别 DNS 污染，自动切换到可信上游
- **SNI 检测与绕过**: 支持 SNI 检测，绕过特定类型的网络审查
- **域前置技术**: 使用域前置技术绕过网络限制
- **诱饵污染探测**: 通过诱饵技术检测网络污染情况

### ⚡ 性能优化
- **高效缓存机制**: 内置高性能缓存，显著提升重复查询响应速度
- **IP 优选算法**: 基于延迟或地理位置对返回的 IP 地址进行智能排序
- **连接池管理**: 优化上游 DNS 连接，提高查询效率
- **对象池复用**: 使用 `sync.Pool` 减少 GC 压力，在高 QPS 下表现优异
- **无锁数据结构**: 采用 `sync.Map` + 原子操作，提升并发处理能力

### 🔒 安全与隐私
- **DNSSEC 验证**: 支持 DNS 安全扩展，确保解析结果完整性
- **EDNS 客户端子网 (ECS)**: 支持 ECS 扩展，优化 CDN 访问
- **访问控制**: 支持域名黑名单和白名单功能
- **IP 地址过滤**: 配置 IP 地址黑名单，阻止特定 IP 解析

### 📊 管理与监控
- **Web 控制台**: 提供直观的 Web 界面进行配置和监控
- **实时统计**: 提供详细的查询统计 and 分析功能，包括按小时分布的统计
- **地理可视化**: 支持 DNS 查询的地球可视化展示
- **历史记录**: 记录完整的 DNS 查询历史
- **日志系统**: 详细的日志记录，便于故障排查

### 🛠️ 高级功能
- **客户端识别**: 基于 MAC 地址、IP 地址等多维度识别客户端
- **分组管理**: 支持客户端分组管理，可为不同组配置不同的规则
- **自定义解析**: 支持自定义域名解析规则
- **DDNS 支持**: 内置 DDNS 功能，自动更新动态 IP
- **智能分流**: 根据规则智能分流不同类型的 DNS 查询

---

## 🛠️ 技术栈

- **语言**: Go 1.26+
- **DNS 库**: `github.com/miekg/dns`
- **Web 框架**: `github.com/labstack/echo/v4`
- **数据库**: `github.com/logoove/sqlite`, `go.etcd.io/bbolt`
- **QUIC 支持**: `github.com/quic-go/quic-go`
- **配置管理**: `gopkg.in/ini.v1`

---

## 📐 架构设计

GOGDNS 采用模块化设计，主要包含以下核心组件：

- **DNS 服务器**: 处理各种协议的 DNS 查询请求
- **缓存系统**: 高效的内存缓存，提升查询性能
- **上游管理**: 智能管理多个上游 DNS 服务器
- **绕过工具**: SNI、域前置等绕过技术实现
- **规则引擎**: 处理域名过滤、重写等规则
- **统计模块**: 实时收集和分析查询统计数据
- **数据库模块**: 管理历史记录、客户端配置等数据
- **Web 界面**: 提供图形化配置和监控界面

---

## 🚀 快速开始

### 前置要求

- Go 1.26 或更高版本
- 支持 DNS 协议的网络环境

### Docker 部署（推荐）

```bash
# 拉取最新镜像
docker pull billghifun/gogdns

# 创建并运行容器
docker run -d \
  --name gogdns \
  --restart=unless-stopped \
  -p 53:53/udp \
  -p 53:53/tcp \
  -p 853:853/tcp \
  -p 4380:4380/tcp \
  billghifun/gogdns
```

## 💡 使用指南

### 基础使用
1. 启动 GOGDNS 服务
2. 在客户端设备上配置 DNS 服务器地址为 GOGDNS 服务器地址
3. 通过 Web 界面 (默认端口 4380) 进行管理和配置

### 高级功能
- **域名过滤**: 通过配置文件或 Web 界面添加域名黑名单/白名单
- **IP 地址过滤**: 配置 IP 地址黑名单，阻止特定 IP 解析
- **自定义解析**: 配置特定域名的自定义 IP 映射
- **统计分析**: 通过 Web 界面查看查询统计和历史记录
- **客户端分组**: 为不同客户端组配置不同的解析策略

---

## 💪 技术优势

### 性能表现
- 高效的内存 management 和对象池复用，减少 GC 压力
- 无锁数据结构，提升并发处理能力
- 智能缓存策略，最大化缓存命中率
- 针对高 QPS 场景的专门优化

### 可靠性
- 优雅的服务启动和关闭机制
- 定时器生命周期管理，防止 goroutine 泄漏
- 错误处理和恢复机制
- 内存泄漏防护和资源管理

### 安全性
- 支持多种加密 DNS 协议
- DNSSEC 验证确保解析结果真实性
- 严格的输入验证和输出过滤
- 客户端访问控制和权限管理

---

## 🤝 支持与社区

- **官方文档**: https://billghifun.github.io/gogdns-docs/
- **Docker Hub**: https://hub.docker.com/u/billghifun
- **GitHub 仓库**: https://github.com/BillGhifun/gogdns
- **技术支持**: 通过 GitHub Issues 提交问题

---

## 📄 许可证

GOGDNS 采用 MIT 许可证开源，详情请参见 LICENSE 文件。

---

## ✍️ 贡献

欢迎提交 Issue 和 Pull Request 来帮助改进 GOGDNS。请遵循项目的贡献指南进行贡献。
