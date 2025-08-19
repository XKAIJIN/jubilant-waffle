# 🔒 安全配置指南

本文档详细说明了 HeiBai 项目的安全配置和最佳实践。

## 🛡️ 已实施的安全措施

### 1. 内容安全策略 (CSP)

```html
<meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; connect-src 'self' wss: ws:; font-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self';">
```

**作用：**
- 防止跨站脚本攻击 (XSS)
- 限制资源加载来源
- 禁止内联脚本和样式（除必要情况）
- 防止点击劫持攻击
- 限制表单提交目标

### 2. HTTP 安全头部

```html
<!-- 防止 MIME 类型嗅探 -->
<meta http-equiv="X-Content-Type-Options" content="nosniff">

<!-- 防止点击劫持 -->
<meta http-equiv="X-Frame-Options" content="DENY">

<!-- 启用 XSS 保护 -->
<meta http-equiv="X-XSS-Protection" content="1; mode=block">

<!-- 控制引用信息 -->
<meta http-equiv="Referrer-Policy" content="strict-origin-when-cross-origin">

<!-- 限制浏览器权限 -->
<meta http-equiv="Permissions-Policy" content="camera=(), microphone=(), geolocation=()">
```

### 3. 输入验证和清理

#### 客户端验证
- **用户名：** 非空字符串，最大长度 50 字符
- **频道名：** 非空字符串，最大长度 100 字符
- **密码：** 最小长度 8 字符，最大长度 128 字符
- **输入清理：** 自动去除首尾空格，限制长度

#### 服务器端验证
- **消息大小限制：** 最大 1MB
- **连接速率限制：** 每分钟最多 100 个连接
- **IP 连接限制：** 每个 IP 最多 10 个并发连接
- **密钥轮换：** 每 24 小时自动轮换 RSA 密钥

### 4. 连接安全

#### 速率限制
```javascript
// 每分钟连接数限制
connectionRateLimit: 100,

// 每个 IP 最大并发连接数
maxClientsPerIP: 10,

// 消息大小限制
maxMessageSize: 1024 * 1024, // 1MB
```

#### 连接清理
- 自动清理超时连接（60 秒无活动）
- 连接关闭时清理 IP 计数器
- 定期清理旧的连接记录

### 5. 加密增强

#### 三层加密体系
1. **RSA-2048 服务器身份验证**
   - 服务器启动时生成临时 RSA 密钥对
   - 每 24 小时自动轮换密钥
   - 私钥仅在内存中存在，不持久化存储

2. **ECDH-P384 密钥协商**
   - 使用 P-384 椭圆曲线
   - 每个客户端独立密钥对
   - 前向安全性保证

3. **混合对称加密**
   - 服务器通信：AES-256-CBC
   - 客户端通信：ChaCha20
   - 每条消息独立 IV 和 Nonce

#### 密钥管理
- **客户端：** 密钥仅在会话期间存在于内存
- **服务器：** 私钥不持久化存储
- **Workers：** 密钥存储在 Durable Objects 中
- **轮换机制：** 定期自动轮换密钥

## 🚀 部署安全建议

### 1. 生产环境配置

#### HTTPS 强制
```nginx
# Nginx 配置示例
server {
    listen 80;
    server_name your-domain.com;
    return 301 https://$server_name$request_uri;
}

server {
    listen 443 ssl http2;
    server_name your-domain.com;
    
    ssl_certificate /path/to/cert.pem;
    ssl_certificate_key /path/to/key.pem;
    
    # 强化的 SSL 配置
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers ECDHE-RSA-AES256-GCM-SHA512:DHE-RSA-AES256-GCM-SHA512:ECDHE-RSA-AES256-GCM-SHA384:DHE-RSA-AES256-GCM-SHA384;
    ssl_prefer_server_ciphers off;
    ssl_session_cache shared:SSL:10m;
    ssl_session_timeout 10m;
}
```

#### Cloudflare Workers 配置
```javascript
// wrangler.toml
[env.production]
vars = { ENVIRONMENT = "production" }

[env.staging]
vars = { ENVIRONMENT = "staging" }
```

### 2. 网络安全

#### 防火墙配置
```bash
# 仅允许必要端口
ufw allow 80/tcp
ufw allow 443/tcp
ufw allow 22/tcp  # SSH
ufw enable
```

#### DDoS 防护
- 使用 Cloudflare 的 DDoS 防护
- 配置速率限制
- 启用 IP 信誉检查

### 3. 监控和日志

#### 安全事件监控
```javascript
// 监控的安全事件
- connection-rate-limit-exceeded
- connection-ip-limit-exceeded  
- message-size-exceeded
- invalid-input-format
- encryption-failure
```

#### 日志配置
```javascript
// 生产环境日志级别
config.debug = false;

// 敏感信息过滤
- 不记录密码或密钥
- 不记录完整的消息内容
- IP 地址匿名化处理
```

## 🔍 安全审计清单

### 定期检查项目
- [ ] 密码库版本更新检查
- [ ] 依赖包安全漏洞扫描
- [ ] CSP 策略有效性验证
- [ ] SSL/TLS 配置测试
- [ ] 速率限制规则测试
- [ ] 输入验证测试

### 渗透测试
- [ ] XSS 攻击测试
- [ ] CSRF 攻击测试
- [ ] 点击劫持测试
- [ ] 注入攻击测试
- [ ] DDoS 攻击测试
- [ ] 中间人攻击测试

## 📋 安全最佳实践

### 开发阶段
1. **代码审查：** 所有安全相关代码必须经过审查
2. **依赖管理：** 定期更新依赖包，使用 `npm audit` 检查漏洞
3. **环境隔离：** 开发、测试、生产环境严格分离
4. **密钥管理：** 使用环境变量或密钥管理服务

### 部署阶段
1. **最小权限原则：** 仅授予必要的权限
2. **网络隔离：** 使用 VPC 或网络隔离
3. **备份策略：** 定期备份配置和数据
4. **灾难恢复：** 制定应急响应计划

### 运维阶段
1. **监控告警：** 实时监控安全事件
2. **日志审计：** 定期审查安全日志
3. **性能监控：** 监控系统资源使用情况
4. **安全更新：** 及时应用安全补丁

## 🚨 安全事件响应

### 事件分类
1. **低风险：** 单个 IP 的异常行为
2. **中风险：** 多个 IP 的协同攻击
3. **高风险：** 成功的安全突破
4. **严重：** 数据泄露或系统完全控制

### 响应流程
1. **检测：** 自动化监控系统检测异常
2. **分析：** 安全团队分析事件性质
3. **遏制：** 隔离受影响的系统
4. **根除：** 清除攻击者和恶意软件
5. **恢复：** 恢复正常服务
6. **总结：** 总结经验教训，改进防护

### 联系方式
- **安全团队：** security@your-domain.com
- **紧急联系：** +86-xxx-xxxx-xxxx
- **PGP 密钥：** [链接到 PGP 公钥]

## 📊 安全指标

### 目标指标
- **可用性：** 99.9%
- **响应时间：** < 100ms
- **安全事件：** 0 严重事件
- **漏洞修复：** 24 小时内修复严重漏洞

### 监控指标
- **连接成功率：** > 99%
- **加密成功率：** 100%
- **异常连接率：** < 0.1%
- **系统负载：** < 70%

---

**最后更新：** 2025-06-17
**维护者：** Kai Kim
**版本：** 1.0.0