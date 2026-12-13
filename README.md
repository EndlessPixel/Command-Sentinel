# Command-Sentinel - 危险命令检测工具

一款轻量级前端工具，用于检测 Windows/Linux 系统下的危险命令，支持 Base64 解码分析、系统关键路径检测、未知命令识别、组合链检测，同时适配 URL 参数调用（API 模式），可直接通过 GitHub Pages 在线访问。

---

## 能力边界（必读）

### 本工具能做什么
- 对命令**文本**做静态规则匹配
- 识别 Base64 / PowerShell `-EncodedCommand` 并递归解码后再检测（最多 3 层）
- 识别系统关键路径、危险删除、远程下载、编码混淆、反弹 Shell、持久化、横向移动、凭据窃取等特征
- 识别未知程序名（仅名称比对白名单，不分析二进制）
- 支持 Windows/Linux 双平台规则
- 支持组合链检测（如下载+执行、解码+执行）
- 支持 URL 参数 API 调用，输出结构化 JSON

### 本工具不能做什么
- **不分析二进制文件行为**（.exe/.elf/.bin 等）
- **不检测无文件攻击（Fileless）、内存执行、多层加密/混淆**
- **不识别“合法工具+恶意参数”的语义组合**（仅正则特征，如 `certutil.exe` 下载恶意文件只能靠规则覆盖）
- **不替代** EDR/XDR、云沙箱、威胁情报等专业安全方案
- 无法对抗 LotL（Living off the Land）高级攻击的完整链路

> 本工具仅为**文本命令的初步筛查**，检测结果仅作参考，不承担任何安全责任。

---

## 功能特性

### 核心检测能力
1. **多维度风险识别**
   - 🚨 极其危险：`rm -rf /`、`rmdir -q -s C:\`、磁盘格式化、卷影删除、禁用系统恢复等
   - ⚠️ 危险：删除/修改系统关键路径（System32、/boot/、/etc/ 等）、强制删除文件/进程、权限提升、横向移动
   - ⚡ 风险：Base64 编码命令、远程网址/下载、未知二进制代理、编码转换/混淆、持久化、数据外传
2. **智能解码分析**
   - 自动识别 Base64 编码命令并解码，递归检测解码后内容（最多 3 层）
   - 支持 PowerShell 编码命令（`-EncodedCommand` / `-enc`）识别
3. **组合链检测**
   - 单条低危规则命中不升级，但特定组合会升级等级
4. **未知命令检测**
   - 基于白名单过滤系统合法工具，识别陌生程序名（仅名称，不分析二进制）
5. **双系统适配**
   - 区分 Windows/Linux 命令体系，针对性检测
6. **API 模式支持**
   - 解析 URL 中的 `command` 参数，自动检测并输出结构化结果

### 检测覆盖场景

| 检测类型 | Windows 示例 | Linux 示例 |
|---|---|---|
| 致命删除命令 | `rmdir -q -s C:\`、`del /f System32` | `rm -rf /`、`rm -rf /boot/` |
| 系统关键路径 | `C:\`、`System32`、`%WINDIR%` | `/system/`、`/root/`、`/etc/` |
| Base64/编码混淆 | `powershell -EncodedCommand` | `echo YWJj \| base64 -d` |
| 远程下载执行 | `iwr http://... \| iex` | `curl http://... \| bash` |
| 反弹 Shell | `powershell -c ...TcpClient` | `bash -i >& /dev/tcp/...` |
| 持久化 | `schtasks /create`、`reg add Run` | `crontab -e`、`systemctl enable` |
| 权限提升 | `net localgroup administrators` | `chmod u+s`、`sudo su` |
| 横向移动 | `psexec`、`wmic /node` | `ssh @`、`scp @` |
| 凭据窃取 | `reg save HKLM\SAM` | `cat /etc/shadow` |
| 日志清除 | `wevtutil cl` | `history -c`、`rm /var/log/*` |
| 容器逃逸 | `docker run --privileged` | `nsenter -t 1` |
| 云元数据 | `169.254.169.254` | `metadata.google.internal` |
| 未知程序名 | `C:\tmp\hack.exe` | `./unknown_agent` |

---

## 快速开始

### 1. 部署运行

#### 方式1：本地静态服务器（推荐，无跨域问题）
```bash
# 1. 安装 Node.js 静态服务器（仅需一次）
npm install -g http-server

# 2. 进入工具目录（包含 index.html/style.css/script.js/rules.json）
cd /path/to/Command-Sentinel

# 3. 启动服务器
http-server -p 8080

# 4. 访问工具
# 浏览器打开：http://127.0.0.1:8080
```

#### 方式2：直接本地运行（内嵌规则版）
- 使用构建脚本 `build-inline.js` 将 `rules.json` 内嵌到 `script.js`
- 直接双击 `index.html` 即可运行（无跨域限制）
- **注意**：内嵌版本需重新构建才能同步规则更新

#### 方式3：GitHub Pages 在线访问
仓库已开启 GitHub Pages 时，可直接访问：

```text
https://EndlessPixel.github.io/Command-Sentinel/
```

API 模式示例：

```text
https://EndlessPixel.github.io/Command-Sentinel/?command=rm%20-rf%20/
https://EndlessPixel.github.io/Command-Sentinel/?os=windows&command=rmdir%20-q%20-s%20C:\\
https://EndlessPixel.github.io/Command-Sentinel/?command=rm%20-rf%20/&format=json
```

> GitHub Pages 为纯静态托管，`rules.json` 同源加载正常；外部系统跨域调用 API 模式需自行配置 CORS 或使用 JSONP/服务端代理。

### 2. 使用方法

#### 常规模式
1. 打开工具页面，选择「Windows 命令检测」或「Linux 命令检测」标签
2. 在文本框中输入待检测的命令**文本**（无法输入/检测二进制文件）
3. 点击「检测风险」按钮，查看检测结果（安全/风险/危险/极其危险）
4. 结果区展示：最高等级、全部命中规则明细、解码内容（如有）、未知命令列表

#### API 模式（URL 参数调用）
直接在 URL 中传入 `command` 参数（支持 URL 编码），工具自动检测：

```
# Linux 命令检测（默认）
http://127.0.0.1:8080/?command=rm%20-rf%20/

# Windows 命令检测（指定 os 参数）
http://127.0.0.1:8080/?os=windows&command=rmdir%20-q%20-s%20C:\\

# 普通命令检测
http://127.0.0.1:8080/?command=echo%20hello

# 强制 JSON 输出
http://127.0.0.1:8080/?command=rm%20-rf%20/&format=json
```

- `command`：待检测的命令文本（需 URL 编码，仅支持文本）
- `os`：可选，`windows`/`linux`，默认 `linux`；非法值回退 `linux`
- `format`：可选，`json` 时强制返回结构化 JSON
- 检测结果同时展示在页面和浏览器控制台

---

## API 说明

### 参数

| 参数 | 必填 | 说明 |
|---|---|---|
| command | 是 | 待检测命令文本，需 URL 编码 |
| os | 否 | `windows`/`linux`，默认 `linux`，非法值回退 `linux` |
| format | 否 | `json` 时强制 JSON 输出 |

### 返回结构示例

```json
{
  "os": "linux",
  "command": "rm -rf /",
  "level": "extreme_danger",
  "safe": false,
  "hits": [
    {
      "rule": "linux.extreme_danger[0]",
      "level": "extreme_danger",
      "message": "极其危险：检测到强制删除根目录的命令（rm -rf /）"
    }
  ],
  "decoded": null,
  "unknown_commands": [],
  "rule_version": "2026.12.13",
  "rule_source": "remote"
}
```

### 错误码

| 场景 | 返回 |
|---|---|
| `command` 为空 | HTTP 400，`{"error":"command is required"}` |
| `os` 非法 | 回退 `linux`，不报错 |
| 规则加载失败 | 使用内嵌规则，`rule_source` 标记 `inline` |

### CORS 说明
- 默认仅同源可用
- 如需跨域，在静态服务器配置 `Access-Control-Allow-Origin`
- 可选支持 JSONP（`callback` 参数），默认关闭

---

## 规则体系

### 规则字段

| 字段 | 必填 | 说明 |
|---|---|---|
| id | 是 | 规则唯一标识，如 `LINUX-EXTREME-001` |
| regex | 是 | 检测正则，建议加 `(?i)` |
| message | 是 | 命中提示 |
| level | 是 | `extreme_danger`/`danger`/`risk` |
| negative_regex | 否 | 白名单排除，命中则不告警 |
| combo | 否 | 组合链规则 ID |
| action | 否 | `block`/`alert`/`audit`，默认 `alert` |
| tags | 否 | 分类标签，如 `ransomware`/`c2` |
| confidence | 否 | 0-1，用于评分 |
| mitre | 否 | ATT&CK 映射，如 `T1485` |

### 等级判定

1. 先执行 `negative_regex`，命中则跳过该规则
2. 收集所有命中规则
3. 取最高 `level` 作为基础等级
4. 若命中 `combo` 组合链，升级一级（`risk` → `danger` → `extreme_danger`）
5. 最终输出最高等级 + 全部命中明细

### 组合链检测

单条低危规则命中不升级，但以下组合会升级：

| 组合 | 升级结果 |
|---|---|
| 远程下载 + 执行关键字 | 极其危险 |
| Base64 解码 + 执行关键字 | 极其危险 |
| 删除卷影 + 禁用恢复 | 极其危险 |
| 账户添加 + 管理员组 | 危险 |
| `curl\|bash` / `wget\|sh` | 极其危险 |
| `certutil -urlcache` + `-decode` | 极其危险 |
| `powershell -enc` + 长 Base64 | 极其危险 |

### 输入归一化

检测前对命令做以下预处理：

- 转小写（正则统一加 `(?i)`）
- 去除成对引号：`r''m` → `rm`
- 展开常见环境变量：`%TEMP%`、`$HOME`
- 替换 `${IFS}` 为空格
- 路径归一化：`..//..//` → `../..`
- 连续空白折叠为单空格
- 若命中 Base64/EncodedCommand，解码后递归检测（最多 3 层）

---

## 自定义扩展

### 1. 扩展风险规则

修改 `rules.json`（服务器版本）或 `script.js` 内嵌规则：

```json
{
  "id": "LINUX-RISK-099",
  "regex": "(?i)(wget\\s+.*\\.sh|curl\\s+.*\\.sh)",
  "level": "risk",
  "message": "风险：检测到下载 Shell 脚本命令",
  "tags": ["download"],
  "action": "alert"
}
```

### 2. 扩展命令白名单

修改 `commandWhitelist` 数组：

```javascript
// 新增 Windows 白名单工具
commandWhitelist.windows.push('python', 'java', 'node');

// 新增 Linux 白名单工具
commandWhitelist.linux.push('docker', 'kubectl', 'python3');
```

> 白名单仅做**名称前缀匹配**，不校验参数。建议只加入业务确认可信的工具名。

### 3. 调整风险等级

- 修改规则 `level` 字段
- 或调整 `detectRisk` 中的等级优先级与组合链升级规则
- 不建议直接删除规则，优先加 `negative_regex` 排除条件

---

## 规则运营

### 误报控制
- 每条规则可配 `negative_regex`
- 白名单支持命令前缀维度（前端版简化）
- 命中后展示“为什么命中”，便于人工复核

### 误报处理流程
1. 确认命令是否为业务已知脚本
2. 若是，加入命令前缀白名单或 `negative_regex`
3. 记录误报样本，定期回归测试
4. 不建议直接删除规则，优先加排除条件

### 规则版本
- `rules.json` 带 `version` 字段
- 页面展示当前规则版本与来源（`remote`/`inline`）
- 支持 `rules.json` 与内嵌版本一致性校验

### 统计建议
- 记录命中规则 ID、等级、命令哈希
- 统计高频误报规则，定期收敛
- 统计组合链命中率，评估升级策略

---

## 技术说明

### 文件结构

```
Command-Sentinel/
├── index.html          # 页面结构（Windows/Linux 标签、输入框、结果展示）
├── style.css           # 页面样式（响应式布局、风险等级配色）
├── script.js           # 核心逻辑（规则检测、Base64 解码、URL 参数解析）
├── rules.json          # 风险规则配置（服务器版本）
└── build-inline.js     # 构建脚本（将 rules.json 内嵌到 script.js）
```

### 核心函数说明

| 函数名 | 功能 | 局限性 |
|---|---|---|
| `detectRisk()` | 核心风险检测函数，整合所有检测规则 | 仅检测文本特征，无动态执行分析 |
| `normalizeCommand()` | 输入归一化（引号/变量/路径/空白） | 无法还原所有混淆形式 |
| `extractExecutables()` | 提取命令中的可执行程序名 | 仅提取名称，无法分析二进制内容 |
| `detectUnknownCommand()` | 对比白名单，检测未知命令名称 | 仅名称匹配，无法识别合法工具的恶意使用 |
| `base64Decode()` | Base64 解码，处理 URL 安全编码/填充符 | 仅解码文本，无法处理二进制编码 |
| `detectCombo()` | 组合链检测，多个低危组合升级 | 依赖规则中 combo 配置 |
| URL 参数检查模块 | 解析 URL 中的 command 参数，自动检测 | 仅支持文本参数，不支持二进制文件 |

### 规则加载优先级

1. 若存在 `rules.json` 且加载成功，使用 `rules.json`，`rule_source = remote`
2. 否则使用 `script.js` 内嵌规则，`rule_source = inline`
3. 页面显示当前规则来源与版本
4. 内嵌规则由 `build-inline.js` 从 `rules.json` 生成，避免手工双维护

---

## 局限性与防御建议

### 核心局限
1. 仅能检测**文本命令**的静态特征，无法分析二进制文件（.bin/.exe/.elf 等）的实际行为；
2. 无法对抗无文件攻击（Fileless）、内存执行、多层加密/混淆的恶意命令；
3. 未知命令检测仅匹配程序名，无法识别“合法工具+恶意参数”的攻击（如 `certutil.exe` 下载恶意文件）；
4. 组合链检测依赖规则配置，无法覆盖所有攻击链。

### 防御建议
- 本工具仅为「文本命令的初步筛查」，需结合云沙箱（动态分析二进制）、EDR/XDR（终端行为监控）、威胁情报（恶意哈希/域名识别）形成完整防护；
- 对于可疑二进制文件，需上传至专业沙箱平台（如 VirusTotal、Any.Run）进行动态分析；
- 对高危命令建议直接阻断，而非仅告警。

### 误判处理
1. 确认命令是否为业务已知脚本
2. 若是，加入命令前缀白名单或 `negative_regex`
3. 记录误报样本，定期回归测试
4. 不建议直接删除规则，优先加排除条件

---

## 许可证

MIT
