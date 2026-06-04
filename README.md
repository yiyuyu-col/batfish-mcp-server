# Batfish MCP 服务

将 Batfish 网络配置分析引擎接入 Claude 等支持 MCP 协议 AI 客户端的本地服务。

## 项目介绍

本项目基于 MCP（Model Context Protocol）协议封装 Batfish，让 Claude 可以直接调用专业网络配置分析能力，自然语言即可完成交换机、路由器、防火墙配置审计：排查配置错误、路由异常、ACL 隐患、BGP 会话异常、无效配置项等问题，不用手动敲 Batfish 复杂指令。

### 调用链路

```plaintext
Claude 客户端 <--标准输入输出--> batfish_mcp_server.py <--pybatfish--> Docker部署的Batfish后端(9996端口)
```

## 快速部署

### 1. 启动 Batfish 后端容器

Batfish 本体依赖 Java 环境，使用 Docker 一键拉起服务：

```bash
docker run -d --name batfish --restart unless-stopped \-p 9996:9996 -p 9997:9997 \batfish/batfish:latest
```

### 2. 安装 Python 依赖

环境要求：Python3.10 及以上版本

```bash
pip install -r requirements.txt
```

### 3. 在 Claude 中注册 MCP 服务

把本服务添加到 Claude 本地配置，替换为项目实际路径：

```bash
claude mcp add -s user batfish -- python /你的项目路径/batfish-mcpserver/batfish_mcp_server.py
```

## 兼容的AI助手

 本 MCP 服务器支持任何实现了 Model Context Protocol 的客户端，包括：

- **Claude Code**（主要测试目标）
- **OpenAI Codex** – 从 `rust-v0.123.0` 版本开始原生支持 MCP 服务器
- **Cursor** – 通过 MCP 集成
- **Continue**、**Cline** 等其他兼容 MCP 的工具

### 在codex中的配置：

将以下内容添加到 Codex 的 `mcpServers` 配置文件中：

```json
{
  "mcpServers": {
    "batfish": {
      "command": "python",
      "args": ["/path/to/batfish_mcp_server.py"]
    }
  }
}
```



## 可用工具清单

| 分类       | 工具名称                                                     | 功能说明                                                     |
| :--------- | :----------------------------------------------------------- | :----------------------------------------------------------- |
| 会话管理   | batfish_connect、batfish_list_networks、batfish_set_network  | 连接后端、查看 / 切换工程                                    |
| 快照管理   | batfish_init_snapshot、batfish_list_snapshots、batfish_set_snapshot、batfish_fork_snapshot | 上传配置生成快照、复制配置版本                               |
| 设备盘点   | batfish_list_nodes、batfish_list_interfaces、batfish_get_node_properties | 查看全网设备、接口与设备属性                                 |
| 流量分析   | batfish_generate_dataplane、batfish_traceroute、batfish_check_reachability、batfish_find_routes | 生成转发表、模拟流量追踪、连通性检测、路由查询               |
| 安全审计   | batfish_find_unused_structures、batfish_find_undefined_references、batfish_check_incompatible_bgp_sessions、batfish_find_vulnerable_services | 清理无效配置、检查引用异常、BGP 邻居配置错配、高危端口暴露排查 |
| 防火墙规则 | batfish_test_filter_permits、batfish_find_unreachable_filter_lines、batfish_analyze_acl_coverage | ACL 放行测试、死规则排查、访问控制清单覆盖率分析             |
| 配置对比   | batfish_diff_configs                                         | 两份配置快照差异比对                                         |

## 使用示例

> 用户提问：帮我审计这批设备配置的安全风险
>
> Claude 调用本服务分析后返回：
>
> 1. 发现 5 条废弃未使用 ACL 策略
> 2. 1 处路由策略引用不存在的 ACL 名称
> 3. 一台设备 BGP 邻居 AS 号配置不匹配，邻居无法建连
> 4. 2 台设备开启 Telnet 明文登录，存在安全隐患

## 环境依赖

- Python ≥3.10
- Docker（用于运行 Batfish 后端）
- 依赖包：pybatfish、mcp、pandas、tabulate

## 常见问题 FAQ

### 1. 连接报错：无法连接 9996 端口

- 确认 batfish 容器正常运行：`docker ps |grep batfish`
- 容器异常重启：`docker restart batfish`

### 2. Claude 识别不到 MCP 工具

- 核对 python 绝对路径是否正确
- 重新执行添加命令 `claude mcp remove batfish && claude mcp add xxx`

### 3. 初始化快照失败

- 设备配置格式不符合厂商标准（华为、思科、华三）会解析失败，检查配置文件编码为 UTF-8。

### 4. 安装依赖报错

优先升级 pip：`pip install --upgrade pip`，再重装依赖。

------

## 补充说明

1. 仅支持离线配置文件分析，无需接入真实物理网络；
2. 支持思科、华为、H3C 等主流厂商设备配置；
3. 后续可按需自行新增自定义 MCP 分析工具。

## 开源协议

项目基于 MIT 协议开源，详情查看 LICENSE 文件。
