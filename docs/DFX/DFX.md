# DFX

## 范围

本文档定义播控框架的诊断机制：结构化日志、系统事件、调用跟踪、状态转储和看门狗。测试与故障诊断流程见[测试与故障诊断.md](../Testing/测试与故障诊断.md)，安全与隐私约束见[安全与隐私.md](../Security-Privacy/安全与隐私.md)。

## 日志（HiLog）

HiLog 提供客户端和服务端结构化日志，由 `utils/include/avsession_log.h` 封装。

- 日志标签按模块区分，便于过滤。
- 禁止日志包含 PCM 内容、媒体元数据原始令牌、设备地址、网络标识和未脱敏身份。
- 敏感字段（deviceId、networkId、ipAddress、bleMac、uuid、令牌）必须脱敏后输出。

## 系统事件（HiSysEvent）

`hisysevent.yaml` 集中定义 `AV_SESSION` 域诊断事件，由 `multimedia_av_session_enable_sysevent_control` 功能开关控制。

| 事件级别 | 记录内容 | 用途 |
| --- | --- | --- |
| SECURITY | 调用方 UID/PID、会话 ID、包名、按键码、命令 | 权限审计 |
| FAULT | 错误类型、命令、调用方 PID、错误码 | 故障定位 |
| STATISTIC | 服务启动、焦点变化、命令与会话生命周期统计 | 行为统计 |

事件覆盖范围：
- 服务启动与生命周期
- 焦点变化（TopSession 切换）
- 权限拒绝（`CONTROL_PERMISSION_DENIED`）
- 命令失败与失败率
- 命令与会话生命周期统计
- 投播行为与控制
- 远程控制失败（`REMOTE_CONTROL_FAILED`）
- 错误状态
- 输入重分发
- API 行为

## 调用跟踪（HiTrace）

HiTrace 由 `multimedia_av_session_enable_trace_control` 功能开关控制。

| 跟踪点 | 位置 | 说明 |
| --- | --- | --- |
| 会话生命周期 | Create/Activate/Deactivate/Destroy | 关键状态转换 |
| 焦点变化 | TopSession 切换 | 焦点决策 |
| 投播路由 | StartCast/StopCast | 投播启动/停止 |
| 分布式同步 | Source/Sink 数据同步 | 跨设备数据流 |
| 迁移流程 | CROSS/NEXT 模式 | 迁移时序 |
| IPC 调用 | Stub Handle 方法 | 跨进程调用链 |

- 分布式同步路径保留 Trace 点，用于跨设备问题定位。

## 状态转储（AVSessionDumper）

`AVSessionDumper`（`services/session/server/avsession_dumper.cpp/.h`）响应 `hidumper`，支持以下转储内容：

| 转储项 | 说明 |
| --- | --- |
| 元数据 | 当前会话的元数据信息 |
| 会话信息 | 会话列表、状态、类型 |
| 控制器信息 | 控制器绑定关系、有效命令 |
| 错误信息 | 最近错误码和错误类型 |
| 信任设备信息 | 分布式信任设备列表 |

- Dump 输出仅在本地调试使用，不应输出到无关进程。
- Dump 内容不得包含 PCM 内容、令牌值和未脱敏身份。

## 看门狗（HiCollie）

HiCollie 看门狗由 `multimedia_av_session_enable_hicollie` 功能开关控制（默认 true，依赖 hiviewdfx_hicollie 部件）。

- 通过 `services/session/adapter/session_xcollie.*` 实现。
- 监控关键操作的执行超时，超时触发告警。
- 覆盖投播建链、协同回调、分布式同步等关键路径。

## 雷达打点

`utils/include/avsession_radar.h` 和 `utils/include/radar_constants.h` 提供行为雷达打点，用于用户体验行为分析。

## 约束与常见误区

- 【铁律】日志和诊断不能暴露 PCM 内容、媒体元数据原始令牌、设备地址、远端网络标识和未脱敏应用数据。
- 功能开关关闭后，对应的日志、事件、Trace 和看门狗不应产生额外开销。
- HiSysEvent 事件定义变更需同步 `hisysevent.yaml`。
- Dump 输出仅限本地调试，不应暴露到生产环境。

## 安全与隐私

- SECURITY 级别事件记录调用方身份信息，用于安全审计，但不记录敏感载荷。
- FAULT 级别事件记录错误码和命令，不记录 PCM、令牌和设备地址。
- Dump 输出仅限本地调试，不应输出到无关进程。

## 源码入口

```text
utils/include/avsession_log.h                                          # HiLog 封装
utils/include/avsession_trace.h                                        # HiTrace 封装
utils/include/avsession_sysevent.h                                     # HiSysEvent 封装（含 SessionState 枚举）
utils/include/avsession_radar.h                                        # 雷达打点
utils/include/radar_constants.h                                        # 雷达常量
utils/include/avsession_storage_event.h                                # 存储事件
utils/src/                                                             # 工具实现

services/session/server/avsession_dumper.cpp/.h                       # AVSessionDumper 状态转储
services/session/adapter/session_xcollie.*                             # HiCollie 看门狗
services/session/adapter/avsession_hianalytics_report.*               # HiAnalytics 上报
hisysevent.yaml                                                        # 系统事件定义
```
