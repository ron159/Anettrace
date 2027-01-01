# Anettrace 工作入口

Linux / Android 原生 eBPF 采集器，配套 Python 主机工具、终端流量界面和离线 HTML 报告。先看[快速开始](README.md)中相关模式，再按任务读下表对应章节即可。

| 改动 | 必读 | 验收入口 |
| --- | --- | --- |
| CLI、探针、过滤、兼容 | [采集入口](docs/development.md#采集入口)、[应用收发链路](docs/packet-flow-foundations.md) | [采集与导出](docs/validation.md#采集与导出) |
| 丢事件、停采、Perfetto、抓包、性能 | [导出与停采](docs/development.md#导出与停采)、[缓冲与损失](docs/capture-buffers.md) | [采集与导出](docs/validation.md#采集与导出)、[设备与性能](docs/validation.md#设备与性能) |
| ADB、转换、建连、报告字段 | [主机工具](docs/development.md#主机工具)及对应专题 | [主机与报告](docs/validation.md#主机与报告) |
| 终端布局或报告交互 | [交互界面](docs/development.md#交互界面)及对应专题 | [终端](docs/validation.md#终端)或[主机与报告](docs/validation.md#主机与报告) |

Linux 从仓库根执行 `make all`、`./src/anettrace -h`。快速静态核对用 `ANETTRACE_STATIC_ONLY=1 ./tests/source-contracts.sh`。先读[环境与隔离](docs/validation.md#环境与隔离)，按上表选回归。没有通用的 `make test` 目标。

## 不能改变的证据边界

- 保持任务约定的过滤、采集覆盖、单位、时钟和输出兼容性。性能优化不能靠少挂探针、缩短窗口、隐藏丢失或减少事件实现。区分不支持、未观测、真实零值、采集丢失和网络丢包。
- 按明确身份和可验证的事件链做归属。时间接近、同一 socket、回调或唤醒都不足以单独证明某包触发某线程。保留 `unknown`、`ambiguous` 及降级原因。调用耗时含阻塞和调度，不能直接当 RTT 或网络等待。
- 轨迹、报告和日志可能含地址、线程及设备信息。`--tcpdump` 显式开启后抓所有接口完整报文，UID/TID 不限制抓包范围。仅在已授权范围采集、保留和分享，使用隔离的新输出路径，交付示例脱敏。

## 协作与交付

1. 开始先核工作目录、Git 根、分支、HEAD 和 `git status --short`。保护已有改动及忽略的本地材料。另开 worktree 时比对本入口和相关文档的版本，明确未提交资料是否可见。历史计划、旧手册和本地笔记仅作线索，行为以当前源码、契约测试和实跑证据核实。
2. 并行前由负责人交接目标、范围与文件归属、约束、验收和基线。跨模块接口先协调生产者、消费者与验证人。若需改变采集范围、隐私、产品语义、破坏兼容或超出授权，先向用户确认。不要顺手改无关问题。
3. 只提交本次获授权的文件。远端写入前核实仓库全名、分支和 SHA。写入仅限 `origin`（`ron159/Anettrace`），`upstream`（`OpenCloudOS/nettrace`）只读。推送、发布、上传和设备有副作用的操作须在授权内。
4. 改动者随架构、接口、交互或验证流程的实质变化同步更新对应专题、开发说明或验收步骤，入口变化再改本页。负责人通知受影响协作者重读，集成后负责[完整回归](docs/validation.md#集成与发布)。交付写明基线、改动范围、实际命令与结果、证据位置、风险及未验证项。
