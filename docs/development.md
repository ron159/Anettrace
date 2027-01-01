# 开发与接口

从[工作入口](../AGENTS.md)选择一条路径。下文描述当前实现，具体容量、布局阈值和依赖版本以对应源码为准。变更时保留接口语义和失败可见性。

## 采集入口

- **加参数**。从 `src/anettrace.c` 的 `do_parse_args()`、`main()` 开始，沿用参数表、帮助分组和组合校验。先在启动子进程前处理非法输入。旧中文 man 源将 `--pid` 写为进程过滤，当前它和 `--tid` 都精确匹配线程且互斥。主机 `--package` 解析到 UID，共享 UID 无法再区分应用。
- **选路径**。`--system-trace-only` 随 `--capture-trace` 使用，跳过网络 BPF。独立流量模式进入 `src/traffic.c:traffic_run()`，联合采集可另启流量统计。一般网络追踪由 `src/trace.c:trace_prepare()` 选择支持的 `trace_ops_t`，检查 `src/trace_tracing.c` 和 `src/trace_probe.c` 两个后端。能力检测通过不保证每个探针能挂载。检查实际启用项和失败原因。
- **加探针**。改 `src/trace.yaml`，由 `src/gen_trace.py` 和 [src/Makefile](../src/Makefile) 生成 `src/trace_group.c`、`src/progs/kprobe_trace.h`。结合 `src/progs/kprobe.c`、`tracing.c`、`core.c` 检查入口、返回、过滤与实例代次。勿手改生成文件、`kheaders.h` 或骨架。新增条件要覆盖不可用内核、显式选择和默认预设，避免把某台设备的符号当通用能力。
- **改事件**。`src/progs/shared.h` 的 `bpf_args_t`、`event_t` 和 `detail_event_t` 跨越内核与用户态。核对字段宽度、公共前缀、对齐、类型和长度检查，重建两端。同步检查原生编码、JSONL 转换、SQL、报告和旧样本。优先兼容读取缺失字段，破坏性修改先约定版本、迁移和回退，再动生产者。

## 导出与停采

1. **就绪**。设备端联合采集由 `src/trace_capture.c:trace_capture_start()` 编排。若启用 tcpdump，先监听，再启动系统 Perfetto 和加载网络 BPF。监听成功不代表网络事件就绪。等 `src/trace.c:trace_poll()` 建立缓冲并输出 `begin trace...` 再施加负载。仅系统模式按自身就绪信号处理。
2. **热路径**。`src/progs/skb_parse.h` 的 `m_event` 送往每 CPU perf buffer。`poll_handler_wrap()` 在联合采集时复制到 `src/capture_queue.c` 的有界队列，由 pthread 工作线程在锁外导出。独立 `--perfetto-events` 走同步 JSONL 路径。运行期队列满要计损，不能阻塞等磁盘。队列丢失已计入总损失，见[各层计数](capture-buffers.md)。
3. **时间与归属**。`src/perfetto_export.c` 和 `src/perfetto_order.h` 处理跨 CPU 顺序，先整理事件时间再配对调用与返回。保留 MONOTONIC、BOOTTIME 和 REALTIME 快照及纳秒精度。环形裁剪看 `src/perfetto_trim.c`，验证窗口、进程信息和时钟映射。区分执行线程与 socket 所有者，实例复用、早期 RX 和缺失返回分别按[链路证据](perfetto-chain.md)核实。
4. **收尾**。`request_exit()` 只请求停止。导出路径尝试关闭 BPF 生产端并标记终点，只有关闭成功后联合采集才切换到可等待的排空模式。消费尾样本、等待工作线程、关闭导出器，再检查合并及抓包结果。`src/tcpdump.c` 管子进程和尾包，`src/pcapng.c` 管标注。保留未匹配的原包。文件存在不能覆盖非零退出码。

沿用邻近 C 代码的制表符、静态辅助函数、返回码和集中清理路径。按调用方约定传播错误，用 `pr_err`、`pr_warn`、`pr_debug` 分级，避免逐包刷日志。每次增加资源都检查启动中断、正常停止和失败分支，包括子进程回收、线程退出、FD、临时文件与系统节点恢复。可选能力降级须可识别，必要能力缺失不能静默成功。

## 主机工具

| 任务 | 实现与持久化 | 约束 |
| --- | --- | --- |
| [ADB 采集](packet-flow-foundations.md) | `tools/capture_android_trace.py:capture()` 管设备命令、就绪、拉取与 `session-manifest.json`。JSONL 经 `tools/anettrace_to_perfetto.py:PerfettoExporter` 转换。有系统轨迹时检查 `tools/merge_trace_with_anettrace.py:check_metrics()` 和 `tools/perfetto_sql/anettrace_integrity.sql` | 与设备原生合并分开验证。区分已确认就绪和旧版未确认，转换需时钟快照。保留输入、状态和失败线索 |
| [TCP 建连](connect-diagnostics.md) | `tools/diagnose_android_connect.py` 编排，`tools/connect_diagnostics.py` 的 `build_attempts()`、`Attempt.classify()` 重建尝试。对应 `schemas/connect-diagnostics-v1.schema.json` | 先核能力和诊断证据。该模式默认隐私及预算只适用于建连报告，不能外推到完整抓包 |
| [收发报告](analysis-skill.md) | `tools/network_report.py` 是兼容入口。实现、模板和验证随 `skills/anettrace-analysis/` 独立分发，主逻辑在 `scripts/network_report.py` | 不引入对仓库其他目录的运行时依赖。改字段同时核对 Skill 的 `assets/report.schema.json` 与 `schemas/network-performance-v1.schema.json`。当前只有前者声明 `scope`、`inventory` 属性，分别验证 |

Python 沿用现有参数校验、异常到非零退出码及清理逻辑。变更依赖前核静态链接或独立安装要求，连同版本约束、打包脚本和 CI 一起评估。报告用 `write_report()` 转义嵌入数据，`validate_report()` 核对 schema、HTML/JSON 和轨迹指纹。`make_server()` 限本机回环，筛选重算有锁且重写报告，不能让不同进程共用输出目录。

## 交互界面

- **[流量终端](traffic-overview-experiment.md)**。`src/traffic.c` 负责采样与统计，`src/traffic_history.c` 保留历史，`src/traffic_display.c` 的 `traffic_display_render()` 按终端行列预算布局。沿用 `traffic_line()` 的清理、中文宽度和截断逻辑，先留页脚，再排明细。宽屏表格、窄屏多行、极小屏提示放大。标题青、RX 绿、TX 蓝、辅助灰，保留文字和单位以适应不同底色。刷新不能改变历史选中身份，也不能把未知速率画成零。仅可用输入才显示按键，退出恢复终端。重定向或 `TERM=dumb` 保留追加文本。
- **[收发报告](network-performance-report.md)**。`skills/anettrace-analysis/assets/report.html` 是自包含模板。当前浅色、无专门动效，系统字体 15px/1.6，浅灰背景白面板，蓝色选中、橙色焦点。复用筛选网格、卡片、表格和分页。外层与面板默认内边距 20px，≤640px 时分别为 10/12px。保持横向滚动和粘性表头。五个页签同步 hash、焦点、键盘与 ARIA 状态，切页不重算，异步反馈用状态区。保留离线阅读与服务交互的区别。
- **筛选与时间**。报告改条件先看 `select_events()`、`analyze()`，筛选先于排名截断，全局质量不能随筛选改变。完整调用按相交窗口选取。UTC+8 依赖实际时钟映射，缺失时退回相对时间，保留原始纳秒字符串和精确 SQL。视觉改动要按[验收指南](validation.md)复查键盘、缩放、窄屏、空结果和错误反馈。
