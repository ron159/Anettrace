# 按改动选择验证

以下命令从仓库根执行，设备命令另标。它们是复现步骤。只运行本次授权的检查，记录环境、命令、退出码、跳过原因和实际覆盖。测试按[工作入口](../AGENTS.md)选取，多条链路同时受影响时取并集。

## 环境与隔离

- **Linux 原生**。依赖清单看 [Build CI](../.github/workflows/c-cpp.yml) 的安装步骤，包括 GCC、Clang/LLVM、libbpf、libelf、压缩库、pkg-config、PyYAML。静态链接需要对应静态库。`common.mk` 选择 bpftool，必要时用 `BPFTOOL` 指定。构建和检查身份用 `make all`、`./src/anettrace --version`、`./src/anettrace -h`，对照 `VERSION` 与 HEAD。网络实跑还需 root、BPF 权限和内核支持，默认 CO-RE 需要可读 BTF。
- **隔离**。Make 在源码树内生成头、骨架和二进制，切换架构、工具链、共享头或编译选项后不要信任旧产物。用独立干净检出重建，不在同一树并发构建、清理和打包。`make pack` 会清理并重建。CI 还使用固定的 `/tmp` 路径，本地并行复现要隔离临时路径、设备和输出目录。
- **主机**。报告使用 Python 3.10+。建议用仓库外的独立虚拟环境，激活后按需执行 `python3 -m pip install -r tools/requirements-perfetto.txt`。独立 Skill 按[安装说明](analysis-skill.md)使用自身依赖。首次解析可能下载 Trace Processor，不能假设已有缓存。离线 CLI 显式传 `--trace-processor`，依赖默认解析器的测试另核可用性。部分 Python 测试会编译 C 或使用伪终端，优先复现 Linux CI 环境。

## 采集与导出

按行选取。第一行仅做源码文本契约与 shell 语法检查。完整 `./tests/source-contracts.sh` 还会执行脚本末尾列出的单测，包括编译片段。改 CLI 时先构建，另测帮助、冲突选项、错误输出和退出码。

```sh
ANETTRACE_STATIC_ONLY=1 ./tests/source-contracts.sh
python3 tests/packet_flow_cli_contracts.py ./src/anettrace
python3 -m unittest tests/test_probe_selection.py tests/test_explicit_trace_presets.py tests/test_monitor_filters.py tests/test_symbol_resolution.py
python3 -m unittest tests/test_capture_buffer.py tests/test_capture_queue.py tests/test_perfetto_order.py tests/test_perfetto_stop_wait.py
python3 -m unittest tests/test_tcpdump.py tests/test_trace_duration.py
ANETTRACE_TEST_BIN="$PWD/src/anettrace" python3 -m unittest tests/test_system_trace_only.py
```

系统模式不传二进制会跳过部分 CLI 测试。改裁剪或自定义配置再照 [Build CI](../.github/workflows/c-cpp.yml) 编译运行 `tests/perfetto_trim_test.c` 或 `tests/perfetto_config_test.c`。涉及 BPF、唤醒或 RX 时补对应的特权集成步骤，检查目标隔离与缺失证据。XFRM smoke 的 77 表示环境跳过。

## 终端

```sh
python3 -m unittest tests/test_traffic_accounting.py tests/test_traffic_display.py tests/test_traffic_history.py tests/test_traffic_samples.py
python3 tests/traffic_cli_contracts.py ./src/anettrace
sudo python3 tests/traffic_ui_integration.py ./src/anettrace
```

最后一条需要已授权的 Linux 内核实跑。复查宽窄屏切换、中文和 IPv6、键盘切换与历史、退出恢复、重定向和无颜色输出。把累计量、实际间隔速率与负载返回字节数对照。涉及统计口径再跑 CI 中的 UDP 两组负载。

## 主机与报告

```sh
# ADB 编排与建连
python3 -m unittest tests/test_capture_android_trace.py tests/test_connect_diagnostics.py tests/test_diagnose_android_connect.py tests/test_connect_diagnostics_schema.py
# 事件转换、证据与合并
python3 -m unittest tests/test_perfetto_converter.py tests/test_perfetto_graph.py tests/test_probe_status_export.py tests/test_trace_merge.py
# 报告、独立安装与旧入口
python3 -m unittest tests/test_network_report.py tests/test_analysis_skill.py
# 打包契约，仅在待验提交的已跟踪文件无暂存和未暂存差异时执行
python3 -m unittest tests/test_release_assets.py
```

[打包脚本](../script/package-connect-diagnostics-release.sh)检查 `git diff --quiet` 和 `git diff --cached --quiet`。开发中有已跟踪改动时先跑前几组，打包留给包含改动的干净检出或 CI，别为过检查清理工作区。

单例可用 `python3 -m unittest tests.test_network_report.NetworkReportTest.test_missing_wall_clock_stays_unknown`。未安装 Node.js 时导航和时间脚本会跳过。交互改动用已授权样本按[报告操作](network-performance-report.md)实际执行 inspect → analyze → validate。再分别打开离线页面和本地服务，检查键盘、焦点、窄屏与缩放、过滤及清空、原始质量和时间回退。Perfetto 定位会把原始轨迹交给 `ui.perfetto.dev` 页面，仅用允许该操作的样本验证。脚本通过不能代替浏览器验收。

## 设备与性能

1. Android arm64 按[构建工作流](../.github/workflows/build-android-arm64.yml)在隔离的 arm64 Linux 环境复现静态 dual 构建。流程安装指定工具链并写入 `shared/bpf/linux/bpf.h`，不要直接在用户检出复制执行。核下载产物的摘要、AArch64、无动态依赖、版本与提交。
2. 先 `adb devices -l`，优先选可用实体机并锁定序列号。按[快速开始](../README.md)部署到独立路径。两个脚本均需 root、BTF、可执行二进制、相应内核能力和 `nc`。将脚本放入设备测试目录，在该目录的 root shell 用新输出路径执行。
   - [BPF 加载](../tests/android-bpf-load-smoke.sh)用 `sh android-bpf-load-smoke.sh ./anettrace ./load-out`。需 `timeout`，输出目录必须不存在。
   - [网络冒烟](../tests/android-smoke.sh)用 `sh android-smoke.sh ./anettrace ./smoke-out`。需 `ip route get 1.1.1.1` 能解析本机 IPv4、可用的 `ping` 和联合采集所需的 Perfetto。仅系统采集另在有 Perfetto 权限的普通 shell 验证。
3. 改联合采集时按受影响路径覆盖定时、信号停止、滚动窗口和异常退出。检查就绪、尾事件、损失、进程与节点恢复、轨迹能否解析，核对实际线程、时钟及窗口。涉及 tcpdump 须另有完整抓包授权和可用的 tcpdump，核原包、标注、窗口外计数及两份输出。
4. 性能按[启动 A/B 基准](hook-startup-baseline.md)固定工具链、设备内核、过滤、模式、负载和时长，预热后交替复测。区分就绪、首样本和排空时间，报告波动、内存或队列峰值、事件与探针覆盖、各层损失。历史数字仅作参照。

## 集成与发布

负责人在合并后的实际 SHA 跑完整适用回归，复核新增与未跟踪文件、文档链接和 `git diff --check`。按 Linux、Android 和 [Analysis Skill](../.github/workflows/analysis-skill.yml) 的触发路径确认哪些检查实际执行，不能把被过滤、取消或跳过视为通过。Linux / Android 的同一 PR 旧运行可能被取消。核对最终提交和终态，注明未覆盖平台。

发布前按影响面补真实端到端、内核兼容、旧输入与独立安装验证。设备版的 [Release 工作流](../.github/workflows/release.yml) 由 `v*` 标签触发，复用 Linux 和 Android，核版本、提交与 master 祖先关系，验证发布包、SBOM、校验和与草稿回下载。独立分析工作流另查。发布需要单独授权，文档检查无需触发发布。

涉及 TCP 建连诊断发布时，另按[设备验收要求](connect-diagnostics.md)使用本次产物的二进制和负载。`tools/validate_android_connect.py` 对 success、refused、timeout 各验证 3 次，`tools/soak_android_connect.py` 要求至少 1800 秒，核对尝试数、零丢失、无截断、资源采样与清理。Release 工作流不会代跑这两项设备验收。
