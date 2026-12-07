# Hook 启动基线

基线使用正式版 v0.8.18 的 Android arm64 二进制。发布清单的 SHA-256 校验通过，设备端 `--version` 报告提交 `387e8133def3ae096381cbc3f650700f774a92d1`。测试设备为 PKC130，内核版本为 `6.6.118-android15-8`。

```sh
./anettrace --capture-trace --duration 5 --output /data/local/tmp/hook-startup.pftrace --force --debug
```

每轮由主机记录 ADB 日志到达时间，收到 `begin trace...` 后再启动两轮 TCP 和 UDP 回环交换。三个 trace 均生成成功，负载程序校验通过，日志未报告采集丢失。

| 阶段 | 第 1 轮 | 第 2 轮 | 第 3 轮 | 中位数 |
| --- | ---: | ---: | ---: | ---: |
| 符号解析 | 856 ms | 898 ms | 934 ms | 898 ms |
| 骨架打开后至开始挂载 | 2,086 ms | 2,071 ms | 2,069 ms | 2,071 ms |
| 挂载 | 146 ms | 154 ms | 141 ms | 146 ms |
| 启动至采集就绪 | 3,249 ms | 3,311 ms | 3,324 ms | 3,311 ms |

新版 `--debug` 中的 `trace startup` 使用设备的单调时钟。相邻 `prepare_begin` / `prepare_end`、`symbols_begin` / `symbols_end`、`load_begin` / `load_end`、`load_end` / `attach_end` 的差值分别给出准备、解析、加载和挂载耗时。`ready` 表示采集缓冲区已就绪，`first_sample` 表示 poll 收到首条 BPF 样本，两者的间隔包含等待负载的时间。原始统计轮询路径提供 `ready`，事件轮询路径在收到样本时才会输出 `first_sample`。

这组三轮 v0.8.18 数据覆盖一台 Android 6.6 设备的短时回环负载。后文给出了同设备上的逐程序验证统计和系统调用对照。

## 按阶段定位启动开销

在报文追踪命令中加入 `--debug`。同一进程的 `*_begin` 和 `*_end` 使用设备的单调时钟，单位为毫秒。

| 阶段 | 对应工作 |
| --- | --- |
| `symbols_read` | 从内核读取 kallsyms。monitor 模式可能提前触发首次读取 |
| `symbols_index`、`symbols_sort`、`symbols_query` | 单遍解析并筛选符号族、排序命中记录、解析探针及检查 tracepoint 路径 |
| `skel_open`、`helper_probe`、`autoload` | 打开骨架、检测后端需要的能力、选择待加载程序 |
| `object_prepare` | libbpf 做重定位、处理 BTF 和创建 Map |
| `program_load` | 加载已选程序，含内核验证、JIT 和骨架加载收尾 |
| `perf_buffer`、`export_queue` | 初始化每 CPU 缓冲区、启动导出队列。完成初始化并启用采集后报告 `ready` |

libbpf 1.6 起可以单独测量对象准备。较旧版本输出包含准备和程序加载的 `object_load`。独立诊断时可加入 `--verifier-stats`，标准错误会逐程序输出指令数、可用的 JIT 长度及内核返回的验证统计。[libbpf 1.6.2 API](https://github.com/libbpf/libbpf/blob/v1.6.2/src/libbpf.h)

## Android A/B 复测

准备同一工具链构建的两个 arm64 采集器。负载程序可取自 Android 构建产物，也可用 NDK 的 `aarch64-linux-android24-clang` 编译 `tests/android/socket_chain_workload.c`。IPv6 需要支持 `--family` 的新版负载。

```sh
python3 tools/benchmark_android_startup.py \
  --device 5.10=SERIAL_510 --device 5.15=SERIAL_515 --device 6.6=SERIAL_66 \
  --baseline ./anettrace-before --candidate ./anettrace-after \
  --workload ./anettrace-socket-chain-workload --family ipv4 \
  --warmups 2 --rounds 20 --duration 5 \
  --trace-processor ./trace_processor_shell --out ./bench-ipv4
```

每台已连接的设备传一个 `--device`。设备需要 root，可按需传入 `--root-command 'su -c'`。脚本核对实际内核版本和设备端 SHA-256，按 AB、BA 交替采集；收到 `begin trace...` 后才开始两轮双向 TCP/UDP 回环负载。IPv6 使用 `--family ipv6` 和新的输出目录。

`device.json` 保存主机观察到的就绪时间、设备阶段耗时、所选探针及挂载警告。提供 Trace Processor 后，脚本会核验结束记录、丢失计数，以及与本轮两组端口匹配的流。每轮目录保留原始日志和 trace，可进一步检查 Socket、syscall 和报文关联。

可以用 `--rounds 0 --verifier-stats` 单独运行候选版本，查看按验证时间排序的 `verifier.json`。用 `--rounds 0 --strace /data/local/tmp/strace` 对两版各采一次系统调用，查看 `syscalls.json` 中的对象名、指令数、返回值和耗时。两类诊断均不计入正常启动中位数。

## PKC130 实测

基线取自 v0.8.19（`7a380ab`）。为隔离用户态修改，两版使用相同的 arm64 用户态编译器、libbpf 1.6.2 和正式版中的四个 BPF 对象。IPv4 交替运行 5 对，每次就绪后采集 4 秒。另以 IPv6 运行 2 对。以下是 IPv4 普通轮次的中位数。

| 指标 | v0.8.19 | 符号索引及 helper 探测优化后 |
| --- | ---: | ---: |
| 设备端 prepare 到 ready | 3,334 ms | 3,273 ms |
| 主机发起 ADB 到收到就绪日志 | 3,446 ms | 3,371 ms |
| 设备端符号解析 | 862 ms | 849 ms |
| 设备端 BPF 加载 | 2,222 ms | 2,206 ms |

候选版本中，读取 kallsyms 花了 813 ms，单遍建立符号索引花了 35 ms。独立微基准将同一份 477,754 行的设备符号表预读到内存，对 145 个符号族交替测量各 10 次，索引构建中位数从 85.90 ms 降至 42.80 ms，所有返回名称和匹配状态一致。

对象准备的中位数为 55.6 ms，程序加载为 2,140 ms。独立 verifier 轮次取得 54 个程序的统计，`__trace_kfree_skb` 的验证耗时最长，约 132 ms，处理了 81,836 条指令。strace 对照中，`BPF_PROG_LOAD` 调用从 64 次降至 63 次，两版均调用 `BPF_MAP_CREATE` 28 次。普通轮次均选择相同的 46 个探针目标。

### BPF 程序对照与最终结果

对照双方使用同一版 NDK Clang 重新编译 kprobe/tracing 对象。以下三项分别与当次的动态配置版本交替测量 3 对，每次只改变一项。表中为 `program_load` 中位数。

| 实验 | 对照 | 候选 | 结果 |
| --- | ---: | ---: | --- |
| 加载时固定会话的追踪模式 | 2,051 ms | 2,022 ms | 采用。54 个程序的 verifier 处理指令总数从 1,333,348 降至 1,323,149 |
| 加载时固定公共处理函数的 Perfetto 开关 | 2,071 ms | 2,468 ms | 舍弃，verifier 处理指令数增加 11.5% |
| 空报文过滤条件走 NULL 参数路径 | 2,079 ms | 2,456 ms | 舍弃，三对的程序加载均变慢 |

最终配置在加载时向只读数据写入已选追踪模式。关闭 BPF 全局数据的构建继续从配置 Map 读取模式，该构建中两个后端的可执行指令均与基线一致。采集开始和停止仍通过可变配置的 `ready` 位控制。

将全部优化与相同编译器构建的 v0.8.19 做全链路对照。IPv4 和 IPv6 各预热一对，随后各测量 6 对，采集时长 3 秒。下表为正式轮次的中位数。

| 负载 | 设备就绪，基线 → 优化版 | 主机收到就绪日志，基线 → 优化版 |
| --- | ---: | ---: |
| IPv4 | 3,217.3 → 3,186.0 ms | 3,325.5 → 3,295.5 ms |
| IPv6 | 3,129.5 → 3,126.1 ms | 3,232.5 → 3,234.2 ms |

IPv4 设备就绪中位数缩短了 31.3 ms，IPv6 缩短了 3.4 ms。两版单轮耗时有重叠，现有数据不足以确认稳定的整体提速。IPv4 优化版中，对象准备、程序加载和 kallsyms 读取中位数分别为 49 ms、2,057 ms 和 818 ms。IPv4 计时完成后，用户态增加了骨架打开失败时的空指针检查。IPv6 使用最终二进制，其 BPF 字节码与 IPv4 计时版本一致。

24 条正式 trace 均选择相同的 46 个探针目标，采集和导出队列丢失计数均为零。逐一核对了 48 个 TCP/UDP 负载流的 PID、UID、端口、Socket 创建与销毁、系统调用及双向报文关联。每流每方向均为 768 字节。两版的系统 trace 均有 Perfetto `systrace_parse_failure` 记录。本轮覆盖 Linux 6.6 上的短时回环负载，Linux 5.10、5.15 和持续 WLAN 流量仍待实测。

最终二进制在关闭 `--debug` 时也能采集 TCP 和 UDP，`--basic --trace ip_output` 对测试端口命中 20 次。单独测试 `--monitor --trace tcp_v4_rcv` 时，该设备在 fexit 程序加载阶段报错。同工具链编译的 v0.8.19 和优化版均报告 `invalid bpf_context access off=82 size=1`，官方 v0.8.19 二进制也在就绪前失败。

## v0.8.22 共享探针与启动并行实测

在 PKC130（`6.6.118-android15-8`）上，使用同一套 Android NDK 27.3（Clang 18.0.4 + libbpf 1.6.2）分别编译 v0.8.21 基线与 v0.8.22 候选版进行交替 A/B 复测。候选版启用 `bpf_get_attach_cookie` 共享默认 kprobe/kretprobe、消除 `__trace_kfree_skb` 进入 `handle_entry` 前的状态分叉、按模式裁剪闲置 BPF Map，并在 Perfetto 启动后并行执行 `/proc/kallsyms` 扫描与 BPF 加载。

IPv4 预热 1 对后正式交替 6 对，IPv6 预热 1 对后正式交替 3 对，单轮采集 3 秒。下表为正式轮次中位数：

| 负载 | 设备就绪 `prepare_to_ready`，基线 → 优化版 | 主机收到就绪日志，基线 → 优化版 | `program_load`，基线 → 优化版 |
| --- | ---: | ---: | ---: |
| IPv4 | 3,359.6 → 1,348.8 ms（2.49x） | 3,468.3 → 1,476.3 ms（2.35x） | 2,180.6 → 216.4 ms（10.08x） |
| IPv6 | 3,391.4 → 1,373.7 ms（2.47x） | 3,503.6 → 1,476.1 ms（2.37x） | 2,179.2 → 229.1 ms（9.51x） |

同设备补充对照中，`--perfetto-events` 就绪耗时从 3,275.6 ms 降至 1,037.4 ms（3.16x），`--capture-trace --trace-detail` 从 9,398.5 ms 降至 1,985.8 ms（4.73x），`--drop` 跳过无用符号读取并在 87.3 ms 就绪。候选版 `--verifier-stats` 共加载 12 个程序（基线 54 个），verifier 处理总指令数从 1,323,149 降至 142,709（`__trace_kfree_skb` 从 123.8 ms 降至 57.9 ms）。

18 条正式 IPv4/IPv6 trace 均选择相同的 46 个探针目标，采集和导出队列丢失计数均为零；Perfetto SQL 核验全部 TCP/UDP 负载流双向均为 768 字节，Socket 与系统调用链路完整。
