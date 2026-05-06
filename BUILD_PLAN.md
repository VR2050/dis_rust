# dis_rust 构建计划（聚焦标准1：反汇编做到极致）

## 总目标
- 构建可工程化迭代的反汇编内核：高准确率、强鲁棒性、可量化评估。
- 反编译引擎升级路线见 `DECOMPILER_PLAN.md`，后续从 IR v2、SSA、变量/类型恢复、控制流结构化开始推进。

## 里程碑

### M1：真实解码后端落地（x86_64）
目标：
- 用真实解码引擎替换当前 `StubDisassembler` 的主路径（保留 stub 作为 fallback/test）。
- 保持 `Instruction` / `CFG` / `FunctionRecovery` 接口不破坏。

交付：
- `core/disasm` 支持真实 x64 指令解码。
- 控制流指令分类与目标地址提取可靠。
- 单测与回归通过。

验收：
- 在样本集上 `decoded_instructions` 和 `recovered_basic_blocks` 明显优于 stub。
- 无崩溃，超时行为可控。

---

### M2：函数恢复增强
目标：
- 候选入口从“entry+call目标”扩展到：导出符号、序言特征、异常/重定位辅助信息。

交付：
- 函数识别策略分层：candidate 生成、验证、去重、置信度。
- thunk / tail-call 初步识别。

验收：
- 函数召回率提升，误识别可解释（日志与统计可追踪）。

---

### M3：CFG工程化与间接流恢复
目标：
- 完成间接跳转基础恢复，先支持典型 `switch/jumptable`。

交付：
- CFG builder 增加间接边解析模块。
- jump table 检测与目标块落地。

验收：
- 含 switch 样本 CFG 完整度显著提升。

---

### M4：质量体系与基准
目标：
- 建立持续评测体系，形成“极致”可量化闭环。

交付：
- `fixtures/` 样本分层（编译器/优化级/架构/混淆）。
- 指标采集与基线比较脚本。
- 回归门禁：准确率、稳定性、性能。

验收：
- 每次改动可自动出基线对比报告。

## 当前迭代（Sprint-1）
1. 接入真实 x64 反汇编依赖（优先 `capstone-rs`）。
2. 新建统一后端接口：`DisasmBackend`（real/stub 可切换）。
3. 映射指令类别到 `InstructionKind`。
4. 维护现有 `recover_functions` 与 `build_cfg` 无需改签名。
5. 补充真实后端单测与一条端到端 smoke test。

## 进度更新（2026-05-06）
- [x] 真实后端（capstone x64）已接入，支持 `stub/real/auto` 切换。
- [x] 指令结构化信息已增强（`direct_target`、`indirect_candidate`）。
- [x] CFG 与函数恢复已支持间接调用候选来源与置信度。
- [x] `--compare-backends` 对比模式已可用（文本/JSON）。
- [x] 执行区域发现已接入 pipeline（ELF/PE 全量；Mach-O 支持 x86/x86_64 可执行段）。
- [x] Mach-O 魔数识别已补齐（thin/fat，大小端组合）。
- [x] jump-table 线索第一版已接入（RIP-relative + index*scale 位移候选）。

## 当前迭代（Sprint-2）
1. 基于可执行区的反汇编/函数恢复（已接入，持续调优）。
2. 增加节区过滤后的回归基线，观察误报和块数变化。
3. 引入 jump-table 第一版检测（已完成第一版；下一步做目标展开）。
4. 引入函数入口置信度扩展（prologue / thunk / tail-call）。

## 风险与策略
- 风险：第三方引擎在畸形样本上的异常行为。
  - 策略：分段解码 + 容错回退到 stub + 指标上报异常点。
- 风险：不同平台行为差异。
  - 策略：统一最小语义抽象，不直接暴露引擎细节到上层。

## 执行约定
- 每完成一个子步骤就跑 `cargo test`。
- 新增能力必须附带至少一个单测。
- 不破坏既有 pipeline 输出结构。
