# dis_rust 反编译引擎完善计划

目标：从当前 `stub IR + 简单伪代码` 升级为工程级 C-like 反编译流水线。短期目标不是复刻完整 IDA/Hex-Rays，而是建立可持续逼近专业反编译器的核心架构：稳定 IR、SSA/数据流、变量与类型恢复、结构化控制流、可审计伪代码输出。

## 当前基线

已有能力：
- `core/disasm` 已提供真实 x64 指令解码、控制流分类、直接/间接目标线索。
- `core/cfg` 已能构建基础 CFG，并记录间接候选。
- `core/function_recovery` 已能恢复入口、直接 call 目标、间接 call 候选。
- `core/ir` 已有 `IrFunction` / `IrBlock` / `IrOp` / `IrTerminator`。
- `core/decompile` 已能输出基本 C-like 外壳，并识别简单 `if/else` 与 `while`。

主要差距：
- IR 仍是字符串驱动，缺少表达式树、操作数语义、类型、来源地址。
- 缺少 SSA、def-use、liveness、常量传播、拷贝传播、死代码消除。
- 缺少寄存器/栈变量/内存访问建模，无法恢复局部变量与函数参数。
- 控制流结构化依赖简单模式匹配，缺少 dominator/post-dominator 与 loop 分析。
- 输出只面向单个聚合 instruction 列表，尚未以恢复函数为反编译单位。

## 进度更新（2026-05-06）

- [x] D1 第一批：新增 `SourceSpan`、`IrExpr`、`IrStmt`、`IrFunctionV2`、`IrBlockV2`。
- [x] D1 第一批：`cmp/test + jcc` 已能生成结构化条件表达式。
- [x] D1 第一批：伪代码渲染器优先使用结构化条件，旧 `cmp + cond` 路径保留为 fallback。
- [x] D1 第一批：新增回归测试，测试数从 24 增至 28。

## 总体流水线

目标流水线：

```text
binary regions
  -> disassembly
  -> function recovery
  -> per-function CFG
  -> low-level typed IR
  -> normalization
  -> SSA + def-use
  -> dataflow optimization
  -> variable/type recovery
  -> control-flow structuring
  -> C-like rendering
  -> report with provenance
```

设计原则：
- 所有伪代码语句都保留来源地址，便于取证审计回溯。
- 反编译失败时局部降级，不影响整份报告生成。
- 优先 x64 SysV/Windows ABI，之后再扩展架构。
- 所有优化必须可关停，便于保守审计和问题定位。
- 漏洞挖掘输出以“线索定位和证据解释”为主，不自动生成攻击链。

## 里程碑 D1：IR v2

目标：
- 用结构化 IR 替代字符串 IR，建立后续 SSA 和类型恢复基础。

交付：
- 新增表达式模型：`IrExpr::{Const, Reg, Stack, Mem, BinOp, UnaryOp, Call, Cast}`。
- 新增语句模型：`IrStmt::{Assign, Store, Call, Return, Comment}`。
- `IrTerminator` 绑定条件表达式，而不是只保存 `je/jne` 字符串。
- 每个 IR 节点带 `SourceSpan { address, size }`。
- 保留当前 `lift_to_stub_ir` 兼容层，降低迁移风险。

验收：
- 当前 24 个测试保持通过。
- 新增测试覆盖 `mov/cmp/test/call/ret/jcc` 的结构化 IR 输出。

## 里程碑 D2：x64 语义提升器

目标：
- 从“助记符字符串映射”升级为 x64 指令语义 lifting。

第一批指令：
- 数据移动：`mov`, `movzx`, `movsx`, `lea`, `xchg`。
- 算术逻辑：`add`, `sub`, `imul`, `and`, `or`, `xor`, `shl`, `shr`, `sar`。
- 栈与调用：`push`, `pop`, `call`, `ret`, `leave`。
- 比较与条件：`cmp`, `test`, `setcc`, `cmovcc`, `jcc`。
- 常见归零/赋值 idiom：`xor eax,eax`, `sub reg,reg`。

交付：
- `core/lift.rs` 或 `core/lifter/` 模块。
- 寄存器别名归一化：`eax -> rax low32`，`al/ah` 标记部分寄存器。
- flag 语义最小集：`ZF/SF/OF/CF`，先满足条件表达式恢复。

验收：
- 简单 C 函数编译样本能输出接近源码的赋值、比较、调用和返回。

## 里程碑 D3：SSA 与数据流

目标：
- 让表达式可优化、变量可追踪、伪代码可读。

交付：
- CFG dominator 计算。
- SSA rename 和 phi 节点插入。
- def-use 链、use-def 查询。
- 常量传播、拷贝传播、表达式折叠。
- 死代码消除，但保留 call/store/volatile/未知副作用。

验收：
- `mov eax, 1; add eax, 2; ret` 能渲染为 `return 3;` 或等价简化形式。
- 无副作用临时变量显著减少。

## 里程碑 D4：变量与类型恢复

目标：
- 从寄存器/内存表达式提升为接近人工阅读的局部变量、参数和类型。

交付：
- 栈帧识别：`rbp/rsp` 相对访问恢复为 `var_x` / `arg_x`。
- ABI 参数识别：SysV `rdi/rsi/rdx/rcx/r8/r9`，Windows `rcx/rdx/r8/r9`。
- 返回值识别：`rax/eax/al`。
- 基础类型格：`u8/u16/u32/u64`, `i*`, `ptr`, `bool`, `unknown`。
- 导入符号/API 原型辅助：根据 `printf`, `malloc`, `CreateFileA` 等推断参数语义。

验收：
- 能把常见栈访问渲染为局部变量。
- 能把函数开头的参数寄存器使用渲染为函数参数。

## 里程碑 D5：控制流结构化

目标：
- 从 goto 风格输出升级为可读的结构化 C-like 代码。

交付：
- dominator / post-dominator / natural loop 分析。
- `if`, `if/else`, `while`, `do/while`, `break`, `continue` 恢复。
- switch/jump-table 第一版目标展开接入 CFG。
- irreducible CFG 保守输出 `goto`，并标注原因。

验收：
- O0/O2 下的简单分支、循环、switch 样本输出稳定。
- 无法结构化的区域保留准确地址和跳转关系。

## 里程碑 D6：伪代码渲染器

目标：
- 输出接近专业反编译器的可读 C-like 文本。

交付：
- 独立 renderer：缩进、命名、临时变量压缩、注释策略。
- 函数签名输出：`int64_t sub_401000(int64_t arg1, ...)`。
- 每个函数独立反编译，而不是只反编译全局 instruction 列表。
- 报告中保留伪代码与地址映射，支持取证回溯。

验收：
- CLI/JSON report 能输出多个函数的伪代码摘要。
- 复杂函数局部失败不会阻塞其他函数输出。

## 里程碑 D7：评测体系

目标：
- 用可量化方式追踪“接近工业级”的进展。

交付：
- `fixtures/decompile/` 样本集：手写 C、不同优化级、不同编译器。
- 指标：函数覆盖率、结构化块比例、goto 数量、临时变量数量、渲染失败率。
- 回归脚本：比较每次改动前后的伪代码质量指标。

验收：
- 每次核心反编译改动都能跑基线。
- 质量退化可以被测试或指标捕获。

## 第一阶段执行顺序

1. 新增 `IrExpr` / `IrStmt` / `SourceSpan`，保留旧接口兼容。
2. 把 `cmp/test/jcc` 改为条件表达式，先提升分支可读性。
3. 把 `mov/lea/add/sub/xor/call/ret` 接入结构化 lifting。
4. 将 pipeline 改为 per-function 反编译，先输出入口函数和前若干高置信函数。
5. 加入栈变量基础恢复：`[rbp - n]`、`[rsp + n]`。
6. 加入最小 SSA pass：def-use、copy propagation、constant folding。
7. 重写 `decompile_stub` 为 `decompile_function`，旧函数作为兼容包装。

## 风险控制

- x64 指令语义庞大：先覆盖高频指令，未知指令降级为 `asm("...")`。
- 优化可能误删审计线索：所有副作用不明的语句默认保留。
- 类型推断容易过度自信：类型带置信度，输出 `unknown` 优先于错误类型。
- 混淆样本 CFG 复杂：结构化失败时保留 goto 和地址，避免伪造可读性。

## 完成定义

第一阶段完成后，工具应达到：
- 对常规 x64 函数能输出稳定 C-like 伪代码。
- 能恢复基本局部变量、参数、返回值、条件表达式。
- 能对失败区域给出可审计的降级输出。
- 每条关键伪代码能追溯到地址或基本块。
- 有测试和指标说明每次增强确实提高了反编译质量。
