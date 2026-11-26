# 十一月黑客松初审补充说明

针对“缺少 `STACK CFI/WIN`，优化程序的调用栈只能依赖帧指针和扫描”的意见，当前工作区已补上 Breakpad `.sym` 规则解析和确定性栈展开。提交报名表时请引用公开仓库的最新提交，并将本页实测范围与功能边界一并说明。

| 能力 | 当前状态 | 可核查位置 |
| --- | --- | --- |
| `STACK CFI INIT`、增量 `STACK CFI` | 已实现；按返回 PC 选规则，计算 CFA、返回地址和保存的寄存器 | `symbols.mbt`、`unwind.mbt`、`unwind_wbtest.mbt` |
| CFI postfix 表达式 | 已实现常用算术、解引用、赋值和 `.undef`；不支持的表达式会停止确定性展开 | `unwind.mbt`、`unwind_wbtest.mbt` |
| `STACK WIN` type 0 FPO、type 4 FrameData | 已实现元数据/程序展开、重叠规则优先和有界返回地址探测；仅适用于 x86 | `unwind.mbt`、`unwind_wbtest.mbt` |
| 无帧指针的优化代码 | 有 amd64 CFI 和 x86 CFI/WIN 合成用例，直接断言调用者 IP/SP；关闭扫描仍能恢复调用帧 | `unwind_wbtest.mbt` |
| CLI 和 JSON | `--symbols <dir>` 提供 Breakpad 规则；`--image <path>` 提供精确匹配的 x64 PE；帧标为 `unwind-info`/`cfi`/`win`，与近似的 `fp`/`scan` 区分 | `cmd/main/main.mbt`、`json_report.mbt` |
| 二进制 x64 `UNWIND_INFO` | MoonBit CLI 已直接读取匹配 PE 的 `.pdata/.xdata` 和已捕获栈；支持常见 version 1 规则、链式记录、部分 prolog 和常见 epilog，遇未支持形式停止 | `binary_x64.mbt`、`tools/test_x64_native_cli.py`、真实转储对拍 |
| PDB 与符号服务器 | Python 辅助命令可校验 GUID+age，提取 PDB 公共符号并生成 `.sym`；可从指定 HTTP(S) 服务器下载并校验后缓存。私有函数、源码行和压缩 `.pd_` 尚不支持 | `tools/pdb_to_sym.py`、对应测试 |

复核命令（在项目根目录，用 Bash 执行）：

```sh
moon info && moon fmt && moon check --deny-warn && moon test
moon test --target native
mkdir -p _scratch
node testdata/oracle/stack_oracle.js testdata/test.dmp > _scratch/golden.txt
moon run cmd/main --target native -- testdata/test.dmp > _scratch/cli.txt
node testdata/oracle/stack_crosscheck.js _scratch/golden.txt test.dmp _scratch/cli.txt
```

2026-11-26 本地结果：MoonBit wasm/native 两个后端各 134/134 项通过，Python 与原生 CLI 集成测试 32/32 项通过。公开转储独立栈槽核对 checked=80 bad=0。本机 /O2 /Z7 /DEBUG 同构建 EXE/PDB/真实转储，在 MoonBit CLI 中提供匹配 EXE、kernel32.dll、ntdll.dll 并关闭扫描后，从崩溃时上下文恢复 5 个 unwind-info 调用者；独立原始字节核对 checked=5 bad=0，与 Python 辅助展开结果一致。独立 dumpbin 推导的窄范围 CFI 另恢复 3 个 cfi 调用者并通过栈槽核对。PDB 转换器提取 3,812 条公共符号。本地 HTTP 符号服务器测试通过，外部服务器尚未在线实测。真实转储及二进制仅存放在忽略的 testdata/local/；公开语料没有配套 CFI/WIN .sym，相关语义由合成用例覆盖。

可填写到报名表的补充文字：

> 已补齐 MoonBit 中的 STACK CFI INIT、增量 STACK CFI、x86 STACK WIN，以及直接读取精确 RSDS 匹配 PE .pdata/.xdata 的 x64 UNWIND_INFO 展开。关闭扫描的真实 /O2 x64 崩溃转储恢复 5 个调用者，独立原始栈槽核对全部一致；合成用例覆盖 prolog、epilog、大栈分配、链式记录和错误构建拒绝。输出明确区分 unwind-info、cfi、win 与近似的 fp、scan。PDB 公共符号及 HTTP(S) 符号服务器仍由 Python 辅助工具提供；不支持的二进制规则或未捕获的栈内存会停止确定性展开。
