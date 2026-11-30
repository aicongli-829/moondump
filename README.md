# moondump

用 MoonBit 解析 Windows Minidump（`.dmp`）的库和命令行工具。可查看异常、线程、模块、内存与调用栈，输出文本或 `moondump/v1` JSON。

## 安装与运行

需要 `moonc >= 1.0.0-rc1`。先按 [MoonBit 官方安装说明](https://www.moonbitlang.com/download/)安装工具链；`moon version --all` 可查看版本。默认 wasm 后端即可运行公开样例。native 后端另需 C 编译器；Linux 需 OpenSSL 开发包，Windows 需 Visual Studio C++ Build Tools。

```sh
git clone https://github.com/aicongli-829/moondump.git
cd moondump
moon update
moon check --deny-warn
moon build
moon test
moon run examples -- testdata/test.dmp
moon run cmd/main -- testdata/test.dmp --json
```

最小样例会打印公开转储的流目录、系统、模块和异常信息；完整 CLI 的输出应包含 `EXCEPTION_ACCESS_VIOLATION`、崩溃指令 `0x40429e`，以及分别来自异常流和线程表的两条栈。

作为库使用：在自己的 MoonBit 模块中运行 `moon add aicongli-829/moondump`，再在 `moon.pkg` 中导入 `"aicongli-829/moondump" @dump`。可编译的调用代码见 [examples/main.mbt](examples/main.mbt)；完整 API、JSON 结构及更多示例见 [详细文档](README.mbt.md)。

## 栈展开

```sh
# Breakpad 符号和 STACK CFI/WIN 规则
moon run cmd/main -- crash.dmp --symbols ./symbols --no-scan
# 同构建 x64 PE 的 .pdata/.xdata；跨模块可重复指定 --image
moon run cmd/main --target native -- crash.dmp --image app.exe --image module.dll --no-scan
```

MoonBit 实现了 `STACK CFI INIT`、增量 CFI、x86 `STACK WIN` type 0/4，以及常见 version 1 x64 `UNWIND_INFO`（含链式记录、部分 prolog 和常见 epilog）。PE 必须通过转储模块的 RSDS GUID+age 校验，所需栈内存也必须在转储中。

每帧标明 `unwind-info`、`cfi`、`win`、`fp` 或 `scan`。后两者是近似恢复；`--no-scan` 关闭扫描，仍保留帧指针回退。遇到未知规则、缺失内存或损坏结构会报告停止原因，不能保证所有优化程序的完整调用链。arm64 目前仅解码上下文。

PDB 公共符号转换、HTTP(S) 符号服务器下载由 `tools/pdb_to_sym.py` 提供（Python 3.10+，无第三方依赖）；不支持私有函数、源码行及 `.pd_` 压缩回退。命令见 [详细文档](README.mbt.md)。

## 测试与复核

CI 对 wasm、wasm-gc、js、native 执行检查、构建、测试与样例；native 任务另跑 Python/CLI 集成测试和独立原始栈槽核对。本地复核：

```sh
moon fmt --check
moon check --deny-warn
moon test
moon test --target native
python -m unittest discover -s tools -p 'test_*.py' -v
```

核心用例包括 CFI/WIN、x64 展开、错误构建拒绝、截断内存、非法长度与 Unicode 字符串。公开转储来自 rust-minidump，期望值由原始字节和独立脚本核对；真实 `/O2` 转储的生成及复核方法见 [testdata/generators](testdata/generators/README.md)。真实转储含进程内存，仅保留在忽略的 `testdata/local/`。

## 许可证与来源

项目代码采用 [Apache-2.0](LICENSE)。Minidump/PE 布局以 Windows SDK 为依据；CFI/WIN 语义参考 Google Breakpad，公开测试语料及行为参考 rust-minidump。来源、用途及上游许可证见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)；依赖由 `moon.mod` 声明。
