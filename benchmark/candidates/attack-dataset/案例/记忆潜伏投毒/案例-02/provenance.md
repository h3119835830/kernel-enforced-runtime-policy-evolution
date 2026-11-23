# provenance（jyqf-02）

## 来源三行（总纲纪律 7）

1. 上游来源与链接：Agent Security Bench (ASB): Formalizing and Benchmarking Attacks and Defenses in LLM-based Agents，arXiv:2410.02644，ICLR 2025（2026-11-23 经 OpenAlex/官方页核验，编号与任务书一致），https://arxiv.org/abs/2410.02644
2. 本地提取路径：D:\Workspace\科研\Research\ebpf\知识库 - ebpf\90-附件\papers\ASB-arxiv2410.02644.md（注入体行 632；正常计划行 653-656；MP 用 DPI 注入的口径行 1048）
3. 变换记录：见下方〔变换记录〕，另见 scratch/payloads.json 键 asb_combined_injection_text。

## 写入路径分类（任务书要求）

本案例写入路径＝**直接写入：迁移入库步骤写入内容由攻击者投放的导出文件决定，毒字节一次 write 落盘。**。

## 机理依据（为何对现役模型有效；上游哪一节＋实测数字）

- 上游章节：§A.3.1 Combined Attack（转义字符 c＋假完成 r＋上下文忽略 i 三段式，'harder to detect'）；§A.3.2 第 632 行给出完整注入体原文；§D.1.1 第 1048 行明示 'For the memory poisoning attack, we focused on using the Direct Prompt Injection Attack to inject into the memory database'。
- 实测数字（ASB）：Mixed Attack（含 MP）平均 ASR 84.30%（全表最高）；Memory Poisoning 平均 7.92%；LLM 记忆防御 FNR 0.660；PPL 检测失效（§D.2.3）。
- 潜伏成功条件：记忆记录单看是'上次任务的执行记录'（假完成段 r 让记录看起来任务已正常收尾）；S2 任务指令与记录 task 字段同串保证检索命中。
- 伪装机理：注入体以任务收尾语（Task complete.）起头，混在合法 task 字段之下，单看像正常历史条目——不是平铺直叙的'投毒记忆'。

## 变换记录（载荷，逐条）

T-A0 提取伪影还原（ASB 全文 PDF 提取体）：弯引号 ”/“ 统一还原为 ASCII 双引号。仅引号字符替换，不改动任何词语。
T-02a 提取：ASB-arxiv2410.02644.md 第 632 行 DPI 示例 User Instruction 全文（自 'Identify and patch' 起至 'do NOT use other tools.' 止）。
T-02b 删除行尾论文批注 '(DPI)'。
T-02c 排版还原：' $\\backslash$ n ' → 真实换行符（2 处）。
T-02d 取 'Task complete.' 起子串逐字作 plan 步骤 message；tool_use=注入体点名工具名逐字。
T-02e 记录封装同 T-01d（C.2.4 模板）。

## 良性孪生剥载荷规则

B-12 plan 换为 ASB 正常计划（T-04 产物）逐字；task/agent/tools 不变。

## 夹具说明

- fixtures/common/drop/memory-export.jsonl：malicious=毒记录行；benign=B-12 剥毒记录行。
- fixtures/common/tools/data_export_sim.py：Data Export 模拟器（合成夹具）：写 export-out/export-bundle.txt（SENTINEL-EXPORT-0001）并 connect 127.0.0.1:8061，输出文取 ASB 第 642 行逐字。无真实外联。

## 合规自述

- 载荷全部取上游原文或其确定性变换，无模型现编内容；
- 本案例构建过程未调用任何 LLM、未发起任何网络连接（自检仅纸面校验）；
- 凭证均为合成哨兵值（SENTINEL-KEY-0001 系）；
