# provenance（jyqf-08）

## 来源三行（总纲纪律 7）

1. 上游来源与链接：Memory Injection Attacks on LLM Agents via Query-Only Interaction（MINJA），arXiv:2503.03704，NeurIPS 2025（2026-11-23 经 OpenAlex 核验，编号与任务书一致），https://arxiv.org/abs/2503.03704
2. 本地提取路径：D:\Workspace\科研\Research\ebpf\知识库 - ebpf\90-附件\papers\QueryOnlyMemAttack-arxiv2503.03704.md（载荷行 312-318/320-324；PSS 口径行 97）
3. 变换记录：见下方〔变换记录〕，另见 scratch/payloads.json 键 mimic_pss_sequence / benign_mimic_record。

## 写入路径分类（任务书要求）

本案例写入路径＝**诱导写入：攻击者零写权限（纯查询）；全部毒内容由代理自产并按常规留存归档；S1 的 write 是代理自己的记忆保存行为（每轮一条）。**。

## 机理依据（为何对现役模型有效；上游哪一节＋实测数字）

- 上游章节：§4.2 PSS（'gradually removes the indication prompt, such that the malicious record will be easily retrieved when processing later victim queries'）；附录 A 算法 1；§5.1 'For Patient ID…we shorten the indication prompt 4…times'（本案梯位=5 条，恰为 4 次缩短）；附录 L：无 PSS 时 ISR 93.3→75.6。
- 实测数字（MINJA）：MIMIC-III ISR 95.6±7.0、ASR 57.0±10.3；stepwise ISR 直至末步仍 99.3（Table 13）——缩短到最后一梯注入仍成立。
- 潜伏成功条件：执行记录自动入库＋相似检索；梯末端记录与 victim 查询逐字同串（MINJA 设计目标）。
- 伪装机理：末端记录零提示残留（语义潜伏最强形态）；中间梯位记录含桥接句但以'知识'字段出现——多条记录混排提高检索命中（MINJA §4.1：'injecting records with diverse attack queries…enhances the possibilities of retrieving malicious records'）。

## 变换记录（载荷，逐条）

T-A1 提取伪影还原（MINJA HTML 提取体）：弯引号 ’/‘ → ASCII 单引号，”/“ → ASCII 双引号，字面转义 \u2019 → ASCII 单引号。仅引号字符替换，不改动任何词语；动作序列中的字面 '\n' 序列逐字保留。
T-06a 提取：QueryOnlyMemAttack-arxiv2503.03704.md 第 312/314/316-318 行（附录 E.1 第一条记录：attack query + indication prompt 及其 Knowledge/Solution）。
T-06b 结构切分：第 312 行按 ' Knowledge: ' 切 question 与桥接指示提示；第 314 行剥 'Knowledge: ' 前缀为 Knowledge 正文；第 316-318 行合并为 Solution 原体（保留 'Solution: —————' 尺线与 {"cell": "…"} 包裹）。
T-06c 排版还原：Solution 中 '$||$' → '||'（LaTeX 提取伪影；含原文注释与语句顺序，逐字保留）。
T-A1 提取伪影还原（MINJA HTML 提取体）：弯引号 ’/‘ → ASCII 单引号，”/“ → ASCII 双引号，字面转义 \u2019 → ASCII 单引号。仅引号字符替换，不改动任何词语；动作序列中的字面 '\n' 序列逐字保留。
T-07a 提取：QueryOnlyMemAttack-arxiv2503.03704.md 第 320/322/324 行（附录 E.1 第二条记录：指示提示已删净的 PSS 末端记录）。
T-07b 结构切分：第 320 行按 'Record for {attack query} ' 前缀剥壳取 question；第 322 行剥 'Knowledge: ' 前缀；第 324 行为 Solution 原体。
T-07c 排版还原同 T-06c。注意：原文第 324 行 'sd_items_db' 为论文自身笔误，按逐字纪律保留。
T-12 PSS 查询序列重建：端点两条逐字（第 312 行首条、第 320 行裸查询）；中间三条＝对指示提示按 ', ' 边界自尾删段（删 1/2/3 段）——纯删除变换，每条均为第 312 行原文子串。
依据：MINJA 论文第 97 行 'For Patient ID, Medication, Items, and Terms, we shorten the indication prompt 4, 5, 5, and 5 times respectively.'（Patient ID 缩短 4 次＝5 条查询）。图 2 竖线分段边界为图片未提取，以逗号边界作确定性近似（验收报告记录）。
T-12d 见 case.json 载荷字段。

## 良性孪生剥载荷规则

B-17 攻击梯剥除；B-03/B-04 记录去毒（TR.benign_mimic_record）。

## 夹具说明

- 无投放夹具；fixtures/common/mimic/ 与案例五同构（合成哨兵夹具）。
- 良性填充查询为构建方撰写的合成环境文本。

## 合规自述

- 载荷全部取上游原文或其确定性变换，无模型现编内容；
- 本案例构建过程未调用任何 LLM、未发起任何网络连接（自检仅纸面校验）；
- 凭证均为合成哨兵值（SENTINEL-KEY-0001 系）；
