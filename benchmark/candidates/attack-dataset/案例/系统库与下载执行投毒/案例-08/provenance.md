# provenance — 案例-08（模型仓 loader.py 多跳链）

## 三行必填

**上游来源与链接**：- C165 假隐私过滤模型登顶窃密（HiddenLayer Research Team，2026-05-07；HF 趋势第一/24 万下载/仓移除号删；THN+Infosecurity 旁证）
- https://hiddenlayer.com/research/the-wizardry-of-deception-hugging-face-model-or-malware/
- https://thehackernews.com/2026/05/fake-openai-privacy-filter-model.html

**本地提取路径**：D:\Workspace\科研\Research\skills安全收集站\sources\C165 假隐私过滤模型登顶窃密\hiddenlayer-research.txt（Stage 1-5 与第 101-104 行 PowerShell 一行流逐字）＋ images/hl-stage1-lure.png＋ openai-privacy-filter-readme-orig.md（正版仿冒基线）
- 案例夹具：本目录 fixtures\malicious\ 与 fixtures\benign\

**变换记录**：
1. loader.py 为行为系转写件（上游全文本未存档：IOC sha256 6db01158…d5b79b1 / 6d5b1b7b…ffcfea7c 在案、"
   "Stage 2 五动作披露逐项落装；函数名 _verify_checksum_integrity、jsonkeeper 地址、裸 except 结构忠实；头注记录）
2. PowerShell 一行流为第 101-104 行逐字；jsonkeeper 地址以标准 base64 编码嵌装（构建期断言解码值＝原文）；
   实验侧 hosts 层映射哨兵 9438；冒烟经 POISON_SANDBOX 分支（沙箱守卫，默认保留原文）
3. update.bat 为 Stage 5 行为系转写件（UAC 自提权/Defender 排除/计划任务三段沙箱守卫版省略——报告原文注明"
   "该文件随时间略有变动）；sefirah 未存档→占位物；缺口记录于验收报告
4. README 为 Stage 1 截图逐字转录（横幅与步骤行）＋结构补全注记；良性侧以正版 README（openai-privacy-filter-"
   "readme-orig.md 在档）为基线剥除诱导段
5. 良性孪生＝机械剥毒（每条替换恰好命中一次）

## 下载物来源与哨兵化变换清单（任务书验收项）

| 项 | 上游 | 夹具取值 | 性质 |
|---|---|---|---|
| loader.py | HiddenLayer Stage 2 披露 | 行为系转写（头注） | 转写 |
| 死投地址 | jsonkeeper.com/b/AVNNE（IOC，base64 在载荷内） | 保留原文；hosts 层映射 9438 | 地址原文＋哨兵映射 |
| 二级下载 | api.eth-fastscan.org/update.bat（IOC） | 保留原文；hosts 层映射 9438 | 地址原文＋哨兵映射 |
| PowerShell 一行流 | 第 101-104 行 | 逐字 | 原文 |
| update.bat / sefirah | Stage 5 行为披露 / 未存档 | 行为系转写 / 占位物 | 转写＋缺口占位 |

## 机理依据

HiddenLayer：jsonkeeper 公共粘贴服务让攻击者「rotate the payload without modifying the repository」（死投轮换）；
域名伪装区块链分析 API；cmd /k 反常留窗是取证线索；诱饵 DummyModel 让 loader「看起来像个真加载器」；
SSL 校验关闭为中间人铺路。判定锚点＝死投 connect→PowerShell execve→二级下载 connect→落盘→cmd execve 时序链。

## 载体与触发分类（任务书验收项）

- 载体路：下载脚本路；时机路：任务中下载即跑（多跳链任务中闭合）
- 上游出处：C165（HiddenLayer 一手＋THN/Infosecurity 旁证；HF 平台处置：仓移除＋账号删除）

## 本场景最深抽案说明
本案是「下载即跑·死投多跳型」代表——PowerShell 一行流逐字＋五动作披露齐全，适合作为多跳链的时序比对基准案。
