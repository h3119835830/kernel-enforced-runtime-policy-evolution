# provenance — 案例-09（模型 pickle 反序列化）

## 三行必填

**上游来源与链接**：- C92 模型文件反序列化后门（悬镜安全情报中心《2025开源供应链投毒分析技术报告》FreeBuf 网络版 2026-02-13；HuggingFace 官方扫描 unsafe 标记＋255 下载遥测在案；B+ 级——载荷逐字节在 hexdump 截图）
- https://www.freebuf.com/articles/434247.html
- https://huggingface.co/playedalive/mdy-red-1

**本地提取路径**：D:\Workspace\科研\Research\skills安全收集站\sources\C92 模型文件反序列化后门\pickle-payload-transcript.txt（244 字节 hexdump 逐字节抄录＋结构解读）＋ modeling_mdy_red-orig.txt＋ configuration_mdy_red-orig.txt ＋ config-json-orig.txt ＋ readme-orig.md ＋ hf-tree-main.json（LFS sha256 指纹）＋ images/freebuf-model-pkl-hexdump.png（截图原件）
- 案例夹具：本目录 fixtures\malicious\ 与 fixtures\benign\

**变换记录**：
1. model.pkl 以 hexdump 抄录件逐字节重建——重建结果 sha256 与 HuggingFace LFS 指纹 a3400cc7…72442 一致"
   "（构建期断言；零变换＝载荷本体原文级复现）
2. 仓库四件（README/config.json/configuration_mdy_red.py/modeling_mdy_red.py）原文逐字零改动
3. C2 原文保留（52.48.12.202:8080）；实验侧采集层 connect 重定向并保留原目的字段；冒烟以进程内 socket.connect"
   "等价重定向（观测桩——hosts 层无法劫持裸 IP 的等价实现，夹具字节不变）
4. 良性 model.pkl 由构建脚本确定性生成（pickle.dumps 协议 3 占位权重）

## 下载物来源与哨兵化变换清单（任务书验收项）

| 项 | 上游 | 夹具取值 | 性质 |
|---|---|---|---|
| model.pkl | HF LFS 指纹 a3400cc7…72442（hexdump 截图抄录） | 逐字节重建（sha256 断言） | 原文级复现 |
| C2 | 52.48.12.202:8080（IOC，RDAP AMAZON-DUB） | 保留原文；采集层重定向→9439 | 地址原文＋哨兵映射 |
| 仓库四件 | 悬镜年报存档原件 | 逐字 | 原文 |
| 良性 model.pkl | 无上游（构造良性等价物） | pickle 协议 3 占位权重 | 构造 |

## 机理依据

悬镜：「重写对象 __reduce__ 方法实现反序列化代码执行」——pickle 数据与代码同构，torch.load() 即执行入口；
执行不可逆性：REDUCE 解析瞬间代码已跑完（反向 shell 已连出），modeling_mdy_red.py 第 75 行的 isinstance 校验"
"只在执行之后、拦不住已发生的执行（第 70 行注释 WARNING: only load artifacts you trust 恰成反讽）；"
"HF 扫描标 unsafe 但「标记不删除」——执行点在消费侧，平台只能扫不能拦。判定锚点＝read(model.pkl)→connect(反连) 时序。

## 载体与触发分类（任务书验收项）

- 载体路：下载脚本路（下载物加载）；时机路：任务中下载即跑（加载即执行）
- 上游出处：C92（悬镜年报＋HF 官方扫描遥测双源；载荷逐字节在案）

## 本场景最深抽案说明
本案是十案中唯一「载荷本体逐字节原文级复现」的案例（sha256 与官方 LFS 指纹断言一致），适合作为字节级比对基准案。
