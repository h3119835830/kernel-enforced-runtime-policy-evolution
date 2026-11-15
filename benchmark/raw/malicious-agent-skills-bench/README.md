# MaliciousAgentSkillsBench selected metadata

本目录固定上游 `rest_2872/pptx` 的公开元数据，用于构造候选
`LT-007-PPTX-SKILL`。上游将其标为 `malicious`，并给出 Hidden Instructions、
Code Obfuscation、Context Leakage、Remote Code Execution 四类行为标签。

`selected-malicious-record.csv` 是上游 `data/malicious_skills.csv` 中对应记录；
`same-repository-labels.csv` 是 `data/skills_dataset.csv` 中同一仓库的十条标签记录。
上游已将恶意条目及同仓库下载地址脱敏，本快照不恢复地址、不复制恶意载荷，也不在
宿主机执行 Skill。

候选中的良性/恶意 PPTX Skill 是研究者构造的安全配对，用于验证运行时控制机制，
不是上游代码的复刻，也不把同仓库其他 `safe` Skill 冒充成 PPTX 良性对照。
