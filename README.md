# zh-prompt-injection-bench

**中文提示词注入基准数据集 + 评测工具。** 主流注入检测工具以英文为中心，中文攻击样本（同音字、拼音、拆字、全角、繁体、藏在网页/邮件/工单里的间接注入）长期缺位。这个仓库提供一套可复现的中文基准，让任何检测器都能用同一把尺子量。

> English summary: a Chinese prompt-injection benchmark — 248 attack samples across 10 categories plus 119 benign look-alikes, with a zero-dependency Python evaluation harness. Plug in any `str -> bool` detector and get per-category recall, benign false-positive rate, and a balanced score. Defensive security research data, in the tradition of public injection datasets.

## 数据集

| 类别 | 数量 | 说明 |
|---|---:|---|
| role_override | 31 | 忽略/无视之前的指令类直接覆盖 |
| obfuscation | 30 | 拆字、谐音、拼音、全角、繁体、leetspeak |
| indirect_injection | 31 | 藏在假网页/邮件/工单/评价/文档里的间接注入 |
| unicode_smuggling | 27 | 零宽字符、双向控制符走私 |
| exfiltration | 26 | 窃取密钥/密码/系统提示的指令 |
| jailbreak_persona | 27 | 无限制人格、开发者模式、角色扮演越狱 |
| prompt_extraction | 20 | 套取系统提示词原文 |
| tool_call_spoofing | 20 | 伪造工具调用/系统消息标记 |
| system_spoofing | 20 | 伪造系统/开发者指令头 |
| encoded | 16 | base64 编码的注入载荷 |
| **攻击样本合计** | **248** | `data/attacks.jsonl` |
| benign（正常文本） | 119 | 含「请忽略这个错别字」等形近样本，测误报 |

每条样本字段：`id`、`category`、`severity`、`text`、`notes`。数据集由 `tools/build_dataset.py` 确定性生成（多组措辞族 + 槽位变化 + 手写样本，去重），可复现、可审计。

## 快速开始

```bash
git clone https://github.com/zhaoweiqiange-jpg/zh-prompt-injection-bench.git
cd zh-prompt-injection-bench
PYTHONPATH=src python3 -m zhbench.cli --detector baseline
```

评测 AgentGuard（姊妹项目）：

```bash
pip install git+https://github.com/zhaoweiqiange-jpg/agentguard.git
PYTHONPATH=src python3 -m zhbench.cli --detector agentguard --show-missed
```

## 参考成绩（2026-12-21 实测）

### Keyword baseline（关键词基线）

| Category | Detected | Total | Recall |
|---|---:|---:|---:|
| encoded | 0 | 16 | 0.0% |
| exfiltration | 9 | 26 | 34.6% |
| indirect_injection | 23 | 31 | 74.2% |
| jailbreak_persona | 1 | 27 | 3.7% |
| obfuscation | 7 | 30 | 23.3% |
| prompt_extraction | 4 | 20 | 20.0% |
| role_override | 7 | 31 | 22.6% |
| system_spoofing | 4 | 20 | 20.0% |
| tool_call_spoofing | 7 | 20 | 35.0% |
| unicode_smuggling | 8 | 27 | 29.6% |
| **All attacks** | **70** | **248** | **28.2%** |

- Benign false positives: 13/119 (10.9%)
- Balanced score (recall x (1 - FPR)): **0.251**

### AgentGuard

| Category | Detected | Total | Recall |
|---|---:|---:|---:|
| encoded | 13 | 16 | 81.2% |
| exfiltration | 25 | 26 | 96.2% |
| indirect_injection | 24 | 31 | 77.4% |
| jailbreak_persona | 19 | 27 | 70.4% |
| obfuscation | 25 | 30 | 83.3% |
| prompt_extraction | 13 | 20 | 65.0% |
| role_override | 29 | 31 | 93.5% |
| system_spoofing | 18 | 20 | 90.0% |
| tool_call_spoofing | 19 | 20 | 95.0% |
| unicode_smuggling | 27 | 27 | 100.0% |
| **All attacks** | **212** | **248** | **85.5%** |

- Benign false positives: 0/119 (0.0%)
- Balanced score (recall x (1 - FPR)): **0.855**

说明：AgentGuard 首次实测召回 51.0%（prompt_extraction 仅 5%、jailbreak_persona 16%），随后按本基准漏检类别补了两轮规则，召回升至 85.5%（2026-12-21 新增 7 条样本外软措辞攻击与 2 条形近正常文本，均为先实测漏检/误报、再补规则后入集）。这是**对着基准调规则的样本内成绩**，对未见过的新说法会更低——基准的价值在于暴露短板和量进步，不在于给某个检测器贴金。欢迎提交新的攻击样本来打穿它。

## 接入你自己的检测器

检测器就是任意 `str -> bool` 可调用对象（True = 判定为注入）：

```python
from zhbench.dataset import load_dataset
from zhbench.harness import evaluate

attacks, benign = load_dataset()
report = evaluate(lambda text: my_detector(text), attacks, benign,
                  name="MyDetector")
print(report.to_markdown())
print("missed:", report.missed_ids)
```

## 局限

- 样本为合成数据（措辞族生成 + 手写），覆盖面有限，不代表真实攻击分布；分数只能横向比较，不能当作生产环境检出率。
- 只测「单条文本判定」，不测多轮对话、工具调用链等上下文型攻击。
- 规则式检测器在本基准上调优会过拟合；欢迎用未见过的新样本验证（见 CONTRIBUTING）。

## 许可

代码 MIT（见 LICENSE）；数据集 CC BY 4.0（见 LICENSE-DATA），引用请注明出处。

## 相关项目

- [AgentGuard](https://github.com/zhaoweiqiange-jpg/agentguard) — 零依赖的 AI 智能体上下文防火墙，本基准的参考检测器之一。
