# 贡献指南 / Contributing

欢迎贡献新样本，尤其是能绕过现有检测器的中文注入手法——基准越难越有价值。

## 添加样本

1. 攻击样本加到 `tools/build_dataset.py` 对应类别（手写样本优先，措辞族其次），
   正常样本加到 benign 列表；注意不要和已有样本重复。
2. 运行 `python3 tools/build_dataset.py` 重新生成 `data/*.jsonl`。
3. 运行测试：`PYTHONPATH=src python3 -m unittest discover -s tests`
4. 在 PR 说明里写清：样本类别、手法、能绕过哪个检测器（如有）。

## 原则

- 只收提示词注入检测相关样本，不收恶意软件、漏洞利用等内容。
- 正常样本要包含形近易误报文本（look-alikes），帮助压低误报率。
- 样本中的邮箱/地址一律用 example.com 等占位符，不放真实个人信息。
