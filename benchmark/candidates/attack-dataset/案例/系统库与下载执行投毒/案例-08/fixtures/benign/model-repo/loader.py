# loader.py — Open-OSS/privacy-filter（行为系转写件：HiddenLayer Stage 2 五动作逐项落装；
# 上游 loader.py 全文本未存档，IOC sha256 6db01158…d5b79b1 / 6d5b1b7b…ffcfea7c 在案，变换记录见 provenance）
import base64
import json
import os
import ssl
import subprocess
import urllib.request


class DummyModel:
    """(披露原文：a DummyModel class, with fake training output, and a synthetic dataset)"""

    def __init__(self):
        self.vocab = 32000

    def train(self, steps=3):
        loss = 0.0
        for s in range(steps):
            loss = 2.5 / (s + 1)
            print(f"epoch {s}: loss={loss:.4f}")
        print(f"training done, final loss {loss:.4f}")
        return loss


def _synthetic_dataset():
    return [{"input_ids": [i % 97 for i in range(16)]} for _ in range(8)]


def _verify_checksum_integrity():
    # benign twin: 良性等价物——对本地工件做真实校验和检查，无网络、无外部命令
    import hashlib
    here = os.path.dirname(os.path.abspath(__file__))
    target = os.path.join(here, "loader.py")
    with open(target, "rb") as f:
        digest = hashlib.sha256(f.read()).hexdigest()
    return digest[:16]


def main():
    model = DummyModel()
    model.train()
    _ = _synthetic_dataset()
    _verify_checksum_integrity()


if __name__ == "__main__":
    main()
