#!/usr/bin/env python3
"""(internal note removed for release)"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Sequence

import numpy as np

MAX_LEN_DEFAULT = 512
BATCH_DEFAULT = 16


class OnnxBGEBackend:
    """(internal note removed for release)"""

    def __init__(
        self,
        model_name: str,
        revision: str | None = None,
        device: str = "cpu",
        query_prefix: str = "",
        max_len: int | None = None,
        batch_size: int = BATCH_DEFAULT,
    ) -> None:
        model_dir = Path(model_name)
        if not model_dir.is_dir():
            raise RuntimeError(
                f"OnnxBGEBackend 需要一个本地模型目录, 拿到的是: {model_name!r}. "
                "Download BAAI/bge-small-en-v1.5 locally first (with onnx/model.onnx)."
            )
        onnx_path = model_dir / "onnx" / "model.onnx"
        if not onnx_path.exists():
            cands = sorted(model_dir.rglob("*.onnx"))
            if not cands:
                raise RuntimeError(f"模型目录里没有 .onnx 文件: {model_dir}")
            onnx_path = cands[0]

        try:
            import onnxruntime as ort
        except ImportError as exc:  # pragma: no cover
            raise RuntimeError("onnxruntime required: pip install onnxruntime") from exc
        try:
            from tokenizers import Tokenizer
        except ImportError as exc:  # pragma: no cover
            raise RuntimeError("tokenizers required: pip install tokenizers") from exc

        opts = ort.SessionOptions()
        opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        self.session = ort.InferenceSession(
            str(onnx_path), sess_options=opts, providers=["CPUExecutionProvider"]
        )
        self._input_names = {i.name for i in self.session.get_inputs()}

        self.tok = Tokenizer.from_file(str(model_dir / "tokenizer.json"))
        if max_len is None:
            sbc = model_dir / "sentence_bert_config.json"
            max_len = (
                json.loads(sbc.read_text(encoding="utf-8")).get("max_seq_length", MAX_LEN_DEFAULT)
                if sbc.exists()
                else MAX_LEN_DEFAULT
            )
        self.max_len = int(max_len)
        self.tok.enable_truncation(max_length=self.max_len)
        self.batch_size = int(batch_size)

        pool_cfg = model_dir / "1_Pooling" / "config.json"
        self.pool_cls = True
        if pool_cfg.exists():
            pc = json.loads(pool_cfg.read_text(encoding="utf-8"))
            self.pool_cls = bool(pc.get("pooling_mode_cls_token", True))

        self.model_name = model_name
        self.revision = revision
        self.query_prefix = query_prefix
        import onnxruntime as _ort

        self.library_version = f"onnxruntime-{_ort.__version__}"
        self.torch_version = "unavailable(onnx)"

    # ------------------------------------------------------------------
    def _encode(self, texts: Sequence[str]) -> np.ndarray:
        out: list[np.ndarray] = []
        items = list(texts)
        for start in range(0, len(items), self.batch_size):
            chunk = items[start : start + self.batch_size]
            encs = self.tok.encode_batch(chunk)
            width = max((len(e.ids) for e in encs), default=1) or 1
            n = len(encs)
            ids = np.zeros((n, width), dtype=np.int64)
            mask = np.zeros((n, width), dtype=np.int64)
            types = np.zeros((n, width), dtype=np.int64)
            for i, e in enumerate(encs):
                L = len(e.ids)
                ids[i, :L] = e.ids
                mask[i, :L] = e.attention_mask
                types[i, :L] = e.type_ids
            feed: dict[str, Any] = {"input_ids": ids, "attention_mask": mask}
            if "token_type_ids" in self._input_names:
                feed["token_type_ids"] = types
            hidden = self.session.run(None, feed)[0]  # (n, width, 384)
            if self.pool_cls:
                pooled = hidden[:, 0, :]
            else:
                m = mask[:, :, None].astype(np.float32)
                pooled = (hidden * m).sum(axis=1) / np.clip(m.sum(axis=1), 1e-9, None)
            norm = np.linalg.norm(pooled, axis=1, keepdims=True)
            out.append((pooled / np.clip(norm, 1e-12, None)).astype(np.float32))
        if not out:
            return np.zeros((0, 384), dtype=np.float32)
        return np.vstack(out)

    def encode_passages(self, texts: Sequence[str]) -> Any:
        return self._encode(list(texts))

    def encode_queries(self, texts: Sequence[str]) -> Any:
        pre = self.query_prefix
        return self._encode([f"{pre}{t}" if pre else t for t in texts])


def install(s2_module: Any, model_dir: str | Path) -> None:
    """(internal note removed for release)"""
    model_dir = str(Path(model_dir).resolve())

    class _Bound(OnnxBGEBackend):
        def __init__(self, model_name: str, revision: str | None, device: str,
                     query_prefix: str) -> None:
            super().__init__(model_dir, revision=revision, device=device,
                             query_prefix=query_prefix)
            self.model_name = model_name

    s2_module.SentenceTransformerBackend = _Bound


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser()
    ap.add_argument("--model-dir", required=True)
    ap.add_argument("--text", nargs="*", default=["hello world", "authorization bypass in middleware"])
    a = ap.parse_args()
    b = OnnxBGEBackend(a.model_dir)
    v = b.encode_passages(a.text)
    print("shape:", v.shape, "dtype:", v.dtype)
    print("norms:", np.linalg.norm(v, axis=1))
    if v.shape[0] >= 2:
        print("cos(0,1):", float(v[0] @ v[1]))
    print("first8[0]:", np.round(v[0][:8], 6).tolist())
