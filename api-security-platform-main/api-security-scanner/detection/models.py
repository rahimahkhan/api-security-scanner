"""OFFLINE-ONLY model classes for the retired Layer-3 LSTM (torch).

Since 2026-12-04 nothing at serving time imports this module: Layer 3
serves a lightweight TF-IDF + logistic-regression response-body model
(detection/deep_learning.py loads models/response_body_model.pkl with
joblib; PyTorch is not a runtime dependency). The classes here are kept
solely so the offline comparison trainer
(ml_pipeline/train_response_lstm.py) can still build the LSTM when a
measurement needs it. Do NOT import this module from serving code —
importing it pulls in torch (~440 MB resident), which is what caused
the production memory pressure this replacement fixed.

History: these classes moved from training/ on 2026-11-27, when the LSTM
was the live Layer-3 model. The payload-text LSTM trainer is retired
(its train function raised SystemExit). (The Layer 3
reconstruction-error model was removed 2026-11-29; its class lived here
too, and its training step was removed from ml_pipeline/train_csic.py
the same day.)
"""
from typing import Dict, List

import torch
import torch.nn as nn


class PayloadLSTM(nn.Module):
    def __init__(self, vocab_size: int, embedding_dim: int = 32, hidden_dim: int = 64):
        super(PayloadLSTM, self).__init__()
        self.embedding = nn.Embedding(vocab_size, embedding_dim, padding_idx=0)
        self.lstm = nn.LSTM(embedding_dim, hidden_dim, batch_first=True)
        self.fc = nn.Linear(hidden_dim, 1)
        self.sigmoid = nn.Sigmoid()

    def forward(self, x):
        embedded = self.embedding(x)
        _, (hn, _) = self.lstm(embedded)
        output = self.fc(hn[-1])
        return self.sigmoid(output).squeeze(-1)


def build_char_vocab(payload_texts: List[str]) -> Dict[str, int]:
    vocab = {"<PAD>": 0, "<UNK>": 1}
    for text in payload_texts:
        for char in text:
            if char not in vocab:
                vocab[char] = len(vocab)
    return vocab


def encode_text(text: str, vocab: Dict[str, int]) -> List[int]:
    return [vocab.get(char, vocab["<UNK>"]) for char in text]
