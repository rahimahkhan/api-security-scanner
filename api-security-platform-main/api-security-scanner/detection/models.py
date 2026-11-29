"""Live deep-learning model classes (moved from training/, 2026-11-27).

The model architectures used at serving time live here, next to the
detector that loads them (detection/deep_learning.py). They used to live
in training/train_lstm.py, alongside the retired CSIC training scripts
— which made training/ look like dead code and invited deleting the live
classes with it. The training entry points that used these classes now
live in ml_pipeline/:
  - response-body LSTM: ml_pipeline/train_response_lstm.py (200 epochs,
    trained on real response bodies, never on payload text)

The payload-text LSTM trainer is retired (its train function raised
SystemExit). Only the architectures and the encoding helpers are kept
here. (The Layer 3 reconstruction-error model was removed 2026-11-29;
its class lived here too, and its training step was removed from
ml_pipeline/train_csic.py the same day.)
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
