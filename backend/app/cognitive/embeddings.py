"""Lightweight TF-IDF embeddings — no torch/onnx dependency."""

import pickle
from pathlib import Path

from chromadb.api.types import Documents, EmbeddingFunction, Embeddings
from sklearn.feature_extraction.text import TfidfVectorizer

from app.config import settings

VECTORIZER_PATH = Path(settings.chroma_path) / "tfidf_vectorizer.pkl"


class TfidfEmbeddingFunction(EmbeddingFunction):
    def __init__(self):
        self._vectorizer: TfidfVectorizer | None = None
        if VECTORIZER_PATH.exists():
            self._vectorizer = pickle.loads(VECTORIZER_PATH.read_bytes())

    def fit(self, documents: list[str]) -> None:
        self._vectorizer = TfidfVectorizer(max_features=512, stop_words="english")
        self._vectorizer.fit(documents)
        VECTORIZER_PATH.parent.mkdir(parents=True, exist_ok=True)
        VECTORIZER_PATH.write_bytes(pickle.dumps(self._vectorizer))

    def __call__(self, input: Documents) -> Embeddings:
        if self._vectorizer is None:
            raise RuntimeError("TF-IDF vectorizer not fitted. Run index_rag.py first.")
        matrix = self._vectorizer.transform(input)
        return [row.toarray().flatten().tolist() for row in matrix]
