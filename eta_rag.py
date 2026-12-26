"""In-memory FAISS retrieval with embeddings generated only by local Ollama."""

import threading
from functools import lru_cache

import faiss
import httpx
import numpy as np
from langchain_openai import OpenAIEmbeddings
from langchain_community.vectorstores import FAISS
from langchain_core.embeddings import Embeddings
from langsmith import tracing_context
from pydantic import SecretStr

from eta_behavior import MODEL, inference_timeout
from eta_engine import PLAYBOOKS, Playbook


class PlaybookVectorIndex:
    def __init__(self, embeddings: Embeddings) -> None:
        self.embeddings = embeddings
        self.books = tuple(PLAYBOOKS)
        documents = [
            f"{book.title}. {book.criteria}" for book in self.books
        ]
        with tracing_context(enabled=False):
            vectors = self._vectors(embeddings.embed_documents(documents))
            if len(vectors) != len(documents):
                raise ValueError("Local embeddings returned the wrong document count.")
            self.store = FAISS.from_embeddings(
                zip(documents, vectors.tolist()), embeddings,
                metadatas=[{"id": book.id} for book in self.books], normalize_L2=True,
            )
        self.lock = threading.Lock()

    @staticmethod
    def _vectors(values: list[list[float]]) -> np.ndarray:
        vectors = np.asarray(values, dtype=np.float32)
        if (vectors.ndim != 2 or vectors.shape[1] == 0 or not np.isfinite(vectors).all()
                or (np.linalg.norm(vectors, axis=1) == 0).any()):
            raise ValueError("Local embeddings returned invalid vectors.")
        faiss.normalize_L2(vectors)
        return vectors

    def retrieve(self, query: str, limit: int = 2) -> list[Playbook]:
        if not query.strip() or not 1 <= limit <= len(self.books):
            raise ValueError("A bounded playbook query is required.")
        with tracing_context(enabled=False):
            vector = self._vectors([self.embeddings.embed_query(query)])
        if vector.shape[1] != self.store.index.d:
            raise ValueError("Local embedding dimensions changed; rebuild the playbook index.")
        with self.lock:
            with tracing_context(enabled=False):
                matches = self.store.similarity_search_by_vector(vector[0].tolist(), k=limit)
        by_id = {book.id: book for book in self.books}
        return [by_id[document.metadata["id"]] for document in matches]


@lru_cache(maxsize=1)
def get_playbook_index() -> PlaybookVectorIndex:
    embeddings = OpenAIEmbeddings(
        model=MODEL, base_url="http://localhost:11434/v1", api_key=SecretStr("ollama"),
        check_embedding_ctx_length=False, request_timeout=inference_timeout(), max_retries=0,
        http_client=httpx.Client(trust_env=False),
    )
    return PlaybookVectorIndex(embeddings)


def retrieve_evidence_playbooks(query: str) -> list[Playbook]:
    return get_playbook_index().retrieve(query)
