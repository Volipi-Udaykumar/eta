"""Playbook retrieval with LangChain: FAISS meaning search plus keyword search, joined by rank.

Embeddings come only from the local Ollama. If LangChain, FAISS or the model is missing, keyword search
still answers and `status` says so. Host facts are never put in this index; they stay in the database.
"""
import hashlib, json, os, threading
from urllib.request import ProxyHandler, build_opener

import eta_playbooks as library

OLLAMA = "http://127.0.0.1:11434"
# Small models made for search first. The chat model also works, but it is slower and less exact.
PREFERRED = ("nomic-embed-text", "mxbai-embed-large", "bge-m3", "all-minilm")
# Everyday sentences that no playbook answers. The best score any of them gets is the noise level of the model,
# so "no match" is measured for each model instead of being a fixed number.
UNRELATED = ("The train to the airport leaves in the morning.", "She painted the kitchen wall yellow.",
             "The recipe needs two eggs and some butter.", "Our team lost the football match.",
             "The museum opens at ten on Sundays.", "He planted tomatoes in the garden.",
             "This song was released last summer.", "The dentist moved my appointment.")


def installed():
    with build_opener(ProxyHandler({})).open(OLLAMA + "/api/tags", timeout=5) as response:
        return [m["name"] for m in json.load(response)["models"]]


def pick_model(names, chat_model):
    wanted = os.environ.get("ETA_EMBED_MODEL")
    if wanted:
        return wanted
    for small in PREFERRED:
        for name in names:
            if name.split(":")[0] == small:
                return name
    return chat_model


def local_embeddings(model):
    import httpx
    from langchain_openai import OpenAIEmbeddings
    from pydantic import SecretStr
    return OpenAIEmbeddings(model=model, base_url=OLLAMA + "/v1", api_key=SecretStr("ollama"), check_embedding_ctx_length=False,
                            request_timeout=120, max_retries=0, http_client=httpx.Client(trust_env=False))


class PlaybookSearch:
    def __init__(self, books, chat_model, embeddings=None, model=None, cache=None):
        self.books, self.by_id = books, {b["id"]: b for b in books}
        self.chat_model, self.embeddings, self.model, self.cache = chat_model, embeddings, model, cache
        self.store, self.noise, self.lock = None, 0.0, threading.Lock()
        self.status = "keyword search (meaning search is starting)"

    def build(self):
        """Make the FAISS index. Any failure leaves keyword search working and is shown to the analyst."""
        try:
            from langchain_community.vectorstores import FAISS
            from langsmith import tracing_context
            with tracing_context(enabled=False):  # nothing is sent to a tracing service
                if self.embeddings is None:
                    self.model = pick_model(installed(), self.chat_model)
                    self.embeddings = local_embeddings(self.model)
                parts = list(library.chunks(self.books))
                texts = [f"{b['title']}. {library.SECTIONS[key]}: {text}" for b, key, text in parts]
                vectors = self.vectors(texts)
                store = FAISS.from_embeddings(list(zip(texts, vectors)), self.embeddings, normalize_L2=True,
                                              metadatas=[{"id": b["id"], "section": key, "text": text} for b, key, text in parts])
                noise = max(self.nearest(store, v, 1)[0][1] for v in self.vectors(list(UNRELATED)))
            with self.lock:
                self.store, self.noise = store, noise
                self.status = f"LangChain FAISS + keywords, embeddings by {self.model}"
        except Exception as exc:  # optional layer: the reason is shown, search goes on
            self.status = f"keyword search only ({type(exc).__name__}: {str(exc)[:120]})"
        return self

    def vectors(self, texts):
        """Embed once per text and model; later starts read the saved numbers."""
        keys = [hashlib.sha256(f"{self.model}\n{t}".encode()).hexdigest() for t in texts]
        saved = {}
        if self.cache:
            with self.cache() as db:
                db.execute("CREATE TABLE IF NOT EXISTS vectors (key TEXT PRIMARY KEY, vector TEXT)")
                for key in keys:
                    row = db.execute("SELECT vector FROM vectors WHERE key=?", (key,)).fetchone()
                    if row:
                        saved[key] = json.loads(row[0])
        new = [(k, t) for k, t in zip(keys, texts) if k not in saved]
        if new:
            made = self.embeddings.embed_documents([t for _, t in new])
            if len(made) != len(new) or any(not v or any(x != x for x in v) or not any(v) for v in made):
                raise ValueError("the embedding model returned unusable numbers")
            saved.update({k: list(map(float, v)) for (k, _), v in zip(new, made)})
            if self.cache:
                with self.cache() as db:
                    db.executemany("INSERT OR REPLACE INTO vectors VALUES (?,?)", [(k, json.dumps(saved[k])) for k, _ in new])
        return [saved[k] for k in keys]

    @staticmethod
    def nearest(store, vector, k):
        """(document, similarity) pairs. The index is normalised, so distance d means similarity 1 - d/2."""
        return [(doc, 1 - float(d) / 2) for doc, d in store.similarity_search_with_score_by_vector(vector, k=k)]

    def meaning(self, question, limit=12):
        if not self.store:
            return []
        from langsmith import tracing_context
        with self.lock, tracing_context(enabled=False):
            vector = list(map(float, self.embeddings.embed_query(question)))
            hits = self.nearest(self.store, vector, limit)
        return [{"book": self.by_id[d.metadata["id"]], "section": d.metadata["section"], "text": d.metadata["text"], "score": round(s, 3)}
                for d, s in hits if s > self.noise]

    def search(self, question, limit=3, way="both"):
        """Best playbooks for a question, each with the passages that matched. Empty when nothing fits."""
        lists = []
        if way in ("both", "keywords"):
            lists.append(library.rank(question, self.books, 12))
        if way in ("both", "meaning"):
            try:
                lists.append(self.meaning(question))
            except Exception as exc:
                self.status = f"keyword search only ({type(exc).__name__}: {str(exc)[:120]})"
        points, passages = {}, {}
        for hits in lists:
            seen = []
            for hit in hits:
                name = hit["book"]["id"]
                if name not in seen:
                    seen.append(name)
                    points[name] = points.get(name, 0) + 1 / (10 + len(seen))  # reciprocal rank fusion
                if hit["section"] not in (known := passages.setdefault(name, {})) and len(known) < 3:
                    known[hit["section"]] = hit["text"]
        order = sorted(points, key=lambda n: (-points[n], n))[:limit]
        return [{"book": self.by_id[n], "passages": passages[n]} for n in order]
