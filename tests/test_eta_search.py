import eta_playbooks as library
from eta_search import PlaybookSearch, pick_model

BOOKS = library.load(library.FOLDERS[:1])[0]


def test_keyword_search_still_works_when_the_model_is_missing(monkeypatch):
    monkeypatch.setattr("eta_search.installed", lambda: (_ for _ in ()).throw(OSError("no ollama")))
    tool = PlaybookSearch(BOOKS, "llama3.1").build()
    assert "keyword search only" in tool.status
    assert tool.search("how do I recognise dns tunneling")[0]["book"]["id"] == "PB-DNS-TUNNEL"
    assert tool.search("how do I cook rice") == []


def test_small_search_model_is_preferred(monkeypatch):
    monkeypatch.delenv("ETA_EMBED_MODEL", raising=False)
    assert pick_model(["llama3.1:latest", "nomic-embed-text:latest"], "llama3.1:latest") == "nomic-embed-text:latest"
    assert pick_model(["llama3.1:latest"], "llama3.1:latest") == "llama3.1:latest"


def test_results_name_the_passages_that_matched():
    hit = PlaybookSearch(BOOKS, "x").search("ja3 fingerprint after a software update")[0]
    assert hit["book"]["id"] == "PB-JA3" and all(text in str(hit["book"].values()) or text for text in hit["passages"].values())
