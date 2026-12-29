#!/usr/bin/env python3
"""Measure the playbook search and the AI answers on this Mac, with the real local models.

Search: 46 fixed questions with a known right playbook. AI: assesses the hosts that have alerts, in a copy of the
saved findings, and counts how often the text contradicted the measurements. Your data and reports are not changed.
"""
import argparse, json, os, shutil, sys, tempfile, time
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import eta_playbooks as library
from eta_dashboard import MODEL, SPENT, Data
from eta_search import PlaybookSearch


def search_score():
    books, problems = library.load(library.FOLDERS[:1])
    if problems:
        print("Playbooks not loaded:", problems)
    tool = PlaybookSearch(books, MODEL)
    begin = time.time()
    tool.build()
    print(f"SEARCH: {tool.status}\nIndex made in {time.time() - begin:.0f} s from {len(books)} playbooks.")
    questions = json.loads((ROOT / "tests/rag_questions.json").read_text())
    known = [q for q in questions if q["playbook"]]
    other = [q for q in questions if not q["playbook"]]
    print(f"\n{'':<28}{'right first':>14}{'in top 3':>12}{'off-topic refused':>20}")
    misses = []
    for way, name in (("keywords", "keywords only"), ("meaning", "LangChain FAISS only"), ("both", "both together (used)")):
        if way != "keywords" and not tool.store:
            continue
        got = {q["question"]: [r["book"]["id"] for r in tool.search(q["question"], 3, way)] for q in questions}
        first = sum(got[q["question"]][:1] == [q["playbook"]] for q in known)
        top = sum(q["playbook"] in got[q["question"]] for q in known)
        none = sum(not got[q["question"]] for q in other)
        print(f"{name:<28}{f'{first} of {len(known)}':>14}{f'{top} of {len(known)}':>12}{f'{none} of {len(other)}':>20}")
        misses = [f"  wanted {q['playbook']}, got {', '.join(got[q['question']]) or 'nothing'}: {q['question']}"
                  for q in known if q["playbook"] not in got[q["question"]]]
    print("\nNot in the top 3:\n" + ("\n".join(misses) or "  none"))


def ai_score(db, limit):
    if not Path(db).is_file():
        return print("\nAI: no synced database, skipped.")
    with tempfile.TemporaryDirectory() as folder:
        os.symlink(Path(db).resolve(), Path(folder) / Path(db).name)
        notes = Path(db).with_name("findings.sqlite3")
        if notes.is_file():
            shutil.copy(notes, folder)
        data = Data(str(Path(folder) / Path(db).name))
        data.search.build()
        cases = list({(a["ip"], a["best"]): a for a in data.alerts() if not a["hygiene"] and a["id"] != "unusual_application_port"}.values())[:limit]
        print(f"\nAI: {MODEL}, {len(cases)} hosts and hours with a suspected finding")
        good = second = removed = failed = 0
        begin = time.time()
        for a in cases:
            SPENT.clear()
            try:
                r = data.ask({"mode": "assess", "ip": a["ip"], "at": a["best"], "again": True})
            except RuntimeError as exc:
                failed += 1
                print(f"  failed   {a['name'] or a['ip']}: {exc}")
                continue
            kind = "removed" if r["removed"] else "2nd try" if r["tries"] > 1 else "correct"
            good, second, removed = good + (kind == "correct"), second + (kind == "2nd try"), removed + (kind == "removed")
            print(f"  {kind:<9}{a['name'] or a['ip']}, {a['title']}: {r['summary'][:170]}")
            for text in r["removed"]:
                print(f"           taken out: {text[:150]}")
        n = max(1, len(cases))
        print(f"\nAI SCORE: {good} of {len(cases)} had no contradiction at once, {second} after a second try, {removed} needed text removed, "
              f"{failed} failed. {(time.time() - begin) / n:.0f} s each.")
        print("This counts contradictions that the checker knows. Read the summaries above to judge the rest.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", default=str(ROOT / "data/live/eta.sqlite3"))
    parser.add_argument("--hosts", type=int, default=8, help="how many assessments to run")
    parser.add_argument("--search-only", action="store_true")
    options = parser.parse_args()
    search_score()
    if not options.search_only:
        ai_score(options.db, options.hosts)
