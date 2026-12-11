"""Retrieval-quality check for the assistant: hit@1 / hit@3 on answerable questions, refusal rate on out-of-scope ones.
Usage: python ml/eval/score_assistant.py [old|new]   ("old" = the first-generation hyper.services.rag.ask)"""
import json, os, sys
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
mode = sys.argv[1] if len(sys.argv) > 1 else "new"
E=json.load(open(os.path.join(ROOT, "ml/eval", sys.argv[2] if len(sys.argv) > 2 else "assistant_eval.json"), encoding="utf-8"))
if mode == "old":
    from hyper.services import rag
    ask = lambda q: rag.ask(q)
else:
    from hyper.services import assistant
    ask = lambda q: assistant.ask(q, use_llm=False)
h1 = h3 = 0; miss = []
for q, exp in E["answerable"]:
    r = ask(q); srcs = [s["src"] for s in r["sources"]]
    if srcs and srcs[0] in exp: h1 += 1
    if any(s in exp for s in srcs[:3]): h3 += 1
    else: miss.append((q, srcs[:3]))
ref = sum(1 for q in E["unanswerable"] if not ask(q)["found"])
n, m = len(E["answerable"]), len(E["unanswerable"])
print(f"{mode}: hit@1 {h1}/{n} = {h1/n:.0%}  hit@3 {h3}/{n} = {h3/n:.0%}  refused-out-of-scope {ref}/{m} = {ref/m:.0%}")
for q, s in miss: print("  MISS:", q, "->", s)
