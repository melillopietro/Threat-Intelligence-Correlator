import asyncio, importlib, json, os, sys, types
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(__file__)))
sys.path.insert(0, os.path.join(ROOT, "common"))
pkg = types.ModuleType("svc"); pkg.__path__ = [os.path.join(ROOT, "ingestion")]; sys.modules["svc"] = pkg
osint = importlib.import_module("svc.osint")
from tic import llm, mindmap, stix

CVE = {"cve_id": "CVE-2026-1234", "description": "Remote code execution in Foo", "published": "2026-12-01T10:00:00+00:00", "last_modified": "2026-12-02T10:00:00+00:00", "labels": ["RCE", "POC"],
       "in_kev": True, "epss": 0.8, "has_poc": True, "cwes": ["CWE-78"], "products": ["foo:bar", "foo:baz"], "refs": [{"url": "https://vendor/advisory", "source": "vendor"}],
       "remediation": {"fixed_versions": [{"product": "foo bar", "fixed_in": ["1.2", "2.0"]}]}, "signal": {"detail": {}}}
CTX = {"techniques": [{"id": "T1190", "name": "Exploit Public-Facing Application", "tactics": ["initial-access"], "url": "https://attack.mitre.org/techniques/T1190/"}],
       "actors": [{"name": "APT29", "aliases": ["Cozy Bear"]}], "groups": [{"name": "akira"}], "articles": [{"source": "unit42", "title": "x"}]}


def test_stix_bundle_is_valid_21_and_ai_note_is_labelled():
    ai = {"executive_summary": {"it": "ciao", "en": "Critical RCE under active exploitation."}}
    b = stix.build_bundle(CVE, CTX, ai)
    assert stix.validate(b) == []
    types_ = {o["type"] for o in b["objects"]}
    assert {"vulnerability", "report", "attack-pattern", "intrusion-set", "relationship", "note", "identity"} <= types_
    note = next(o for o in b["objects"] if o["type"] == "note")
    assert note["labels"] == ["ai-generated"]
    rel = next(o for o in b["objects"] if o["type"] == "relationship")
    assert rel["relationship_type"] == "related-to" and rel["confidence"] <= 40          # co-citazione, mai attribuzione
    assert stix.build_bundle(CVE, CTX)["objects"][0]["id"] == b["objects"][0]["id"]        # ID deterministici


def test_stix_without_context_and_validation_catches_broken_refs():
    b = stix.build_bundle({"cve_id": "GHSA-aaaa-bbbb-cccc", "description": "d", "published": None})
    assert stix.validate(b) == []
    b["objects"][-1]["object_refs"].append("vulnerability--00000000-0000-4000-8000-000000000000")
    assert any("object_refs" in e for e in stix.validate(b))


def test_mindmap_deterministic_and_ai_sanitize():
    m = mindmap.build(CVE, CTX)
    assert m["nodes"][0]["type"] == "cve" and {n["type"] for n in m["nodes"]} >= {"branch", "product", "exploitation", "ttp", "actor", "group"}
    ids = {n["id"] for n in m["nodes"]}
    assert all(e["from"] in ids and e["to"] in ids for e in m["edges"])
    ok = mindmap.sanitize({"nodes": [{"id": "a", "label": "CVE", "type": "cve"}, {"id": "b", "label": "x", "type": "boh"}], "edges": [{"from": "a", "to": "b"}, {"from": "a", "to": "zzz"}]})
    assert ok["nodes"][1]["type"] == "note" and len(ok["edges"]) == 1                          # tipo ignoto -> note, arco verso nodo assente scartato
    assert mindmap.sanitize({"nodes": "no"}) is None and mindmap.sanitize({"nodes": [{"id": "a", "label": "x"}], "edges": []}) is None


def test_lexicon_extracts_entities_with_guards():
    lex = osint.Lexicon(["akira", "play", "lockbit3"], [{"name": "APT29", "aliases": ["Cozy Bear"]}, {"name": "Lazarus Group", "aliases": []}], {"T1190", "T1059.001"})
    e = lex.extract("The Akira ransomware exploited CVE-2026-1111 (T1190) and cve-2026-2222; Cozy Bear used T9999. We play ball.")
    assert e["cves"] == ["CVE-2026-1111", "CVE-2026-2222"] and e["techniques"] == ["T1190"]       # T9999 non e' una tecnica ATT&CK nota
    assert e["groups"] == ["akira"] and e["actors"] == ["APT29"]                                    # 'play' minuscolo ignorato, alias risolto
    assert lex.extract("Akira is a Japanese word")["groups"] == []                                   # senza contesto ransomware non estrae gruppi
    lex2 = osint.Lexicon(["evolution", "telegram", "qilin", "unknown"], [], set())
    assert lex2.extract("Ransomware operators abuse Telegram; Evolution of unknown threats")["groups"] == []        # parole comuni senza adiacenza
    assert lex2.extract("The Qilin ransomware gang and the ransomware group called Telegram")["groups"] == ["qilin", "telegram"]


def test_parse_articles_rss_and_atom():
    rss = b"<rss><channel><item><title>A</title><link>https://a</link><guid>g1</guid><pubDate>Tue, 08 Dec 2026 10:00:00 GMT</pubDate><description>&lt;p&gt;CVE-2026-1&lt;/p&gt;</description></item></channel></rss>"
    atom = b'<feed xmlns="http://www.w3.org/2005/Atom"><entry><title>B</title><id>id2</id><link rel="alternate" href="https://b"/><published>2026-12-08T10:00:00Z</published><summary>cve-2026-22</summary></entry></feed>'
    a, b = osint.parse_articles(rss, "x")[0], osint.parse_articles(atom, "y")[0]
    assert a["url"] == "https://a" and a["published"].year == 2026 and "<p>" not in a["text"]
    assert b["url"] == "https://b" and b["guid"] == "id2" and b["published"].year == 2026


def test_llm_json_parsing_and_provider_selection(monkeypatch=None):
    assert llm.parse_json_text('```json\n{"a": 1}\n```') == {"a": 1}
    assert llm.parse_json_text('Ecco: {"a": {"b": 2}} fine') == {"a": {"b": 2}}
    try:
        llm.parse_json_text("niente json"); assert False
    except llm.LLMError:
        pass
    os.environ.pop("LLM_PROVIDER", None); os.environ.pop("ANTHROPIC_API_KEY", None)
    assert llm.provider() == "none" and not llm.configured()
    os.environ["LLM_PROVIDER"] = "ollama"; assert llm.configured() and llm.model() == "llama3.1"
    os.environ["LLM_PROVIDER"] = "openai"; assert not llm.configured()                              # senza chiave non e' configurato
    os.environ["LLM_API_KEY"] = "x"; assert llm.configured(); os.environ.pop("LLM_PROVIDER"); os.environ.pop("LLM_API_KEY")


def test_ai_result_validation_limits_output():
    aien = importlib.import_module("svc.aienrich")
    j = {"executive_summary": {"it": "x" * 5000}, "five_w": {"who": "a"}, "recommended_actions": ["a"] * 9, "mindmap": {"nodes": "rotta"}}
    r = aien.validate_result(j, CVE, CTX)
    assert len(r["executive_summary"]["it"]) <= 1400 and r["executive_summary"]["en"] == r["executive_summary"]["it"]
    assert r["five_w"]["what"] == "non disponibile" and len(r["recommended_actions"]) == 5 and r["mindmap"]["source"] == "deterministic"
    try:
        aien.validate_result({}, CVE, CTX); assert False
    except llm.LLMError:
        pass
