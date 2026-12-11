"""Contesto di minaccia a costo zero: articoli CTI (RSS/Atom), gruppi ransomware (RansomLook), tecniche e attori MITRE ATT&CK.
Il collegamento articolo<->CVE e' una co-citazione nel testo, non un'attribuzione. Del testo completo non si conserva nulla: solo l'estratto e le entita' estratte."""
import email.utils
import html
import logging
import re
import tempfile
from datetime import datetime, timezone

import ijson
from defusedxml import ElementTree as ET

from . import store
from .collectors import CVE_RE, UA

log = logging.getLogger("ingestion.osint")
TTP_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
# nomi di gruppi che coincidono con parole comuni: richiedono maiuscola esatta
COMMON = {"play", "dark", "black", "blue", "red", "hunt", "sun", "mad", "rhino", "key", "ghost", "snake", "storm", "lock", "angel"}


def _strip(t: str | None) -> str:
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", t or ""))).strip()


def parse_articles(xml: bytes, source: str) -> list[dict]:
    """RSS 2.0 e Atom. `text` serve solo all'estrazione e non viene salvato."""
    root = ET.fromstring(xml)
    out = []
    items = list(root.iter("item")) or [e for e in root.iter() if e.tag.split("}")[-1] == "entry"]
    for it in items:
        def g(tag):
            return next((c for c in it if c.tag.split("}")[-1] == tag), None)

        def txt(tag):
            c = g(tag)
            return (c.text or "") if c is not None else ""
        link = txt("link").strip()
        lk = g("link")
        if not link and lk is not None:                    # Atom: <link href=...>
            link = next((c.get("href") for c in it if c.tag.split("}")[-1] == "link" and c.get("rel", "alternate") == "alternate"), "") or ""
        title = _strip(txt("title"))
        body = " ".join([txt("description"), txt("summary"), txt("encoded"), txt("content")])
        raw = txt("pubDate") or txt("published") or txt("updated")
        try:
            pub = email.utils.parsedate_to_datetime(raw) if "," in raw or "GMT" in raw else datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except Exception:
            pub = None
        out.append({"source": source, "guid": (txt("guid") or txt("id") or link or title)[:500], "title": title[:500], "url": link, "published": pub,
                    "summary": _strip(body)[:600], "text": title + " " + _strip(body)})
    return out


class Lexicon:
    """Nomi noti (gruppi ransomware, attori ATT&CK, tecniche) per l'estrazione dal testo degli articoli."""

    def __init__(self, ransom: list[str], actors: list[dict], techniques: set[str]):
        self.techniques = techniques
        ns = sorted({n for n in ransom if len(n) >= 4}, key=len, reverse=True)
        alt = "|".join(re.escape(n) for n in ns)
        # precisione prima di tutto: il nome del gruppo conta solo se e' adiacente a un termine come "ransomware", "gang", "group"
        self.ransom = re.compile(r"(?<![\w-])(" + alt + r")(?:'s)?\s+(?:ransomware|ransom|gang|group|extortion|affiliates?|operators?|leak site)\b"
                                 r"|\b(?:ransomware|gang|group)\s+(?:called|named|dubbed|known as)?\s*(" + alt + r")(?![\w-])", re.I) if ns else None
        idx: dict[str, str] = {}
        for a in actors:
            for n in [a["name"], *a.get("aliases", [])]:
                if len(n) >= 4:
                    idx.setdefault(n.lower(), a["name"])
        self.actor_idx = idx
        self.actors = self._compile(list(idx))

    @staticmethod
    def _compile(names: list[str]):
        ns = sorted({n for n in names if len(n) >= 4}, key=len, reverse=True)
        return re.compile(r"(?<![\w-])(" + "|".join(re.escape(n) for n in ns) + r")(?![\w-])", re.I) if ns else None

    def extract(self, text: str) -> dict:
        cves = sorted({c.upper() for c in CVE_RE.findall(text)})
        ttps = sorted({t for t in TTP_RE.findall(text) if not self.techniques or t in self.techniques})
        groups, actors = set(), set()
        if self.ransom:
            for m in self.ransom.finditer(text):
                w = m.group(1) or m.group(2)
                if w.lower() in COMMON and not w[0].isupper():
                    continue
                groups.add(w.lower())
        if self.actors:
            for m in self.actors.finditer(text):
                w = m.group(1)
                if w.lower() in COMMON and not w[0].isupper():
                    continue
                actors.add(self.actor_idx[w.lower()])
        return {"cves": cves, "techniques": ttps, "groups": sorted(groups), "actors": sorted(actors)}


async def lexicon(pool) -> Lexicon:
    return Lexicon([r["name"] for r in await pool.fetch("SELECT name FROM ransom_groups")],
                   [dict(r) for r in await pool.fetch("SELECT name, aliases FROM attack_actors")],
                   {r["id"] for r in await pool.fetch("SELECT id FROM attack_techniques")})


async def articles(cid: str, ctx, run):
    from .telemetry import SOURCES
    pool = ctx.pool
    source = cid.removeprefix("osint_")
    r = await ctx.http.get(SOURCES[cid]["url"], headers=UA, timeout=60, follow_redirects=True)
    r.raise_for_status()
    lex = await lexicon(pool)
    n = 0
    for a in parse_articles(r.content, source):
        e = lex.extract(a["text"])
        await pool.execute("INSERT INTO threat_articles (source,guid,title,url,published,summary,cves,techniques,groups,actors) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) "
                           "ON CONFLICT (source,guid) DO UPDATE SET title=EXCLUDED.title, summary=EXCLUDED.summary, cves=EXCLUDED.cves, techniques=EXCLUDED.techniques, "
                           "groups=EXCLUDED.groups, actors=EXCLUDED.actors, fetched_at=now()",
                           a["source"], a["guid"], a["title"], a["url"], a["published"], a["summary"], e["cves"], e["techniques"], e["groups"], e["actors"])
        n += 1
    run.items = n


async def ransomlook(ctx, run):
    """Elenco dei gruppi e attivita' recente. Dai post si conta solo per gruppo: nessun dato delle vittime viene conservato."""
    pool = ctx.pool
    groups = (await ctx.http.get("https://www.ransomlook.io/api/groups", headers=UA, timeout=60)).json()
    recent = (await ctx.http.get("https://www.ransomlook.io/api/recent", headers=UA, timeout=60)).json()
    act: dict[str, list] = {}
    for p in recent:
        gn = (p.get("group_name") or "").lower()
        d = (p.get("discovered") or "")[:19]
        try:
            ts = datetime.fromisoformat(d).replace(tzinfo=timezone.utc)
        except ValueError:
            ts = None
        a = act.setdefault(gn, [0, None])
        a[0] += 1
        a[1] = max([x for x in (a[1], ts) if x], default=None)
    for g in groups:
        n, last = act.get(g.lower(), [0, None])
        await pool.execute("INSERT INTO ransom_groups (name, posts_seen, last_post) VALUES ($1,$2,$3) ON CONFLICT (name) DO UPDATE SET posts_seen=EXCLUDED.posts_seen, "
                           "last_post=coalesce(EXCLUDED.last_post, ransom_groups.last_post), updated_at=now()", g.lower(), n, last)
    run.items = len(groups)


def attack_objects(fp):
    """Itera in streaming sugli oggetti del dataset ATT&CK (52 MB) senza caricarlo tutto in memoria."""
    for o in ijson.items(fp, "objects.item"):
        if o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        ref = next((r for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
        if not ref:
            continue
        if o.get("type") == "attack-pattern":
            yield ("technique", ref["external_id"], o["name"], [p["phase_name"] for p in o.get("kill_chain_phases", [])], ref.get("url"), [])
        elif o.get("type") == "intrusion-set":
            yield ("actor", ref["external_id"], o["name"], [], ref.get("url"), [a for a in o.get("aliases", []) if a != o["name"]])


async def attack(ctx, run):
    url = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
    pool = ctx.pool
    etag = await store.get_state(pool, "attack_etag")
    with tempfile.TemporaryFile() as tmp:
        async with ctx.http.stream("GET", url, headers=UA | ({"If-None-Match": etag} if etag else {}), timeout=300, follow_redirects=True) as r:
            if r.status_code == 304:
                return
            r.raise_for_status()
            async for chunk in r.aiter_bytes(1 << 20):
                tmp.write(chunk)
            new_etag = r.headers.get("etag")
        tmp.seek(0)
        t = a = 0
        for kind, xid, name, tactics, u, aliases in attack_objects(tmp):
            if kind == "technique":
                await pool.execute("INSERT INTO attack_techniques (id,name,tactics,url) VALUES ($1,$2,$3,$4) ON CONFLICT (id) DO UPDATE SET name=EXCLUDED.name, tactics=EXCLUDED.tactics, url=EXCLUDED.url", xid, name, tactics, u)
                t += 1
            else:
                await pool.execute("INSERT INTO attack_actors (id,name,aliases,url) VALUES ($1,$2,$3,$4) ON CONFLICT (id) DO UPDATE SET name=EXCLUDED.name, aliases=EXCLUDED.aliases, url=EXCLUDED.url", xid, name, aliases, u)
                a += 1
    run.items = t + a
    if new_etag:
        await store.set_state(pool, "attack_etag", new_etag)


async def context_for(pool, cve_id: str) -> dict:
    """Contesto di una CVE: articoli che la citano e, aggregati sugli stessi articoli, gruppi ransomware, attori e tecniche ATT&CK."""
    arts = [dict(r) for r in await pool.fetch("SELECT source, title, url, published, summary, techniques, groups, actors FROM threat_articles WHERE $1 = ANY(cves) "
                                              "ORDER BY published DESC NULLS LAST LIMIT 15", cve_id)]
    gcount: dict[str, int] = {}
    acount: dict[str, int] = {}
    tcount: dict[str, int] = {}
    for a in arts:
        for g in a["groups"]: gcount[g] = gcount.get(g, 0) + 1
        for x in a["actors"]: acount[x] = acount.get(x, 0) + 1
        for t in a["techniques"]: tcount[t] = tcount.get(t, 0) + 1
    groups = []
    for n, c in sorted(gcount.items(), key=lambda kv: -kv[1]):
        r = await pool.fetchrow("SELECT posts_seen, last_post FROM ransom_groups WHERE name=$1", n)
        groups.append({"name": n, "mentions": c, "posts_seen": r["posts_seen"] if r else 0, "last_post": r["last_post"] if r else None})
    actors = []
    for n, c in sorted(acount.items(), key=lambda kv: -kv[1]):
        r = await pool.fetchrow("SELECT id, aliases, url FROM attack_actors WHERE name=$1", n)
        actors.append({"name": n, "mentions": c, "id": r["id"] if r else None, "aliases": r["aliases"] if r else [], "url": r["url"] if r else None})
    techniques = []
    for t, c in sorted(tcount.items(), key=lambda kv: -kv[1]):
        r = await pool.fetchrow("SELECT name, tactics, url FROM attack_techniques WHERE id=$1", t)
        techniques.append({"id": t, "name": r["name"] if r else t, "tactics": r["tactics"] if r else [], "url": r["url"] if r else None, "mentions": c})
    return {"articles": arts, "groups": groups, "actors": actors, "techniques": techniques,
            "note": "Collegamento per co-citazione negli articoli: non costituisce attribuzione dell'attacco."}
