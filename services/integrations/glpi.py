"""Client per la REST API di GLPI (apirest.php): sessione, paginazione, inventario, ticket. Nessuna dipendenza dal resto del servizio."""
from __future__ import annotations

import html
import ipaddress
import re
import socket
from urllib.parse import urlparse

import httpx

BLOCKED_HOSTS = {"metadata.google.internal", "metadata", "instance-data"}


class GlpiError(Exception):
    def __init__(self, message: str, status: int | None = None, code: str | None = None):
        super().__init__(message)
        self.message, self.status, self.code = message, status, code


def normalize_base_url(url: str) -> str:
    """Accetta https://glpi.esempio.it, .../glpi, .../apirest.php: restituisce sempre l'URL completo di /apirest.php, senza slash finale."""
    u = (url or "").strip().rstrip("/")
    if not u:
        raise GlpiError("URL GLPI mancante")
    if not re.match(r"^https?://", u, re.I):
        raise GlpiError("L'URL GLPI deve iniziare con http:// o https://")
    if not u.lower().endswith("/apirest.php"):
        u += "/apirest.php"
    return u


def glpi_root(base_url: str) -> str:
    return re.sub(r"/apirest\.php$", "", base_url.rstrip("/"), flags=re.I)


def check_ssrf(url: str, resolve=socket.getaddrinfo) -> None:
    """Protezione SSRF di base: solo http/https, niente indirizzi link-local/metadata cloud, loopback, non specificati o multicast.
    (Gli indirizzi privati RFC1918 restano ammessi: un GLPI aziendale e' normalmente su rete interna.)"""
    p = urlparse(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise GlpiError("URL non valido: ammessi solo http e https")
    host = p.hostname.lower()
    if host in BLOCKED_HOSTS or host.endswith(".internal") and host.startswith("metadata"):
        raise GlpiError("Host non consentito (metadata cloud)")
    try:
        infos = resolve(host, p.port or (443 if p.scheme == "https" else 80), proto=socket.IPPROTO_TCP)
    except OSError:
        raise GlpiError(f"Host GLPI non risolvibile: {host}")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        if ip.is_link_local or ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_reserved or str(ip) == "169.254.169.254":
            raise GlpiError(f"Indirizzo non consentito ({ip}): link-local, loopback o metadata cloud")


def explain_session_error(status: int, body) -> str:
    """Traduce gli errori di initSession in cosa correggere."""
    text = " ".join(str(x) for x in body) if isinstance(body, list) else str(body)
    if "WRONG_APP_TOKEN" in text or "APP_TOKEN_PARAMETERS_MISSING" in text:
        return "App-Token errato o mancante (Setup > Generale > API > Client API: copia il token del client)"
    if "LOGIN_USER_TOKEN" in text or "GLPI_LOGIN" in text or "WRONG_USER_TOKEN" in text:
        return "User-Token errato (Preferenze utente > Chiave di accesso remoto: rigenera/copia il token API)"
    if "NOT_ALLOWED_IP" in text:
        return "Il client API non ammette l'indirizzo IP di questo server (Setup > Generale > API > Client API)"
    if "API_DISABLED" in text or "ERROR_API_DISABLED" in text or status == 404:
        return "API REST non raggiungibili: abilitarle in Setup > Generale > API (o URL errato: manca /apirest.php?)"
    return f"initSession rifiutata (HTTP {status}): {text[:200]}"


class GlpiClient:
    """Uso: `async with GlpiClient(...) as g:` — la sessione viene sempre chiusa (killSession) anche in caso di errore."""

    def __init__(self, base_url: str, app_token: str, user_token: str, verify_ssl: bool = True, transport: httpx.AsyncBaseTransport | None = None,
                 timeout: float = 30, ssrf_check: bool = True):
        self.base = normalize_base_url(base_url)
        self.app_token, self.user_token = app_token, user_token
        if ssrf_check:
            check_ssrf(self.base)
        self.http = httpx.AsyncClient(timeout=timeout, verify=verify_ssl, transport=transport, follow_redirects=False)
        self.session: str | None = None

    def _h(self, session: bool = True) -> dict:
        h = {"Content-Type": "application/json", "App-Token": self.app_token}
        if session and self.session:
            h["Session-Token"] = self.session
        return h

    async def __aenter__(self):
        try:
            r = await self.http.get(f"{self.base}/initSession", headers={**self._h(False), "Authorization": f"user_token {self.user_token}"})
        except httpx.HTTPError as e:
            await self.http.aclose()
            raise GlpiError(f"GLPI non raggiungibile: {type(e).__name__}")
        if r.status_code != 200:
            await self.http.aclose()
            try:
                body = r.json()
            except ValueError:
                body = r.text
            raise GlpiError(explain_session_error(r.status_code, body), r.status_code, "initSession")
        self.session = r.json().get("session_token")
        if not self.session:
            await self.http.aclose()
            raise GlpiError("initSession senza session_token", r.status_code)
        return self

    async def __aexit__(self, *exc):
        try:
            if self.session:
                await self.http.get(f"{self.base}/killSession", headers=self._h())
        except httpx.HTTPError:
            pass
        finally:
            self.session = None
            await self.http.aclose()

    async def request(self, method: str, path: str, **kw) -> httpx.Response:
        try:
            r = await self.http.request(method, f"{self.base}/{path.lstrip('/')}", headers=self._h(), **kw)
        except httpx.HTTPError as e:
            raise GlpiError(f"Errore di rete verso GLPI: {type(e).__name__}")
        if r.status_code >= 400:
            try:
                body = r.json()
            except ValueError:
                body = r.text
            raise GlpiError(f"GLPI {method} /{path}: HTTP {r.status_code} {str(body)[:200]}", r.status_code)
        return r

    @staticmethod
    def total_of(r: httpx.Response) -> int | None:
        m = re.search(r"/(\d+)\s*$", r.headers.get("Content-Range", ""))
        return int(m.group(1)) if m else None

    async def probe(self, path: str) -> tuple[int | None, httpx.Response]:
        """GET con range=0-0: restituisce il totale letto da Content-Range."""
        r = await self.request("GET", path, params={"range": "0-0"})
        return self.total_of(r), r

    async def paginate(self, itemtype: str, page: int = 100, **params):
        """Itera su tutti gli elementi con range=a-b, leggendo Content-Range (206 Partial Content / 200)."""
        start = 0
        while True:
            r = await self.request("GET", itemtype, params={"range": f"{start}-{start + page - 1}", **params})
            items = r.json() if r.content else []
            if not isinstance(items, list):
                break
            for it in items:
                yield it
            total = self.total_of(r)
            start += page
            if not items or len(items) < page or (total is not None and start >= total):
                break

    # --- inventario software
    async def computer_software(self, computer_id: int, cache: dict) -> list[dict]:
        """Software installati su un Computer: Item_SoftwareVersion -> SoftwareVersion -> Software (+ produttore), con cache per run (niente N+1)."""
        out = []
        r = await self.request("GET", f"Computer/{computer_id}/Item_SoftwareVersion", params={"range": "0-999"})
        for rel in (r.json() if r.content else []):
            svid = rel.get("softwareversions_id")
            if not svid:
                continue
            sv = cache.setdefault("sv", {})
            if svid not in sv:
                sv[svid] = (await self.request("GET", f"SoftwareVersion/{svid}")).json()
            sid = sv[svid].get("softwares_id")
            so = cache.setdefault("sw", {})
            if sid not in so:
                so[sid] = (await self.request("GET", f"Software/{sid}", params={"expand_dropdowns": "true"})).json()
            s = so[sid]
            name = (s.get("name") or "").strip()
            if not name:
                continue
            out.append({"sv_id": svid, "product": name, "version": str(sv[svid].get("name") or "").strip() or "unknown",
                        "vendor": (s.get("manufacturers_id") or "").strip() if isinstance(s.get("manufacturers_id"), str) else ""})
        return out

    # --- ticket
    async def create_ticket(self, payload: dict) -> int:
        r = await self.request("POST", "Ticket", json={"input": payload})
        d = r.json()
        tid = d.get("id") if isinstance(d, dict) else None
        if not tid:
            raise GlpiError(f"Creazione ticket senza id: {str(d)[:200]}")
        return int(tid)

    async def link_item(self, ticket_id: int, itemtype: str, items_id: int):
        await self.request("POST", f"Ticket/{ticket_id}/Item_Ticket", json={"input": {"items_id": items_id, "itemtype": itemtype, "tickets_id": ticket_id}})

    async def ticket_status(self, ticket_id: int) -> int | None:
        try:
            return int((await self.request("GET", f"Ticket/{ticket_id}")).json().get("status"))
        except GlpiError as e:
            if e.status == 404:
                return None
            raise


TICKET_STATUS = {1: "nuovo", 2: "assegnato", 3: "pianificato", 4: "in attesa", 5: "risolto", 6: "chiuso"}


def esc(x) -> str:
    return html.escape(str(x if x is not None else "—"))
