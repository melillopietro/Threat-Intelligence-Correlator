"""Base di conoscenza interna: guida di mitigazione e verifica disponibile senza consultare bollettini esterni.
Usata dalla UI (dettaglio CVE/alert) e dalle mail/report. I dati vendor-specifici arrivano da CVE.org (campo advisory)."""

CWE_GUIDE = {
    "CWE-78": ("OS command injection", ["Validare/escapare ogni input passato a shell o processi; usare API senza shell.", "WAF/IPS: bloccare metacaratteri di shell (; | && $() `) sui parametri esposti.", "Eseguire il servizio con utente a privilegi minimi."]),
    "CWE-77": ("Command injection", ["Validare e parametrizzare gli input verso interpreti di comandi.", "Regole WAF/IPS sui payload di command injection."]),
    "CWE-94": ("Code injection", ["Disabilitare valutazione dinamica di codice sugli input non fidati.", "Restringere l'accesso al servizio alle sole sorgenti necessarie."]),
    "CWE-502": ("Deserializzazione non sicura", ["Non deserializzare dati non fidati; usare formati dati semplici (JSON) con schema.", "Limitare le classi deserializzabili (allow-list) e isolare il servizio in rete."]),
    "CWE-787": ("Out-of-bounds write", ["Applicare la patch del vendor: la mitigazione è raramente possibile senza aggiornamento.", "Ridurre l'esposizione di rete del servizio e abilitare protezioni di memoria (ASLR/DEP) dove assenti."]),
    "CWE-416": ("Use-after-free", ["Applicare la patch del vendor.", "Limitare il servizio a sorgenti fidate fino all'aggiornamento."]),
    "CWE-89": ("SQL injection", ["Usare query parametrizzate; account DB con privilegi minimi.", "Regola WAF su pattern SQLi come misura temporanea."]),
    "CWE-79": ("Cross-site scripting", ["Codifica dell'output e Content-Security-Policy restrittiva.", "Sessioni con cookie HttpOnly/SameSite."]),
    "CWE-22": ("Path traversal", ["Normalizzare e vincolare i path a una directory base; bloccare '../' a livello WAF."]),
    "CWE-287": ("Autenticazione impropria", ["Restringere l'accesso all'interfaccia a reti di management fidate/VPN.", "Abilitare MFA dove supportata e ruotare le credenziali dopo la patch."]),
    "CWE-306": ("Autenticazione mancante", ["Non esporre l'interfaccia a Internet; ACL sulle sole sorgenti amministrative.", "Verificare accessi anomali negli ultimi giorni."]),
    "CWE-269": ("Gestione privilegi impropria", ["Applicare la patch; verificare account e permessi creati di recente."]),
    "CWE-434": ("Upload di file pericolosi", ["Consentire solo tipi di file attesi, salvare fuori dalla web root e non eseguirli.", "Ispezionare i file caricati di recente."]),
    "CWE-918": ("SSRF", ["Bloccare in uscita gli accessi ai metadata e alle reti interne dal servizio.", "Allow-list degli host raggiungibili."]),
    "CWE-20": ("Validazione input insufficiente", ["Applicare la patch del vendor e restringere l'esposizione del servizio."]),
    "CWE-400": ("Consumo incontrollato di risorse (DoS)", ["Rate limiting / connection limit e monitoraggio delle risorse.", "Applicare la patch del vendor."]),
}

LABEL_GUIDE = {
    "ZERO-DAY": "Sfruttamento attivo senza patch ufficiale nota: applicare le mitigazioni temporanee, isolare l'accesso e alzare il livello di monitoraggio finché non esce la correzione.",
    "RCE": "Esecuzione di codice da remoto: priorità massima se il servizio è raggiungibile da reti non fidate; verificare processi figli anomali del servizio.",
    "POC": "Exploit pubblico disponibile: il tempo tra pubblicazione e attacchi di massa è breve; considerare la finestra di patch come urgente.",
    "KEV": "Sfruttamento in corso confermato da CISA: rispettare la scadenza di remediation del catalogo KEV.",
}

HUNT = {
    "linux": ["Log: /var/log/auth.log, /var/log/syslog, journalctl -S '-7d', auditd (ausearch -m EXECVE -ts this-week)",
              "Processi/connessioni anomale: ps auxf; ss -tupan; ls -la /tmp /dev/shm /var/tmp",
              "Persistenza: crontab -l e /etc/cron.*; systemctl list-unit-files --state=enabled; ~/.ssh/authorized_keys; /etc/ld.so.preload"],
    "windows": ["Event Log: 4688 (process creation), 4624/4625, 7045 (nuovo servizio), Sysmon 1/3/11",
                "Persistenza: schtasks /query /fo LIST /v; chiavi Run/RunOnce; sottoscrizioni WMI",
                "KQL: DeviceProcessEvents | where Timestamp > ago(7d) | where InitiatingProcessFileName in~ ('w3wp.exe','sqlservr.exe')"],
    "network": ["Esportare la configurazione e confrontarla con l'ultimo backup noto; verificare nuovi utenti/chiavi/job schedulati",
                "Verificare log di sistema/management per accessi o comandi anomali e crash dei processi del servizio vulnerabile",
                "Controllare connessioni in uscita verso IP/domini non attesi dal management plane"],
}


def family(asset: dict, software: dict) -> str:
    if "windows" in (asset.get("os_name") or "").lower():
        return "windows"
    if software.get("component_type") == "firmware" or asset.get("asset_type") in ("firewall", "router", "switch"):
        return "network"
    return "linux"


def mitigations(cwes: list[str], labels: list[str], in_kev: bool) -> dict:
    items, weak = [], []
    for c in cwes or []:
        if c in CWE_GUIDE:
            weak.append(f"{c} - {CWE_GUIDE[c][0]}")
            items += [x for x in CWE_GUIDE[c][1] if x not in items]
    notes = [LABEL_GUIDE[l] for l in (labels or []) + (["KEV"] if in_kev else []) if l in LABEL_GUIDE]
    if not items:
        items = ["Applicare la patch del vendor appena disponibile e ridurre l'esposizione del servizio con ACL/segmentazione."]
    return {"weaknesses": weak, "steps": items, "priority_notes": notes}


# =====================================================================================================================
#  GUIDA TECNICA: come verificare se un asset è affetto, mitigazioni operative, rilevamento, verifica post-patch.
#  I comandi sono esempi da adattare all'ambiente (sostituire i segnaposto <...>) e vanno eseguiti con i permessi dell'amministratore.
# =====================================================================================================================
import re as _re

CWE_TECH = {
    "CWE-78": {
        "mitigate": ["Isola il servizio: esegui il processo con un utente dedicato senza shell (`usermod -s /usr/sbin/nologin <utente>`) e con `NoNewPrivileges=true`, `ProtectSystem=strict` nel file unit systemd.",
                     "WAF/IPS (ModSecurity/Coraza): blocca i metacaratteri di shell nei parametri esposti, es. `SecRule ARGS|REQUEST_HEADERS \"@rx (?:;|\\||&&|\\$\\(|`)\" \"id:1009001,phase:2,deny,status:403,msg:'Possibile command injection'\"` (testare in DetectionOnly prima).",
                     "Se il vettore è un'interfaccia di amministrazione: limita l'accesso per IP sorgente (ACL/firewall) e richiedi VPN + MFA."],
        "detect": ["Linux auditd: `auditctl -a always,exit -F arch=b64 -S execve -F uid=<uid_servizio> -k tic_exec` poi `ausearch -k tic_exec -ts today -i | grep -vE 'expected_binary'`.",
                   "Log web: `grep -E \"(%3B|;|\\||%7C|\\$\\(|%24%28|`)\" /var/log/<servizio>/access.log | tail -200`.",
                   "KQL (Defender): `DeviceProcessEvents | where InitiatingProcessFileName in~ ('<servizio>') and FileName in~ ('sh','bash','cmd.exe','powershell.exe','curl','wget')`."]},
    "CWE-77": {"mitigate": ["Stessi accorgimenti della OS command injection: utente senza shell, hardening systemd (`NoNewPrivileges`, `ProtectSystem=strict`), filtro WAF sui metacaratteri.",
                            "Restringi l'accesso al servizio vulnerabile alle sole sorgenti amministrative (ACL / VPN)."],
               "detect": ["`ausearch -m EXECVE -ts this-week -i | grep -E 'sh -c|bash -c|curl|wget'` e verifica dei processi figli anomali del servizio: `ps -eo pid,ppid,user,cmd --forest | grep -A3 <servizio>`."]},
    "CWE-94": {"mitigate": ["Disabilita le funzionalità di valutazione dinamica (template engine, scripting, expression language) sugli input non fidati.",
                            "Limita l'esposizione del componente: reverse proxy con allow-list dei path realmente usati."],
               "detect": ["Cerca nei log applicativi payload di template/expression injection: `grep -E '(\\$\\{|#\\{|<%|\\{\\{).*(Runtime|exec|eval|getClass)' /var/log/<app>/*.log`."]},
    "CWE-502": {"mitigate": ["Non deserializzare dati non fidati; passa a formati con schema (JSON). Per Java: filtro di deserializzazione JEP 290, es. `-Djdk.serialFilter='maxdepth=5;!*'` oppure allow-list delle classi.",
                             "Isola il servizio in un segmento di rete con egress bloccato (blocca LDAP/RMI/DNS verso Internet) per impedire il caricamento di payload remoti."],
                "detect": ["Java: cerca nei log `ObjectInputStream`, `InvalidClassException`, `ClassNotFoundException` insolite.", "Traffico in uscita anomalo dal servizio: `ss -tnp | grep <pid>` verso porte 389/636/1099/53."]},
    "CWE-787": {"mitigate": ["La mitigazione affidabile è il patch del vendor. Nel frattempo riduci la superficie d'attacco: limita l'accesso di rete al servizio, disabilita i protocolli/moduli non usati.",
                             "Verifica le protezioni del sistema: ASLR (`cat /proc/sys/kernel/randomize_va_space` = 2), flag di compilazione (`checksec --file=<binario>`), e abilita il riavvio automatico del servizio per limitare gli effetti dei crash."],
                "detect": ["Crash ripetuti del servizio: `journalctl -u <servizio> --since '-7d' | grep -Ei 'segfault|core dumped|SIGSEGV'` e `dmesg -T | grep -i segfault`."]},
    "CWE-416": {"mitigate": ["Applica il patch del vendor; limita temporaneamente l'accesso al servizio alle sole sorgenti fidate.", "Abilita core dump controllati per l'analisi (`coredumpctl list`)."],
                "detect": ["`coredumpctl list --since '-7d'` e `journalctl -k --since '-7d' | grep -i segfault`."]},
    "CWE-89": {"mitigate": ["Usa query parametrizzate / ORM; l'utente DB dell'applicazione deve avere privilegi minimi (niente `SUPERUSER`, `FILE`, `xp_cmdshell`).",
                            "WAF: regole OWASP CRS per SQLi (`REQUEST-942`) in blocking; limita il rate sulle API interessate."],
               "detect": ["Log web: `grep -Ei \"(union(%20|\\+)select|sleep\\(|benchmark\\(|information_schema|' or '1'='1)\" /var/log/<servizio>/access.log`.", "DB: abilita il log delle query lente/errori di sintassi e cerca picchi di errori SQL."]},
    "CWE-79": {"mitigate": ["Codifica dell'output e `Content-Security-Policy` restrittiva (es. `default-src 'self'; script-src 'self'`), cookie `HttpOnly; Secure; SameSite=Lax`.", "WAF: regole CRS `REQUEST-941` in blocking."],
               "detect": ["Log web: `grep -Ei '(<script|onerror=|javascript:|%3Cscript)' /var/log/<servizio>/access.log`."]},
    "CWE-22": {"mitigate": ["Normalizza e vincola i percorsi a una directory base (canonicalizzazione + verifica del prefisso); blocca `../` e `%2e%2e` a livello WAF/reverse proxy.", "Esegui il servizio in chroot/container con filesystem in sola lettura (`ReadOnlyPaths=/`)."],
               "detect": ["`grep -Ei '(\\.\\./|%2e%2e|%252e)' /var/log/<servizio>/access.log | grep -E ' (200|206) '` (le richieste riuscite sono le più rilevanti)."]},
    "CWE-287": {"mitigate": ["Limita l'interfaccia di autenticazione a reti di management/VPN e abilita MFA; ruota credenziali, token e chiavi API dopo il patch.", "Imposta lockout e rate limiting sui tentativi di login."],
                "detect": ["Cerca accessi riusciti da IP insoliti: `last -i | head -50`, `grep 'Accepted' /var/log/auth.log | awk '{print $11}' | sort | uniq -c | sort -rn | head`."]},
    "CWE-306": {"mitigate": ["Non esporre l'endpoint a Internet: ACL sulle sole sorgenti amministrative e reverse proxy con autenticazione.", "Verifica che non esistano account/token creati di recente senza autorizzazione."],
                "detect": ["Richieste senza credenziali che ottengono 200: analizza gli access log degli endpoint di amministrazione e confronta con gli IP autorizzati."]},
    "CWE-434": {"mitigate": ["Consenti solo tipi di file attesi (verifica magic bytes, non l'estensione), salva fuori dalla web root e non eseguirli (`php_admin_flag engine off` / `location /uploads { types {} default_type text/plain; }`).", "Scansiona i caricamenti con ClamAV (`clamdscan --fdpass`)."],
                "detect": ["File sospetti recenti: `find <webroot> -type f \\( -name '*.php' -o -name '*.jsp' -o -name '*.aspx' \\) -mtime -14 -ls`."]},
    "CWE-918": {"mitigate": ["Blocca in uscita dal servizio gli accessi ai metadata cloud (`169.254.169.254`) e alle reti interne; usa allow-list di host raggiungibili.", "AWS: forza IMDSv2 (`aws ec2 modify-instance-metadata-options --http-tokens required`)."],
                "detect": ["Connessioni in uscita verso indirizzi interni/metadata: log del proxy/firewall di egress filtrati per sorgente=servizio."]},
    "CWE-400": {"mitigate": ["Rate limiting e limiti di connessione sul reverse proxy (es. nginx `limit_req_zone`, `limit_conn`; HAProxy `stick-table`).", "Imposta timeout e dimensioni massime di richiesta; abilita autoscaling/health check."],
                "detect": ["Picchi di richieste per IP: `awk '{print $1}' /var/log/<servizio>/access.log | sort | uniq -c | sort -rn | head -20`."]},
    "CWE-20": {"mitigate": ["Applica il patch del vendor e restringi l'esposizione del servizio; valida gli input a livello di reverse proxy dove possibile."], "detect": []},
    "CWE-269": {"mitigate": ["Applica il patch; rivedi gruppi privilegiati e sudoers: `getent group sudo wheel`, `grep -r NOPASSWD /etc/sudoers /etc/sudoers.d`."],
                "detect": ["Nuovi account/privilegi: `lastlog | head`, `ausearch -m ADD_USER,USER_MGMT -ts this-week -i`."]},
}

# Catalogo prodotti noti: come leggere la versione installata (per famiglia OS) e mitigazioni specifiche.
PRODUCTS = {
    "nginx": {
        "linux": ["nginx -v 2>&1; nginx -V 2>&1 | head -2", "dpkg -l 'nginx*' | awk '/^ii/{print $2,$3}'   # Debian/Ubuntu", "rpm -q nginx   # RHEL/Alma/Rocky",
                  "nginx -T 2>/dev/null | grep -E 'listen .*(ssl|http2)|http2'   # moduli/feature attivi", "docker ps --format '{{.Names}} {{.Image}}' | grep -i nginx   # istanze in container"],
        "mitigations": [{"when": r"HTTP/2|rapid reset|stream", "steps": ["Limita i flussi HTTP/2: in `http {}` imposta `http2_max_concurrent_streams 128;` e `keepalive_requests 1000;`, poi `nginx -t && systemctl reload nginx`.",
                                                                          "Se HTTP/2 non è indispensabile, rimuovi `http2` dalle direttive `listen` e ricarica: `nginx -t && systemctl reload nginx`.",
                                                                          "Rate limit per IP: `limit_req_zone $binary_remote_addr zone=perip:10m rate=20r/s;` + `limit_req zone=perip burst=40 nodelay;`."]}],
        "service": "nginx"},
    "openssl": {
        "linux": ["openssl version -a", "dpkg -l 'openssl' 'libssl*' | awk '/^ii/{print $2,$3}'   # Debian/Ubuntu", "rpm -qa | grep -Ei '^openssl'   # RHEL-like",
                  "lsof -nP 2>/dev/null | grep -E 'libssl|libcrypto' | awk '{print $1,$2}' | sort -u   # processi che usano la libreria (da riavviare dopo il patch)",
                  "find / -xdev \\( -name 'libssl.so*' -o -name 'libcrypto.so*' \\) 2>/dev/null   # copie private/statiche non gestite dal package manager",
                  "docker ps -q | xargs -I{} docker exec {} sh -c 'openssl version 2>/dev/null' ;   # container"],
        "windows": ["Get-ChildItem -Path C:\\ -Recurse -Include libssl*.dll,libcrypto*.dll -ErrorAction SilentlyContinue | Select FullName, @{n='Version';e={$_.VersionInfo.ProductVersion}}"],
        "mitigations": [{"when": r".", "steps": ["Dopo l'aggiornamento riavvia tutti i processi che mantengono la libreria in memoria (`needrestart -r a` oppure `systemctl restart <servizio>`): finché non lo fai restano vulnerabili.",
                                                  "Se la CVE riguarda una funzionalità specifica (es. CMS, PKCS#12, QUIC) e non la usi, verifica con `openssl list -providers` / configurazione dei servizi e disabilitala fino al patch."]}],
        "service": None},
    "postgresql": {
        "linux": ["psql -V; sudo -u postgres psql -Atc 'select version();'", "pg_lsclusters   # Debian/Ubuntu", "rpm -qa | grep -i postgresql   # RHEL-like",
                  "sudo -u postgres psql -Atc \"select extname, extversion from pg_extension;\"   # estensioni installate (alcune CVE riguardano solo estensioni)"],
        "windows": ["& 'C:\\Program Files\\PostgreSQL\\<ver>\\bin\\psql.exe' -V"],
        "mitigations": [{"when": r".", "steps": ["Restringi `pg_hba.conf` alle sole sorgenti applicative e rimuovi i metodi `trust`: `grep -vE '^\\s*#' $(sudo -u postgres psql -Atc 'show hba_file;') | grep -w trust`.",
                                                  "Riduci i privilegi: `REVOKE CREATE ON SCHEMA public FROM PUBLIC;` e verifica i superuser: `select rolname from pg_roles where rolsuper;`.",
                                                  "Se la CVE riguarda un'estensione non usata: `DROP EXTENSION <nome>;` dopo verifica delle dipendenze."]}],
        "service": "postgresql"},
    "log4j": {
        "linux": ["find / -xdev \\( -name 'log4j-core*.jar' -o -name 'log4j-api*.jar' \\) 2>/dev/null",
                  "for j in $(find / -xdev -name '*.jar' -o -name '*.war' -o -name '*.ear' 2>/dev/null); do unzip -l \"$j\" 2>/dev/null | grep -q 'log4j/core/lookup/JndiLookup.class' && echo \"JndiLookup in $j\"; done   # rileva anche i jar annidati/shaded",
                  "unzip -p <percorso>/log4j-core-*.jar META-INF/MANIFEST.MF | grep -i 'Implementation-Version'", "ps aux | grep -i '[j]ava' | grep -i log4j   # applicazioni Java in esecuzione",
                  "grep -RIl 'JndiLookup' /opt /srv /usr/share 2>/dev/null | head   # classi presenti sul disco"],
        "windows": ["Get-ChildItem -Path C:\\ -Recurse -Include log4j-core*.jar -ErrorAction SilentlyContinue | Select FullName"],
        "mitigations": [{"when": r".", "steps": ["Se non puoi aggiornare subito rimuovi la classe vulnerabile dal jar: `zip -q -d log4j-core-<ver>.jar org/apache/logging/log4j/core/lookup/JndiLookup.class` e riavvia l'applicazione.",
                                                  "Imposta `-Dlog4j2.formatMsgNoLookups=true` (efficace solo da 2.10 e non sufficiente per tutte le CVE collegate: usalo come misura aggiuntiva, non come sostituto del patch).",
                                                  "Blocca l'egress dei server applicativi verso Internet (in particolare LDAP/RMI/DNS) per impedire il caricamento dei payload remoti."]}],
        "service": None},
    "pan-os": {
        "network": ["Da CLI: `show system info | match sw-version`  (confronta con la versione corretta/hotfix indicata nell'advisory)",
                    "Da CLI: `show system info | match model` e `show system software status` per le immagini installate",
                    "Via API: `curl -k \"https://<ip-firewall>/api/?type=op&cmd=<show><system><info></info></system></show>&key=<API_KEY>\" | grep -o '<sw-version>[^<]*'`",
                    "Verifica le feature esposte: `show running global-protect-gateway` / `show global-protect-gateway gateway` (se la CVE riguarda GlobalProtect/portal)"],
        "mitigations": [{"when": r".", "steps": ["Limita l'interfaccia di management a IP fidati: Device > Setup > Management > Permitted IP Addresses (e disabilita l'esposizione su interfacce dati).",
                                                  "Abilita le signature Threat Prevention indicate nell'advisory del vendor per questa CVE (Objects > Security Profiles > Vulnerability Protection) e applicale alle policy di ingresso.",
                                                  "Se la CVE riguarda GlobalProtect/portal captive: se non strettamente necessario disabilita temporaneamente il servizio interessato fino al patch."]}],
        "service": None},
    "http_server": {
        "linux": ["apachectl -v 2>&1 || httpd -v 2>&1 || apache2 -v 2>&1", "apachectl -M 2>/dev/null | sort   # moduli caricati", "dpkg -l 'apache2*' | awk '/^ii/{print $2,$3}'", "rpm -q httpd"],
        "mitigations": [{"when": r".", "steps": ["Disabilita i moduli non necessari (`a2dismod <modulo>` / commenta `LoadModule`) e verifica con `apachectl configtest && systemctl reload apache2`.",
                                                  "Nascondi versione e info: `ServerTokens Prod`, `ServerSignature Off`; limita `<Directory>` con `Require` espliciti."]}], "service": "apache2"},
    "openssh": {
        "linux": ["ssh -V 2>&1; sshd -V 2>&1 | head -1", "dpkg -l 'openssh-server' | awk '/^ii/{print $2,$3}'", "sshd -T | grep -Ei 'permitrootlogin|passwordauthentication|x11forwarding|loglevel'"],
        "mitigations": [{"when": r".", "steps": ["Mitigazione temporanea comune: `LoginGraceTime 0` solo se indicato dall'advisory per la CVE specifica; limita l'accesso con `AllowUsers`/`AllowGroups` e firewall sulle sole sorgenti amministrative.",
                                                  "Applica `sshd -t && systemctl reload sshd` dopo ogni modifica."]}], "service": "sshd"},
    "sudo": {"linux": ["sudo --version | head -1", "dpkg -l sudo | awk '/^ii/{print $2,$3}'", "rpm -q sudo"], "mitigations": [], "service": None},
    "curl": {"linux": ["curl --version | head -1", "ldd $(command -v <programma>) | grep -i curl   # programmi che usano libcurl", "dpkg -l curl libcurl4 | awk '/^ii/{print $2,$3}'"], "mitigations": [], "service": None},
    "glibc": {"linux": ["ldd --version | head -1; getconf GNU_LIBC_VERSION", "dpkg -l libc6 | awk '/^ii/{print $2,$3}'", "rpm -q glibc"], "mitigations": [], "service": None},
    "linux_kernel": {"linux": ["uname -r", "dpkg -l 'linux-image*' | awk '/^ii/{print $2,$3}'", "rpm -q kernel", "[ -f /var/run/reboot-required ] && echo 'RIAVVIO NECESSARIO'   # dopo il patch del kernel il riavvio è obbligatorio"],
                     "mitigations": [{"when": r".", "steps": ["Se la CVE richiede un modulo/feature non usata, blocca il modulo: `echo 'install <modulo> /bin/false' > /etc/modprobe.d/disable-<modulo>.conf` e `rmmod <modulo>`.",
                                                               "Verifica i parametri sysctl raccomandati nell'advisory (`sysctl -a | grep <parametro>`)."]}], "service": None},
    "mysql": {"linux": ["mysql -V", "mysql -NBe 'select version();'", "dpkg -l 'mysql-server*' 'mariadb-server*' | awk '/^ii/{print $2,$3}'"], "mitigations": [], "service": "mysql"},
    "redis": {"linux": ["redis-server --version", "redis-cli INFO server | grep -E 'redis_version|tcp_port'", "redis-cli CONFIG GET bind; redis-cli CONFIG GET protected-mode"],
              "mitigations": [{"when": r".", "steps": ["Non esporre Redis: `bind 127.0.0.1`, `protected-mode yes`, `requirepass <segreto>`; limita i comandi pericolosi con ACL (`ACL SETUSER default -@dangerous`)."]}], "service": "redis"},
    "tomcat": {"linux": ["$CATALINA_HOME/bin/version.sh", "java -version 2>&1", "ps aux | grep -i '[c]atalina'"], "mitigations": [], "service": None},
    "java": {"linux": ["java -version 2>&1", "update-alternatives --list java 2>/dev/null", "ps -eo pid,args | grep -i '[j]ava' | head"], "windows": ["java -version", "Get-Package | ? Name -match 'Java|JDK|JRE'"], "mitigations": [], "service": None},
    "windows": {"windows": ["Get-ComputerInfo | Select WindowsProductName, OsVersion, OsBuildNumber", "Get-HotFix | Sort InstalledOn -Descending | Select -First 25   # KB installati",
                            "Get-HotFix -Id KB<numero>   # verifica del singolo aggiornamento indicato nell'advisory (errore = non installato = affetto)",
                            "wuauclt /detectnow; (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher().Search('IsInstalled=0').Updates | Select Title   # aggiornamenti mancanti"],
                "mitigations": [], "service": None},
    "exchange_server": {"windows": ["Get-ExchangeServer | Format-List Name, AdminDisplayVersion", "(Get-Command ExSetup.exe).FileVersionInfo.ProductVersion"], "mitigations": [], "service": None},
}
_ALIAS = {"http_server": "http_server", "httpd": "http_server", "apache_http_server": "http_server", "linux": "linux_kernel", "linux_kernel": "linux_kernel", "kernel": "linux_kernel",
          "windows_server": "windows", "windows_10": "windows", "windows_11": "windows", "openjdk": "java", "jdk": "java", "jre": "java", "libcurl": "curl", "glibc": "glibc",
          "mariadb": "mysql", "pan_os": "pan-os", "pan-os": "pan-os", "log4j": "log4j", "log4j2": "log4j"}


def _norm(s: str) -> str:
    return _re.sub(r"[\s\-]+", "_", (s or "").strip().lower())


def _catalog_for(product: str):
    k = _norm(product)
    k = _ALIAS.get(k, _ALIAS.get(k.replace("_", "-"), k))
    return PRODUCTS.get(k) or PRODUCTS.get(k.replace("_", "-"))


def _generic_verify(sw: dict, fam: str | None, fixed: str | None) -> list[str]:
    prod = (sw.get("product") or "<prodotto>").replace("_", "-")
    path = sw.get("install_path")
    out = []
    if fam in (None, "linux"):
        out += [f"dpkg -l '*{prod}*' | awk '/^ii/{{print $2,$3}}'   # Debian/Ubuntu", f"rpm -qa | grep -i '{prod}'   # RHEL/Alma/Rocky/SUSE", f"apt-cache policy {prod} 2>/dev/null | head -3   # versione installata e candidata"]
        if path:
            out.append(f"{path} --version 2>&1 | head -2   # versione del binario nel percorso censito")
        out.append("docker ps --format '{{.Names}} {{.Image}}'; trivy image --severity HIGH,CRITICAL <immagine>   # se il software gira in container")
    if fam in (None, "windows"):
        out += [f"Get-Package | Where-Object Name -like '*{prod}*' | Select Name, Version", f"Get-ItemProperty HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\* | Where DisplayName -like '*{prod}*' | Select DisplayName, DisplayVersion"]
    if fam == "network":
        out += ["Verifica la versione dalla CLI/interfaccia di management e confrontala con la tabella delle versioni corrette nell'advisory del vendor."]
    out.append(f"Scansione con SBOM/scanner: `trivy fs --scanners vuln <percorso>` oppure `grype dir:<percorso>` (cerca la CVE nell'output)")
    return out


def _version_check(fixed: str | None, sw: dict, fam: str | None) -> list[str]:
    if not fixed:
        return []
    pkg = (sw.get("product") or "<pacchetto>").replace("_", "-")
    out = []
    if fam in (None, "linux"):
        out.append(f"dpkg --compare-versions \"$(dpkg-query -W -f='${{Version}}' {pkg})\" lt '{fixed}' && echo 'AFFETTO: versione < {fixed}' || echo 'OK (>= {fixed})'   # Debian/Ubuntu "
                   f"(attenzione: i backport di sicurezza possono avere versioni diverse: verifica il changelog con `apt changelog {pkg} | grep -i <CVE>`)")
        out.append(f"printf '%s\\n%s\\n' \"$(rpm -q --qf '%{{VERSION}}' {pkg})\" '{fixed}' | sort -V | head -1   # RHEL: se la prima riga è la versione installata (< {fixed}) l'asset è affetto; usa `rpm -q --changelog {pkg} | grep -i <CVE>` per i backport")
    if fam in (None, "windows"):
        out.append(f"if ([version]'<versione_installata>' -lt [version]'{fixed}') {{ 'AFFETTO' }} else {{ 'OK' }}   # PowerShell")
    return out


def technical(cve: dict, asset: dict | None = None, software: dict | None = None, fixed: str | None = None) -> dict:
    """Guida tecnica per CVE (generica) o per alert (specifica per asset e software).
    Ritorna {verify:[{title, family, commands}], mitigations:[{title, steps}], detection:[{title, queries}], post_patch:[str]}."""
    desc = (cve.get("description") or "")
    labels = cve.get("labels") or []
    if software:
        prods = [software]
    else:
        allk = list(cve.get("products") or [])
        keys = sorted(allk, key=lambda k: (0 if _catalog_for(k.split(":")[-1]) else 1, k))[:3]       # prima i prodotti noti al catalogo
        prods = [{"vendor": k.split(":")[0], "product": k.split(":")[1] if ":" in k else k} for k in keys] or [{"vendor": "", "product": ""}]
    fam = family(asset, software) if (asset and software) else None
    verify, mitig = [], []
    for sw in prods:
        cat = _catalog_for(sw.get("product", "")) or {}
        cmds: list[str] = []
        fams = [fam] if fam else ["linux", "windows", "network"]
        for f in fams:
            cmds += cat.get(f, [])
        if not cmds:
            cmds = _generic_verify(sw, fam, fixed)
        else:
            cmds += _version_check(fixed, sw, fam)
        title = f"{sw.get('vendor', '')} {sw.get('product', '')}".strip() or "Software interessato"
        if asset:
            title += f" {sw.get('version') or ''} - asset {asset.get('hostname', '')}".rstrip()
        verify.append({"title": title, "family": fam or "tutte", "commands": cmds})
        for m in cat.get("mitigations", []):
            if _re.search(m["when"], desc, _re.I):
                mitig.append({"title": f"Specifica per {sw.get('product')}", "steps": m["steps"]})
    detection, seen = [], set()
    for c in cve.get("cwes") or []:
        t = CWE_TECH.get(c)
        if not t:
            continue
        name = CWE_GUIDE.get(c, (c,))[0]
        mitig.append({"title": f"{c} - {name}: contromisure tecniche", "steps": t["mitigate"]})
        if t["detect"] and c not in seen:
            seen.add(c); detection.append({"title": f"Rilevamento ({c})", "queries": t["detect"]})
    if not mitig:
        mitig.append({"title": "Contromisure generali", "steps": ["Applica il patch del vendor non appena disponibile e riduci l'esposizione: ACL sulle sole sorgenti necessarie, disabilita moduli/servizi non usati, segmenta la rete.",
                                                                  "Aumenta il monitoraggio del servizio (log, EDR, IDS) finché il patch non è applicato."]})
    if "ZERO-DAY" in labels or cve.get("in_kev"):
        mitig.insert(0, {"title": "Sfruttamento attivo: azioni immediate", "steps": ["Considera l'asset potenzialmente compromesso se era esposto prima del patch: dopo l'aggiornamento esegui la verifica di compromissione (sezione rilevamento) e ruota credenziali/chiavi presenti sul sistema.",
                                                                                      "Conserva i log e un'immagine/forensic dump prima di riavviare o modificare l'asset (catena di custodia)."]})
    post = []
    if fixed:
        post.append(f"Conferma che la versione installata sia >= {fixed} con gli stessi comandi di verifica usati sopra.")
    post += ["Riavvia i servizi/processi interessati (le librerie aggiornate restano vulnerabili in memoria finché non si riavvia): `needrestart -b` (Debian/Ubuntu) o `needs-restarting -s` (RHEL).",
             "Rieffettua una scansione dell'asset (`trivy fs` / scanner vulnerabilità) e verifica che la CVE non sia più riportata; poi chiudi l'alert nella piattaforma."]
    return {"verify": verify, "mitigations": mitig, "detection": detection, "post_patch": post}


def technical_text(t: dict, indent: str = "  ") -> list[str]:
    """Versione testo (per mail e report)."""
    L = []
    L.append("- Come verificare se l'asset è affetto:")
    for v in t["verify"]:
        L.append(f"{indent}[{v['title']}]")
        L += [f"{indent}  $ {c}" for c in v["commands"]]
    L.append("- Mitigazioni e workaround tecnici:")
    for m in t["mitigations"]:
        L.append(f"{indent}[{m['title']}]")
        L += [f"{indent}  * {s}" for s in m["steps"]]
    if t["detection"]:
        L.append("- Rilevamento di tentativi di sfruttamento:")
        for d in t["detection"]:
            L.append(f"{indent}[{d['title']}]")
            L += [f"{indent}  * {q}" for q in d["queries"]]
    L.append("- Verifica dopo il patch:")
    L += [f"{indent}  * {p}" for p in t["post_patch"]]
    return L


def technical_multi(cve: dict, targets: list[tuple[dict, dict, str | None]]) -> dict:
    """Guida per piu' asset impattati: ogni asset ha i suoi comandi di verifica; mitigazioni e rilevamento sono unificati."""
    if not targets:
        return technical(cve)
    out = {"verify": [], "mitigations": [], "detection": [], "post_patch": []}
    seen = {"m": set(), "d": set(), "p": set()}
    multi_tenant = len({(a or {}).get("tenant_id") for a, _, _ in targets}) > 1
    for asset, sw, fixed in targets:
        t = technical(cve, asset, sw, fixed)
        if multi_tenant:                      # stesso asset in clienti diversi: indica il cliente nel titolo
            for v in t["verify"]:
                v["title"] += f" [cliente: {asset.get('tenant_id')}]"
        out["verify"] += t["verify"]
        for m in t["mitigations"]:
            k = (m["title"], tuple(m["steps"]))
            if k not in seen["m"]:
                seen["m"].add(k); out["mitigations"].append(m)
        for d in t["detection"]:
            if d["title"] not in seen["d"]:
                seen["d"].add(d["title"]); out["detection"].append(d)
        for x in t["post_patch"]:
            if x not in seen["p"]:
                seen["p"].add(x); out["post_patch"].append(x)
    return out
