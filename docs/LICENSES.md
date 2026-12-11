# Fonti dati: licenze e termini d'uso

Ricognizione del **2026-12-11**, fatta leggendo le pagine ufficiali dei siti. **Non è un parere legale**: va confermata dal vostro legale/DPO prima di un uso commerciale (per esempio MSSP con clienti paganti).
Le pagine che non è stato possibile leggere sono marcate **NON VERIFICATO**: non è stato riempito nessun vuoto a memoria. Lo stesso elenco è visibile in piattaforma in **Fonti e licenze** (`/fonti`); il codice è in `services/ingestion/licenses.py`.

Legenda: ✅ verificata, riuso con attribuzione consentito · ⚠️ non verificata · ⛔ restrittiva (termini letti: non commerciale / diritti riservati)

## Fonti istituzionali e open data

| Fonte | Stato | Cosa dicono i termini | Attribuzione | Pagina letta |
|---|---|---|---|---|
| NVD (NIST) | ⚠️ | NON VERIFICATO: pagina non renderizzata, `nist.gov/oism/copyright` risponde 404. Da controllare il disclaimer "not endorsed or certified by NVD". | Citare NVD | https://nvd.nist.gov/general/nvd-dashboard |
| CISA KEV e ICS advisory | ⚠️ | NON VERIFICATO: `cisa.gov/about/website-policies` risponde 404. | Citare CISA | https://www.cisa.gov/known-exploited-vulnerabilities-catalog |
| CVE.org / CVE Program | ⚠️ | NON VERIFICATO: la pagina risponde 200 ma senza testo estraibile. | Citare CVE Program | https://www.cve.org/Legal/TermsOfUse |
| FIRST EPSS | ⚠️ | Nessuna licenza esplicita. Dichiarato: "EPSS scores are published daily, free of charge, with no registration required." Nulla su uso commerciale o ridistribuzione; pagina Copyright di FIRST non letta. | Citare FIRST per prudenza | https://www.first.org/epss/data |
| ENISA EUVD | ⚠️ | NON VERIFICATO: `enisa.europa.eu/legal-notice` risponde 404 e il sito EUVD era "Application Unavailable". | Citare ENISA | https://euvd.enisa.europa.eu/ |
| OSV.dev | ✅ (per fonte) | Nessuna licenza unica: ogni fonte ha la sua. GHSA, Red Hat, Debian: CC BY 4.0. Ubuntu, Alpine: CC BY-SA 4.0. **Chainguard/Wolfi: CC BY-NC-ND 4.0 (non commerciale)**. La piattaforma oggi non filtra per fonte del record. | Secondo la fonte | https://google.github.io/osv.dev/data/ |
| GitHub Advisory Database | ✅ | "This project is licensed under the terms of the CC-BY 4.0 open source license." Record derivati da NVD/CVE possono avere condizioni proprie (non verificato). | CC BY 4.0: creatori, licenza, URI, indicazione delle modifiche | https://github.com/github/advisory-database |
| CERT-EU | ✅ | CC BY 4.0 "unless otherwise noted" (Decisione 2011/833/EU). Esclusi marchi, loghi, nomi; possibili diritti di terzi. "provided appropriate credit is given and changes are indicated". | Credito + modifiche | https://cert.europa.eu/legal-notice |
| CERT-AgID | ✅ | Dati con licenza CC-BY 4.0 "salvo ove diversamente indicato". | "sia sempre citata la fonte e – ove possibile – riportato l'indirizzo web della pagina originale" | https://cert-agid.gov.it/note-legali/ |
| NCSC UK | ⚠️ | NON VERIFICATO: `ncsc.gov.uk/copyright` risponde 404. La Open Government Licence non è confermata. | Citare NCSC | https://www.ncsc.gov.uk/ |
| RansomLook | ✅ | CC BY 4.0 per contenuti e API di ransomlook.io: "free to share and adapt the material for any purpose, even commercially, provided that appropriate credit is given". Le fonti esterne che aggrega possono avere condizioni proprie. Il codice del progetto ha licenza incoerente (GPLv3 nel file LICENSE, AGPLv3 nel README): non rilevante finché si usano solo i dati, rilevante se se ne riusa il codice. Si conservano solo nomi dei gruppi e conteggi. | "RansomLook © 2022-2026" | https://ransomlook.io/about |
| MITRE ATT&CK® | ✅ | Licenza MITRE (non CC): "non-exclusive, royalty-free license to use ATT&CK® for research, development, and commercial purposes", con obbligo di riprodurre copyright e licenza. La pagina dei Terms of Use era vuota; letto il LICENSE.txt del dataset. | "© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation." | https://github.com/mitre-attack/attack-stix-data/blob/master/LICENSE.txt |

## Blog di threat intelligence (feed RSS/Atom)

Si memorizzano solo titolo, link ed estratto breve; il testo completo non viene conservato. Nessuna delle pagine lette ha una clausola specifica sui feed RSS.

| Fonte | Stato | Cosa dicono i termini | Pagina letta |
|---|---|---|---|
| Unit 42 (Palo Alto Networks) | ⛔ | Termini del sito: licenza limitata, uso personale e non commerciale, nessuna riproduzione senza autorizzazione scritta. La pagina supera il limite di lettura: parte delle clausole è da riassunto, non verbatim. | https://www.paloaltonetworks.com/legal-notices/terms-of-use |
| Microsoft Security Blog | ⛔ | Termini generali Microsoft: "Unless otherwise specified, the Services are for your personal and non-commercial use." Clausola generale, non specifica per il blog; testo del 2022. | https://www.microsoft.com/en-us/legal/terms-of-use |
| The DFIR Report | ⛔ | Nessuna licenza aperta trovata; "© The DFIR Report. All Rights Reserved." | https://thedfirreport.com/ |
| Cisco Talos | ⚠️ | NON VERIFICATO: nessuna pagina dei termini trovata; il sito riporta "All rights reserved". | https://blog.talosintelligence.com/ |
| Socket | ⚠️ | NON VERIFICATO: pagina dei termini 403. | https://socket.dev/terms-of-service |
| BleepingComputer | ⚠️ | NON VERIFICATO: pagina dei termini 403. | https://www.bleepingcomputer.com/terms-of-use/ |
| Securelist (Kaspersky) | ⚠️ | NON VERIFICATO: sito non raggiungibile dal container; collector già disattivato. | https://securelist.com/ |

## Cosa ne consegue

1. **Uso interno**: il rischio è basso. Nessuna delle fonti vieta la lettura per uso proprio.
2. **Servizio MSSP a clienti paganti**: le fonti ✅ sono utilizzabili con attribuzione (già mostrata in `/fonti`, nel piè di pagina e nella scheda CVE). Per le ⚠️ serve una conferma; per le ⛔ i termini letti sono contrari.
3. **Da decidere (non applicato)**: disattivare di default i collector ⛔ (Unit 42, Microsoft, DFIR Report) e magari i ⚠️ blog, oppure chiedere un'autorizzazione scritta agli editori. Si disattivano da Admin → Fonti dati e collector.
4. **OSV**: se serve un uso commerciale prudente, filtrare i record Chainguard/Wolfi (CC BY-NC-ND) e tenere presente CC BY-SA per Ubuntu/Alpine.
5. Rileggere queste pagine periodicamente: i termini cambiano.
