#!/usr/bin/env python3
"""
=============================================================
 tiggisecusourceIA — Script de collecte automatique
 Tourne chaque jour à 07h00 via GitHub Actions
=============================================================
Sources :
  - CVE / Vulnérabilités IA  → NIST NVD API
  - Actualités sécurité IA   → RSS (The Hacker News, ArXiv, CISA)
  - Réglementations IA       → Flux officiels EU / ANSSI
  - Incidents IA             → AI Incident Database + AIAAIC
"""

import json, os, re, time, urllib.request, xml.etree.ElementTree as ET
from datetime import datetime, timezone

# ─── Chemin de sortie ─────────────────────────────────────
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_FILE  = os.path.join(SCRIPT_DIR, "ai_security_data.json")

# ─── API NVD ──────────────────────────────────────────────
NVD_API_URL = (
    "https://services.nvd.nist.gov/rest/json/cves/2.0"
    "?keywordSearch=artificial+intelligence+machine+learning"
    "&resultsPerPage=15&startIndex=0"
)

# ─── Sources RSS ──────────────────────────────────────────
RSS_SOURCES = [
    {"name":"The Hacker News — IA","url":"https://feeds.feedburner.com/TheHackersNews","category":"Actualités","color":"#e74c3c",
     "keywords":["ai","artificial intelligence","machine learning","llm","chatgpt","openai","deepfake","model"]},
    {"name":"ArXiv — Sécurité IA","url":"https://rss.arxiv.org/rss/cs.CR","category":"Recherche","color":"#9b59b6",
     "keywords":["adversarial","poisoning","backdoor","llm","neural network","deep learning","privacy","federated"]},
    {"name":"CISA Alertes","url":"https://www.cisa.gov/cybersecurity-advisories/all.xml","category":"Vulnérabilités","color":"#e67e22",
     "keywords":["ai","ml","model","llm","neural","machine learning"]},
    {"name":"MIT Tech Review","url":"https://www.technologyreview.com/feed/","category":"Actualités","color":"#2980b9",
     "keywords":["ai safety","artificial intelligence risk","machine learning","security","deepfake"]},
    {"name":"Schneier on Security","url":"https://www.schneier.com/feed/atom","category":"Actualités","color":"#e74c3c",
     "keywords":["ai","artificial intelligence","machine learning","llm","neural","model"]},
    {"name":"EU Digital — IA","url":"https://digital-strategy.ec.europa.eu/en/rss.xml","category":"Réglementations","color":"#27ae60",
     "keywords":["artificial intelligence","ai act","regulation","compliance","risk","llm"]},
]

# ─── Données de référence (toujours présentes) ────────────
REFERENCE_INCIDENTS = [
    {"id":"INC-2026-001","title":"Deepfake CFO : fraude de 25 M€ dans une multinationale","description":"Un employé trompé par une vidéoconférence entièrement générée par IA (deepfake) a transféré 25 millions d'euros vers des comptes frauduleux à Hong Kong.","date":"2026-03-12","severity":"Critique","category":"Incidents","source":"AI Incident Database","url":"https://incidentdatabase.ai/","color":"#c0392b"},
    {"id":"INC-2026-002","title":"Jailbreak GPT-4 via technique DAN — diffusion massive","description":"Une technique de jailbreak 'Do Anything Now' a contourné les garde-fous de GPT-4, permettant la génération de contenu malveillant avant correction par OpenAI.","date":"2026-03-08","severity":"Haute","category":"Incidents","source":"AIAAIC Database","url":"https://www.aiaaic.org/","color":"#e74c3c"},
    {"id":"INC-2026-003","title":"Empoisonnement de données : modèle IA médical compromis","description":"Un modèle d'IA diagnostique utilisé dans 3 hôpitaux européens a été compromis via injection de données corrompues dans son pipeline d'entraînement continu.","date":"2026-03-01","severity":"Critique","category":"Incidents","source":"AIAAIC Database","url":"https://www.aiaaic.org/","color":"#c0392b"},
    {"id":"INC-2026-004","title":"WormGPT v3 : LLM criminel vendu sur le darkweb","description":"Nouvelle version de WormGPT, modèle sans garde-fous de sécurité, circulant sur forums cybercriminels. Spécialisé en phishing et génération de malware.","date":"2026-03-11","severity":"Critique","category":"Incidents","source":"Cybersecurity Insiders","url":"https://cybersecurityinsiders.com/","color":"#c0392b"},
    {"id":"INC-2026-005","title":"Chatbot bancaire manipulé par injection de prompt indirecte","description":"Un assistant virtuel bancaire a été manipulé via injection de prompt pour autoriser des virements non autorisés en contournant les validations de sécurité.","date":"2026-02-14","severity":"Haute","category":"Incidents","source":"AIAAIC Database","url":"https://www.aiaaic.org/","color":"#e74c3c"},
]

REFERENCE_REGULATIONS = [
    {"id":"REG-2026-001","title":"EU AI Act Phase 2 — Systèmes à haut risque","description":"Obligations pour les systèmes IA à haut risque (santé, justice, infrastructures) en application. Amendes jusqu'à 30 M€ ou 6 % du CA mondial.","date":"2026-03-01","severity":"Info","category":"Réglementations","source":"Commission Européenne","url":"https://digital-strategy.ec.europa.eu/en/policies/regulatory-framework-ai","color":"#27ae60"},
    {"id":"REG-2026-002","title":"NIST AI RMF 1.1 — Nouvelles directives LLM","description":"Mise à jour du cadre de gestion des risques IA avec profils spécifiques aux LLMs : transparence, traçabilité, robustesse aux attaques adversariales.","date":"2026-02-15","severity":"Info","category":"Réglementations","source":"NIST","url":"https://www.nist.gov/artificial-intelligence","color":"#27ae60"},
    {"id":"REG-2026-003","title":"ANSSI — Guide sécurisation des déploiements IA","description":"L'ANSSI publie un guide de sécurisation des systèmes IA pour les OIV avec exigences de cloisonnement, supervision et résilience.","date":"2026-03-10","severity":"Info","category":"Réglementations","source":"ANSSI","url":"https://www.ssi.gouv.fr/","color":"#27ae60"},
]

# ─── Helpers ──────────────────────────────────────────────
def fetch_url(url, timeout=15):
    try:
        req = urllib.request.Request(url, headers={"User-Agent":"tiggisecusourceIA/1.0","Accept":"*/*"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read().decode("utf-8", errors="replace")
    except Exception as e:
        print(f"  ⚠ {url[:60]}: {e}")
        return None

def keywords_match(text, kws):
    t = text.lower()
    return any(k.lower() in t for k in kws)

def parse_rss(xml_text, src):
    items = []
    try:
        xml_text = re.sub(r' xmlns[^=]*="[^"]*"','',xml_text)
        xml_text = re.sub(r'<[a-z]+:','<',xml_text)
        xml_text = re.sub(r'</[a-z]+:','</',xml_text)
        root = ET.fromstring(xml_text)
        ch = root.find(".//channel") or root
        for entry in (ch.findall("item") or root.findall(".//entry"))[:30]:
            te = entry.find("title"); le = entry.find("link")
            de = entry.find("description") or entry.find("summary")
            pe = entry.find("pubDate") or entry.find("published") or entry.find("updated")
            title = (te.text or "").strip() if te is not None else ""
            link  = (le.text or "").strip() if le is not None else ""
            desc  = re.sub(r"<[^>]+>"," ",(de.text or "")).strip()[:300] if de is not None else ""
            date_raw = (pe.text or "").strip() if pe is not None else ""
            if not keywords_match(f"{title} {desc}", src["keywords"]): continue
            date_str = datetime.now().strftime("%Y-%m-%d")
            for fmt in ("%a, %d %b %Y %H:%M:%S %z","%Y-%m-%dT%H:%M:%SZ","%Y-%m-%dT%H:%M:%S%z"):
                try: date_str = datetime.strptime(date_raw[:30],fmt).strftime("%Y-%m-%d"); break
                except: pass
            items.append({"id":f"RSS-{abs(hash(title))%100000:05d}","title":title,"description":desc or "Voir l'article complet.",
                          "date":date_str,"severity":"Info","category":src["category"],"source":src["name"],"url":link,"color":src["color"]})
            if len(items)>=5: break
    except Exception as e:
        print(f"  ⚠ Parsing RSS ({src['name']}): {e}")
    return items

def fetch_nvd():
    print("  🔍 NVD CVE...")
    raw = fetch_url(NVD_API_URL)
    if not raw: return []
    cves = []
    try:
        for v in json.loads(raw).get("vulnerabilities",[])[:12]:
            cve = v.get("cve",{})
            cid = cve.get("id","CVE-????")
            desc = next((d["value"] for d in cve.get("descriptions",[]) if d.get("lang")=="en"),"")[:300]
            score = 0.0
            for key in ("cvssMetricV31","cvssMetricV30","cvssMetricV2"):
                ml = cve.get("metrics",{}).get(key,[])
                if ml: score = ml[0].get("cvssData",{}).get("baseScore",0.0); break
            if score>=9:   sev,col="Critique","#c0392b"
            elif score>=7: sev,col="Haute","#e74c3c"
            elif score>=4: sev,col="Moyenne","#e67e22"
            else:          sev,col="Faible","#27ae60"
            pub = cve.get("published",datetime.now().isoformat())[:10]
            cves.append({"id":cid,"title":f"{cid} — CVSS {score}","description":desc,"date":pub,
                         "severity":sev,"category":"Vulnérabilités","source":"NIST NVD",
                         "url":f"https://nvd.nist.gov/vuln/detail/{cid}","color":col,"cvss_score":score})
    except Exception as e:
        print(f"  ⚠ NVD parse: {e}")
    print(f"     → {len(cves)} CVE(s)")
    return cves

def collect_all():
    print(f"\n{'='*55}\n tiggisecusourceIA — COLLECTE {datetime.now().strftime('%d/%m/%Y %H:%M')}\n{'='*55}\n")
    cves = fetch_nvd()
    rss_items = []
    for src in RSS_SOURCES:
        print(f"  📡 {src['name']}...")
        raw = fetch_url(src["url"])
        if raw:
            items = parse_rss(raw, src)
            print(f"     → {len(items)} article(s)")
            rss_items.extend(items)
        time.sleep(0.5)

    all_entries = cves + rss_items + REFERENCE_INCIDENTS + REFERENCE_REGULATIONS
    seen, unique = set(), []
    for e in all_entries:
        k = e.get("id") or e.get("title","")
        if k not in seen: seen.add(k); unique.append(e)
    unique.sort(key=lambda x: x.get("date",""), reverse=True)

    stats = {
        "total": len(unique),
        "vulnerabilities": sum(1 for e in unique if e.get("category")=="Vulnérabilités"),
        "news":            sum(1 for e in unique if e.get("category")=="Actualités"),
        "research":        sum(1 for e in unique if e.get("category")=="Recherche"),
        "incidents":       sum(1 for e in unique if e.get("category")=="Incidents"),
        "regulations":     sum(1 for e in unique if e.get("category")=="Réglementations"),
        "critical":        sum(1 for e in unique if e.get("severity")=="Critique"),
        "high":            sum(1 for e in unique if e.get("severity")=="Haute"),
    }
    output = {
        "last_updated": datetime.now(timezone.utc).isoformat(),
        "last_updated_local": datetime.now().strftime("%d/%m/%Y à %H:%M"),
        "stats": stats,
        "entries": unique,
    }
    with open(DATA_FILE,"w",encoding="utf-8") as f:
        json.dump(output, f, ensure_ascii=False, indent=2)
    print(f"\n✅ {stats['total']} entrées | Critique:{stats['critical']} | Haute:{stats['high']}")
    print(f"   → {DATA_FILE}\n")

if __name__=="__main__":
    collect_all()
