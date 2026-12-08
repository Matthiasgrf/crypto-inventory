# CryptoInventory

Enterprise-Kryptografie-Inventar mit Post-Quanten-Readiness – ein CBOM-Werkzeug (Cryptography Bill of Materials) in der Art von IBM Guardium Cryptography Manager, Keyfactor AgileSec oder SandboxAQ AQtive Guard.

Was es kann:

- **Discovery**: TLS-Endpunkte, Quellcode und Dateisysteme scannen. Zertifikate, CycloneDX-CBOMs und CSV-Listen importieren.
- **Inventar**: Algorithmen, Zertifikate, Schlüssel, Secrets, Protokolle und Bibliotheken, jeweils einem IT-Asset zugeordnet. Algorithmusnamen werden normalisiert, und bei erneuten Scans werden doppelte Einträge zusammengeführt.
- **Policy-Engine** in der Datenbank: 31 vordefinierte Regeln, zum Beispiel für veraltete Algorithmen, schwache Schlüssellängen, alte TLS-Versionen, ablaufende Zertifikate, die Schlüsselrotation, CNSA 2.0 und HNDL. Eigene Regeln legt man mit einem Bedingungs-Editor an. Findings werden automatisch erzeugt und wieder geschlossen.
- **Risikobewertung** pro Krypto-Asset und pro IT-Asset (0–100). Dabei zählen auch Umgebung, Kritikalität und Datenklassifizierung.
- **Quantum-Readiness**: Einstufung jedes Krypto-Assets (quantensicher, hybrid, quantenverwundbar). Daraus entsteht ein priorisiertes Migrations-Backlog P1–P3 mit Zielalgorithmen (ML-KEM, ML-DSA, SLH-DSA) und Fristen nach NIST IR 8547 und CNSA 2.0.
- **Findings-Workflow**: Status, Zuständige, Fälligkeit, Notizen und Risikoakzeptanz.
- **CycloneDX 1.6 CBOM**: Import und Export, außerdem CSV-Export.
- **migrate-post-quantum**: Die `findings.json` des Agent-Skills [migrate-post-quantum](https://github.com/Factory-AI/migrate-post-quantum) wird importiert. Seine bestätigten Befunde werden mit Schwere, HNDL-Exposition, Blast Radius und Migrationsweg zu Findings.
- **LeanIX-Integration**: IT-Systeme (Applications, IT Components) werden aus LeanIX importiert und nachts abgeglichen. LeanIX bleibt führend für die Stammdaten, die Kryptografie wird im Tool gepflegt.
- **Mandantenfähig**: Organisationen mit den Rollen Owner, Admin, Analyst und Viewer, Einladungen per E-Mail und ein vollständiges Audit-Log.
- **Login ist Pflicht**: Supabase Auth mit E-Mail und Passwort, Registrierung und Passwort-Reset.

## Architektur

```
┌────────────────────┐      ┌──────────────────────────────────────────────┐
│ Web-App (React/Vite)│◀────▶│ Supabase                                      │
│  Dashboard, Inventar│ JWT  │  Auth (E-Mail/Passwort)                       │
│  Findings, Quantum  │      │  Postgres + Row Level Security pro Org        │
│  Discovery, Policies│      │   ├─ Trigger: Normalisierung & PQC-Einstufung │
└────────────────────┘      │   ├─ Policy-Engine (PL/pgSQL) → findings      │
┌────────────────────┐      │   ├─ Risiko-Score, Audit-Log                  │
│ CLI-Scanner (Node)  │─────▶│   └─ RPCs: create_organization, dashboard_stats│
│  tls | code | fs    │      └──────────────────────────────────────────────┘
└────────────────────┘
        │ CycloneDX-CBOM (Datei) ──▶ Upload in der Web-App
```

Die gesamte Geschäftslogik liegt in der Datenbank. Damit gelten für Web-App, CLI und eigene Integrationen über die Supabase-API dieselben Regeln. Auch die Sicherheitsprüfungen sitzen dort: RLS und spaltengenaue Rechte. Spalten wie `risk_score`, `quantum_status` und `normalized_algorithm` kann ein Client nicht selbst setzen.

| Verzeichnis | Inhalt |
|---|---|
| `supabase/migrations/` | Schema, RLS, Policy-Engine, Standardregeln, RPCs, Grants |
| `supabase/tests/engine_test.sql` | Integrationstest der Engine (läuft in einer Transaktion mit Rollback) |
| `src/` | Web-App (React 19, React Router 7, Tailwind 4) |
| `src/shared/` | Gemeinsamer Code für Web und CLI: Algorithmus-Parser, CBOM-Konvertierung, Importer |
| `scanner/` | CLI-Scanner ohne weitere Abhängigkeiten, mit Tests |

## Einrichtung

Voraussetzung ist Node.js 20 oder neuer.

```bash
npm install
```

```bash
cp .env.example .env
```

In `.env` werden die Projekt-URL und der Publishable Key eingetragen. Beide stehen im Supabase-Dashboard unter *Project Settings → API*.

```
VITE_SUPABASE_URL=https://<projekt>.supabase.co
VITE_SUPABASE_PUBLISHABLE_KEY=sb_publishable_...
```

```bash
npm run dev
```

Produktions-Build (liegt danach in `dist/`, das als statische Seite gehostet werden kann):

```bash
npm run build
```

### Hosting auf GitHub Pages

Der Workflow `.github/workflows/pages.yml` testet und baut die App bei jedem Push auf `main` und veröffentlicht sie unter `https://<github-user>.github.io/<repo>/`. Manuell starten lässt er sich unter *Actions → Deploy to GitHub Pages → Run workflow*.

1. Im Repository unter *Settings → Pages* als **Source „GitHub Actions“** wählen.
2. Den Code nach `main` bringen. Der Workflow läuft dann automatisch.
3. In Supabase unter *Authentication → URL Configuration* die Pages-Adresse als *Site URL* und als *Redirect URL* eintragen, z. B. `https://matthiasgrf.github.io/crypto-inventory/`.

Supabase-URL und Publishable Key stehen als Standardwerte im Workflow. Sie lassen sich über Repository-Variablen `VITE_SUPABASE_URL` und `VITE_SUPABASE_PUBLISHABLE_KEY` überschreiben (*Settings → Secrets and variables → Actions → Variables*). Der Unterpfad wird über `BASE_PATH` gesetzt. Damit Deep Links wie `/crypto-inventory/findings` funktionieren, wird `index.html` als `404.html` mitveröffentlicht.

Eine öffentlich erreichbare App heißt auch: Jeder kann sich registrieren und eine eigene, von anderen getrennte Organisation anlegen. Wer das nicht will, schaltet unter *Authentication → Sign In / Providers* die Option *Allow new users to sign up* ab und lädt Nutzer nur noch über die Einstellungen der App ein. Wer eingeladen ist, braucht dann ein Konto, das ein Admin im Supabase-Dashboard unter *Authentication → Users → Invite user* anlegt.

### Datenbank

Die Migrationen in `supabase/migrations/` sind im Projekt **crypto-manager** bereits eingespielt. Für ein neues Projekt verknüpft man es zuerst mit der Supabase CLI:

```bash
supabase link --project-ref <projekt-ref>
```

Danach spielt man die Migrationen ein:

```bash
supabase db push
```

Integrationstest der Engine, zum Beispiel mit `psql` oder im SQL-Editor. Der Test hinterlässt keine Daten:

```bash
psql "$DATABASE_URL" -f supabase/tests/engine_test.sql
```

### Einstellungen in Supabase Auth

- **Authentication → URL Configuration**: Als *Site URL* die Adresse der Web-App eintragen, lokal `http://localhost:5173`. Dieselbe Adresse gehört auch zu den *Redirect URLs*, damit Bestätigungs- und Passwort-Reset-Links funktionieren.
- **E-Mail-Bestätigung**: Standardmäßig ist sie aktiv. Neue Nutzer melden sich erst nach Klick auf den Bestätigungslink an. Für Tests kann sie unter *Authentication → Providers → Email* abgeschaltet werden.
- Für den Produktivbetrieb empfiehlt sich ein eigener SMTP-Server (*Authentication → Emails*), weil der eingebaute Versand stark limitiert ist.

### Tägliche Neubewertung (empfohlen)

Ablaufdaten von Zertifikaten und das Schlüsselalter ändern sich mit der Zeit, auch ohne neuen Scan. Über die Erweiterung `pg_cron` (*Database → Extensions*) lässt sich eine tägliche Neubewertung einplanen:

```sql
select cron.schedule('reevaluate-crypto', '17 3 * * *', $$select public.reevaluate_all_orgs()$$);
```

## Bedienung

1. **Registrieren und anmelden.** Danach eine Organisation anlegen, auf Wunsch mit Demodaten.
2. **Discovery**: CBOM-, Zertifikats- (PEM/DER/CRT) oder CSV-Dateien hochladen, eine CSV-Vorlage gibt es auf der Seite. Alternativ den CLI-Scanner verwenden.
3. **Dashboard / Inventar / Findings**: Ergebnisse auswerten und Findings zuweisen.
4. **Quantum-Readiness**: das Migrations-Backlog priorisieren.
5. **Policies**: Standardregeln ein- oder ausschalten und eigene Regeln anlegen. Jede Änderung bewertet das Inventar sofort neu.
6. **Einstellungen**: Mitglieder einladen und Rollen vergeben. Hier steht auch die Organisations-ID für den CLI-Upload.

### Rollen

| Rolle | Lesen | Inventar und Findings bearbeiten | Policies, Mitglieder und Organisation verwalten |
|---|:-:|:-:|:-:|
| Viewer | ✓ | – | – |
| Analyst | ✓ | ✓ | – |
| Admin | ✓ | ✓ | ✓ (außer Owner verwalten) |
| Owner | ✓ | ✓ | ✓ |

Eine Organisation behält immer mindestens einen Owner. Wird jemand per E-Mail eingeladen, der noch kein Konto hat, wird er bei der Registrierung automatisch Mitglied.

## CLI-Scanner

```bash
npm run scan -- tls example.com:443 intranet.local:8443 --enum-ciphers
```

```bash
npm run scan -- code ./mein-repository
```

```bash
npm run scan -- fs /etc/ssl --asset web-01 --env production
```

| Modus | Ermittelt |
|---|---|
| `tls` | TLS-Versionen (1.0–1.3), Cipher-Suites (mit `--enum-ciphers` vollständig), Schlüsselaustausch und angebotene Gruppen, einschließlich Test auf hybrides ML-KEM (X25519MLKEM768). Dazu Zertifikatskette, Signaturalgorithmus, Schlüssel und Laufzeit |
| `code` | Krypto-Aufrufe in Java, Python, JS/TS, Go, C#, C/C++, PHP und Ruby (z. B. `Cipher.getInstance`, `hashlib`, `createHash`, `x509`, `RSA.generate`), hartkodierte Schlüssel, Krypto-Bibliotheken aus Manifesten wie package.json, pom.xml, requirements.txt und go.mod |
| `fs` | Zertifikate, private Schlüssel, Keystores und SSH-Schlüssel im Dateisystem |
| `mpq` | Keine eigene Suche: übernimmt die `findings.json` von migrate-post-quantum (siehe unten) |

Standardmäßig schreibt der Scanner eine CycloneDX-1.6-CBOM (`--out datei.json`), die man in der Web-App unter *Discovery* hochlädt. Mit `--upload` geht das Ergebnis direkt in die Datenbank. Dafür braucht der Scanner ein Konto mit Rolle Analyst oder höher:

```bash
export SUPABASE_URL=https://<projekt>.supabase.co
```

```bash
export SUPABASE_PUBLISHABLE_KEY=sb_publishable_...
```

```bash
export CRYPTOSCAN_EMAIL=scanner@firma.de
```

```bash
export CRYPTOSCAN_PASSWORD=...
```

```bash
npm run scan -- tls example.com --upload --org <organisations-id>
```

Erneute Scans aktualisieren bestehende Einträge, es entstehen keine Duplikate. Behobene Schwachstellen werden automatisch als *resolved* markiert.

## Import aus migrate-post-quantum

[migrate-post-quantum](https://github.com/Factory-AI/migrate-post-quantum) ist ein Agent-Skill (z. B. für Claude Code oder Factory Droid). Er untersucht Repositories, Systeme und Hersteller auf quantenanfällige Kryptografie und bewertet jeden Befund. Seine `findings.json` übernimmt das Tool so:

- **Hochladen**: in der Web-App unter *Discovery → PQC-Audit (migrate-post-quantum)*. Eine `findings.json` im CBOM-Feld wird ebenfalls erkannt. Alternativ per CLI:

  ```bash
  npm run scan -- mpq ./findings.json --upload --org <organisations-id>
  ```

- **Abbildung**: Jeder Befund wird ein Krypto-Asset beim IT-Asset seines Scopes (Repository → Repository, System → Anwendung, Hersteller → Cloud-Service, Abhängigkeit → Sonstiges). Ein bestehendes IT-Asset mit gleichem Namen, etwa aus LeanIX, wird wiederverwendet. Algorithmus, Primitiv und Schlüssellänge kommen aus `asset`, die Fundstelle aus dem ersten Nachweis. Die vollständige Bewertung steht unter `properties.mpq` und erscheint auf der Detailseite.
- **Findings**: Die Standardregel `MPQ-FINDING` erzeugt für jeden bestätigten (`confirmed`) und nicht behobenen Befund ein Finding. Titel, Schwere (`informational` → info) und Maßnahme (Ziel, Vorgehen, Schritte, Blocker, Übergangslösung) übernimmt sie aus dem Befund. Meldet der Skill später `remediation_status: remediated`, schließt sich das Finding beim nächsten Import automatisch. Meldet er `accepted_risk`, wird das Finding auf *Risiko akzeptiert* gesetzt, mit einer Notiz. Nimmt er die Akzeptanz zurück, öffnet es sich wieder. Übernommen wird nur eine Änderung in der Quelle: Wer den Status im Tool ändert, behält ihn auch nach erneutem Import, und ein *False Positive* wird nie überschrieben.
- **Beispiel zum Testen**: `examples/migrate-post-quantum-findings.json` (14 Befunde, schemakonform). Die Scope-Namen entsprechen den Demo-Daten, sodass die Befunde nach *Demo-Daten laden* an den vorhandenen IT-Assets hängen.
- **Filter**: `rejected` wird nie übernommen. `needs_validation` nur auf Wunsch (Häkchen bzw. `--include-unvalidated`), dann ohne MPQ-Finding.
- **Erneute Importe** aktualisieren die Einträge über den `fingerprint` des Befunds, auch wenn sich Titel oder Fundstelle ändern.
- Die übrigen Regeln (z. B. `PQC-VULNERABLE`, `PQC-HNDL`) bewerten die importierten Krypto-Assets zusätzlich. Wer nur die Sicht des Skills will, deaktiviert sie unter *Richtlinien*.

Regeln können generell Titel, Maßnahme und Schwere aus dem Datensatz lesen (`policy_rules.title_field`, `remediation_field`, `severity_field`, jeweils ein Punkt-Pfad wie `properties.mpq.title`). Mit `status_field` übernimmt eine Regel außerdem `accepted_risk` aus dem Datensatz.

## LeanIX-Integration

IT-Systeme lassen sich aus SAP LeanIX importieren. **LeanIX bleibt führend für die Stammdaten**, das Tool pflegt die Kryptografie.

| Feld | Gepflegt in |
|---|---|
| Name, Beschreibung, Owner (Subscription „Responsible“), Lifecycle, Tags, Art (aus Typ und Kategorie) | LeanIX, im Tool gesperrt |
| Geschäftskritikalität (Business Criticality) und Geschäftsbereich (User Groups), nur bei Applications | LeanIX, im Tool gesperrt |
| Kritikalität von IT Components, Umgebung, Datenklassifizierung, Hostname | Tool |
| Krypto-Assets, Findings, Quantum-Readiness | Tool |

Die Sperre setzt die Datenbank durch (Trigger `assets_protect_leanix`): Gemasterte Felder lassen sich nicht ändern, und LeanIX-Systeme lassen sich im Tool nicht löschen. Factsheets, die in LeanIX archiviert oder gelöscht werden, werden im Tool als *archiviert* markiert und nicht gelöscht, damit ihre Krypto-Historie erhalten bleibt. Gibt es bereits ein lokal angelegtes IT-Asset mit gleichem Namen, wird es mit dem Factsheet verknüpft und übernommen, seine Krypto-Daten bleiben erhalten.

**Einrichtung**

1. In LeanIX unter *Administration → Technical Users* einen technischen Nutzer anlegen. Die Rolle *Viewer* genügt, weil nur gelesen wird. Den API-Token kopieren.
2. In der App unter *Einstellungen → LeanIX-Integration* (nur Admins) eintragen:
   - die Instanz-Adresse, z. B. `https://eu-10.leanix.net` (der Host aus der LeanIX-URL im Browser)
   - den API-Token
   - die Factsheet-Typen
3. Auf **„Jetzt synchronisieren“** klicken. Das Ergebnis jedes Laufs steht im Protokoll darunter.

Der Token wird verschlüsselt im Supabase Vault gespeichert und ist im Browser nicht lesbar. Der Abgleich läuft in der Edge Function `supabase/functions/leanix-sync`, als Adresse sind nur `https://*.leanix.net` zugelassen.

**Nächtlicher Abgleich**

Im Projekt crypto-manager ist das bereits eingerichtet. Für ein neues Projekt wird zuerst die Edge Function deployt:

```bash
supabase functions deploy leanix-sync --no-verify-jwt
```

Danach im SQL-Editor die Projekt-URL im Vault ablegen und den Job anlegen. Das Cron-Geheimnis legt die Migration selbst an.

```sql
select vault.create_secret('https://<projekt>.supabase.co', 'project_url');
select cron.schedule('leanix-nightly', '17 2 * * *', $$select public.leanix_sync_all()$$);
```

## Policy-Engine

Eine Regel besteht aus einem Asset-Typ, einem Schweregrad und einer Liste von Bedingungen, die alle zutreffen müssen (UND-Verknüpfung). Ein Beispiel:

```json
[
  { "field": "primitive", "op": "in", "value": ["pke", "key-agree", "kem"] },
  { "field": "quantum_status", "op": "eq", "value": "quantum_vulnerable" },
  { "field": "data_classification", "op": "in", "value": ["confidential", "restricted"] }
]
```

- **Operatoren**: `eq`, `neq`, `in`, `not_in`, `lt`, `lte`, `gt`, `gte`, `matches`, `not_matches` (Regex, ohne Groß-/Kleinschreibung), `exists`, `not_exists`.
- **Felder**: alle Spalten von `crypto_assets`, Pfade in `properties` (z. B. `properties.key_exchange`) und berechnete Felder: `days_to_expiry`, `validity_days`, `key_age_days`, `days_since_seen`, `asset_environment`, `asset_kind`, `asset_criticality` und `data_classification`.
- **Risiko-Score**: Gewicht des schwersten offenen Findings (kritisch 90, hoch 70, mittel 45, niedrig 20, info 5), plus 5 für jedes weitere offene Finding, höchstens 100.

## Tests

```bash
npm test
```

Das sind die Unit- und Integrationstests von Scanner und Shared-Code, darunter ein echter lokaler TLS-Server.

```bash
npm run typecheck
```

`supabase/tests/engine_test.sql` prüft die Datenbank-Engine: Normalisierung, Findings, automatische Auflösung, Rechte, Mandantentrennung und Owner-Schutz.

## Sicherheitshinweise

- Alle Tabellen haben RLS. Der anonyme Zugriff (`anon`) hat keinerlei Rechte.
- Der Supabase Security Advisor meldet `authenticated_security_definer_function_executable` für die RPCs. Das ist so gewollt: Diese Funktionen prüfen die Berechtigung selbst (`can_write`, `can_admin`, Mitgliedschaft).
- Private Schlüssel werden **nie** gespeichert. Der Scanner erfasst nur Fundort, Typ und Schlüssellänge.
- Der Publishable Key darf im Frontend stehen. Den `service_role`-Key niemals in die Web-App oder in `.env` eintragen.
