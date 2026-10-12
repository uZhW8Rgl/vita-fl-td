# Ergänzende Evaluationsprüfungen

Die Tests ergänzen die bestehenden normalen Trainings-, Recovery-, Early-,
Partial-, Zero- und Security-Szenarien. Implementierung und lokale Regression
sind von einer tatsächlichen Phala-Messung getrennt. Neue Cloud-Ergebnisse
werden durch diese Änderung nicht behauptet.

## Ausführen über SMEW und SMA

Der neue `component_suite` führt die versionierten Python-, Node- und
Foundry-Tests aus. Er prüft echte Produktionskomponenten mit lokalen Fixtures;
die Quote-Appraisal-Grenze wird ausdrücklich simuliert. `result.json` enthält
deshalb `boundary: local-component-tests-with-synthetic-provider-boundaries`.

```bash
cd vita-fl-td
python -m pip install -e '.[test,audit]'
# Zusätzlich die bestehenden VITA-Python-Abhängigkeiten installieren.
# Node-Build und Foundry/solc müssen vorhanden sein:
npm run build --prefix ../vita-fl/dfl/node_server
python -m vita_fl_td.component_suite --config configs/component-security.example.yaml --plan
python -m vita_fl_td.component_suite --config configs/component-security.example.yaml \
  --publish-artifacts published/local-security
```

Die Beispielkonfiguration löst Checkout-Pfade relativ zur Konfigurationsdatei
auf. Für SMA absolute Pfade zu Python, Node, Forge und solc setzen. Die
vollständige Suite umfasst Evidenzmutationen, Transport und Job-Kontext,
Modellvorbereitung und Signaturablehnung, Input-Provenienz, Lernmetriken,
Trainingshistorie, Archiv-Replay, Testorakel, Schlüssel-Sealing und Verträge.
Einzelne `groups` können bewusst ausgewählt werden; der Ergebnisbericht hält
diesen Prüfumfang fest. Ein ausgelassener Test zählt nicht als bestanden.

```bash
python -m vita_fl_td.evaluation_render --kind component \
  --config configs/component-security.example.yaml --output generated/security-local \
  --prometheus http://YOUR-PROMETHEUS:9090 --repetitions 3
```

`generated/security-local/sma.yaml` ist der SMA-Workload,
`campaign.yaml` die SMEW-Kampagne. Der übliche SMEW-Aufruf kann diese Kampagne
planen und ausführen. Alle Wiederholungen erhalten neue Laufverzeichnisse und
Run-IDs. Eine gemeinsame Testumgebung wird durch `exclusive` serialisiert.
Portable Ergebnisse sind `result.json`, `junit.xml` und `run-artifacts.zip`.
Rohe Adapterausgaben, Test-Tracebacks und Störungsdiagnosen bleiben lokal in
Dateien mit eingeschränkten Zugriffsrechten. Messreihen werden erst nach Auswahl
tatsächlich vorhandener Prometheus-Ziele ergänzt; lokale Testzeiten sind keine
Phala-Ressourcen- oder Energiemessungen.

## Schlüsselkontinuität und echte Workload-Varianten

`dfl/node_server/src/evaluation_key_probe.ts` verwendet denselben
`loadParticipantKey`-Pfad wie der Worker. Eine dedizierte Testanwendung startet
`node /dfl/node_server/dist/evaluation_key_probe.js`; sie benötigt
`DOCKER=phala`, `EVALUATION_GATES_ENABLED=true`, `ACCOUNT_ADDRESS` sowie den
persistenten `PARTICIPANT_KEY_STATE_PATH`. Der Testprozess hat keinen SSH-Zugang.
Sein HTTP-Endpunkt ist `POST /v1/evaluation/key` auf Port 8090; im dedizierten
Deployment HTTPS-Weiterleitung, Ports und Healthcheck passend konfigurieren.
Der reguläre Worker startet diesen Diagnoseprozess nicht automatisch.

Die Antwort enthält nur öffentliche Fingerprints, den Hash des Sealed State,
App-ID, gemessene Konfiguration, Event-Log und Quote. `REPORTDATA` bindet die
exakten JSON-Claims und eine neue Host-Challenge:
`SHA512("VITA-FL:key-evaluation:v1\\0" || claims_json)`.
Der private RSA-Key und das dstack-Schlüsselmaterial werden nicht exportiert.
Der Host prüft die tatsächliche Quote mit Phala, RTMR3-Replay und den lokal
ausgewählten Image-Digest. Eine lokale Policy enthält die zugelassenen
`allowed_platform_measurements`; der offizielle Appraisal-Endpunkt wird vom
Verifier festgelegt und nicht aus der Evidenz übernommen.

`configs/key-continuity.example.yaml` prüft Baseline, Prozess- und CVM-Neustart,
zugelassene und nicht zugelassene Images, eine andere Anwendung und fehlenden
Sealed State. `expected_outcomes` legt **vor** dem Lauf die Erwartungen für
Neustart/Upgrade fest: `SAME_KEY`, `DIFFERENT_KEY` oder `KEY_UNAVAILABLE`.
Damit wird eine neue Image-Version nicht ohne Begründung als schlüsselgleich
vorausgesetzt. Aus dem Testlabel allein folgt keine Beziehung: der Treiber
vergleicht die tatsächlichen Fingerprints mit der Baseline.

Eine nicht zugelassene Variante muss mit demselben intakten Sealed State
geprüft werden. Registry-Ablehnung allein belegt keine Geheimnisverweigerung.
Der Test verlangt zusätzlich die beobachtete Unseal-Ablehnung, keinen
RSA-Fingerprint und denselben State-Hash. Ein beliebiger GetKey-/Netzwerkfehler
wird als `KMS_DERIVATION_FAILED` beobachtet und nicht als erfolgreiche
KMS-Zugriffsverweigerung gewertet. Die verwendete SDK-Fehlerschnittstelle liefert
dafür keine allgemein belastbare, separate Denial-Kategorie.

`configs/workload-substitution.example.yaml` verwendet echte attestierte
Varianten für Image, Startkonfiguration, Rolle und Ledger-Domäne. Der Host
prüft anschließend die tatsächlichen Image-/Rollen-Allowlist-Funktionen des
lokal ausgewählten Registry-Vertrags. **Dies ist ein Workload-Policy-Test**;
der Diagnose-REPORTDATA ist kein gültiger Registrierungspayload. Eine neue
Registrierungstransaktion und deren vollständige Admission-Prüfung werden damit
nicht behauptet. Diese Guards werden zusätzlich in Foundry geprüft.

Die Beispiel-Endpunkte, Digests, Registry-Adressen und Provider-Adapter sind
Platzhalter. Die Testvariante muss bewusst zugelassen und vor einer Messung
deployt werden. Neustart, Imagewechsel und State-Entfernung erfolgen über
explizite `prepare_command`-/`restore_command`-Adapter. Sie müssen ihre
Beendigung mit Case und Challenge bestätigen. Eine zusätzliche
`cleanup_command` schützt auch den Abbruch des Probe-Prozesses. Diese
umgebungsspezifischen Adapter sind nicht als universelle Phala-Imageverwaltung
implementiert; die vorhandenen Lifecycle-Controller können dafür verwendet
werden. Kein Neustart und kein Deployment wurde hier automatisch ausgeführt.

## PoP-Replay, Sitzungen und Evidenzmutationen

Im dedizierten Agent-Deployment aktiviert `AGENT_EVALUATION_ENABLED=true` zwei
zusätzliche Schnittstellen hinter der vorhandenen authentifizierten UI:

* `POST /api/sessions/{id}/tee-inference/verify`: prüft eine Evidenzkopie gegen
  den ursprünglichen Request, die bereits verifizierte Sitzung und die lokale
  Image-Policy. Referenzen bleiben begrenzt, laufen ab und sind an den
  erzeugenden Chat gebunden. Erfolgreiche und negative Prüfungen werden mit
  eindeutiger Audit-Event-ID im Chat dokumentiert.
* `POST /api/sessions/{id}/evaluation/transport/{case}`: erzeugt mit der
  bestehenden Agentidentität echte PoP-Requests. Signing Seed, JWT und Proof
  verlassen den Agenten nicht zum Experimenthost.

`cloud_agent_bridge` kann seine bestehende Mutation-Matrix jetzt gegen die
erste Schnittstelle ausführen: Original vor/nach dem Test, veränderte Response,
Request, RTMR3-Eventfolge, Compose und Session-ID. Die lokale Regression prüft
zusätzlich eine andere, korrekt signierte Inferenz: sie ist für ihren eigenen
Kontext gültig und wird im ursprünglichen Kontext abgewiesen.

Die Transport-Matrix prüft Wiederholung, gleichzeitige Wiederholung, veränderte
Body-/Method-/URL-/Token-/Session-Bindungen, abgelaufenen Proof/Token/Sitzung
und eine alte Sitzung nach Receiver-Neustart. Positive Antworten durchlaufen
die reguläre Sello-Verifikation. Gleichzeitiger Replay darf genau einen
belegten Job erzeugen. Ein unerwarteter HTTP-Status oder ein fehlender Pflichtbeleg
ist `ERROR`, kein bestandener Negativtest. TLS-Schlüsseländerungen werden vor
dem Senden von Credentials erkannt. Für den Neustartfall wird der neue Peer
frisch attestiert, bevor die absichtlich alte Session-ID gesendet wird.

`configs/transport-replay.example.yaml` benötigt einen über die normale
Toolfolge vorbereiteten Chat mit Modell/Job, eine `NETRC` mit explizitem
UI-Hosteintrag und genügend Zeit für den tatsächlichen Sitzungsablauf. Das
Probe-Kommando ist `python -m vita_fl_td.remote_probe`. Die reguläre Produktion
attestiert weiterhin jede neue Transportverbindung.

## Trainingshistorie und Archiv-Replay

```bash
python -m vita_fl_td.training_export --rpc-url https://YOUR-TEST-RPC \
  --gm-storage 0xYOUR_GM --expected-chain-id 31337 --expected-registry 0xYOUR_REGISTRY \
  --gateway-url https://YOUR-GATEWAY/ipfs --output exports/history-01
python -m vita_fl_td.audit_cli --config configs/training-audit.example.yaml --plan
python -m vita_fl_td.audit_cli --config configs/training-audit.example.yaml
python -m vita_fl_td.audit_cli --config configs/archive-replay.example.yaml
```

Der History-Export rekonstruiert angenommene Beiträge aus Events und den
originalen Transaktionsdaten. Der Auditor berechnet EIP-712-Signaturen,
Domain/Parent-/Nonce-Bindungen, die geordnete Input-Root, die signierte
Aggregation, den CID-Tupel-Hash und die Hashes der exakten verschlüsselten
Output-Artefakte neu. Veränderte Signaturen, Vertauschungen, CIDs, Ciphertexte,
Policy-Werte und finale Modellreferenzen werden abgefangen.

Die ausgegebene `training-policy.json` ist zunächst ein **Kandidat** für die
lokale Prüfer-Policy. Domain, Blockanker und SHA256 der gesamten History müssen
über den vertrauenswürdigen Experimentkanal unabhängig ausgewählt werden.
Ein Blockhash authentifiziert keine beliebigen JSON-RPC-Antworten. Historische
Registry-Autorisierung und Accepted State hängen daher weiter von diesem
RPC-/Export-Vertrauen ab. Schlüsselrotation innerhalb desselben Blocks benötigt
zusätzliche Transaktionszustandsbelege. Private Modellparameter, Tensorarithmetik
und Datenqualität werden durch diese öffentliche Prüfung nicht rekonstruiert.

Archive-Replay liest `transparency-evidence.zip` direkt oder aus
`run-artifacts.zip`, ohne VITA-Runtime oder Transparenzlog zu kontaktieren.
Es prüft alle zehn Workflow-Statements: AIR, drei Attestierungssitzungen,
drei Sello-Receipts und drei verschlüsselte Owner-Kontexte. Die lokalen
Log-Keysets, Workload-Referenzen und vollständige Receiver-Policy werden separat
gepinnt; Letztere liegt in `<policy_file>.receiver.json`. Eingebettete Policies
ersetzen diese Pins nicht. Historische Keysets bei einer Log-Rotation behalten.

`owner: false` braucht keinen privaten Owner-Key und meldet den öffentlichen
Prüfumfang als `PARTIAL` im Detailreport. Mit `owner: true` wird der private
Owner-Key ausschließlich aus der lokal ausgewählten Umgebungsvariable gelesen;
die exakten Tool-I/O-Preimages werden im Speicher geprüft und nicht exportiert.
Originale TLS-Handshakes und konsumierte PoP-Nonces werden nicht rekonstruiert.
Phala-Quote-Appraisal bleibt eine Online-Abhängigkeit.

Standardmäßig gilt die aktuelle Auditor-Uhr. `trust_log_time: true` verwendet
ausschließlich den kryptografisch überprüften Zeitwert des lokal gepinnten
Log-Receipts. Das setzt zusätzlich Vertrauen in diese Log-Uhr voraus; die AIR-
Zeit kann sich nicht selbst als Trusted Clock legitimieren.

## Fail-closed, Scores, Provenienz und Job-Kontext

`fault_probe` führt die normale deterministische Toolfolge im Cloud-Agenten
aus. Ein positiver Kontrolllauf benötigt den unabhängigen Transparenzaudit.
Bei Artefakt-, Keybundle-, Log-, Appraisal- oder Receipt-Störungen braucht es
einen bestätigten Prepare-Adapter, einen separaten Inspect-Adapter und einen
Restore-Adapter. Der Negativlauf muss am vorab gewählten Tool mit dem exakten,
vorab gepinnten Fehlerfingerprint enden. Unbekannte Fehler und Transportausfälle
zählen nicht. Das atomare finale Modellbundle wird vor und nach dem Test gelesen
und muss unverändert sein. `configs/fault-integrity.example.yaml` enthält die
vollständige Matrix einschließlich Wiederherstellungskontrolle. Das normale
Worker-Image erhält dafür kein allgemeines Manipulationsinterface.

Die lokale Suite prüft darüber hinaus:

* Scores, identische/conflictierende Beiträge, Penalties, Eligibility, Timeout-
  Stimmen und Finalisierung mit den bestehenden Vertragstests. Der neue Fall
  verwendet eine tatsächlich gültige alte Aggregationssignatur nach einem
  Rundenabbruch: Veröffentlichung, Credit und Nonce bleiben unverändert.
* Pixel-, Label-, Signer-, Rollen-, Zertifikats-, Fingerprint- und Snapshot-
  Mutationen an öffentlichen signierten ChestMNIST-Fixtures. Sie werden vor
  Tensorbildung und Optimizer-Start abgewiesen.
* Inferenz vor Preparation, einen Job nach Modellwechsel, eine veraltete
  Sitzung und einen Log-Ausfall nach dem Forward-Pass. Wiederherstellung wird
  positiv geprüft. Ein zurückgehaltener Beleg behauptet keinen Rollback des
  bereits erfolgten Forward-Passes.
* `macro_f1_finite_label_count`, `macro_auroc_finite_label_count` und
  `macro_f1_zero_handled` im bestehenden Metrikexport. Per-Label-F1/AUROC sind
  bereits vorhanden. Der bisherige Macro-F1-Wert bleibt erhalten; sein
  tatsächlicher Nenner und der Vergleich mit Nullbehandlung werden sichtbar.
  Bestehende CSV-Dateien behalten ihr Spaltenschema; die neuen Werte stehen
  dort vollständig im JSONL-Export. Neue Experiment-CSVs enthalten auch die
  zusätzlichen Spalten. Alte Ergebniszeilen werden nicht umgeschrieben.

Diese Komponentenprüfungen ersetzen keine Cloud-Messung derselben Fälle.
Die Live-Kataloge für Score-, Input- und Job-Probes stellen ein geschlossenes
Beobachtungsschema bereit; deren spezielle Deployment-Adapter sind noch zu
konfigurieren. Native Modell-/Lerngüte-Versuche benötigen ihre eigenen Fixtures
und Seeds. Klinische Validierung, Poisoning-Robustheit, Konsistenz gegenüber
Split Views und kompromittierte Plattform-/Governance-Roots werden nicht als
durch diese Tests gelöst dargestellt.
