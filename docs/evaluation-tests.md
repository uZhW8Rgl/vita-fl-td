# Ergänzende Evaluationsprüfungen

Die Tests ergänzen die bestehenden normalen Trainings-, Recovery-, Early-,
Partial-, Zero- und Security-Szenarien. Implementierung und lokale Regression
sind von einer tatsächlichen Phala-Messung getrennt. Die tatsächlich ausgeführten Cloud-Versuche liegen mit ihren Bedingungen und
Einzelbelegen unter `validation/`; implementierte Adapter allein gelten nicht
als Cloud-Ergebnis.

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

Für die flüchtige Implementierung ist `ephemeral-key-lifecycle` das eigene
Profil. `require_all_keys: true` verlangt RSA-, Action-, Sello- und AIR-
Fingerprints, Schlüsselnachweise und Übereinstimmung der Node-/Python-Loader.
Zwei frische Challenges pro Fall prüfen die Stabilität innerhalb einer
Laufzeit. Neustarts und Imagewechsel müssen alle vier Fingerprints ändern;
das unveränderte alte RSA-Prüfchiffrat muss danach unentschlüsselbar sein.
Private Dateien liegen auf tmpfs; Swap, Core-Dumps und Dateimodi werden
aus der tatsächlichen Prüf-CVM berichtet. Der Action-Fingerprint ist der
SHA-256-Hash der normalisierten Ethereum-Adresse, kein DER-Public-Key-Hash.
`ephemeral_workload: true` wählt dieses Manifest auch in der separaten
Workload-Substitutionssuite. Deren erhaltenes Testvolume enthält nur
Prüfartefakte, keine privaten Schlüssel.

`cloud_experiments` integriert drei weitere Szenarien in denselben
Ergebnisvertrag: `cloud-components`, `admission-replay` und `storage-audit`.
Die erste Prüfung verwendet echte Produktionskomponenten in einer dedizierten
attestierten CVM; der Bericht wird durch seinen Hash an die Quote gebunden.
Kontrollierte Uhren prüfen Ablaufzeiten. PoP-Aufrufe auf Komponentenebene
ersetzen keinen mitgeschnittenen HTTP-/TLS-Replay am Produktionsreceiver.
Die Registrierungsprüfung übernimmt sechs tatsächlich erfolgreich geminte
Enrollment-Transaktionen, verändert öffentliche Argumente und prüft
registrierte Teilnehmer und Senderbindung mittels `eth_call`. Sie sendet
keine signierten Angriffs-Transaktionen und prüft kein neues DCAP-Enrollment.
Die Speicherprüfung appraised gespeicherte Baseline-/Ersatzimage-Quotes erneut
und meldet `FAIL`, wenn das Ersatzimage erhaltene Klartext-Modellbytes lesen
kann. Ihr Zufallsmodell durchläuft den produktiven Empfangspfad, liegt aber
auf einem dedizierten persistenten Testvolume; das ist keine Forensik der
ursprünglichen Produktionsdisks.

```bash
python -m vita_fl_td.evaluation_render --kind cloud \
  --config /ABSOLUTE/PATH/cloud-components-config.yaml \
  --output generated/cloud-components --prometheus https://YOUR-PROMETHEUS \
  --repetitions 1
# SMEW führt campaign.yaml aus und startet SMA; SMA ruft cloud_experiments auf.
```

Die Kampagnen vom 13.10.2026 liegen unter
`validation/chapter7-security-20261013/`. Dort stehen öffentliche YAML-
Konfigurationen, Image-Digests, Quellen-Snapshots, Quote-/Eventlog-Artefakte
und SMEW-/SMA-Berichte. Für neue Ausführungen müssen Checkout-Pfade,
eigene App-/CVM-IDs, Origins und unabhängige Plattform-Referenzen angepasst
werden. Administratorzugänge bleiben Umgebungsvariablen; Dateien mit
`.private` im Namen gehören nicht ins Reproduktionspaket. Jeder neue Versuch
erhält einen neuen Ausgabeordner; frühere `FAIL`-/`ERROR`-Berichte bleiben
erhalten. Die publizierten GHCR-Prüfimages sind über unveränderliche Digests
referenziert.

Recovery mit flüchtiger Identität verwendet
`faults.minimum_accepted_before_failure` und `faults.ephemeral_identity: true`.
Der erste Wert legt vorab fest, wie viele Beiträge vor dem Ausfall akzeptiert
sein müssen. Der zweite hält den ausgefallenen Teilnehmer während der
Fortschrittsmessung gestoppt und prüft die tatsächliche Arbeit aller
verbleibenden Teilnehmer. Ein späterer VM-Start stellt seine alte
eingefrorene Teilnehmeridentität nicht wieder her. Inferenzverfügbarkeit
ist gesondert zu messen, wenn genau dieser Teilnehmer den einzigen
zugelassenen Inferenzdienst betreibt.

Die dedizierten Images unter `../vita-fl/evaluation/phala-key-probe/` verwenden
unverändert den produktiven `loadParticipantKey`-Pfad und
`evaluation_key_probe.ts` des gepinnten Worker-Basisimages. Der zusätzliche,
authentifizierte Beobachtungsserver läuft auf Port 8001. Er ergänzt die
attestierten Claims um eine bei jedem Prozessstart neue `process_instance_id`
und die Kernel-`system_boot_id`. Ein Prozessneustart muss die erste Kennung
ändern und die zweite erhalten; ein bestätigter CVM-Stop/Start muss beide
ändern. Der Schlüsselvergleich erfolgt anhand des öffentlichen RSA-Fingerprints.

Die Claims, die neue Host-Challenge und die gemessene Konfiguration sind über
`SHA512("VITA-FL:key-evaluation:v1\0" || claims_json)` an die tatsächliche
TDX-Quote gebunden. Der Host prüft Provider-Appraisal, RTMR3-Replay, unabhängige
Plattform-Referenzmesswerte, gepinnte App-ID und Image-Digest. Weder RSA-Privatkey
noch KMS-Material werden ausgegeben. Eine Kopie des verschlüsselten
Baseline-Zustands bleibt für Wiederherstellung ausschließlich in der Test-TEE.
Die Diagnosefunktionen werden im regulären Worker nicht gestartet.

`python -m vita_fl_td.phala_lifecycle prepare` und `restore` bilden die echten
Lifecycle-Adapter für Prozessneustart, CVM-Stop/Start, Image-/Start-/Rollen-/Domain-
Änderungen und kontrollierte Entfernung/Wiederherstellung des Sealed State.
Sie nehmen dieselbe JSON-Eingabe wie `hardware_probe` entgegen. Die
`lifecycle_file` enthält den vorher festgelegten Namen, die CVM-ID, App-ID,
HTTPS-Origin und drei gepinnte Image-Referenzen. Der Adapter vergleicht Name
und App-ID mit Phalas API, bevor er die dedizierte `chapter7-`-Anwendung ändert.
`PHALA_CLOUD_API_KEY` und der in `probe_token_env` benannte Administrationstoken
kommen ausschließlich aus der privaten Umgebung. Cloud-Stop/Start und Imagewechsel warten auf
VM-Zustand **und** abgeschlossene Provider-Operation; `running` allein beweist
noch keine Anwendungsbereitschaft. Jeder mutierende Fall verlangt bestätigte
Wiederherstellung; eine zusätzliche Suite-Cleanup schützt Prozessabbrüche.

`key-continuity` prüft sieben Fälle: Baseline, Prozessneustart, CVM-Neustart,
freigegebenes Upgrade, nicht freigegebenes Image, neue Anwendung und fehlenden
Sealed State. `expected_outcomes` legt vor dem Lauf die Upgrade-/Neustart-
Erwartungen fest. `require_restart_markers: true` verlangt die tatsächlichen
Neustartbelege. `continue_on_failure: true` erhält einen fachlichen `FAIL`,
führt nach bestätigtem Cleanup aber die übrigen Fälle aus. Technische Fehler
bleiben `ERROR`; sie werden niemals als Sicherheitsablehnung gewertet.

Eine nicht freigegebene Variante wird mit demselben intakten verschlüsselten
Zustand geprüft. Registry-Ablehnung allein belegt keine Geheimnisverweigerung:
Das erwartete `KEY_UNAVAILABLE` verlangt zusätzlich Unseal-Ablehnung und keinen
RSA-Fingerprint. Kann das reale Image denselben Schlüssel wiederherstellen,
bleibt dieser Sicherheitstest `FAIL`. Der GetKey-/Netzwerkfehler
`KMS_DERIVATION_FAILED` zählt ebenfalls nicht als erfolgreiche Zugriffsverweigerung.
Eine neue Anwendung mit neuem State untersucht die Schlüsselinitialisierung;
sie beweist keine Ablehnung eines aus einer anderen App kopierten States.

`workload-substitution` startet echte, anschließend attestierte Varianten für
Image, Startkonfiguration, Rolle und Ledger-Domäne. Der Host ruft die
unveränderten Image-/Rollen-Policy-Funktionen des produktiven DeviceRegistry-
Bytecodes auf einem explizit isolierten lokalen Anvil auf. Diese Prüfgrenze
wird mit `policy_registry_only: true` und `context` dokumentiert. Es handelt
sich um eine Policy-Prüfung echter Cloud-Workloads, keine erneute vollständige
On-Chain-Quote-Registrierung: Die Diagnose-REPORTDATA ist kein Enrollment-Payload.
Nur beim freigegebenen Upgrade verändert der Adapter den erwarteten Image-
Digest der **lokalen Testregistry**; die unzulässige Variante bleibt abgelehnt.

Die Beispielkonfigurationen enthalten weiterhin Platzhalter. Konkrete
Kampagnen, Referenzmesswerte, Image-Digests und Provider-Identitäten werden vor
jeder Messung festgelegt und mit den Ergebnissen aufbewahrt. Baseline und
Cleanup stellen ausdrücklich das vorab freigegebene Image wieder her, auch
wenn ein früherer Versuch vor seiner regulären Wiederherstellung scheiterte. Der separate
Workflow `publish-evaluation-probes.yml` erzeugt drei GHCR-Probevarianten,
ohne das reguläre Deployment zu aktualisieren. Für die Messung vom 12.10.2026
wurden vorübergehend öffentliche, auf 24 Stunden begrenzte Registry-Pins
verwendet; sie sind kein dauerhafter Deployment-Ersatz.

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

## October lifecycle findings and the new key policy

The complete measured pre-change campaign is preserved under
`validation/chapter7-lifecycle-20261012T193410Z`; see `findings.json` and
`findings.txt`. Key continuity: FAIL (38/39 assertions), including actual
unapproved-image recovery of the prior RSA test key. Workload substitution:
PASS (20/20). Controlled recovery: ERROR despite 175 passing assertions, due
to the stale SCITT log-key reference. A separate subsequent inference with
pre-run trust anchors passed 36 assertions and 17 independent audit checks.
Do not overwrite the original ERROR or describe all experiments as passing.

The new participant implementation creates fresh, volatile RSA/action/Sello/AIR
keys for each workload lifetime. `ephemeral-key-lifecycle.example.yaml` declares
a separate six-case oracle: restart and image replacement must produce a
different RSA identity, and an unapproved image must still be rejected by the
registry policy. Such an image may generate its own new key; that is not recovery
of the preceding secret. Quote-bound claim versions 3/4 identify the volatile
profile; versions 1/2 remain supported for historical reports. The diagnostic
fixture can deliberately restart its process for measurement; production workers
disable automatic restart. No new cloud campaign has been executed for this
revision. A frozen run roster requires a new run to admit a new key set.

For the next campaign, build probe variants from the new worker revision and
explicitly pin `WORKER_BASE`; the fixture's default published base is the old
measured implementation and is retained only for reproduction. Create fresh
apps/disks, use `manifest(..., ephemeral=True)`, and independently pin the new
image, manifest, role and OS policies. The old persisted state is not a valid
starting condition for testing the volatile design. Extend the tests with fresh
full enrollment, rejection of old authority and sessions, and checks for private
key/plaintext persistence, swap and crash dumps. Fingerprint changes alone do
not establish absence of every disclosure route.

## Audit und Manipulationen echter Originale

`evidence_experiments` verwendet echte archivierte Produktionsobjekte als
Positivkontrolle. Die drei Profile werden mit `evaluation_render --kind evidence`
in den bestehenden SMEW/SMA-Ergebnisvertrag eingebunden:

- `training-mutations`: vollständige gepinnte Historie, extern vorgegebene
  Rundenfolge, Contributor-/Publisher-Signaturen, geordnete Commitments und
  alle verschlüsselten Veröffentlichungsobjekte. 29 innere Mutationen werden
  anhand spezifischer Fehlercodes beurteilt; ein äußerer Exporthash-Test wird
  separat ausgewiesen. Originale und lokale Vertrauensreferenzen bleiben erhalten.
- `inference-mutations`: zehn authentische SCITT-Statements einschließlich
  AIR, Session-, Sello- und verschlüsselter Owner-Evidenz. Die Positivkontrolle
  erhält frische Phala-Appraisals. Der historische Zeitanker kommt ausdrücklich
  aus einer verifizierten Receipt des vorab gepinnten Logs. 17 innere Mutationen
  prüfen Signaturen, Kontextbindungen und authentifizierte Entschlüsselung;
  zehn zusätzliche Fälle prüfen unveränderte ursprüngliche Statement-Digests.
  Der Owner-Schlüssel kommt ausschließlich aus der in der lokalen Policy
  benannten Umgebung. Dechiffrierte Tokens und genaue private I/O bleiben im RAM.
- `live-score-history`: reale RPC-Transaktionen und Receipts sowie historische
  Storage-Werte werden mit jedem Score-Ereignis und dessen qualifizierender
  Ursache abgeglichen. Acht zusätzliche Guard-Aufrufe verwenden ausschließlich
  historisches `eth_call`. Das ist weder Account-Impersonation auf einer
  veränderten Chain noch ein Nachweis neuer signierter TEE-Angriffstransaktionen.

Die gezielten inneren Mutationen umgehen ausdrücklich die äußere Dateihash-
oder Inclusion-Prüfung, um den eigentlichen Schutz zu erreichen. Die originale
Policy wird dafür nicht umgeschrieben. Nur vorab festgelegte Fehlercodes oder
klassifizierte lokale Kryptografieablehnungen zählen als erwartete Rejection;
Netzwerkprobleme und unerwartete Exceptions bleiben `ERROR`.

```bash
python -m vita_fl_td.evaluation_render --kind evidence \
  --config /ABSOLUTE/PATH/training-mutations-config.yaml \
  --output generated/training-mutations --prometheus https://YOUR-PROMETHEUS \
  --repetitions 1
# SMEW startet SMA mit der erzeugten campaign.yaml.
```

Die gemessenen Bedingungen, Berichte und Eingabe-Pins liegen unter
`validation/chapter7-integrity-20261013/`. Der Trainingsaudit umfasst sechs
Veröffentlichungen und 25 Beiträge des positiven flüchtigen Laufs. Die
Score-Evidenz stammt getrennt aus dem Recovery-Lauf: 22 Beiträge, sechs
Publikationen und eine Timeout-Penalty bei bereits null Punkten. Für einen
positiven Score-Abzug und wiederholte Penalty-Anwendung sind weitere kontrollierte
Bedingungen erforderlich. Die originale 24-Runden-Lernmessung wird durch diese
Archivprüfungen nicht nachträglich vervollständigt. Keine zusätzlichen
Worker-Ressourcen- oder Energiezeitreihen werden für diese Prüfungen behauptet.
