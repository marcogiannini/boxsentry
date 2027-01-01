# Prove su computer veri

Il codice per Windows e macOS viene compilato e testato dalla GitHub Action, ma alcune cose si vedono solo su un computer vero: i comandi di sistema, i permessi, i percorsi dei browser, le notifiche e gli aggiornamenti. Questa è la lista delle prove da fare prima di un rilascio importante.

Per ogni prova c'è **cosa fare** e **cosa deve succedere**. Se il risultato è diverso, apri una segnalazione su GitHub con il sistema operativo, la versione di BoxSentry e, se possibile, l'output di `boxsentry --json`.

Tempo indicativo: 30–40 minuti per sistema.

## Prima di iniziare

- Usa un utente **normale** (non amministratore), come la maggior parte delle persone.
- Tieni installati almeno due browser (per esempio Chrome e Firefox) con un paio di estensioni.
- Annota la versione del sistema: Windows (`winver`), macOS ( → Informazioni su questo Mac).

## 1. Installazione e primo avvio

**Windows**
- [ ] Installa con `BoxSentry-…-windows-x64-setup.exe`.
  → L'installer parte; se Windows mostra SmartScreen, compare «Ulteriori informazioni» → «Esegui comunque». Nel menu Start c'è BoxSentry con la sua icona.
- [ ] Estrai `…-windows-x64-portable.zip` in un'altra cartella e avvia `BoxSentry.exe`.
  → Si apre senza installare nulla.
- [ ] (Se pubblicato sullo Store) installa dallo Store.
  → In Impostazioni l'aggiornamento automatico dice che gli aggiornamenti arrivano dallo Store.

**macOS**
- [ ] Apri il `.dmg` e trascina BoxSentry in Applicazioni.
- [ ] Primo avvio.
  → Se macOS blocca l'app: Impostazioni di sistema → Privacy e sicurezza → «Apri comunque». Dopo, l'app si apre normalmente.
- [ ] Prova sia su Mac **Apple Silicon** sia, se possibile, su Mac **Intel**.

**Entrambi**
- [ ] Al primo avvio compare l'avviso su cosa resta sul computer e cosa viene inviato.
- [ ] La lingua è quella del sistema (o inglese se non supportata). Il tema è scuro.
- [ ] La Panoramica mostra la **guida in tre passi** «Benvenuto in BoxSentry».

## 2. Controllo completo

- [ ] Premi «Avvia il controllo completo».
  → Finisce in circa un minuto, senza finestre del terminale che lampeggiano (Windows) e senza richieste di password.
- [ ] Il primo passo della guida ha la spunta; sotto il punteggio compaiono «Le cose più importanti da sistemare» (se ci sono problemi).
- [ ] Apri ogni area dalla barra laterale. Nessun risultato deve dire «errore» o contenere testo non tradotto (chiavi come `sys.fw.title`).

Controlla che questi risultati siano **giusti** rispetto al computer:

**Windows**
- [ ] Windows Defender attivo e definizioni aggiornate.
- [ ] Firewall attivo per i tre profili (dominio, privato, pubblico).
- [ ] BitLocker / Crittografia dispositivo: stato corretto (su Windows Home può non esserci).
- [ ] Windows Update: aggiornamenti in sospeso come in Impostazioni → Windows Update.
- [ ] Programmi da aggiornare: la lista è simile a `winget upgrade`.
- [ ] Smart App Control / SmartScreen: stato corretto.
- [ ] Programmi all'avvio: uguali a Gestione attività → App di avvio.
- [ ] Telemetria e ID pubblicità: corrispondono a Impostazioni → Privacy.
- [ ] Programmi in esecuzione: su un PC pulito compare «Nessun programma in esecuzione con un nome sospetto».
- [ ] Copia `C:\Windows\System32\notepad.exe` in Download due volte, con i nomi `fattura.pdf.exe` e `svchost.exe`, e avvia entrambe le copie. Riesegui il controllo.
  → Compaiono due problemi gravi: doppia estensione e finto programma di Windows, con PID e percorso. Chiudi i due Blocco note e cancella le copie.
- [ ] Antimanomissioni e SmartScreen: su un PC con Defender compaiono «La protezione antimanomissioni di Microsoft Defender è attiva» e «SmartScreen è attivo». Con un altro antivirus l'antimanomissioni non compare.
- [ ] Spegni «Controlla app e file» in Sicurezza di Windows → Controllo app e browser e riesegui il controllo.
  → Compare «SmartScreen è disattivato». Riattivalo.
- [ ] Attività pianificate: su un PC pulito compare «Nessuna attività pianificata sospetta (N controllate)».
- [ ] In PowerShell crea un'attività di prova che avvia il Blocco note da Temp:
  `Copy-Item C:\Windows\System32\notepad.exe $env:TEMP\prova.exe; Register-ScheduledTask -TaskName ProvaBoxSentry -Action (New-ScheduledTaskAction -Execute "$env:TEMP\prova.exe") -Trigger (New-ScheduledTaskTrigger -Daily -At 3am)`
  → Riesegui il controllo: compare «Un'attività pianificata sospetta» con «\ProvaBoxSentry». Poi togli tutto: `Unregister-ScheduledTask ProvaBoxSentry -Confirm:$false; Remove-Item $env:TEMP\prova.exe`.
- [ ] Macro di Office (se c'è Office): in Word, File → Opzioni → Centro protezione → Impostazioni macro → «Attiva tutte le macro».
  → Compare «Le macro partono senza chiedere in Microsoft Word». Rimetti «Disattiva macro VBA con notifica».

**macOS**
- [ ] FileVault, Firewall, Gatekeeper e SIP: stato corretto.
- [ ] Aggiornamenti di macOS: separati quelli principali (nuova versione di macOS) dagli aggiornamenti di sicurezza.
- [ ] Programmi da aggiornare: la lista è simile a `brew outdated` (se c'è Homebrew).
- [ ] Elementi di login e LaunchAgent: uguali a Impostazioni di sistema → Generali → Elementi di login.
- [ ] Fine supporto: la versione di macOS è indicata come supportata o no correttamente.
- [ ] Attività pianificate: nel Terminale `(crontab -l; echo "0 3 * * * /tmp/prova") | crontab -`.
  → Compare «Un'attività pianificata sospetta». Poi togli la riga con `crontab -e`.
- [ ] Macro di Office (se c'è Office): in Word → Impostazioni → Sicurezza → «Abilita tutte le macro».
  → Compare «Le macro partono senza chiedere in Microsoft Word». Rimetti «Disabilita tutte le macro con notifica».

**Browser (entrambi)**
- [ ] Ogni browser installato viene trovato, con la versione giusta.
- [ ] Le estensioni elencate sono quelle installate.
- [ ] Imposta un motore di ricerca insolito in un browser e riesegui il controllo.
  → Compare l'avviso di browser dirottato. Rimettilo come prima.

**Tutti i sistemi**
- [ ] Programmi di controllo remoto: senza programmi di questo tipo compare «Nessun programma di controllo remoto».
- [ ] Installa AnyDesk (o TeamViewer) senza aprirlo: compare come informazione «Programma di controllo remoto installato». Aprilo e riesegui il controllo: diventa un avviso «È aperto un programma di controllo remoto: AnyDesk».
- [ ] LibreOffice (se c'è): Strumenti → Opzioni → Sicurezza → Sicurezza macro → «Basso».
  → Compare «Le macro partono senza chiedere in LibreOffice». Rimetti «Alto».

## 3. Falsi allarmi

- [ ] Su un avviso, premi **«Sbagliato?»**.
  → Si apre il browser su GitHub con una segnalazione già compilata (nome del controllo, gravità, versione, sistema). Nessun nome utente, percorso o indirizzo nel testo. Non serve inviarla.
- [ ] Premi «Ignora» su un avviso.
  → Scompare dal punteggio e finisce in fondo alla sezione; si ripristina da lì.

## 4. Strumenti

- [ ] **Controlla un link**: incolla un link accorciato (bit.ly o share.google).
  → Mostra l'indirizzo finale.
- [ ] **Analisi di un'email**: incolla le intestazioni di un'email vera (Gmail: «Mostra originale»).
  → SPF, DKIM e DMARC letti correttamente.
- [ ] **Codice QR**: apri l'immagine di un QR.
  → Mostra il contenuto e controlla il link.
- [ ] **Password esportate**: esporta un CSV di prova (con password inventate) e caricalo.
  → Trova le password deboli e riutilizzate; «Elimina il file» lo cancella.
- [ ] **Test della VPN**: con e senza VPN.
  → Con la VPN, rete e paese cambiano; nessuna perdita se la VPN è configurata bene.
- [ ] **Documenti sensibili**: metti in Download un file vuoto chiamato `carta identità.pdf`.
  → Viene trovato. Poi cancellalo.
- [ ] **Foto con posizione**: con una foto scattata dal telefono con il GPS.
  → Viene trovata; la rimozione della posizione funziona e la foto si apre ancora.
- [ ] **Dispositivi sulla rete** e **test di velocità**: funzionano senza permessi di amministratore.

## 5. Leak e identità

- [ ] Controlla un'email che sai essere in un furto di dati (o `test@example.com`).
  → Mostra i furti trovati, oppure un messaggio chiaro se il servizio non risponde.
- [ ] Controlla una password di prova (per esempio `password123`).
  → Risulta rubata, con il numero di volte.

## 6. Report

- [ ] «Esporta report» in HTML.
  → Il file si apre nel browser, con il tema giusto e senza testo non tradotto.

## 7. Scansione automatica e notifiche

- [ ] Nella guida o nelle Impostazioni attiva il controllo **settimanale**.
  → Il terzo passo della guida ha la spunta.
  - Windows: in Utilità di pianificazione c'è l'operazione BoxSentry.
  - macOS: esiste `~/Library/LaunchAgents/com.marcosbox.boxsentry.scan.plist`.
- [ ] Da terminale, esegui `boxsentry --background-scan`.
  → Nessuna finestra; se ci sono problemi nuovi, arriva una notifica di sistema.
- [ ] Disattiva il controllo automatico.
  → L'operazione / il LaunchAgent viene rimosso.

## 8. Aggiornamento

Serve una versione più vecchia installata (scaricala dalle Release).

- [ ] Avvia la versione vecchia.
  → Compare l'avviso della nuova versione con le novità.
- [ ] «Aggiorna ora».
  → Si vedono le fasi (scaricamento, verifica della firma, installazione); al termine l'app si riapre con la nuova versione.
- [ ] Ripeti staccando la rete durante lo scaricamento.
  → BoxSentry riprova da solo e, se non riesce, mostra un errore chiaro senza rompere l'installazione.
- [ ] «Salta questa versione».
  → Al riavvio l'avviso non compare più per quella versione.

## 9. Riga di comando

Su macOS il programma da terminale è `/Applications/BoxSentry.app/Contents/MacOS/boxsentry`; su Windows è `BoxSentry.exe` nella cartella di installazione.

- [ ] `boxsentry --cli` stampa il riepilogo nel terminale.
- [ ] `boxsentry --json` produce JSON valido.
- [ ] `boxsentry --report report.html` crea il report.

## 10. Disinstallazione

- [ ] Windows: disinstalla da Impostazioni → App.
  → Spariscono il programma, il collegamento e l'operazione pianificata.
- [ ] macOS: trascina l'app nel Cestino.
  → (Le impostazioni restano in `~/Library/Application Support/boxsentry` finché non le cancelli.)
