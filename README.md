# nup-extract

Estrattore da terminale per container `.nup` (formato NUP v1, vedi `docs/SPEC.md` nel progetto
[nup-extractor](https://github.com/SPIN0ZAi/nup-extractor)). Un unico file Python, nessuna interfaccia grafica.

## Installazione

Serve Python 3.8 o superiore.

```bash
pip3 install -r requirements.txt
```

## Uso

```bash
python3 nup_extract.py FILE.nup                      # estrae in ./FILE_estratto
python3 nup_extract.py extract FILE.nup -o CARTELLA  # cartella di destinazione scelta
python3 nup_extract.py extract FILE.nup --package 1  # solo il pacchetto con indice 1
python3 nup_extract.py info    FILE.nup              # titolo, editore, versione, pacchetti
python3 nup_extract.py list    FILE.nup              # albero dei file
python3 nup_extract.py verify  FILE.nup              # controlla l'SHA-256 di ogni file
```

Il comando `extract` è quello predefinito, quindi `python3 nup_extract.py FILE.nup` basta.

### Struttura di output

Con più pacchetti i file vanno in sottocartelle:

| Pacchetto | Cartella |
|-----------|----------|
| base      | `base/` |
| update    | `updates/<versione numerica>/` |
| addon/DLC | `dlc/<title_id>/<indice>/` |

Se il container contiene un solo pacchetto, i file vanno direttamente nella cartella di destinazione.

## Controlli

- Firma, versione, flag e allineamenti del superblocco.
- SHA-256 del TOC prima di usare i dati che contiene.
- Limiti di ogni offset e dimensione rispetto alla lunghezza del file.
- SHA-256 di ogni file estratto. Un file con hash errato non viene scritto. Con `--no-verify` il controllo viene saltato.
- I nomi dei file vengono ripuliti da separatori e caratteri non validi, così un nome nel container non può uscire dalla cartella di destinazione.

## Limitazioni

- Non supporta i codec `lz4` e `zstd-chunked`, che lo spec riserva per la v2.
- Non ha il comando di ricerca nei file né l'estrazione di una singola sottocartella.
- Accetta i file di dimensione zero anche se i campi dell'extent non sono a zero, come richiede lo spec. Le altre regole dello spec vengono applicate in modo rigoroso.
- Funziona solo con dump non criptati e legalmente ottenuti. Il progetto originale lo dichiara esplicitamente.

## Verifica

Il risultato è stato confrontato con i fixture di test del progetto nup-extractor (`tests_golden/`): percorsi, dimensioni e hash dei file estratti coincidono per tutti e quattro i fixture di estrazione, e i fixture corrotti vengono rifiutati.
