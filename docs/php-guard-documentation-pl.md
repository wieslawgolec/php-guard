# php-guard — Moduł ochronny PHP

**Wersja 0.0.4-alpha**
**Autor:** Wieslaw Golec (wieslawgolec@crazysales.com.au)  
**Repozytorium:** https://github.com/wieslawgolec/php-guard  
**Repozytorium APT:** https://github.com/wieslawgolec/php-guard-apt  
**Licencja:** MIT

**php-guard** to rozszerzenie PHP, które przechwytuje zestaw niebezpiecznych funkcji oraz `eval()`, loguje każde wywołanie i opcjonalnie blokuje je według reguł opartych na POSIX Extended Regular Expressions.

Wspiera PHP 7.0–8.7 (włącznie z bieżącym git master).

## Spis treści

1. [Przegląd](#przegląd)
2. [Wspierane wersje PHP](#wspierane-wersje-php)
3. [Funkcjonalności](#funkcjonalności)
4. [Instalacja](#instalacja)
5. [Konfiguracja](#konfiguracja)
6. [Polityki katalogów](#polityki-katalogów)
7. [Format reguł i whitelisty](#format-reguł-i-whitelisty)
8. [Format logu](#format-logu)
9. [Notifier WeCom](#notifier-wecom)
10. [Wydajność](#wydajność)
11. [Uwagi dotyczące bezpieczeństwa](#uwagi-dotyczące-bezpieczeństwa)
12. [Znane ograniczenia](#znane-ograniczenia)
13. [Notatki projektowe](#notatki-projektowe)

## Przegląd

php-guard przechwytuje następujące funkcje wewnętrzne:

- `exec`, `system`, `shell_exec`, `passthru`
- `proc_open`, `popen`, `pcntl_exec`
- `putenv`, `dl`, `assert`
- `mail`, `mb_send_mail` (wstrzyknięcie argumentów sendmail przez 5. parametr; `mb_send_mail` jest hookowane leniwie przy pierwszym żądaniu, gdy mbstring ładuje się po guardzie)
- `imap_open` (tylko gdy załadowane jest rozszerzenie `imap`; argument mailbox trafia do c-client, które może przekazać go do `rsh`/`ssh` — CVE-2018-19518. Hook jest instalowany przy starcie, gdy `imap` jest już załadowane, a w przeciwnym razie ponawiany przy każdym żądaniu, jak `mb_send_mail`)
- `eval()` (poprzez hook `zend_compile_string`)

Każde wywołanie jest logowane. W zależności od trybu (i ewentualnej polityki katalogu) moduł może:

- **none** / **disabled** — rozszerzenie jest efektywnie wyłączone
- **log** — tylko rejestrować wywołanie
- **block_all** — blokować wszystkie podpięte funkcje (bezwarunkowo, przed regexem)
- **block_pattern** — blokować tylko wywołania pasujące do reguły (z możliwością nadpisania przez whitelistę)

Nazwa modułu to `guard`. Plik `.so` jest instalowany jako `guard.so`. Dyrektywy INI mają prefiks `guard.`. Funkcja użytkownika to `guard_reload()` (domyślnie wyłączona).

## Wspierane wersje PHP

| Zakres wersji     | Sygnatura `zend_compile_string`                          | Uwagi                                      |
|-------------------|----------------------------------------------------------|--------------------------------------------|
| 7.0 – 7.4         | `(zval *, char *)`                                       | Pełne wsparcie, świadomy ZTS               |
| 8.0 – 8.1         | `(zend_string *, const char *)`                          | Pełne wsparcie                             |
| 8.2 – 8.7 (master)| `(zend_string *, const char *, zend_compile_position)`   | Identyczna sygnatura; bez zmian w kodzie   |

Rozszerzenie jest regularnie testowane na PHP 8.6 (GA) oraz 8.7 z git master. Macierz CI buduje i uruchamia testy funkcjonalne na każdej wersji od 7.0 do 8.7 **zarówno** w buildzie NTS, jak i ZTS (`phpts: ts` wybiera build thread-safe z setup-php; pośrednia asercja `PHP_ZTS` po buildzie pilnuje, że każdy wiersz ZTS faktycznie uruchamia wątkowy SAPI).

## Funkcjonalności

- Hookowanie wymienionych niebezpiecznych funkcji i `eval()`, w tym `mail()`/`mb_send_mail()` (ich 5. parametr to wektor wstrzyknięcia argumentów sendmail i odbiorca łańcucha `putenv()`/`LD_PRELOAD`) oraz `imap_open()` (CVE-2018-19518; hookowane zawsze, gdy załadowane jest rozszerzenie `imap`).
- Trzy główne tryby plus stan `none`/`disabled`.
- Polityki katalogów przez `policy.d/` (pliki INI nadpisujące tryb i allow-log per prefiks ścieżki; wygrywa najdłuższe dopasowanie).
- Rozszerzona składnia reguł/whitelisty: opcjonalne warunki `field=pattern` (`file`, `backtrace_file`, `header`, `header.<Name>`, `user_agent`), glob wildcards i wartości w cudzysłowach; warunki AND; klasyczne reguły dwutokenowe w pełni obsługiwane.
- **Dopasowanie shell-normalizowane**: dla funkcji procesowych (`exec`, `system`, `shell_exec`, `passthru`, `proc_open`, `popen`, `pcntl_exec`) reguły są dodatkowo ewaluowane wobec znormalizowanej kopii argumentów (usuwanie cudzysłowów, dekodowanie `\x`/ósemkowe i ANSI-C `$'…'`, rozwinięcie `${IFS}`/`$IFS` do spacji, zwijanie niecudzysłowowych znaków nowej linii/tabulacji), z rozwijaniem globów ścieżek względem systemu plików i dekodowaniem zakodowanych ładunków, gdy łańcuch komend zawiera dekoder — `base64`/`base32`/hex (`xxd -r`), warstwy zagnieżdżone, bloby gzip/zlib (build z zlib), `rev` oraz ładunki w one-linerach `python -c` / `perl -e` / `php -r`.
- **Ograniczone renderowanie tablic**: argumenty tablicowe renderowane są jako `[elem1 elem2 …]` (stringi/inty inline, do 8 elementów, głębokość 1), dzięki czemu `proc_open(['/bin/sh','-c',$cmd])` i argv `pcntl_exec` są widoczne dla reguł. Klucze stringowe renderowane są jako `key=value`, więc mapy env typu `proc_open($cmd, $spec, $pipes, $cwd, ['LD_PRELOAD' => $path])` są widoczne dla reguł (wcześniej nazwa zmiennej żyła w kluczu i nigdy nie była dopasowywalna).
- Limit linii logu na żądanie (`guard.max_log_lines_per_request`, domyślnie 1000); po przekroczeniu limitu emitowana jest jedna linia `TRUNCATED`, dalsze wywołania nie są logowane.
- Limit rozmiaru pliku logu (`guard.max_log_size`, domyślnie 104857600 = 100 MiB); zapisy są pomijane, emitowane jest jedno ostrzeżenie do czasu rotacji pliku.
- Limit długości argumentów (`guard.max_arg_length`, domyślnie 65536 = 64 KiB): ogranicza string używany do dopasowania regex i logowania; w trybach blokujących przechwycony zbyt długi argument jest blokowany syntetyczną regułą `(oversize_args)` (fail closed), a logowane przechwycenia są ucinane z jawnym znacznikiem ` ...[guard:TRUNCATED]`.
- Kontekst CLI w liniach logu (`[cli:user=…,script=…,parent=…]`) dla SAPI `cli`/`phpdbg` gdy `guard.backtrace=1` lub `guard.backtrace_log=1`.
- `guard_reload()` zablokowane za `guard.allow_runtime_reload` (domyślnie `0`).
- Ostrzeżenia startowe gdy `ffi.enable=true` (`FFI::cdef()` omija hooki), gdy załadowane jest rozszerzenie `imap` (`imap_open()` jest hookowane, ale jego argument mailbox to znany wektor RCE — ostrzeżenie prosi o pokrycie go regułami lub polityką katalogu) i gdy załadowany jest `mailparse` (część powierzchni `sendmail`/`LD_PRELOAD`); oraz informacja, że `block_pattern` to best-effort denylista, i ostrzeżenie, gdy `block_pattern` działa z `empty_rules_action=allow` bez użytecznych reguł (każde hookowane wywołanie byłoby dozwolone).
- `guard.empty_rules_action` (`allow` / `block` / `log`) kontroluje zachowanie przy braku użytecznych reguł (**domyślnie `block`** — fail-closed).
- Opcjonalny osobny plik logów ALLOW.
- Automatyczne przeładowanie reguł przy zmianie mtime pliku (sprawdzane w RINIT, a po ustawieniu opt-in ogranicznika `guard.reload_interval` — co najwyżej raz na tyle sekund na worker; wtedy czyste żądanie przechodzi `RINIT` bez żadnego syscalla guarda).
- Hardened loading plików reguł, whitelisty i polityk: `O_NOFOLLOW`, właściciel/grupa sprawdzane względem `guard.policy_owner` / `guard.policy_group`, odmowa world-writable i nieregularnych plików, limit 4 MiB. Sam **katalog** `guard.policy_dir` dostaje te same kontrole właściciela/grupy i world-writable (na współdzielonym hoście katalog polityk zapisywalny przez wszystkich pozwalałby na podmianę plików podczas ich ładowania); brakujący katalog to cicha operacja no-op.
- Polityki katalogów rozumieją to samo słownictwo `guard.mode` co `php.ini` — `log`, `block_all`, `block_pattern`, `none` / `disabled`.
- Szybka ścieżka dla małych zbiorów reguł; indeks haszowy od 200 reguł. Pojedyncza reguła `*` (dowolna funkcja) nie wyłącza już indeksu: reguły z wildcardem trzymane są w małej liście pobocznej, przeszukiwanej po lookupie haszowym.
- Bezpieczny dostęp do reguł w buildach ZTS (chroniony muteksem; flagi współdzielone między wątkami to atomiki C11).
- Dodatkowy muteks procesowy do serializacji zapisów logów.
- Escapowanie pól logu (`\n`, `\r`, `\t`, `\\`, `|`, `\0`, `<`, `>`, `?`, a także każdy inny znak kontrolny C0 i DEL jako `\xNN`), dzięki czemu spreparowany argument nie może ani sfałszować linii logu, ani wstrzyknąć sekwencji terminalowych do `tail -f`/`less`/`journalctl`.
- `guard.log_request_vars=1`: linie BLOCK przechwytują `$_GET`/`$_POST`/`$_COOKIE`; klucze wyglądające na sekrety są redagowane **zanim** wartość trafi do logu — jako kształt POSIX ERE wartości (`password=[a-z0-9]{7}`), który można wkleić prosto do reguły whitelisty.
- `guard.redact_putenv` (domyślnie włączone): argumenty `putenv()`, których nazwa zmiennej wygląda na sekret, są logowane z wartością zastąpioną tym samym kształtem ERE (`SECRET=[A-Za-z0-9]{6}`); dopasowanie reguł zawsze widzi surowy argument.
- `guard.backtrace_log=1` (lista ramek na każdej logowanej linii), hooki widoczności log-only dla `include`/`require` (`guard.include_hook=1`) i `error_log()` (`guard.error_log_hook=1`), znaczniki czasu ISO-8601 UTC z milisekundami oraz `request_id` unikalny między hostami i bootami.
- `guard.log_channel=file|syslog|both`: zdarzenia BLOCK mogą dodatkowo (lub wyłącznie) trafiać do sysloga; gdy żaden demon syslog nie nasłuchuje na `/dev/log`, emitowane jest jednorazowe ostrzeżenie, tak że źle skonfigurowany kanał nie może po cichu gubić zdarzeń.
- Ostrzeżenie przy nieudanej kompilacji regexu (reguła jest ignorowana).
- Opcjonalny notifier WeCom z deduplikacją, batchowaniem, obsługą rate-limitu, etykietą źródła (`src: …`), redakcją sekretów (exfil guard) i allowlistą hostów webhooków.
- Domyślna ścieżka reguł: `/etc/php-guard/<PHP_MAJOR.MINOR>/rules.conf`
- Domyślna ścieżka whitelisty: `/etc/php-guard/<PHP_MAJOR.MINOR>/whitelist.conf`
- Domyślny katalog polityk: `/etc/php-guard/<PHP_MAJOR.MINOR>/policy.d`
- Domyślny log: `/var/log/php-<PHP_MAJOR.MINOR>-guard.log`

## Instalacja

### Repozytorium APT (zalecane)

- **URL:** https://wieslawgolec.github.io/php-guard-apt
- **Klucz:** https://wieslawgolec.github.io/php-guard-apt/KEY.gpg
- **Nazwa paczki:** `phpX.Y-guard` (np. `php8.6-guard`) — zapewnia wirtualną `php-guard`
- Wspierane Ubuntu: 20.04 (`focal`), 22.04 (`jammy`), 24.04 (`noble`), 26.04 (`resolute`)

> **Ubuntu 20.04 (focal):** żadne archiwum apt nie publikuje już
> nowoczesnego PHP dla focal (archiwa ondrej/sury zakończyły publikacje
> w czerwcu 2025), więc paczki dla focal budowane są ze źródeł php.net
> skryptem `tools/build-php-source.sh` z repozytorium php-guard. Paczka
> nadal instaluje `guard.so` w tym samym katalogu
> `/usr/lib/php/<ABI>/` co na pozostałych wydaniach, więc współpracuje z
> focalowym `php7.4` z archiwum Ubuntu oraz z każdym PHP zbudowanym ze
> źródeł — szczegóły w [APT-INSTALL.md](APT-INSTALL.md).

Paczki generowane przez `tools/package.sh` (jedna paczka binarna na wersję PHP). Brak `php-guard-common`.

#### Szybka instalacja

```bash
sudo bash -c '
set -e
REPO_URL="https://wieslawgolec.github.io/php-guard-apt"
KEYRING="/usr/share/keyrings/php-guard.gpg"
LIST="/etc/apt/sources.list.d/php-guard.list"

. /etc/os-release
SUITE="${VERSION_CODENAME}"
ARCH="$(dpkg --print-architecture)"

mkdir -p /usr/share/keyrings
curl -fsSL "${REPO_URL}/KEY.gpg" | gpg --dearmor -o "${KEYRING}"
chmod 0644 "${KEYRING}"

echo "deb [signed-by=${KEYRING} arch=${ARCH}] ${REPO_URL} ${SUITE} main" > "${LIST}"

apt-get update
'
sudo apt-get install php8.6-guard
```

Po instalacji zrestartuj PHP-FPM. Dla polityk katalogów:

```bash
sudo mkdir -p /etc/php-guard/8.6/policy.d
sudo chown root:root /etc/php-guard/8.6/policy.d
sudo chmod 0755 /etc/php-guard/8.6/policy.d
```

**Co instaluje paczka:**

- `guard.so` w katalogu rozszerzeń PHP
- `guard.ini` (`extension=guard.so`) w `/etc/php/<wersja>/mods-available/`
- Przykładowy `rules.conf` w `/etc/php-guard/<wersja>/rules.conf`
- Domyślny `whitelist.conf` w `/etc/php-guard/<wersja>/whitelist.conf` (bez aktywnych wpisów — fail-closed)
- Snippet logrotate w `/etc/logrotate.d/php<wersja>-guard` (codziennie, zachowaj 14, kompresja; odkomentuj hook `postrotate`, jeśli używasz PHP-FPM)
- Filtr fail2ban w `/etc/fail2ban/filter.d/php<wersja>-guard.conf` (per wersja, jak snippet logrotate; pozwala banować hosty generujące zdarzenia BLOCK — patrz „Kanał syslog i fail2ban")
- Materiały notifiera WeCom pod `/usr/share/php-guard/<wersja>/` (`guard-notifier.py`, templatowany `notifier.env.example`, jednostka `php<wersja>-guard-webhook-notifier.service` oraz `install-notifier.sh`) — dopóki nie uruchomisz instalatora, nic związanego z notifierem nie trafia do `/etc` i żadna usługa nie jest włączana; patrz [Instalacja jako usługa systemd](#instalacja-jako-usługa-systemd-paczki-ubuntu)
- postinst włącza moduł dla wszystkich SAPI przez `phpenmod`
- prerm wyłącza go przez `phpdismod`

Każdy plik, który paczka dostarcza pod `/etc` (`guard.ini`, `rules.conf`, `whitelist.conf`, snippet logrotate i filtr fail2ban), jest zarejestrowany jako **conffile** dpkg, więc aktualizacja paczki nigdy po cichu nie zastępuje edytowanej konfiguracji: niezmienione pliki są aktualizowane w miejscu, zmienione dostają standardowy prompt dpkg (domyślnie zachowaj swoją wersję), a aktualizacje nieinteraktywne zachowują Twój plik i zapisują nowy domyślny jako `<file>.dpkg-dist`. Szczegóły w [przewodniku APT](APT-INSTALL.md#configuration-files-survive-upgrades).

Domyślny tryb `log` jest bezpieczny. Dla produkcji z `block_pattern` domyślne `guard.empty_rules_action=block` jest już fail-closed. Zobacz [Uwagi dotyczące bezpieczeństwa](#uwagi-dotyczące-bezpieczeństwa).

### Budowanie ze źródeł

```bash
phpize
./configure --enable-guard
make -j"$(nproc)"
sudo make install
```

Lub użyj `build.sh`. Zainstaluj `guard.so` i włącz przez `phpenmod`.

`./configure` weryfikuje wymagania platformy przed rozpoczęciem buildu:

- `pthread.h` i działające `pthread_mutex_lock` są **wymagane** (blokada zapisu logu działa w każdym buildzie, nie tylko pod ZTS); `-lpthread` jest dodawany tylko wtedy, gdy samo libc nie dostarcza symbolu (glibc ≥ 2.34 dostarcza).
- `sys/random.h` / `sys/syscall.h` są sondowane: gdy ścieżka `getrandom(2)` nie da się skompilować, configure ostrzega, że `request_id` będzie używać `/dev/urandom`, zamiast zawieść później.
- `zlib.h` / `libz` są autowykrywane (`--enable-guard-zlib`): gdy są dostępne, normalizator powłoki może dekompresować ładunki gzip/zlib (`base64 -d | gunzip`); bez nich — lub z `--disable-guard-zlib` — skompresowane ładunki pozostają zakodowane, a każdy pozostały dekoder działa bez zmian (`php -i` pokazuje `Payload inflate`). Podobnie jak PCRE2 korzysta to z współdzielonej libz, którą PHP samo już linkuje w buildach dystrybucyjnych.

#### Układ źródeł

| Plik | Zawartość |
|------|-----------|
| `guard.c` | wpis modułu, tabela INI, hooki funkcji, `guard_check_block()`, `request_id` |
| `guard_log.c` | escapowanie pól, writer logu plikowego i syslog, przechwytywanie zmiennych żądania i redakcja sekretów |
| `guard_policy.c` | utwardzone otwieranie plików, polityki katalogów, parsowanie INI plików polityk |
| `guard_rules.c` | gramatyka reguł, ładowanie, indeksowanie i dopasowanie |
| `guard_internal.h` (+ po jednym nagłówku na moduł) | wspólne typy, globalne i prototypy |

`config.m4`, `build.sh` i `tools/package.sh` budują i dostarczają wszystkie cztery źródła.

#### Przepływ pracy dewelopera

Uruchom `make hooks` raz na klon: ustawia `git config core.hooksPath` na `.githooks`, więc każdy commit uruchamia `.githooks/pre-commit`, który formatuje **zmienione linie** stage'owanych plików `.c`/`.h` za pomocą `clang-format` (styl w `.clang-format`) i ponownie je stage'uje. Nietknięty kod nigdy nie jest formatowany, hook czyta wyłącznie treść ze stage'a, a brakujący `clang-format` daje ostrzeżenie zamiast nieudanego commita (ustaw `GUARD_STRICT_FORMAT=1`, aby commit się nie powiódł).

## Konfiguracja

### php.ini

```ini
extension=guard.so

guard.log_file=/var/log/php-8.6-guard.log
guard.rules_file=/etc/php-guard/8.6/rules.conf
guard.whitelist_file=/etc/php-guard/8.6/whitelist.conf
guard.allow_log_file=
guard.policy_dir=/etc/php-guard/8.6/policy.d
guard.policy_owner=root
guard.policy_group=root
guard.mode=log
guard.backtrace=0
guard.backtrace_log=0
guard.empty_rules_action=block
guard.allow_runtime_reload=0
guard.max_log_lines_per_request=1000
guard.max_log_size=104857600
guard.max_arg_length=65536
guard.include_hook=0
guard.error_log_hook=0
guard.log_request_vars=0
guard.redact_putenv=1
guard.log_channel=file
guard.log_format=text
guard.include_filter=
guard.test_rule=
guard.incoming_request_id_header=
guard.log_buffer=0
guard.log_buffer_size=65536
guard.reload_interval=0
```

Wszystkie ustawienia są `PHP_INI_SYSTEM`. Nadpisania per katalog realizowane przez polityki.

Domyślne wartości:

- `guard.log_file` → `/var/log/php-<PHP_MAJOR.MINOR>-guard.log`
- `guard.rules_file` → `/etc/php-guard/<PHP_MAJOR.MINOR>/rules.conf`
- `guard.whitelist_file` → `/etc/php-guard/<PHP_MAJOR.MINOR>/whitelist.conf`
- `guard.policy_dir` → `/etc/php-guard/<PHP_MAJOR.MINOR>/policy.d`
- `guard.policy_owner` / `guard.policy_group` → `root`
- `guard.mode` → `log`
- `guard.backtrace` → `0` (lista ramek na liniach BLOCK)
- `guard.backtrace_log` → `0` (lista ramek na każdej logowanej linii — tryb „łowienia" dla wdrożeń `mode=log`)
- `guard.empty_rules_action` → `block`
- `guard.allow_runtime_reload` → `0` (wyłączone)
- `guard.max_log_lines_per_request` → `1000`
- `guard.max_log_size` → `104857600` (100 MiB)
- `guard.max_arg_length` → `65536` (64 KiB)
- `guard.include_hook` → `0` (wyłączone; `1` włącza log-only widoczność include/require)
- `guard.error_log_hook` → `0` (wyłączone; `1` włącza log-only widoczność error_log())
- `guard.log_request_vars` → `0` (wyłączone; `1` przechwytuje `$_GET`/`$_POST`/`$_COOKIE` na liniach BLOCK)
- `guard.redact_putenv` → `1` (włączone; `1` zastępuje w logu wartość argumentów `putenv()` o wyglądającej na sekret nazwie jej kształtem ERE, `0` loguje wartości verbatim — dopasowanie zawsze widzi surowy argument)
- `guard.log_channel` → `file` (`file` / `syslog` / `both`)
- `guard.log_format` → `text` (historyczny format pipe/tab; `json` zapisuje jeden obiekt JSON na linię — patrz Format logu)
- `guard.include_filter` → puste (wyłączone; lista prefiksów ścieżek po przecinku — plus specjalny wpis `://` oznaczający „dowolny stream wrapper" — zawężająca hook widoczności `guard.include_hook` do interesujących include, np. `/tmp/,/dev/shm,php://,://`)
- `guard.test_rule` → puste (wyłączone; tylko CLI/phpdbg — offline tester reguł, patrz niżej)
- `guard.incoming_request_id_header` → puste (wyłączone; gdy ustawione na nazwę nagłówka HTTP, np. `X-Request-ID`, wartość tego nagłówka staje się `request_id` każdej linii logu guard w żądaniu — korelacja z proxy/APM; fallback do generowanego id, gdy nagłówek jest nieobecny lub niebezpieczny)
- `guard.log_buffer` → `0` (wyłączone; każda linia jest zapisywana synchronicznie; `1` buforuje linie LOG per żądanie i zapisuje je jednym batchem — patrz Format logu)
- `guard.log_buffer_size` → `65536` (64 KiB; bufor LOG jest natychmiast zapisywany, gdy przekroczy tę liczbę bajtów, `0` wyłącza limit)
- `guard.reload_interval` → `0` (sprawdzanie `mtime` plików reguł/whitelisty i rozwiązywanie ścieżki dla polityki katalogów przy każdym żądaniu — zachowanie historyczne; `N` sekund sprawia, że każde z nich jest wykonywane co najwyżej raz na N sekund na worker, więc żądanie, które nie wywołuje żadnej hookowanej funkcji, przechodzi `RINIT` bez ani jednego syscalla guarda — patrz Wydajność)

`guard.empty_rules_action` kontroluje, co się dzieje w trybie `block_pattern`, gdy nie załadowano użytecznych reguł (**domyślnie `block`** — fail-closed):

| Wartość | Zachowanie                                   | Zalecane dla                                            |
|---------|----------------------------------------------|---------------------------------------------------------|
| `allow` | Zezwól na wywołanie (legacy; już nie domyślne) | Tylko zgodność z oryginalnym zachowaniem                |
| `block` | Zablokuj z regułą `(no_rules)`               | **Domyślne; produkcja** dla wdrożeń `block_pattern`    |
| `log`   | Zaloguj z regułą `(no_rules)` i zezwól       | Wdrożenie etapowe — obserwacja częstości pustych reguł  |

`guard.allow_runtime_reload` — jeśli `1`, `guard_reload()` przeładowuje reguły. Domyślnie `0` (ostrzeżenie + `false`). Zostaw wyłączone — plik reguł jest częścią trusted computing base.

`guard.max_log_lines_per_request` — ogranicza liczbę linii logu na żądanie. Po limicie jedna linia `TRUNCATED`, dalsze wywołania nie logowane. `0` wyłącza limit.

`guard.max_log_size` — pomija zapisy gdy plik przekroczy rozmiar (jedno ostrzeżenie). Rozszerzenie nie rotuje logów.

`guard.max_arg_length` — twardy limit (domyślnie 65536 = 64 KiB, `0` wyłącza) na string używany do dopasowania regex i logowania per wywołanie hooka. Bez niego pojedyncze wywołanie `exec()`/`eval()` z argumentem wielomegabajtowym (ograniczonym tylko przez `post_max_size` / `memory_limit`) byłoby w całości przechwycone, escapowane, skanowane regexem i zapisane jako jedna ogromna linia: amplifikacja pamięci/CPU i wektor zapełnienia dysku jednym żądaniem. Po przekroczeniu limitu:

- logowane przechwycenie jest ucinane do limitu i kończy się jawnym znacznikiem ` ...[guard:TRUNCATED]`, by odróżnić ucięte przechwycenie od pełnego;
- w trybach blokujących wywołanie jest blokowane syntetyczną regułą `(oversize_args)` — przechwycenia poza limitem nie da się wiarygodnie ewaluować, więc fail closed;
- w trybie `log` nic nie jest blokowane; logowane jest tylko ucięte przechwycenie.

`guard.log_request_vars` / `guard.redact_putenv` — redakcja sekretów. Żadne z tych ustawień nie wpływa na **dopasowanie**: reguły i whitelista zawsze ewaluują surowe argumenty. Redakcja jest stosowana wyłącznie do kopii zapisywanej do logu i zastępuje wartość sekretu fragmentem POSIX ERE opisującym kształt wartości, więc regułę whitelisty można napisać prosto z linii BLOCK zamiast zgadywać wartość:

| Zaobserwowana wartość | Zalogowana jako |
|------------------------|-----------------|
| `hunter2` (małe litery i cyfry) | `[a-z0-9]{7}` |
| `d41d8cd98f00b204e9800998ecf8427e` (hex małymi literami — alfanumeryczny, więc użyta jest klasa ogólna) | `[a-z0-9]{32}` |
| `3F2A9c7d41b8e6052d7a9ccb1f3e8a04` (hex mieszany) | `[A-Za-z0-9]{32}` |
| `aBc-123_xyz` (token w stylu base64url) | `[A-Za-z0-9_-]{11}` |
| JWT (trzy segmenty rozdzielone kropką) | `[A-Za-z0-9_-]+.[A-Za-z0-9_-]+.[A-Za-z0-9_-]+` |
| `P@ssw0rd!` (printowalne znaki specjalne, do 8 różnych) | `[A-Za-z0-9@!]{8}` |
| pusta wartość | `(redacted:empty)` |

Przechwycenia dłuższe niż 4096 bajtów używają otwartego przedziału (`{4096,}`), ponieważ wartość mogła zostać ucięta przez `guard.max_arg_length`. Wartości z białymi znakami lub znakami nieprintowalnymi dostają `[^[:space:]]{N}` / `.{N}`. Klucz jest traktowany jako sekret, gdy jego nazwa po sprowadzeniu do małych liter zawiera jedno z `password`, `passwd`, `pwd`, `pass`, `secret`, `token`, `apikey`, `api_key`, `auth`, `authorization`, `credential`, `private`, `session`, `sessid`, `csrf`, `key`, `jwt`, `preload` (dopasowanie podłańcuchowe celowo — `monkey` też jest redagowane) lub ma 256 znaków lub więcej. Przy `guard.redact_putenv=1` ten sam test jest stosowany do **nazwy** zmiennej w argumencie `putenv("NAME=VALUE")`: `putenv("SECRET=abc123")` jest logowane jako `SECRET=[A-Za-z0-9]{6}`, a reguły nadal widzą `SECRET=abc123`. Ustaw `guard.redact_putenv=0`, aby logować wartości `putenv()` verbatim.

`guard.log_format` — format linii kanału plikowego. `text` (domyślny) zachowuje historyczny układ pipe/tab bajt po bajcie. `json` zapisuje jeden obiekt JSON na linię z tymi samymi polami, typowanymi (`pid` i `line` to liczby; nieobecne pola żądania to `null`) — stworzony dla log shipperów (Filebeat/Vector/fluent-bit) i pipeline'ów SIEM preferujących rekordy strukturalne zamiast dzielenia po `" | "`. Kanał syslog pozostaje bez zmian. Dostarczany demon notifiera parsuje oba formaty.

`guard.include_filter` — opt-in szybki prefiltr dla hooka widoczności `guard.include_hook`. Aplikacje frameworkowe dołączają setki plików na żądanie; z ustawionym filtrem każda ścieżka, która nie zaczyna się od jednego ze skonfigurowanych prefiksów — lub, w przypadku specjalnego wpisu `://`, nie zawiera markera stream wrappera — pomija skan wskaźników, ewaluację reguł include i zapis logu w całości. Przykład:

```ini
guard.include_hook=1
guard.include_filter=/tmp/,/dev/shm,/proc/,php://,data://,://
```

Wpisy to prefiksy ścieżek/wrapperów (`/tmp/` pasuje do `/tmp/staging/x.php`; `php://` pasuje do `php://input`); wpis `://` pasuje do dowolnego stream wrappera gdziekolwiek w ścieżce. Pusty (domyślnie) zachowuje poprzednie zachowanie: każda dołączana ścieżka jest sprawdzana. Filtr tylko zawęża to, co jest *logowane* — nigdy nie blokuje, a hooki rodziny exec pozostają bez wpływu.

`guard.test_rule` — offline tester reguł, tylko CLI/phpdbg. Ustawiony na `<funkcja> <argumenty>`, guard wypisuje przy starcie żądania, które załadowane reguły i wpisy whitelisty pasują do przykładowego wywołania (surowego i shell-znormalizowanego) oraz co zrobiłby każdy tryb pracy, po czym wymusza `guard.mode=none` na resztę żądania:

```bash
php -d extension=guard.so \
     -d guard.rules_file=/etc/php-guard/8.6/rules.conf \
     -d 'guard.test_rule=exec rm -rf ${IFS}/tmp' -r '1;'
```

Ładunek `-r` musi być niepusty (`1;` to instrukcja no-op): PHP 7.0–7.4 kończą się statusem 254, gdy kod `-r` kompiluje się do NULL op-array, co pusty string zawsze produkuje na tych wersjach. `guard.test_rule_file` opcjonalnie dostarcza kontekst pliku, wobec którego dopasowywane są reguły z warunkiem `file=` (plik, z którego wywołanie by nastąpiło). Przyjaźniejszy front-end to `tools/test-rule.php` (patrz [Repository Contents](../README.md#repository-contents) w README):

```bash
php tools/test-rule.php --func=exec --args="c'u'rl http://10.0.0.1/x" \
    --rules=examples/paranoid-read-only.rules.conf \
    --file=/var/www/html/index.php
```

Cytuj wartość (`-d 'guard.test_rule="…"'`), gdy zawiera `|` lub `&` — PHP parsuje niecytowane wartości `-d` jako wyrażenia INI. Na web SAPI ustawienie jest odrzucane z ostrzeżeniem startowym i całkowicie ignorowane, więc zabłąkany wpis w `php.ini` nigdy nie wyłączy guarda na produkcyjnej puli.

`guard.incoming_request_id_header` — opcjonalna korelacja z proxy/APM. Ustawiona na nazwę nagłówka HTTP (np. `X-Request-ID`), guard szuka nagłówka w `$_SERVER` (`HTTP_X_REQUEST_ID`) w momencie budowy pierwszej linii logu żądania i używa jego wartości jako `request_id` każdej linii żądania — zdarzenie BLOCK niesie więc dokładnie ten klucz korelacyjny, który reverse proxy, CDN czy APM już zarejestrowały. Wartość jest używana verbatim tylko wtedy, gdy to printowalny ASCII bez białych znaków i separatorów linii logu (`|`, tabulatory, cudzysłowy, backslashe) i ma co najwyżej 128 bajtów; cokolwiek innego (brak nagłówka, puste, binarne, za długie) wraca do wewnętrznie generowanego id. `PHP_INI_SYSTEM`, domyślnie puste.

`guard.log_buffer` — buforowanie linii LOG per żądanie (opcjonalne, domyślnie wyłączone; `1` włącza). Linie LOG trafiają do bufora per żądanie zamiast być zapisywane pojedynczo; bufor jest zapisywany (a) raz przy zamknięciu żądania, (b) przed każdą linią synchroniczną — `BLOCK`/`ALLOW`/`TRUNCATED` — więc plik zachowuje porządek chronologiczny, oraz (c) gdy bufor przekroczy `guard.log_buffer_size`. Żądania, które tylko LOGują, nie płacą żadnych syscalli zapisu podczas działania, a linie LOG długiego żądania lądują jednym batchem. Dowody BLOCK nigdy nie są buforowane — crash lub `kill` nie może ich stracić. Domyślnie wyłączone, ponieważ domyślny tryb to `log`: wiersze audytu muszą trafiać do pliku w momencie zdarzenia (widoczne dla `tail -f`) i przeżywać żądanie zabite bez fazy shutdown (SIGTERM od `request_terminate_timeout` w PHP-FPM), więc `guard.log_buffer=0` zachowuje historyczny zapis per linia. Kanał syslog (tylko zdarzenia BLOCK) pozostaje bez wpływu.

`guard.log_buffer_size` — limit zapisu bufora LOG w bajtach (domyślnie 65536 = 64 KiB): gdy zbuforowane bajty przekroczą ten rozmiar, bufor jest zapisywany natychmiast. Ogranicza to pamięć, jaką jedno żądanie może zająć przy floodzie LOG, na dodatek do `guard.max_log_lines_per_request`. `0` wyłącza limit (zapis tylko na koniec żądania / przed linią synchroniczną).

## Polityki katalogów

W `guard.policy_dir` (domyślnie `/etc/php-guard/<wersja>/policy.d`). Format INI:

```ini
path=/var/www/uploads
guard.mode=block_all
guard.allow_log_file=/var/log/php-guard-uploads.log
```

- Wygrywa najdłuższy prefiks ścieżki.
- Ładowane tylko przy MINIT (zmiany wymagają przeładowania FPM).
- Pliki polityk są otwierane z `O_CLOEXEC` i `O_NOFOLLOW` (ładowanie zostaje odmówione, gdy platforma nie udostępnia `O_NOFOLLOW`).
- Właściciel/grupa sprawdzane względem `guard.policy_owner` / `guard.policy_group` (domyślnie `root:root`) — dla plików polityk **oraz dla samego katalogu** `guard.policy_dir`, który jest również odrzucany, gdy jest world-writable (inaczej na współdzielonym hoście pliki mogłyby być podmienione między wylistowaniem katalogu a otwarciem). Nierozpoznany właściciel/grupa albo katalog polityk wewnątrz `DOCUMENT_ROOT` przerywają ładowanie polityk; brakujący katalog to cicha operacja no-op (nie ładuje się żadna polityka).
- `guard.mode` przyjmuje to samo słownictwo co ustawienie INI: `log`, `block_all`, `block_pattern` oraz `none` / `disabled`, więc polityka może wyłączyć guard dla jednej ścieżki — traktuj `policy.d` jako część trusted computing base. Nieprawidłowy `guard.mode` w pliku polityki emituje ostrzeżenie i cały plik jest ignorowany (ścieżka zachowuje tryb bazowy); nieprawidłowy `guard.mode` w `php.ini` działa fail-closed do `block_all`.
- `path` musi być bezwzględnym prefiksem (bez końcowego ukośnika po kanonikalizacji).

Zalecany sposób stosowania `block_all` na niezaufanych katalogach.

## Format reguł i whitelisty

Plik reguł i plik whitelisty używają tego samego formatu. Klasyczne reguły dwutokenowe pozostają w pełni kompatybilne wstecz.

### Format klasyczny (nadal obsługiwany)

```
funkcja    wzorzec_argumentów
```

- Puste linie i linie zaczynające się od `#` są ignorowane.
- `wzorzec_argumentów` to POSIX Extended Regular Expression (`REG_EXTENDED | REG_NOSUB`).
- Wzorzec `*` (lub pusty) pasuje do wszystkiego (wildcard dla argumentów).
- Nieudany `regcomp` → ostrzeżenie, reguła ignorowana.

Przykład:

```
exec        (.*)(;|\||&&|\$\(|`)(.*)
system      (.*)(;|\||&&|\$\(|`)(.*)
eval        (base64_decode|eval|system|exec|passthru)
shell_exec  .*
```

### Format rozszerzony (warunki pól)

Po pierwszych dwóch tokenach mogą pojawić się opcjonalne warunki `field=pattern`. Wszystkie warunki w linii są **AND**.

Gramatyka:

```
funkcja  wzorzec_argumentów  [field=pattern ...] [action=log|block]
```

- Pierwszy token: nazwa funkcji lub `*` (dowolna hookowana funkcja). Reguły z wildcardem trzymane są w małej liście pobocznej, przeszukiwanej po lookupie haszowym per funkcja, więc pojedyncza reguła `*` nie przełącza już całego zestawu reguł z powrotem na skan liniowy; kolejność fail-safe jest zachowana (reguła blokująca nadal wygrywa z pasującą regułą `action=log`).
- Drugi token: wzorzec argumentów (POSIX ERE) lub `*` aby pominąć sprawdzenie argumentów.
- Pozostałe tokeny: opcjonalne warunki i co najwyżej jeden token `action=`.
- `action=log` oznacza regułę jako log-only: dopasowanie zapisuje tekst reguły w logu guard i **zezwała** na wywołanie — ścieżka wdrożenia etapowego z `log` do `block_pattern` (promuj regułę po regule). `action=block` jest domyślne. Pasująca reguła `action=log` nigdy nie zacienia reguły blokującej: gdy jakakolwiek reguła blokująca pasuje do tego samego wywołania, jest ono blokowane niezależnie od kolejności reguł w pliku (fail-safe). Zniekształcona wartość `action` odrzuca całą linię.
- Wartość dokładnie `*` jest no-op (warunek ignorowany).
- Pole, które nie jest zapisane, nie jest sprawdzane.
- `*` wewnątrz wartości to glob wildcard (pasuje do dowolnej sekwencji, w tym `/`).
- Wartości mogą być w cudzysłowach (podwójnych lub pojedynczych) aby zachować spacje i znaki specjalne.

Obsługiwane pola:

| Pole               | Znaczenie                                              |
|--------------------|--------------------------------------------------------|
| `file`             | Plik, z którego wykonano wywołanie (najbliższa ramka użytkownika) |
| `backtrace_file`   | Plik z najbliższej ramki backtrace                     |
| `header`           | Cały zserializowany blob nagłówków HTTP                |
| `header.<Name>`    | Konkretny nagłówek (nazwa case-insensitive)            |
| `user_agent`       | Pole User-Agent                                        |

Przykłady:

```
exec  (.*)  file=/var/www/upload/*
system *    backtrace_file=*/eval/*.php
exec  (.*)  header.User-Agent=*curl*  header.X-Requested-With=XMLHttpRequest
exec  *     header=*internal-proxy*
exec  "(.*)(&& |\|\| |;)(.*)"  header.User-Agent="*Mozilla*Windows*"
imap_open  \{.*rsh=
imap_open  \{
```

Dwie ostatnie linie pokrywają `imap_open()` (skuteczne tylko przy załadowanym rozszerzeniu `imap`): argument mailbox jest stringifikowany jako pierwszy, więc `imap_open  \{.*rsh=` blokuje mailbox, który każe c-client uruchomić `rsh`/`ssh` (wektor CVE-2018-19518), a `imap_open  \{` blokuje każdy mailbox. Te same linie w `whitelist.conf` dopuszczają pasujące mailboxy w katalogach `block_all`.

Semantyka dopasowania (dla reguł i whitelisty):

1. Dopasuj nazwę funkcji (chyba że `*`).
2. Dopasuj regex argumentów (chyba że `*`).
3. Dla każdego zapisanego warunku: jeśli wzorzec to dokładnie `*` — zignoruj; jeśli wymagane pole brakuje — brak dopasowania; w przeciwnym razie glob match (`fnmatch` bez `FNM_PATHNAME`).
4. Whitelist nadal ma pierwszeństwo przed regułami blokującymi.

Nieznane nazwy pól to błąd parsowania w czasie ładowania (literówka nie może cicho wyłączyć ograniczenia). Istniejące reguły dwutokenowe ładują się bez zmian.

Dodatkowa walidacja i ostrzeżenia w czasie ładowania:

- Linia z więcej niż 32 tokenami jest odrzucana z ostrzeżeniem w czasie ładowania.
- Niedomknięte cudzysłowy lub zbyt długie tokeny powodują zignorowanie całej linii z ostrzeżeniem.
- Token po warunkach (np. bez cudzysłowów wzorzec ze spacjami) odrzuca linię — zacytuj wzorzec.
- Znana nazwa pola w miejscu wzorca argumentów (np. `exec user_agent=*`) jest odrzucana z podpowiedzią (czy chodziło o `exec * user_agent=*`?).
- **Wpisy whitelisty oparte na kontrolowanych przez klienta warunkach `header.*` / `user_agent` emitują ostrzeżenie w czasie ładowania**: każdy request może sfałszować te nagłówki, więc taka whitelista to z definicji pełny bypass.

Nazwy w warunkach `header.<Name>` są case-insensitive; są normalizowane do małych liter z konwersją `_` na `-` (więc `header.X-Requested-With` dopasowuje zmienną serwerową `HTTP_X_REQUESTED_WITH`). Metaznaki glob w *nazwie* nagłówka są odrzucane (nigdy się nie dopasują).

Wpisy whitelisty nadpisują dopasowania blacklisty dla tej samej funkcji (również gdy obecne są warunki file/header).

### Jak argumenty są stringifikowane i dopasowywane

Reguły dopasowują **stringified** argumenty wywołania hooka:

| Typ argumentu | Reprezentacja          |
|--------------|-------------------------|
| string       | Jego bajty              |
| int          | Cyfry dziesiętne        |
| float        | Dziesiętnie (przez `serialize_precision`) |
| bool         | `true` / `false`        |
| null         | `null`                  |
| array        | Ograniczone podsumowanie: `[elem1 elem2 …]` — stringi/inty inline, do 8 elementów, głębokość 1; klucze stringowe renderowane jako `key=value` (mapy env `proc_open`/`pcntl_exec`); głębsze lub puste tablice jako `<array>` |
| object       | `<object>`              |
| reference    | `<reference>`            |

Takie ograniczone renderowanie czyni `proc_open(['/bin/sh','-c',$cmd])` i `pcntl_exec($path, $argv)` widocznymi dla reguł — elementy tablicy są częścią dopasowywanego stringu.

**Przebieg shell-normalizowany.** Dla funkcji procesowych (`exec`, `system`, `shell_exec`, `passthru`, `proc_open`, `popen`, `pcntl_exec`) reguły są ewaluowane dwukrotnie: raz wobec surowych stringified argumentów, raz wobec kopii *shell-normalizowanej*:

- pojedyncze i podwójne cudzysłowy są usuwane (`c'a't /etc/passwd` → `cat /etc/passwd`);
- sekwencje ucieczki `\x` hex, ósemkowe i ANSI-C `$'…'` są dekodowane (`$'ca\x74'` → `cat`);
- `${IFS}` i gołe `$IFS` są rozwijane do spacji (`cat${IFS}/etc/passwd` → `cat /etc/passwd`);
- niecudzysłowowe znaki nowej linii, CR i tabulacje są zwijane do spacji;
- **wildcard globs w słowach będących ścieżkami bezwzględnymi są rozwijane względem systemu plików** tak, jak zrobiłaby to wykonująca powłoka (`/b?n/c?t` → `/bin/cat`), więc reguła na realną binarkę łapie obfuskowane wywołanie; wiele trafień rozwija się do listy połączonej spacjami w porządku leksykograficznym (powłoki sortują rozwinięcie nazw ścieżek; tu użyto porządku bajtów, więc wynik jest deterministyczny między systemami plików i locale), a słowa, których globy nie mają trafień (lub przekraczają ograniczony skan), zachowują formę literalną;
- **zakodowane ładunki są dekodowane, gdy łańcuch komend zawiera dekoder**, a zdekodowany, printowalny tekst jest dołączany do znormalizowanej kopii, więc reguły dopasowują to, co powłoka faktycznie wykona, a nie szyfrogram. Przebieg dekodowania rozpoznaje typowe kształty loaderów i rozwija zagnieżdżone warstwy (do trzech poziomów):
  - dekodery w rurze — `base64 -d` (także `openssl enc -d -base64` / `openssl base64 -d`), `base32 -d`, `xxd -r -p` (hex): każde słowo komendy o kształcie tokena jest dekodowane (`echo <b64>|base64 -d|sh`, `echo <hex>|xxd -r -p|sh`); token, którego zdekodowana forma sama jest tokenem, jest dekodowany ponownie, więc `echo <b64 z b64>|base64 -d|base64 -d|sh` daje najgłębiej ukryty ładunek;
  - kompresja — zdekodowany blob, który nie jest printowalnym tekstem, lecz strumieniem gzip/zlib (loader `base64 -d | gunzip` / `zcat`), jest dekompresowany do 8 KiB na blob, gdy build znalazł zlib (`--enable-guard-zlib`, autowykrywanie; `php -i` pokazuje `Payload inflate => zlib …`). Bez zlib skompresowany blob pozostaje zakodowany; strumieni bzip2/xz/zstd/lz4 nie da się śledzić na żadnym buildzie;
  - `rev` — odwrócona znormalizowana komenda jest oferowana jako dodatkowy kandydat dopasowania, bo właśnie taki tekst otrzymuje następny etap rury (`echo '<odwrócone>'|rev|sh`);
  - interpretery z kodem inline — `python -c`, `perl -e`/`-E`, `php -r`/`-R`, `ruby -e`, `node -e`: ładunek jest literałem tekstowym *wewnątrz* kodu (`php -r 'eval(base64_decode("…"));'`, `python3 -c "import base64;exec(base64.b64decode('…'))"`), więc surowe argumenty są skanowane pod kątem osadzonych ciągów base64/base64url (16+ znaków) i hex, a każdy z nich jest dekodowany.

  Przebieg niczego nie wykonuje i jest ograniczony w każdym wymiarze (co najwyżej 4 tokeny i 8 osadzonych ciągów na tekst, głębokość zagnieżdżenia 3, 8 KiB wyjścia dekompresji na blob, 32 KiB dołączonego ładunku na wywołanie). Tylko *dodaje* kandydatów dopasowania — przebieg po surowych argumentach nadal działa pierwszy — a komenda bez jednego z tych dekoderów jest normalizowana dokładnie tak jak wcześniej (słowo w kształcie base64 bez `base64 -d` zostaje nietknięte).

Oba dodatki tylko *dodają* kandydatów dopasowania dla silnika reguł (fail-safe: więcej blokowania, nigdy mniej) i działają wewnątrz istniejącego pojedynczego przebiegu normalizacji — kilka mikrosekund na zimnej ścieżce wywołania wykonania procesu, które już płaci `fork`/`execve`.

Jeśli reguła trafi surową lub znormalizowaną formę, wywołanie jest blokowane. Zamyka to klasyczne obejścia przez cudzysłowy i `${IFS}` dla tych funkcji — pozostaje jednak heurystyką best-effort, nie gwarancją (patrz Uwagi dotyczące bezpieczeństwa).

Cały stringified string argumentów (surowy i znormalizowany) jest ograniczony przez `guard.max_arg_length`.

**Silnik dopasowania reguł.** Reguły kompilują się z PCRE2 (JIT), gdy host budowy ma libpcre2-8 — tę samą bibliotekę, którą PHP 7.3+ już ładuje w buildach dystrybucyjnych, więc matcher JIT zwykle wyprzedza glibc `regexec()` bez dodatkowych stron bibliotek. `--disable-guard-pcre2` (lub host budowy bez nagłówka/biblioteki) kompiluje nietkniętą ścieżkę POSIX ERE; gramatyka i semantyka reguł są identyczne w obu przypadkach, a `php -i` pokazuje aktywny silnik.

## Format logu

```
[2026-12-24T15:00:00.123Z] | 12345 | 12345-1703250000123456 | 192.168.1.100 | example.com | /index.php | GET | Mozilla/5.0 | exec | ls \| grep foo | /var/www/app.php:42 | BLOCK\t(.*) (;|\||&&|\$\(|`)(.*)\t@index.php:12 >> handle@/var/www/app.php:38 >> exec@/var/www/app.php:42\tGET[cmd=shell_exec] POST[password=[a-z0-9]{7}]
```

12 pól rozdzielonych `|`; ostatnie pole zawiera wartości rozdzielone tabulatorem: `action`, `rule`, `backtrace`, potem (tylko na liniach BLOCK z `guard.log_request_vars=1`) przechwycenie zmiennych żądania, a na końcu referer (`HTTP_REFERER`, `-`/puste gdy brak). Pola końcowe (po tabulatorze) są dodawane, nigdy wstawiane, więc liczba pól `|` — i każdy parser napisany względem niej — pozostaje bez zmian; starsze linie logu mają po prostu mniej pól końcowych.

W trybie `mode=log` pole `rule` również jest klasyfikowane: whitelist i reguły są ewaluowane dla każdego logowanego wywołania (nic nie jest blokowane), więc `rule` zapisuje, dlaczego wywołanie przeszło — `(whitelist)`, wzorzec dopasowanej reguły (łącznie z regułami, które w trybie `block_pattern` zablokowałyby wywołanie) lub pozostaje puste, gdy ani whitelist, ani żadna reguła nie dopasowała. Na tym bazuje `LOG_HIT_FILTER` w notifierze WeCom.

Znaczniki czasu są w ISO-8601 UTC z precyzją do milisekund (`2026-12-24T15:00:00.123Z`), dzięki czemu linie guard jednoznacznie korelują z logami dostępu, journald i notifierem, a serje w obrębie jednej sekundy pozostają uporządkowane.

### Buforowane zapisy LOG (guard.log_buffer)

Przy `guard.log_buffer=1` (opcjonalne — domyślnie `0`, każda linia jest zapisywana w momencie zdarzenia) linie LOG są **buforowane per żądanie** i trafiają do pliku jednym batchem — na koniec żądania, gdy bufor przekroczy `guard.log_buffer_size`, lub tuż przed następną linią synchroniczną. Linie `BLOCK`, `ALLOW` i `TRUNCATED` są zawsze zapisywane synchronicznie w momencie powstania, a przed nimi wykonywany jest zapis bufora, więc plik zachowuje porządek chronologiczny. Operatorzy oglądający log przez `tail -f` powinni spodziewać się linii LOG długiego żądania dopiero po jego zakończeniu; fail2ban pozostaje bez wpływu (dopasowuje tylko linie `| BLOCK |`, które są synchroniczne), a notifier i tak tailuje asynchronicznie. request_id, kontekst IP/host/URI i znaczniki czasu wewnątrz każdej linii pozostają bez zmian — przesuwa się tylko moment zapisu. Rewalidacja strumienia po stronie C (kontrola dev/inode co najwyżej raz na sekundę) wykonuje się w momencie zapisu bufora, więc rotacja w trakcie długiego żądania jest wykrywana tak samo.

**`pcntl_fork()` a bufor.** Potomek utworzony przez `pcntl_fork()` w trakcie żądania dziedziczy kopię pamięci rodzica — łącznie z zbuforowanymi liniami LOG. Rozszerzenie hookuje `pcntl_fork()` w dokładnie jednym celu: w potomku (wywołanie zwróciło `0`) odziedziczony bufor jest natychmiast odrzucany, więc linie zalogowane przed forkiem są zapisywane raz — przez rodzica — przy jego zamknięciu. Oba procesy buforują potem i zapisują własne linie po forku normalnie (każda z własnym `pid`). Hook jest przezroczysty dla polityki — brak ewaluacji reguł, brak linii logu, `pcntl_fork()` nie jest blokowalnym sinkiem — a potomek zachowuje `request_id` rodzica, ponieważ kontynuuje to samo żądanie. Bez `guard.log_buffer=1` nie ma czego resetować i hook jest zwykłym pass-through.

Dlaczego domyślnie wyłączone: domyślny tryb to `log`, a wiersz audytu ma największą wartość w momencie powstania — jest widoczny dla operatora oglądającego plik i nadal leży na dysku, gdy żądanie ginie bez fazy shutdown (crash, `kill -9` albo SIGTERM, który PHP-FPM wysyła workerowi przy `request_terminate_timeout`). Zbuforowane linie LOG takiego żądania przepadają. Włącz opcję przy floodzie linii LOG, gdzie jeden `fwrite` per żądanie jest właściwą wymianą; dowody BLOCK od niej nie zależają.

### Przechwycenie zmiennych żądania (linie BLOCK)

Z `guard.log_request_vars=1` linie BLOCK niosą końcowe pole z ograniczonym renderowaniem superglobalnych zmiennych żądania — miejsca, gdzie zwykle żyje payload exploita (`?cmd=`, body POST żądania webshella):

- Format: `GET[k=v, ...] POST[...] COOKIE[...]`; do 16 par na grupę.
- Całe pole jest ograniczone przez `guard.max_arg_length` i przy ucięciu niesie znacznik ` ...[guard:TRUNCATED]`.
- Klucze wyglądające na sekrety (`password`, `passwd`, `pwd`, `pass`, `secret`, `token`, `apikey`/`api_key`, `auth`, `authorization`, `credential`, `private`, `session`, `sessid`, `csrf`, `key`, `jwt`, `preload`, plus klucze zbyt długie do inspekcji) nigdy nie trafiają do logu jako jawny tekst: ich wartości są zastępowane **kształtem POSIX ERE** wartości (`POST[password=[a-z0-9]{7}]`, `token=[A-Za-z0-9]{32}`, trzysegmentowy kształt dla JWT — patrz tabela w [Konfiguracja](#konfiguracja)), więc regułę whitelisty można wkleić prosto z linii BLOCK. Kształt nigdy nie zawiera backslashy, spacji ani przecinków, więc nie może zepsuć formatu pola rozdzielanego `, `.
- Wartości są escapowane jak każde inne pole; wartości nieskalare renderują się jako `<value>`. Wartość zawierająca osadzony bajt NUL jest logowana w całości do limitu (escaper dostaje dokładną długość, więc nic za NUL-em nie jest tracone).
- Wywołania `putenv()` są redagowane tak samo: gdy nazwa zmiennej wygląda na sekret, zalogowany argument to `NAME=<kształt ERE>` (`SECRET=[A-Za-z0-9]{6}`), a dopasowanie reguł nadal widzi surową wartość. Steruje tym `guard.redact_putenv` (domyślnie `1`).

Escapowane przed zapisem do logu: `\n`, `\r`, `\t`, `\\`, `|`, `\0`, `<`, `>`, `?`; każdy inny znak kontrolny C0 oraz DEL zapisywany jest jako `\xNN` (ESC staje się `\x1b`).

Wartości specjalne w ostatnim polu:

- `action` to jedno z `BLOCK`, `LOG`, `ALLOW`, `NONE` albo syntetyczne `TRUNCATED` (osiągnięto limit linii na żądanie).
- `rule` może być syntetyczna: `(no_rules)` (pusty ruleset w trybie `block_pattern`) lub `(oversize_args)` (przechwycenie argumentu przekroczyło `guard.max_arg_length` i wywołanie fail-closed).
- Przechwycenie ucięte przez `guard.max_arg_length` kończy się literalnym znacznikiem ` ...[guard:TRUNCATED]`.

### Linie logu JSON (guard.log_format=json)

`guard.log_format=json` zapisuje te same informacje jako jeden obiekt JSON na linię, dla log shipperów i pipeline'ów SIEM preferujących rekordy strukturalne:

```json
{"ts":"2026-12-24T15:00:00.123Z","pid":12345,"request_id":"…","ip":"192.168.1.100","host":"example.com","uri":"/index.php","method":"GET","user_agent":"Mozilla/5.0","func":"exec","args":"ls | grep foo","file":"/var/www/app.php","line":42,"action":"BLOCK","rule":"\\b(rm|curl)\\b","backtrace":"…","request_vars":null,"referer":null}
```

- Każda linia niesie **ten sam zestaw kluczy**: `ts`, `pid`, `request_id`, `ip`, `host`, `uri`, `method`, `user_agent`, `func`, `args`, `file`, `line`, `action`, `rule`, `backtrace`, `request_vars`, `referer`.
- `pid` i `line` to liczby JSON; pola żądania nieobecne dla danego SAPI (uruchomienia CLI, brakujące nagłówki) to `null` zamiast `-`; `backtrace`/`request_vars` to `null`, gdy nic nie przechwycono, a `""` odpowiada pustemu polu reguły formatu tekstowego.
- Wartości pól to wartości **surowe** z escapowaniem stringów JSON (`"`, `\`, znaki kontrolne jako `\n`/`\u00XX`); bajty ≥ 0x80 przechodzą bez zmian.
- Linia jest budowana w tym samym pojedynczym buforze, który konsumuje format tekstowy, więc koszt per zdarzenie jest taki sam; kanał syslog pozostaje bez zmian; dostarczany demon notifiera parsuje oba formaty.

### Kontekst CLI

Gdy `guard.backtrace=1` lub `guard.backtrace_log=1` i SAPI to `cli` lub `phpdbg`, pole backtrace **każdego** wpisu (w tym LOG/ALLOW, które normalnie nie mają listy ramek) jest opatrzone:

```
[cli:user=root(sudo:alice),script=/var/www/cron/job.php,parent=cron]
```

- `user` — efektywny użytkownik Uniksa procesu PHP; przy uruchomieniu przez `sudo` odnotowywany jest człowiek jako `root(sudo:alice)`; nierozpoznani użytkownicy jako `uid:<numer>`.
- `script` — skrypt startowy (to, co wykonuje SAPI CLI; fallback: `$_SERVER['SCRIPT_FILENAME']`, potem `argv[0]`).
- `parent` — nazwa procesu rodzica z `/proc/<ppid>/comm` (tylko Linux; odróżnia `cron`, `bash`, `sudo`, `supervisord`, …).

Dzięki temu zdarzenia z konsoli/crona są atrybuowalne, mimo że `REMOTE_ADDR` / `HTTP_HOST` są `-` przy uruchomieniach CLI.

### Kanał syslog i fail2ban

`guard.log_channel=syslog|both` dodatkowo (lub wyłącznie) zapisuje **zdarzenia BLOCK** do sysloga przez `openlog("php-guard", LOG_PID, LOG_AUTH)` — jedna ograniczona linia per zdarzenie (`func`, `rule`, `ip`, `uri`, `request_id`, ucięty fragment `args`). Trafiają do journald / `auth.log`, gdzie `journalctl` i istniejący monitoring widzą je bez tailowania logu guard. `guard.log_file` jest nietknięty w trybie `syslog` (w ogóle brak zapisów do plików); `both` zachowuje plik.

Paczka dostarcza gotowy filtr fail2ban, instalowany **raz na wersję PHP** jak snippet logrotate (`packaging/fail2ban-filter.conf` → `/etc/fail2ban/filter.d/php<wersja>-guard.conf`; współinstalowane paczki `phpX.Y-guard` nigdy nie kolidują, a każdy jail śledzi log swojej wersji):

```ini
# jail.local — przykład dla PHP 8.4
[php8.4-guard]
enabled  = true
filter   = php8.4-guard
logpath  = /var/log/php8.4-guard.log
maxretry = 2
findtime = 600
bantime  = 3600
```

Sam fail2ban nie jest zależnością paczki: filtr staje się aktywny dopiero, gdy włączysz jail. `tests/check-deb.sh` sprawdza w zbudowanym `.deb` obecność pliku filtra per wersja i podstawienie wersji.

Filtr dopasowuje linie `| BLOCK |` z IP klienta w polu `REMOTE_ADDR` (`<HOST>`). Escapowanie pól guard (literalny `|` wewnątrz pola staje się `\|`) gwarantuje, że nieescapowany separator ` | BLOCK\t` może pochodzić tylko od zapisującego log — spreparowany argument nie może sfałszować linii BLOCK. Uruchomienia CLI logują `-` w tym polu i nigdy nie pasują.

**Brak cichej utraty zdarzeń.** `openlog()` i `syslog()` nigdy nie zgłaszają błędów, więc brak demona syslog po cichu odrzucałby każde zdarzenie BLOCK w trybie `syslog`/`both`. Dlatego pierwszy zapis do sysloga sonduje raz `/dev/log` i, gdy nic nie nasłuchuje, emituje jednorazowe `E_WARNING` („no syslog daemon is listening on /dev/log; syslog events will be dropped") do logu błędów PHP. Ostrzeżenie jest jednorazowe: demon uruchomiony później nadal otrzymuje zdarzenia (glibc ponawia połączenie).

## Notifier WeCom

Zobacz `guard-notifier.py` i `notifier.env.example`. Notifier to osobny proces, który śledzi (tail) log guard i przekazuje zdarzenia do webhooków — nie łącz go ze ścieżką żądania PHP.

**Dostawcy.** Wbudowani są cztery dostawcy webhooków, wybierani wyłącznie przez to, które zmienne ustawisz: webhooki markdown WeCom (WeChat Work), webhooki incoming Slack (`{"text": …}`), webhooki Discord (`{"content": …}`) oraz generyczny webhook JSON (`{"text": …}`) dla wszystkiego, co przyjmuje body JSON (Mattermost, Rocket.Chat, własne kolektory). Zdarzenie trafia do **każdego** skonfigurowanego celu swojego kanału, a wymagany jest jeden URL BLOCK dowolnego dostawcy. Istniejące konfiguracje wyłącznie WeCom działają bez zmian. Dodanie dostawców nie dodaje żadnego narzutu do żądania PHP — notifier śledzi log asynchronicznie.

Rozumiane są oba formaty logu guard: klasyczny format tekstowy i linie `guard.log_format=json`.

Konfiguracja (zmienne środowiskowe, patrz `notifier.env.example`):

| Zmienna | Domyślnie | Znaczenie |
|---------|-----------|-----------|
| `WECOM_URL_BLOCK` | — (patrz uwaga) | Webhook WeCom dla zdarzeń BLOCK; wymagany jest co najmniej jeden `*_URL_BLOCK` dowolnego dostawcy |
| `WECOM_URL_ALLOW` | puste | Webhook WeCom dla zdarzeń ALLOW |
| `WECOM_URL_LOG` | puste | Webhook WeCom dla zdarzeń LOG |
| `SLACK_URL_BLOCK/ALLOW/LOG` | puste | Cele Slack dla trzech kanałów |
| `DISCORD_URL_BLOCK/ALLOW/LOG` | puste | Cele Discord dla trzech kanałów |
| `WEBHOOK_URL_BLOCK/ALLOW/LOG` | puste | Cele generycznego webhooka JSON dla trzech kanałów |
| `PHPGUARD_LOG` | `/var/log/php<wersja>-guard.log` | Log(i) guard do śledzenia: pojedyncza ścieżka, lista ścieżek po przecinku i/lub wildcards powłoki — np. `/var/log/php8.6-guard.log,/home/*/guard-cli.log`. Pokrywa uruchomienia PHP CLI jako zwykły użytkownik — jego log guard nie jest globalnym plikiem, do którego pisze pula FPM. Ścieżki literalne są śledzone nawet przed powstaniem pliku (`tail -F` czeka); wpisy z wildcardami są ponownie skanowane co 30 s, więc pliki logów stworzone po starcie są podejmowane automatycznie. Przykładowa konfiguracja z paczki jest templatowana z wersją PHP paczki |
| `MIN_ACTION` | `BLOCK` | Minimalny poziom akcji do przekazania (`LOG` < `ALLOW` < `BLOCK`) |
| `ALLOW_FUNC_FILTER` | puste | Lista po przecinku: tylko te funkcje generują powiadomienia ALLOW |
| `LOG_FUNC_FILTER` | puste | Lista po przecinku: tylko te funkcje generują powiadomienia LOG (odpowiednik `ALLOW_FUNC_FILTER`). Wpisy, których rozszerzenie nie obsługuje, są ignorowane, a zero poprawnych wpisów oznacza „wszystkie funkcje” — filtr może zawęzić kanał, nigdy go nie wyciszy. Obsługiwane nazwy: `exec`, `system`, `shell_exec`, `passthru`, `proc_open`, `popen`, `pcntl_exec`, `putenv`, `dl`, `assert`, `mail`, `mb_send_mail`, `error_log`, `eval`, `include` |
| `BLOCK_FUNC_FILTER` | puste | Te same zasady co `LOG_FUNC_FILTER`, dla powiadomień BLOCK |
| `LOG_HIT_FILTER` | puste | Lista po przecinku typów trafień dla powiadomień LOG: `whitelist` (trafienie na liście dozwolonych), `blacklist` (dopasowana reguła z rules.conf lub polityka blokowania, jak `(block_all)`/`(no_rules)`), `none` (nic nie dopasowano). Niepoprawne wpisy są ignorowane; puste lub w całości niepoprawne = wszystkie trafienia |
| `DEDUP_WINDOW` / `BATCH_WINDOW` / `BATCH_MAX` | `300` / `15` / `30` | Okno deduplikacji (s), okno batcha (s), maks. zdarzeń na batch |
| `RATE_LIMIT_PER_MIN` | `18` | Maks. wiadomości na minutę; errcode WeCom `45009` i HTTP `429` Slack/Discord dodatkowo usypiają (limit 60 s) |
| `MAX_CONTENT` | `3800` | Maks. rozmiar wiadomości (bajty); wiadomości Slack/Discord są dodatkowo ograniczane przez ich API (3000 / 2000 bajtów) |
| `NOTIFIER_SOURCE_LABEL` | puste | Zahardkodowana etykieta źródła `src: …`; pusta — rozwiązywana automatycznie (hostname → FQDN → `HTTP_HOST` → `REMOTE_ADDR`) |
| `NOTIFIER_LANG` | `en` | Język komunikatów notifiera (własne komunikaty `--check`/`--test`, komunikaty błędów) oraz statycznych etykiet w powiadomieniach WeCom: `en` (domyślny), `zh` (中文), `pl` (polski). Nadpisywany flagą `--lang`. Dane zdarzeń (nazwy funkcji, URL-e, reguły, akcje) nigdy nie są tłumaczone |
| `NOTIFIER_EXFIL_GUARD` | `1` | Exfil guard włączony: redaguj wartości wyglądające na sekrety (`password=`, `token=`, `api_key=` itd. → `***`) i usuwaj query string URI. Wartości, które rozszerzenie już zredagowało do kształtu ERE (`password=[a-z0-9]{7}`), są przekazywane bez zmian — ponowne zamaskowanie zniszczyłoby podpowiedź do pisania reguł |
| `NOTIFIER_INCLUDE_ARGS` | `0` | Dołącz `args:` do powiadomień (domyślnie pomijane przy włączonym exfil guard) |
| `NOTIFIER_INCLUDE_BACKTRACE` | `0` | Dołącz `bt:` do powiadomień |
| `NOTIFIER_INCLUDE_URI_QUERY` | `0` | Dołącz (zredagowany) query string URI |
| `NOTIFIER_ARG_MAX` / `NOTIFIER_BT_MAX` | `80` / `160` | Maks. długość pól args/backtrace w powiadomieniach |
| `NOTIFIER_ALLOWED_WEBHOOK_HOSTS` | `qyapi.weixin.qq.com,hooks.slack.com,discord.com,discordapp.com` | Allowlista hostów webhooków (po ustawieniu wyczerpująca; dla generycznych webhooków JSON dodaj własne hosty) |

Hardening wbudowany w notifier:

- **Walidacja URL webhooków przy starcie** — każdy skonfigurowany webhook musi być `https://`, bez poświadczeń, a jego host musi być na `NOTIFIER_ALLOWED_WEBHOOK_HOSTS`.
- **Etykieta źródła** — każde powiadomienie ma prefiks `src: <etykieta>`, co odróżnia agregacje z wielu serwerów.
- **Powiadomienia z wersją** — nagłówek każdego powiadomienia, `--check`, `--test` i startowa linia demona podają wersję php-guard, z którą notifier został dostarczony. Wersja jest templatowana z `GUARD_VERSION` z `guard.c` w czasie budowy paczki, więc notifier i rozszerzenie zawsze mają ten sam ciąg (kopia z checkoutu zgłasza `(dev)`).
- **Exfil guard** — treść wysyłana na zewnętrzny webhook jest domyślnie zminimalizowana: pominięte args i backtrace, usunięty query string URI, zredagowane wartości wyglądające na sekrety.
- **Escapowanie markdown** — każde pole wstawiane do wiadomości markdown WeCom jest escapowane, więc sfałszowany `User-Agent`/`REMOTE_ADDR` nie wstrzyknie markdownu do klienta WeCom admina.
- **Backpressure** — pełna kolejka wewnętrzna gubi zdarzenia z ostrzeżeniem rate-limitowanym, zamiast blokować lub rosnąć bez ograniczeń.

### Instalacja jako usługa systemd (paczki Ubuntu)

Notifier **nie jest domyślnie częścią paczki deb**. Zwykłe `apt install php8.6-guard` nie umieszcza niczego związanego z notifierem w `/etc` i nie włącza ani nie uruchamia żadnej usługi. Paczka dostarcza surowy materiał pod `/usr/share/php-guard/<wersja>/`:

| Plik | Przeznaczenie |
|------|---------|
| `guard-notifier.py` | skrypt notifiera (instalowany do `/etc/php-guard/<wersja>/` przy opt-in) |
| `notifier.env.example` | przykładowa konfiguracja (instalowana jako `notifier.env` przy opt-in; placeholdery `@PHP_VER@` są podstawiane w czasie budowy paczki) |
| `php<wersja>-guard-webhook-notifier.service` | jednostka systemd, wyrenderowana dla tej wersji PHP |
| `install-notifier.sh` | instalator/remove |

Aby zainstalować notifier **po** instalacji paczki (przykład dla PHP 8.6):

```bash
sudo /usr/share/php-guard/8.6/install-notifier.sh
```

Po sukcesie instaluje:

- `/etc/php-guard/8.6/guard-notifier.py` — skrypt notifiera (tryb 0755);
- `/etc/php-guard/8.6/notifier.env` — konfigurację, kopiowaną z przykładu tylko przy pierwszej instalacji (tryb 0600 — trzyma twoje klucze webhooków; ponowne uruchomienie instalatora nigdy jej nie nadpisuje);
- `/etc/systemd/system/php8.6-guard-webhook-notifier.service` — jednostkę (`/etc/systemd/system`, bo to lokalnie administrowana jednostka, w odróżnieniu od `php8.6-fpm.service`, który żyje w `/usr/lib/systemd/system`) — **zainstalowaną wyłączoną**; nic nie jest automatycznie włączane ani uruchamiane.

Instalator następnie wypisuje informację i komendy na kolejne kroki: edycja konfiguracji, wysłanie wiadomości testowej i `systemctl enable --now php8.6-guard-webhook-notifier`.

Treść jednostki:

```ini
[Unit]
Description=php8.6-guard Webhook Notifier
Documentation=https://github.com/wieslawgolec/php-guard#readme
After=network.target

[Service]
Type=simple
EnvironmentFile=-/etc/php-guard/8.6/notifier.env
ExecStart=/usr/bin/python3 /etc/php-guard/8.6/guard-notifier.py
ExecReload=/bin/kill -USR1 $MAINPID
Restart=always
RestartSec=5
RestartPreventExitStatus=2
User=root
Group=root

[Install]
WantedBy=multi-user.target
```

#### Tryb testowy i sprawdzenie konfiguracji

Skrypt notifiera ma dwa tryby dla operatora (plus domyślny tryb demona):

| Tryb | Co robi | Kody wyjścia |
|------|--------------|------------|
| `guard-notifier.py` (bez argumentów) | uruchamia demona (to, co uruchamia usługa systemd) | `2` przy każdym błędzie konfiguracji |
| `--test` | wysyła jedną wiadomość testową do **każdego skonfigurowanego URL webhooka** (`WECOM_URL_BLOCK`, plus `WECOM_URL_ALLOW`/`WECOM_URL_LOG` gdy ustawione) i raportuje per-URL `errcode` — weryfikacja, czy skonfigurowane URL-e działają, zanim włączysz usługę | `0`, gdy wszystkie wysyłki odpowiedziały `errcode=0`; `1`, gdy konfiguracja jest niepoprawna (nic nie jest wysyłane) lub któraś wysyłka zawiodła |
| `--check` | waliduje konfigurację i wypisuje raport — bez sieci, nic nie jest wysyłane | `0` gdy skonfigurowane; `1` gdy nieskonfigurowane / niepoprawne |
| `--env-file FILE` | ładuje konfigurację z `FILE` zamiast `notifier.env` obok skryptu | — |
| `--lang LANG` | język komunikatów i etykiet w powiadomieniach: `en` / `zh` / `pl` (nadpisuje `NOTIFIER_LANG`) | — |

```bash
sudo python3 /etc/php-guard/8.6/guard-notifier.py --check   # offline walidacja konfiguracji
sudo python3 /etc/php-guard/8.6/guard-notifier.py --test    # jedna wiadomość testowa per skonfigurowany webhook
```

URL webhooka wciąż zawierający placeholder z przykładu (`…key=YOUR_…_KEY`) liczy się jako **nieskonfigurowany**.

#### Brak pętli restartów dla nieskonfigurowanej usługi

Usługa sprawdza konfigurację przed jakimkolwiek działaniem: brakujący, pusty lub wciąż placeholderowy `WECOM_URL_BLOCK`, albo każdy niepoprawny URL webhooka (nie-`https`, poświadczenia, host poza `NOTIFIER_ALLOWED_WEBHOOK_HOSTS`), sprawia, że notifier wypisuje problem na stderr (→ do journal) i kończy kodem **2**. Jednostka ustawia `RestartPreventExitStatus=2`, co zatrzymuje `Restart=always` dla tego kodu wyjścia — więc uruchomienie usługi przed skonfigurowaniem raportuje problem raz i pozostaje zatrzymana zamiast restartować się w pętli co 5 sekund:

```bash
sudo systemctl start php8.6-guard-webhook-notifier
journalctl -u php8.6-guard-webhook-notifier     # pokazuje dokładnie, co poprawić
```

Gdy konfiguracja zostanie poprawiona (`--check` przechodzi, `--test` się udaje), `systemctl start` (lub `enable --now`) normalnie uruchamia demona. Każde inne wyjście (crash, `SIGKILL`, …) nadal restartuje po `RestartSec=5` jak wcześniej.

#### Zarządzanie usługą

```bash
sudo systemctl start    php8.6-guard-webhook-notifier
sudo systemctl stop     php8.6-guard-webhook-notifier
sudo systemctl restart  php8.6-guard-webhook-notifier
sudo systemctl status   php8.6-guard-webhook-notifier
sudo systemctl enable   php8.6-guard-webhook-notifier    # start przy boot
sudo systemctl disable  php8.6-guard-webhook-notifier    # nie startuj przy boot
```

#### Aktualizacje i usunięcie

- **Aktualizacja paczki** — postinst `php<wersja>-guard` odświeża już zainstalowany notifier: skrypt i jednostka są aktualizowane do nowej wersji paczki, `notifier.env` operatora nigdy nie jest dotykany, a działająca usługa jest raz restartowana (`try-restart`), by podnieść nowy skrypt. Świeża instalacja paczki bez wcześniej zainstalowanego notifiera tylko wypisuje wskazówkę kierującą do `install-notifier.sh`.
- **Usunięcie paczki** — `apt remove php8.6-guard` nie usuwa zainstalowanego notifiera (skrypt, konfiguracja i jednostka nie są plikami śledzonymi przez dpkg); usługa dalej działa nieszkodliwie (po usunięciu rozszerzenia nie powstają nowe linie guard). Posprzątaj przez:

  ```bash
  sudo /usr/share/php-guard/8.6/install-notifier.sh remove
  ```

  co zatrzymuje/wyłącza i usuwa jednostkę oraz skrypt, ale **zachowuje** `notifier.env` (twoje klucze webhooków) — usuń ten plik ręcznie, jeśli już go nie potrzebujesz.

## Hooki widoczności log-only (include/require, error_log)

Dwa opt-in hooki rozszerzają ślad audytowy o pozostałe ścieżki wejścia RCE bez podejmowania decyzji blokujących:

- **`guard.include_hook=1`** — hookuje `zend_compile_file`, krok kompilacji każdego `include`/`require`. Każda dołączana ścieżka jest sprawdzana wobec (a) wbudowanego zestawu wskaźników (`"://"` — łapie `php://input`, `php://filter`, `data://`, `phar://`, `zip://`, zdalne URL-e — `/tmp/`, `/dev/shm`, `/proc/`) i (b) załadowanych reguł o nazwie funkcji `include`. Trafienie jest zapisywane jako linia `LOG` z nazwą funkcji `include`, ścieżką jako argumentem i dopasowaną regułą lub `(include_indicator:…)`. Pokazuje to **który plik kontrolowany przez atakującego został wykonany** — typowa ścieżka wejścia webshella — uzupełniając hooki rodziny exec, które pokazują, co powłoka potem *zrobiła*.
- **`guard.error_log_hook=1`** — hookuje `error_log()` (log-only; `error_log(..., 1, ...)` to pozostały odbiorca łańcucha `putenv()`/`LD_PRELOAD`). Każde wywołanie jest zapisywane jako linia `LOG`.

Oba są domyślnie WYŁĄCZONE i nigdy nie blokują, niezależnie od `guard.mode` (poza `none`, które wyłącza też je). Koszt po włączeniu: kilka wywołań `strstr` plus jedna ewaluacja reguły per include (~1–5 µs) i jeden zapis logu per zarejestrowane wywołanie. Po wyłączeniu jedyny koszt to jedno sprawdzenie boolean.

Sam skrypt główny jest kompilowany przez ten sam hook: z `guard.include_hook=1` dostajesz jedną linię `include` per żądanie nazywającą skrypt wejściowy. Wycisz to akceptacją bez whitelisty (jest log-only) albo nie włączając hooka.

## Wydajność

| Operacja                          | Przybliżony koszt | Uwagi |
|-----------------------------------|-------------------|-------|
| Request bez wywołań z hooka       | ~0                | Hook nie wchodzony |
| Wywołanie przepuszczone           | 10–20 µs          | Zapis logu |
| Zablokowane + backtrace           | 30–60 µs          | Tylko gdy `backtrace=1` |
| Zalogowane + backtrace (linie LOG)| 30–60 µs          | Tylko gdy `backtrace_log=1` |
| Sprawdzenie reguł (< 200)         | 1–5 µs            | Skan liniowy |
| Sprawdzenie reguł (≥ 200)         | ~1 µs + k×regexec | Hash |

Nowe limity dodają porównanie i `fstat()` — pomijalne lokalnie.

Strumień logu jest cache'owany per ścieżka (otwierany raz, `flock` + `fflush` per linia) zamiast open/`fstat`/close per linia: ~2–3 syscalls mniej na logowane wywołanie, co ma znaczenie dokładnie w scenariuszu floodu, przed którym bronią te limity. Rotacja jest wykrywana automatycznie w ~1 s: styl `create` (nowy inode) ponownie otwiera strumień, `copytruncate` wznawia po sprawdzeniu rozmiaru per zapis. Linie zapisane między rename a kolejną rewalidacją lądują w już zrotowanym pliku (dane zachowane, w starym pliku).

Zapisy LOG mogą być batchowane: przy `guard.log_buffer=1` (opcjonalne, domyślnie `0`) linia LOG trafia do bufora per żądanie — bez muteksa, bez `flock`, bez `fflush` per zdarzenie — a bufor jest zapisywany jednym `fwrite` na koniec żądania, przed następną linią synchroniczną (BLOCK/ALLOW) lub po przekroczeniu limitu 64 KiB (`guard.log_buffer_size`). Linie BLOCK/ALLOW zachowują ścieżkę synchroniczną (blokada + `flock` + `fflush`) dokładnie jak wcześniej, a domyślne `guard.log_buffer=0` zachowuje zapisy per linia. W trybie `log` pod floodem usuwa to większość kosztu syscalli per zdarzenie, zachowując porządek chronologiczny pliku.

**Koszt startu żądania (`RINIT`).** Żądanie, które nie wywołuje żadnej hookowanej funkcji, nie wykonuje w guardzie żadnej pracy poza dwoma sprawdzeniami systemu plików: `stat()` plików reguł i whitelisty, które wykrywa zmianę reguł (dwa syscall'e), oraz — przy skonfigurowanym `guard.policy_dir` — `realpath()` ścieżki skryptu do lookupu polityki katalogów (kilka wywołań `readlink()`, po jednym na komponent ścieżki). `guard.reload_interval=N` usuwa oba z gorącej ścieżki: każdy worker wykonuje sprawdzenie `mtime` i ponowne rozwiązanie ścieżek polityki co najwyżej raz na N sekund, więc każde kolejne żądanie przechodzi `RINIT` bez ani jednego syscalla guarda (zmierzone `strace` na workerze obsługującym 20 żądań: 20 × `stat()` + 20 × `realpath()` przy ustawieniach domyślnych, po 1 przy `reload_interval=60`). Ceną jest opóźnienie — zmiana reguł staje się aktywna w ciągu N sekund zamiast przy następnym żądaniu, a zmiana topologii dowiązań symbolicznych ścieżki skryptu jest widoczna w ciągu N sekund — więc dla obciążonego poola wybierz N z zakresu 1–5 s, a zostaw `0`, gdy reguły zmieniają się rzadko i muszą obowiązywać natychmiast. `guard_reload()` nigdy nie jest opóźniany przez interwał.

## Uwagi dotyczące bezpieczeństwa

### php-guard nie jest sandboxem

php-guard przechwytuje **stałą listę** funkcji wewnętrznych oraz `eval()`. Loguje każde wywołanie i może niektóre zablokować. **Nie** jest sandboxem ani zamiennikiem `disable_functions`, `open_basedir` czy WAF. Nie zapobiega wykonaniu kodu ścieżkami, których nie hookuje — zdeterminowany atakujący z wykonaniem kodu PHP znajdzie obejście.

Właściwe spojrzenie: **detekcja, utrudnienie i ślad audytowy**. Podnosi koszt opportunistycznego nadużycia i ujawnia ataki. Nie jest obroną przed atakującym ukierunkowanym.

### `block_pattern` jest heurystyką, nie kontrolą

`block_pattern` dopasowuje POSIX Extended Regular Expressions do **zstringifikowanych** argumentów hookowanych funkcji. To łatwe do obejścia. Dla funkcji procesowych rozszerzenie dodatkowo dopasowuje kopię **shell-normalizowaną** argumentów (usunięte cudzysłowy, zdekodowane ucieczki, rozwinięte `${IFS}` — patrz [Format reguł i whitelisty](#format-reguł-i-whitelisty)), co pokonuje klasyczne obejścia przez cytowanie i `${IFS}` wymienione niżej. Pozostałe obejścia są nadal realne:

- **Konkatenacja stringów.** `exec("ls" . " -la /etc/passwd")` — wzorzec dopasowuje złączony string; reguła łapiąca tylko `;`, `|` lub backticki nie zadziała na łagodną komendę.
- **Dekodowanie base64.** `exec(base64_decode("..."))` — argumenty widziane przez hook to *zdekodowana* komenda. Czy reguła zadziała zależy od tego, czy zdekodowany string zawiera metaznaki powłoki.
- **Konstrukcja znakowa.** `exec(chr(105).chr(100))` — argumenty to `id`, jak wyżej.
- **Cytowanie powłoki.** `exec("c'a't /etc/passwd")` — powłoka widzi `cat`. Surowy string widziany przez PHP (`c'a't /etc/passwd`) nie trafi reguły `cat`, ale **kopia shell-normalizowana trafi** — dla siedmiu funkcji procesowych. Nieprocesowe hooki (`eval`, `putenv`, …) nie mają przebiegu normalizowanego.
- **`${IFS}`.** `exec("cat${IFS}/etc/passwd")` — analogicznie rozwinięte tylko w przebiegu normalizowanym funkcji procesowych.
- **Luki normalizacji.** Normalizator jest best-effort: dash nie obsługuje cytowania ANSI-C (dekodowanie to nad-normalizacja, ale fail-safe), konteksty cytowania wchodzą w złożone interakcje, a zmienne inne niż `${IFS}` w ogóle nie są rozwijane (`cat $HOME/x`, `cat ${HOME}/x`).

**Regexowe wykrywanie dowolnych komend powłoki nie jest rozwiązywalne.**

### Zalecana postawa

1. **`block_all` przez polityki katalogów dla ścieżek, które nie potrzebują wykonania powłoki ani `eval()`.** Katalogi uploadów, katalogi zapisywalne przez użytkownika, ścieżki generowanego kodu — `block_all`. `block_all` blokuje bezwarunkowo przed jakimkolwiek regexem, więc nie da się go obejść obfuskacją argumentów. To jedyny tryb niezawodnie odporny na obejścia.
2. **Połącz hook z `disable_functions`** w puli FPM lub konfiguracji Apache dla funkcji, które nigdy nie powinny istnieć w tej puli:

   ```ini
   php_admin_value[disable_functions] = exec,system,shell_exec,passthru,proc_open,popen,pcntl_exec,dl,putenv
   ```

   `disable_functions` działa na poziomie interpretera przed dotarciem do hooka. Jeśli funkcja jest wyłączona, hook nigdy się nie uruchomi — czego oczekujesz dla funkcji "nigdy niedostępnej". `block_pattern` to zły mechanizm do tego celu: reguły regex są zbyt słabe by wymusić "nigdy".

3. **`block_pattern` używaj tylko tam, gdzie `block_all` nie można** — zazwyczaj wspólny katalog aplikacji, gdzie aplikacja legalnie wywołuje niektóre `exec()` (np. renderer PDF). Traktuj `block_pattern` jako heurystykę i dokumentuj operatorom, że jest best-effort.

4. **Domyślne `guard.empty_rules_action = block` jest już fail-closed.** Zachowaj je w produkcyjnych pulach `block_pattern`. Jeśli plik reguł jest brakujący, nieczytelny lub wszystkie reguły nie skompilowały się, rozszerzenie blokuje zamiast po cichu zezwalać.

5. **Nie wystawiaj `guard_reload()` w produkcji.** Dyrektywa `guard.allow_runtime_reload` domyślnie `0` — zostaw tak. Wywołujący z userlandu może wyzwolić odczyty plików i blokadę mutexa w gorącej pętli. Plik reguł jest częścią trusted computing base; nie ma powodu, by pozwalać userlandowi wymuszać przeładowanie.

### Plik reguł jest częścią trusted computing base

`guard.rules_file` i `guard.whitelist_file` są `PHP_INI_SYSTEM`, co blokuje `ini_set()`. Nie blokuje to jednak atakującego z dostępem do zapisu plików przed modyfikacją zawartości. Rozszerzenie egzekwuje część tego w czasie ładowania — pliki są otwierane z `O_NOFOLLOW`, właściciel/grupa musi odpowiadać `guard.policy_owner` / `guard.policy_group` (domyślnie `root:root`), pliki world-writable i nieregularne są odrzucane, a pliki powyżej 4 MiB odrzucane. Niemniej upewnij się, że:

- Plik reguł należy do root (lub użytkownika administracyjnego).
- Plik reguł nie jest zapisywalny przez użytkownika workera PHP ani jego grupę.
- Katalog reguł nie jest zapisywalny przez nikogo poza administratorem.

Jeśli worker PHP może zapisać plik reguł, atakujący może przepisać reguły by zezwalać na wszystko, a następnie wymusić przeładowanie. (Nieczytelny, brakujący lub odrzucony plik reguł daje `rules_count=0`, wtedy przejmuje fail-closed domyślne `guard.empty_rules_action=block`.)

### Stringifikacja argumentów traci informacje

Reguły dopasowują do zstringifikowanych argumentów (patrz tabela w [Format reguł i whitelisty](#format-reguł-i-whitelisty)). Tablice renderowane są jako ograniczone podsumowania (do 8 elementów, głębokość 1), więc `proc_open(['/bin/sh','-c',$cmd])` jest widoczne dla reguł; ale struktury zagnieżdżone głębiej niż poziom 1 zwijają się do `<array>`, a **obiekty** nigdy nie są przechodzone — pojawiają się jako `<object>` niezależnie od zawartości. Reguła dopasowująca `<object>` lub zagnieżdżony `<array>` nie dopasowuje realnej wartości. To znane ograniczenie; rozszerzenie nie przechodzi rekurencyjnie głębokich struktur.

### Rotacja logów

Rozszerzenie nie rotuje `guard.log_file` ani `guard.allow_log_file`. Umieść je na ścieżce zarządzanej przez rotację (logrotate, log wyprowadzany z journald lub zamontowany wolumen logów) albo ustaw `guard.max_log_size` i rotuj zewnętrznie. Bez jednego z tych, pliki logów rosną nieograniczenie.

Strumień logu jest trzymany otwarty między żądaniami i rewalidowany względem tożsamości ścieżki logu (dev/inode) co najwyżej raz na sekundę, więc `logrotate` z `create` jest wykrywany w ~1 s, a `copytruncate` natychmiast. Przeładowanie `postrotate` nie jest więc już wymagane dla poprawności — tylko do ponownego otwarcia po zewnętrznych zmianach uprawnień.

Paczka Ubuntu dostarcza przykładowy snippet `/etc/logrotate.d/php<wersja>-guard` (codziennie, zachowaj 14, kompresja, `delaycompress`); odkomentuj hook przeładowania `postrotate`, jeśli używasz PHP-FPM.

Notifier śledzi rotację sam: każdy wpis `PHPGUARD_LOG` jest tailowany przez `tail -F`, który po rename/create ponownie otwiera ścieżkę po nazwie, więc żadne zdarzenia nie są tracone w trakcie rotacji. `kill -USR1` (lub `systemctl reload php<wersja>-guard-webhook-notifier` — jednostka ma `ExecReload` dokładnie w tym celu) prosi demona o **natychmiastowy re-scan** specyfikacji logów zamiast czekania do 30 s na plik z wildcarda; działające taili nie są restartowane, więc nic nie jest czytane ponownie ani duplikowane.

`guard.max_log_size` zatrzymuje zapisy gdy plik przekroczy skonfigurowany rozmiar — to zawór bezpieczeństwa, nie zamiennik rotacji. Po przekroczeniu progu rozszerzenie pomija dalsze zapisy do tej ścieżki do czasu rotacji lub obcięcia pliku.

### Limit linii logu na żądanie

`guard.max_log_lines_per_request` ogranicza liczbę linii logu guard na żądanie PHP. Po limicie emitowana jest jedna linia `TRUNCATED`, dalsze hookowane wywołania nie są logowane. Ogranicza to szkody z floodu logów w jednym żądaniu (np. pętla atakującego wywołująca `putenv()` milion razy w jednym żądaniu).

Nie zapobiega atakowi rozproszonemu otwierającemu wiele żądań, każde pod limitem. Do tego połącz z `guard.max_log_size` i zewnętrzną rotacją logów.

### Izolacja procesu notifiera WeCom

`guard-notifier.py` to osobny proces czytający log guard i przekazujący zdarzenia do webhooka WeCom. Nie jest częścią procesu workera PHP. Nie łącz notifiera ze ścieżką żądania PHP: atakujący, który wyzwoli notifier w procesie, zyska taką samą ekspozycję na rate-limit jak ścieżka logu i zwiąże opóźnienie powiadomienia z opóźnieniem żądania.

Pętla parsowania i przekazywania notifiera musi stosować własne rate-limity i deduplikację — jest to już zaimplementowane w `guard-notifier.py`, ale operatorzy zastępujący go powinni zachować tę właściwość.

### `block_all` to jedyny tryb odporny na obejścia

`block_all` zwraca 1 z `guard_check_block()` przed jakimkolwiek regexem. Nie da się go obejść obfuskacją argumentów, bo nie inspekcjonuje argumentów. Każdy inny tryb z dopasowaniem argumentów (`block_pattern`) może zostać pokonany przez atakującego kontrolującego argumenty.

Dla katalogów, gdzie aplikacja nie potrzebuje wykonania powłoki, `block_all` przez plik polityki jest ściśle silniejszy niż `block_pattern`. Preferuj zawsze gdy logika biznesowa na to pozwala.

### Injectowanie logów i CRLF

`guard_escape()` escapuje `\n`, `\r`, `\t`, `\\`, `|`, `\0`, `<`, `>` i `?` przed zapisem do logu, a także każdy inny znak kontrolny C0 (0x01–0x1f) oraz DEL jako `\xNN` — w szczególności ESC (`\x1b`), który jest wektorem wstrzyknięcia terminalowego dla `tail -f`, `less` i `journalctl`. Zachowuje strukturę pól rozdzielonych `|` i zapobiega sfałszowaniu rekordu przez pole zawierające znak nowej linii. Parserzy downstream nie powinni traktować sekwencji ucieczki jak `\n` wewnątrz pola jako separator rekordu — to tekst literalny. Bajty `0x80`–`0xff` (payload nie-UTF-8) przechodzą bez zmian, więc traktuj log jako bajty, nie UTF-8.

Notifier webhooka odpowiada za własne escapowanie treści jeśli przekazuje surowe linie logu. Obecny `guard-notifier.py` buduje markdown WeCom i escapuje każde wstawiane pole (backticki, gwiazdki, nawiasy kwadratowe i okrągłe), obcina i stosuje rate-limit — zweryfikuj z API WeCom, jeśli zmieniasz format wiadomości.

## Znane ograniczenia

### Niepokryte źródła wykonania

php-guard hookuje stałą listę funkcji wewnętrznych i `eval()`. Następujące znane źródła wykonania **nie** są hookowane:

- `error_log()` — użyteczne w atakach typu `LD_PRELOAD` przy wywołaniu z typem wiadomości 1 (patrz „Łańcuch `putenv` / `LD_PRELOAD`" powyżej). Zbyt powszechnie używane do zwykłej diagnostyki, by trafić na listę hooków blokujących; włącz log-only widoczność przez `guard.error_log_hook=1`.
- `FFI::cdef()` — użyteczne z żądania web tylko gdy `ffi.enable=true` w `php.ini`. Domyślne `preload` blokuje to. Rozszerzenie emituje ostrzeżenie startowe gdy `ffi.enable` jest `true`.
- `ReflectionFunction` — API refleksji, nie źródło wykonania samo w sobie. Eksploatowalne tylko w połączeniu z innym prymitywem.
- `create_function()` — tylko PHP 7.x; usunięte w PHP 8.0.
- `include` / `require` pliku kontrolowanego przez atakującego — to odrębna ścieżka wykonania kodu, poza zakresem hooków **blokujących**. `eval()` jest hookowane; `include`/`require` ma jedynie hook widoczności log-only `guard.include_hook=1`.

`imap_open()` (CVE-2018-19518 — string skrzynki trafia do c-client, które może wywołać `rsh`/`ssh`) **jest** hookowane od 0.0.4-alpha, zawsze gdy załadowane jest rozszerzenie `imap`: reguły dopasowują zstringifikowany argument mailbox (patrz przykłady w [Format reguł i whitelisty](#format-reguł-i-whitelisty)). Ostrzeżenie startowe emitowane przy załadowanym `imap` prosi więc o pokrycie go regułami lub polityką katalogu, zamiast nazywać go niepokrytą powierzchnią.

**Lista hooków nie może być kompletna.** Denylista funkcji wewnętrznych zawsze ma obejścia. Rozszerzenie nie twierdzi, że jest sandboxem ani kompletnym filtrem wykonania.

### Łańcuch `putenv` / `LD_PRELOAD`

`putenv()`, `mail()` i `mb_send_mail()` **są** hookowane (blokowalne). `error_log()` **nie jest** blokowalne — ma jedynie opt-in hook log-only `guard.error_log_hook=1`. Łańcuch:

1. Atakujący wywołuje `putenv("LD_PRELOAD=/path/to/evil.so")`.
2. Atakujący wywołuje `mail()` (lub `mb_send_mail()` lub `error_log(..., 1, ...)`).
3. `php_mail()` uruchamia `sendmail_path`, który dziedziczy `LD_PRELOAD` i ładuje `evil.so`, uruchamiając konstruktor atakującego poza ograniczeniami PHP.

`mail()` i `mb_send_mail()` są hookowane, więc oba kroki są widoczne w logu guard; w trybach blokujących łańcuch pęka na każdym z kroków (`putenv` nie jest dopasowaniem whitelisty dla atakującego, a wywołanie `mail` może być zablokowane regułą 5. parametru). Przy włączonym `guard.error_log_hook=1` wariant `error_log(..., 1, ...)` jest przynajmniej logowany; nigdy nie jest blokowany. Przy `guard.redact_putenv=1` (domyślnie) zalogowana linia `putenv()` pokazuje kształt ERE wartości (dla `/tmp/evil.so` jest to `[a-z/.]{12}`) zamiast ścieżki do biblioteki, więc sam payload nie trafia do logu — dopasowanie reguł pozostaje bez wpływu.

Łańcuch jest eksploatowalny z web SAPI (FPM, Apache mod_php, CGI) gdy spełnione są trzy warunki: `putenv()` jest wywoływalne, istnieje binarka sendmail pod `sendmail_path`, a atakujący może zapisać `.so` w czytelnej ścieżce.

Ponieważ `putenv()` jest hookowane, `block_all` i `block_pattern` (z regułą łapiącą `putenv`) **łamią** łańcuch w kroku 1. Luka: reguła wzorcowa może przeoczyć wywołanie `putenv` jeśli atakujący obfuska argument. `block_all` na katalogach, gdzie `putenv` nie jest potrzebne, jest zaleceniem.

### Stringifikacja argumentów

Reguły dopasowują do zstringifikowanej reprezentacji argumentów, nie realnych wartości. Patrz tabela w [Format reguł i whitelisty](#format-reguł-i-whitelisty). Tablice renderowane są jako ograniczone podsumowania (do 8 elementów, głębokość 1) — wystarczająco dla argv `proc_open`/`pcntl_exec`, ale zagnieżdżone tablice zwijają się do `<array>`, a **obiekty** zawsze pojawiają się jako `<object>` i nie są przechodzone.

### Nieudane regexy są po cichu ignorowane

Jeśli `regcomp()` zawiedzie na linii reguły, emitowane jest ostrzeżenie i reguła jest ignorowana. Jeśli wszystkie reguły w pliku nie skompilują się, `rules_count` staje się 0 i obowiązuje `guard.empty_rules_action`. Przy domyślnym `empty_rules_action=block` jest to fail closed (blokada). Wartość legacy `allow` po cichu wyłączyłaby blokowanie. To samo dotyczy linii odrzuconych przez walidację warunków (nieznane pole, niedomknięty cudzysłów, zbędny token).

### Timing auto-reload

Reguły i whitelist są przeładowywane w `RINIT` gdy `mtime` pliku się zmieni. Istnieje okno między zapisem pliku a `RINIT` następnego żądania, gdy nowe reguły nie są jeszcze aktywne. Jest też wyścig: rozdzielczość `mtime` na niektórych systemach plików jest gruba (1 s), więc szybki cykl modify-modify może zostać pominięty. Polityki katalogów ładowane są tylko przy `MINIT` — zmiany wymagają przeładowania FPM.

Przy `guard.reload_interval=N` pierwsze okno rośnie do co najwyżej N sekund na worker (samo sprawdzenie `mtime` jest pomijane między interwałami); drugi wyścig pozostaje bez zmian, a `guard_reload()` nadal działa natychmiast. `mtime` obu plików jest zapamiętywane przy ich ładowaniu, więc pierwsze żądanie po starcie workera nie przeładowuje pliku reguł, który właśnie został odczytany (ostrzeżenia reguł są wypisywane raz przy starcie, a nie raz na fazę).

### `assert()` jest legacy

`assert()` jest hookowane historycznie. Na PHP 7.2+ nie ewaluuje stringowych argumentów jako kodu domyślnie (`zend.assertions` kontroluje kompilację, a ewaluacja stringów została usunięta w PHP 7.2). Hook jest nieszkodliwy, ale nie zapewnia ochrony na nowoczesnym PHP. Nie polegaj na nim.

### Backtrace jest ograniczony

Backtrace ograniczony do 5 klatek i ignoruje argumenty. Służy do identyfikacji miejsca wywołania, nie do pełnej rekonstrukcji kryminalistycznej.

### Unikalność `request_id`

`request_id` jest generowany **leniwie, przy pierwszym logowanym zdarzeniu żądania** (nie w `RINIT`) — żądanie, które nigdy nie wywoła hookowanej funkcji, nie płaci za losowanie entropii, odczyt zegara ani formatowanie. Przy ustawionym `guard.incoming_request_id_header` i obecnym nagłówku wartość od proxy zastępuje generowane id (walidowana do printowalnego ASCII bez separatorów linii logu, maks. 128 bajtów, więc klient nie może sfałszować ani rozdzielić linii guard); w przeciwnym razie obowiązuje format poniżej.

Generowane id to `<boot16>-<rnd16>-<pid>-<nanosekundy>-<licznik>`: pierwsze 16 znaków hex `/proc/sys/kernel/random/boot_id` (unikalne per host-boot), 64 świeże losowe bity z `getrandom(2)` (z fallbackiem na `/dev/urandom`), pid, znacznik czasu w nanosekundach i licznik per proces. Segment boot gwarantuje unikalność między hostami i bootami nawet na degradowanym fallbacku (ten sam pid w tej samej sekundzie na dwóch hostach inaczej by kolidował).

Fallback jest osiągalny tylko wtedy, gdy zawodzą zarówno `getrandom(2)`, jak i `/dev/urandom` — w praktyce uszkodzony host. W takim przypadku losowy segment miesza czas, pid, adres na stosie (losowany przez ASLR) i `rand()` zamiast poprzedniego `time() ^ rand()` (gdzie `rand()` jest na glibc inicjowany stałą i trywialnie odgadnięty), a rozszerzenie emituje jednorazowe `E_WARNING` („request_id entropy degraded … falling back to weak sources"), aby uszkodzony proces był widoczny. Fallback nadal nie jest kryptograficzny: na tej ścieżce traktuj `request_id` jako pomoc korelacji, nie globalnie unikalny klucz główny, i nigdy jako token bezpieczeństwa.

### Hooki widoczności log-only (include/require, error_log)

Dwa opt-in hooki rozszerzają ślad audytowy o pozostałe ścieżki wejścia RCE bez podejmowania decyzji blokujących:

- **`guard.include_hook=1`** — hookuje `zend_compile_file`, krok kompilacji każdego `include`/`require`. Każda dołączana ścieżka jest sprawdzana wobec (a) wbudowanego zestawu wskaźników (`"://"` — łapie `php://input`, `php://filter`, `data://`, `phar://`, `zip://`, zdalne URL-e — `/tmp/`, `/dev/shm`, `/proc/`) i (b) załadowanych reguł o nazwie funkcji `include`. Trafienie jest zapisywane jako linia `LOG` z nazwą funkcji `include`, ścieżką jako argumentem i dopasowaną regułą lub `(include_indicator:…)`. Pokazuje to **który plik kontrolowany przez atakującego został wykonany** — typowa ścieżka wejścia webshella — uzupełniając hooki rodziny exec, które pokazują, co powłoka potem *zrobiła*.
- **`guard.error_log_hook=1`** — hookuje `error_log()` (log-only; `error_log(..., 1, ...)` to pozostały odbiorca łańcucha `putenv()`/`LD_PRELOAD`). Każde wywołanie jest zapisywane jako linia `LOG`.

Oba są domyślnie WYŁĄCZONE i nigdy nie blokują, niezależnie od `guard.mode` (poza `none`, które wyłącza też je). Koszt po włączeniu: kilka wywołań `strstr` plus jedna ewaluacja reguły per include (~1–5 µs) i jeden zapis logu per zarejestrowane wywołanie. Po wyłączeniu jedyny koszt to jedno sprawdzenie boolean.

Sam skrypt główny jest kompilowany przez ten sam hook: z `guard.include_hook=1` dostajesz jedną linię `include` per żądanie nazywającą skrypt wejściowy. Wycisz to akceptacją bez whitelisty (jest log-only) albo nie włączając hooka.

## Wydajność nowych limitów

`guard.max_log_lines_per_request` i `guard.max_log_size` dodają porównanie integer per zapis logu oraz — gdy `guard.max_log_size` jest włączone — jedno `fstat()` per zapis do sprawdzenia rozmiaru; sam strumień logu jest otwierany raz na ścieżkę i utrzymywany otwarty (patrz [Wydajność](#wydajność)), więc nie ma open/close per linia. `fstat()` jest pomijalne na lokalnych systemach plików. W trybie `log` o wysokim tempie rozważ ustawienie `max_log_lines_per_request` nisko (np. 50), by zredukować całkowite tempo zapisów. `guard.max_arg_length` ogranicza pracę przechwycenia w najgorszym przypadku per wywołanie (stringify + escape + regex), co przy floodzie jest ważniejszym limitem. Redakcja sekretów (`guard.log_request_vars`, `guard.redact_putenv`) działa tylko na kopii logowanej i tylko dla kluczy wyglądających na sekrety, więc nie dodaje kosztu do dopasowania reguł.

## Notatki projektowe

- Whitelist ma pierwszeństwo przed blacklistą.
- Tabela haszowa budowana od 200 reguł; reguły `*` (dowolna funkcja) trzymane są na liście pobocznej przeszukiwanej po lookupie haszowym, zamiast wyłączać indeks.
- `request_id` generowane leniwie przy pierwszym logowanym zdarzeniu (nie w RINIT) jako `<boot16>-<rnd16>-<pid>-<ns>-<licznik>` (prefiks boot_id + 64 losowe bity przez `getrandom(2)`/`/dev/urandom`; słaby fallback miesza pid, adres na stosie i `rand()` oraz raz ostrzega) i zwalniane w RSHUTDOWN. Ustawiony `guard.incoming_request_id_header` zastępuje je wartością od proxy/APM (ściśle walidowaną).
- Kontekst żądania (wartości `$_SERVER`) jest rozwiązywany leniwie per logowane zdarzenie (`ensure_server_loaded()`); żądanie bez hookowanych wywołań i linii logu nie dotyka żadnej superglobalnej ani źródła entropii.
- Dispatch hooków to bezpośrednia podmiana `zif_handler` instalowana w MINIT (`zend_compile_string`/`zend_compile_file` również podmieniane przez wskaźnik) — bez nadpisania `zend_execute_ex`, więc optymalizacje Zend VM/JIT pozostają włączone.
- Polityki katalogów są rozwiązywane raz na żądanie w `RINIT` do globali modułu (`guard.mode`, `guard.allow_log_file`); hookowane wywołania czytają je przez zwykłe odczyty globali — nie ma per-wywołaniowego przechodzenia prefiksów. Przy `guard.reload_interval > 0` wynik `realpath()` ścieżki skryptu jest cache'owany per ścieżka (8 wpisów), a cache jest czyszczony co najwyżej raz na interwał, co ogranicza nieświeżość zmiany topologii dowiązań symbolicznych do interwału.
- `guard.reload_interval` ogranicza też częstość sprawdzenia `mtime` reguł/whitelisty: znacznik `CLOCK_MONOTONIC` ostatniego sprawdzenia jest trzymany per proces (atomic; compare-exchange pozwala jednemu wątkowi ZTS wykonać sprawdzenie), a każda ścieżka ładowania — `MINIT`, auto-reload i `guard_reload()` — restartuje okno. `mtime` obu plików jest zapamiętywane w momencie ładowania, więc pierwszy `RINIT` po `MINIT` nie czyta pliku reguł ponownie.
- `pcntl_fork()` jest hookowany w sposób przezroczysty: w potomku odziedziczona kopia bufora LOG żądania jest odrzucana, więc zbuforowane linie LOG nigdy nie są zapisywane przez dwa procesy. W tym hooku nie ma ewaluacji reguł ani logowania.
- Opcjonalnie (`guard.log_buffer=1`, limit 64 KiB) linie LOG są buforowane per żądanie i zapisywane jednym batchem; domyślnie każda linia jest zapisywana synchronicznie, a BLOCK/ALLOW/TRUNCATED zawsze pozostają synchroniczne.
- Nagłówki HTTP są cache'owane per żądanie: cache budowany jest leniwie przy pierwszej ewaluacji warunku `header`/`user_agent` żądania i zwalniany w RSHUTDOWN; żądania, których reguły nie potrzebują nagłówków, nigdy go nie budują.
- Znaki specjalne w argumentach i regułach escapowane przed logowaniem (każdy znak kontrolny C0 i DEL jako `\xNN`).
- Wywołania funkcji procesowych są dopasowywane dwukrotnie (surowy i shell-normalizowany string argumentów) tylko w trybie `block_pattern`; w `log`/`block_all` znormalizowana kopia nie jest używana i przebieg jest pomijany. Oba przebiegi są ograniczone przez `guard.max_arg_length`. Dekodowanie wewnątrz normalizatora działa tylko wtedy, gdy komenda zawiera dekoder (`base64`/`base32`/`xxd -r`/`openssl … -d`, `rev` lub interpreter z flagą kodu inline), niczego nie wykonuje i jest ograniczone: 4 tokeny i 8 osadzonych ciągów na tekst, głębokość zagnieżdżenia 3, 8 KiB wyjścia dekompresji na blob, 32 KiB dołączonego ładunku na wywołanie; zdekodowany tekst jest wyłącznie dołączany do podmiotu dopasowania — nigdy wykonywany ani logowany.
- Redakcja sekretów nigdy nie zasila dopasowania: reguły widzą surowe zstringifikowane argumenty, kształt ERE powstaje wyłącznie dla kopii logowanej.
- Muteks ZTS chroni wszystkie mutacje i odczyty tabeli reguł; flagi czytane bez muteksa (`guard_need_headers`, `guard_need_bt_file`, `guard_include_rules_present`, jednorazowa flaga `openlog()`) to atomiki C11.
- Dodatkowy muteks serializuje zapisy logów.
- Moduł rejestrowany jako `"guard"`.
- `guard.rules_file`, `guard.whitelist_file` i `guard.policy_dir` to ścieżki **trusted computing base**. Nie mogą być zapisywalne przez użytkownika workera PHP. `PHP_INI_SYSTEM` blokuje `ini_set()`, ale nie blokuje dostępu do zapisu plików przez atakującego, który już ma wykonanie kodu. Loader sam egzekwuje `O_NOFOLLOW`, kontrole właściciela/grupy i world-writable oraz limit 4 MiB na tych plikach — a także te same kontrole właściciela/uprawnień na samym katalogu polityk.
- `block_all` to jedyny tryb odporny na obfuskację argumentów.
- `guard_reload()` jest celowo wyłączone domyślnie (`allow_runtime_reload=0`), by userland nie mógł wyzwalać przeładowań.
- Rotacja logów to odpowiedzialność operatora; rozszerzenie nie rotuje (paczka dostarcza przykład logrotate).

---

Pełną implementację znajdziesz w tabeli [Układ źródeł](#układ-źródeł) powyżej — `guard.c`, `guard_log.c`, `guard_policy.c`, `guard_rules.c` i ich nagłówki — oraz w plikach `config.m4`, `build.sh`, `Makefile`, `tools/package.sh`, `packaging/` i `guard-notifier.py`.

Źródło repozytorium APT: https://github.com/wieslawgolec/php-guard-apt
