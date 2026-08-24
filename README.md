# detonator

A malware detonation sandbox. Drop in an untrusted Linux binary; get back a
behavioural verdict. detonator runs the sample in a disposable, network-less,
read-only container, traces every syscall with a ptrace monitor, and scores the
behaviour against a rule set — the idea behind any.run / Cuckoo, built from
scratch.

*[Русский](#detonator-ru) ниже.*

> **Dev notes** — sources, difficulties and the bugs I hit & fixed: [`docs/BUGS_AND_FIXES.md`](docs/BUGS_AND_FIXES.md)  ·  *заметки по разработке: источники, трудности, баги и фиксы.*

## How it works
```
sample → orchestrator (Python): one throwaway container per run
             └ sandbox (Linux): monitor (C, static) ──ptrace──▶ the sample
                                   └ streams JSONL syscall events
         rule engine + scoring → verdict → Swift client (colour card)
```

- **C monitor** — ptrace syscall tracer that follows the whole process tree
  (fork/clone/exec), decodes path and `sockaddr` arguments out of tracee memory,
  applies `setrlimit`, and kills the process group on timeout. Static-linked.
- **Docker** — real disposable isolation, destroyed on exit.
- **Python orchestrator** — container lifecycle, event parsing, rule engine,
  scoring, reporting.
- **Swift client** — renders the verdict as a colour card.

## Isolation (why it's safe to run real malware)
Every run: `--network none --read-only --cap-drop ALL --cap-add SYS_PTRACE
--security-opt no-new-privileges --pids-limit --memory --tmpfs /tmp`. The test
suite proves a sample that tries to `touch /etc` or `rm /bin/ls` gets *read-only
filesystem*, `--network none` leaves no route, and the cgroup `pids.max` caps
fork-bombs.

## What it detects
Credential access (`/etc/shadow`, ssh keys), external network beacons (with the
decoded IP:port), shell spawns, `ptrace` anti-analysis, namespace/mount
manipulation, `memfd_create` fileless staging, persistence writes, fork-bombs.

## Build & test
```sh
./build.sh            # sandbox image + samples + Swift client
./tests/run_tests.sh  # detection accuracy + isolation assertions (5 checks)
```

## Verified
A benign sample scores BENIGN with no findings; a harmless demonstrator that
performs an implant's *syscalls* scores MALICIOUS with all expected behaviours,
including a shell spawned from a followed child process.

## Limits
Linux x86_64 samples. Behavioural heuristics, not a guarantee — sophisticated
malware can detect the sandbox or delay past the timeout.

---
<a name="detonator-ru"></a>
# detonator (RU)

Песочница для детонации малвари. Кидаешь недоверенный Linux-бинарь — получаешь
поведенческий вердикт. detonator запускает образец в одноразовом контейнере без
сети и с read-only ФС, трассирует каждый системный вызов ptrace-монитором и
скорит поведение по набору правил — идея any.run / Cuckoo, написанная с нуля.

## Как работает
- **C-монитор** — ptrace-трассировщик, следует за всем деревом процессов
  (fork/clone/exec), декодит пути и `sockaddr` из памяти трейси, ставит
  `setrlimit`, убивает группу процессов по таймауту. Статический.
- **Docker** — реальная одноразовая изоляция, уничтожается на выходе.
- **Python-оркестратор** — жизненный цикл контейнера, разбор событий, движок
  правил, скоринг, отчёт.
- **Swift-клиент** — рендерит вердикт цветной карточкой.

## Изоляция (почему безопасно запускать малварь)
Каждый запуск: `--network none --read-only --cap-drop ALL --cap-add SYS_PTRACE
--security-opt no-new-privileges --pids-limit --memory --tmpfs /tmp`. Тесты
доказывают: попытка `touch /etc` или `rm /bin/ls` даёт *read-only filesystem*,
`--network none` не оставляет маршрута, cgroup `pids.max` держит форк-бомбы.

## Что детектит
Доступ к кредам (`/etc/shadow`, ssh-ключи), внешние сетевые биконы (с
декодированным IP:port), spawn shell, `ptrace` (анти-анализ), манипуляции
namespace/mount, `memfd_create` (fileless), запись в персистентность, форк-бомбы.

## Сборка и тесты
```sh
./build.sh            # образ песочницы + образцы + Swift-клиент
./tests/run_tests.sh  # точность детекта + проверки изоляции (5 проверок)
```

## Проверено
Безобидный образец — BENIGN без находок; безвредный демонстратор, делающий
*системные вызовы* импланта, — MALICIOUS со всеми ожидаемыми находками, включая
shell, порождённый в отслеженном дочернем процессе.

## Границы
Образцы Linux x86_64. Поведенческие эвристики, не гарантия — продвинутая малварь
может детектить песочницу или задержать выполнение за таймаут.

## Stack
C (ptrace monitor), Docker, Python (orchestrator + rules), Swift (client).
