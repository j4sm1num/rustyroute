# rustyroute

Мой traceroute на Rust. Работает на Linux, macOS и Windows, умеет IPv4 и IPv6, отправляет пробы через UDP или ICMP.

```
$ sudo rustyroute 1.1.1.1
rustyroute to 1.1.1.1 (1.1.1.1), 30 hops max, 60 byte packets
 1  router.lan (192.168.1.1)  1.204 ms  0.981 ms  0.953 ms
 2  10.20.0.1 (10.20.0.1)  4.512 ms  4.330 ms  4.871 ms
 3  * * *
 4  one.one.one.one (1.1.1.1)  9.102 ms  8.877 ms  9.004 ms
```

Несколько хопов опрашиваются одновременно, поэтому трассировка выходит быстрее, чем у обычного `traceroute`.

## Установка

Нужен Rust 1.85+ ([rustup.rs](https://rustup.rs)).

**Linux / macOS**

```sh
git clone https://github.com/j4sm1num/rustyroute.git && cd rustyroute
./install.sh
```

Скрипт соберёт программу и положит её в `/usr/local/bin`. Если нужен другой путь, укажите его через `PREFIX=~/.local ./install.sh`. На Linux скрипт ещё выдаёт бинарнику `cap_net_raw`, после этого `sudo` для запуска не нужен.

Удаление: `./install.sh --uninstall`

**Windows** (PowerShell)

```powershell
powershell -ExecutionPolicy Bypass -File install.ps1
```

Программа ставится в `%LOCALAPPDATA%\Programs\rustyroute` и добавляется в PATH. Удаление: тот же скрипт с флагом `-Uninstall`.

## Использование

```
rustyroute [опции] <хост> [размер_пакета]
```

На macOS (и на Linux без `cap_net_raw`) программу нужно запускать через `sudo`, потому что она работает с raw-сокетами. На Windows права администратора не нужны.

| Опция | Что делает | По умолчанию |
|---|---|---|
| `-4`, `-6` | только IPv4 / IPv6 | |
| `-I` | пробы через ICMP | на Windows |
| `-U` | пробы через UDP | на Linux/macOS |
| `-f N` | начальный TTL | 1 |
| `-m N` | максимум хопов | 30 |
| `-q N` | проб на хоп | 3 |
| `-w SEC` | время ожидания ответа | 5 |
| `-N N` | проб одновременно | 16 |
| `-z MS` | пауза между пробами | 0 |
| `-p PORT` | начальный UDP-порт | 33434 |
| `-s ADDR` | адрес источника | |
| `-n` | не резолвить имена | |

Полный список выводит `rustyroute --help`.

Коды выхода: `0` значит, что хост достигнут, `1` — что не достигнут, `2` — что произошла ошибка.

## Сборка и тесты

```sh
cargo build --release
cargo test
```

## Что ещё хочу сделать

- TCP SYN пробы
- UDP на Windows
