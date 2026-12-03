# NETSENTINEL

Демонстрационное desktop-приложение с обзором устройств, графиком и примерами замечаний.

[Открыть showcase-видео](media/NETSENTINEL_Showcase.mp4)

## Linux: быстрый запуск

В репозитории лежит готовая сборка для Linux x86_64: `dist/linux-demo/netsentinel-demo-x86_64`.

```sh
chmod +x dist/linux-demo/netsentinel-demo-x86_64
./dist/linux-demo/netsentinel-demo-x86_64
```

Нужны 64-разрядный Linux, glibc 2.17 или новее и графическая сессия X11. В Wayland используется XWayland.

### Сборка из исходников на Linux

Нужен установленный Rust toolchain:

```sh
cargo build --release --target x86_64-unknown-linux-gnu
./target/x86_64-unknown-linux-gnu/release/netsentinel
```

## Что показывает Linux-версия

Linux-сборка предназначена для демонстрации интерфейса. В ней встроены вымышленные устройства, условная анимация проверки, график и несколько примеров замечаний. Она не сканирует сеть, не обращается к роутеру, не читает состояние системы и firewall и не записывает историю или отчёты на диск.

## Сборка Windows

Готовый Windows x64 файл лежит в `dist/windows/NETSENTINEL.exe`. Для сборки исходников на Windows нужно отдельно установить Npcap и Npcap SDK. SDK и сопутствующие документы в этот репозиторий не входят из-за условий их лицензии.

