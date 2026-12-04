# proba

Одна команда для проверки качества и безопасности продукта: запускает готовые
инструменты, приводит находки к одному виду, применяет пороги и выдаёт отчёт.
Работает онлайн и офлайн.

> Статус: 0.2.0, ранняя версия. Что проверено на деле, см. раздел «Состояние».

## Быстрый старт

На машине нужен только запущенный Docker. Больше ничего не устанавливается.

    git clone https://github.com/zeroscrypt/proba.git && cd proba
    ./proba setup                                   # сборка, тесты, самопроверка

    ./proba scan ~/projects/app --online            # папка
    ./proba scan https://github.com/org/repo.git --online      # репозиторий

Проверка без сети:

    ./proba update ~/projects/app                   # скачать базы
    ./proba scan ~/projects/app                     # контейнер без сети (по умолчанию)

Все команды: `./proba help`. Удалить образ и данные: `./proba clean`.
Репозиторий по ссылке клонируется вашим git (или в контейнере, если git нет и репозиторий
открытый), а его `proba.yaml` игнорируется. Тесты продукта и `iac` в образе не
поддерживаются: если они обязательны в `proba.yaml`, итог будет INCOMPLETE.

## Обновление

    git pull --ff-only
    ./proba upgrade              # свежие базовые образы и косвенные зависимости
    ./proba upgrade --latest     # то же и новые версии ruff, bandit, semgrep, PyYAML
    git diff docker/             # просмотреть и закоммитить

`upgrade` собирает образ-кандидат без кеша, запускает тесты, самопроверку и проверку самой
proba. При любом сбое или блокирующей находке файлы в `docker/` возвращаются, а рабочий
образ остаётся прежним. Версии Python, gitleaks и osv-scanner меняются в `docker/images.in`.

Три разные команды: `upgrade` обновляет компоненты, `update` скачивает базы уязвимостей,
`pin` только закрепляет теги из `images.in` по digest.

После `git pull` пересоберите образ: `./proba build`.

## Проверка на подмену

    ./proba verify                       # сверить с веткой main на GitHub
    ./proba verify --commit <SHA>        # сверить с одобренным вами коммитом
    ./proba scan <папка> --verified --commit <SHA>

`verify` отказывает (код 2), если HEAD не совпадает с одобренным коммитом, файлы изменены,
в `src`, `bin`, `docker` есть лишние файлы, образ собран из других файлов, код proba в
образе отличается или заданы переменные `PROBA_IMAGE`, `PROBA_PYTHON_IMAGE`.
Самовосстановления нет: удалите копию, склонируйте заново и выполните `./proba setup`.

**Границы.** Проверяет себя тот же скрипт: изменённый `bin/proba-docker` может пропустить
всё. Надёжнее запускать `verify` из свежего клона, а SHA хранить вне этой машины.
Сканеры и пакеты внутри образа `verify` не сравнивает. От заражённой машины это не защищает.

## CI и подписанный образ

Workflow лежит в `ci/proba-self.yml`. Включить:

    mkdir -p .github/workflows && cp ci/proba-self.yml .github/workflows/proba.yml

После этого: на каждый push и pull request сборка, тесты, самопроверка и
проверка proba; по понедельникам дополнительно `upgrade --latest`, предлагаемые изменения
лежат в артефакте `proba-updates`. Автоматических коммитов нет.

Публикация подписанного образа в ghcr.io выключена. Чтобы включить, задайте в настройках
репозитория переменную Actions `PROBA_PUBLISH=true`. Учтите: подпись без ключей оставляет
в публичном журнале Sigstore имя репозитория и workflow, даже если репозиторий закрытый.

Использование опубликованного образа (адрес с digest есть в сводке запуска):

    docker run --rm ghcr.io/sigstore/cosign/cosign:v3.1.6 verify <образ@sha256:...> \
      --certificate-identity https://github.com/zeroscrypt/proba/.github/workflows/proba.yml@refs/heads/main \
      --certificate-oidc-issuer https://token.actions.githubusercontent.com
    docker pull <образ@sha256:...> && docker tag <образ@sha256:...> proba:0.2.0
    ./proba verify --commit <SHA этого запуска>

Для закрытого пакета нужен вход в ghcr.io (в том числе внутри контейнера cosign).

## Для разработки без Docker (не обязательно)

    pip install -e ".[dev]" bandit
    proba doctor | init | prepare | run

## Проверки

| Имя | Инструмент | Что ищет |
|---|---|---|
| lint | ruff | ошибки и качество кода Python |
| tests | pytest | тесты самого продукта |
| sast | bandit | уязвимости в коде Python |
| rules | opengrep / semgrep | собственные правила proba (`src/proba/rules`) |
| secrets | gitleaks | секреты в файлах |
| secrets-history | gitleaks | секреты в истории git |
| deps | osv-scanner | известные уязвимости зависимостей |
| iac | checkov | ошибки конфигурации инфраструктуры |

## Результат

| Код | Итог | Смысл |
|---|---|---|
| 0 | PASS | обязательные проверки отработали, блокирующих находок нет |
| 1 | FAIL | есть блокирующие находки |
| 2 | INCOMPLETE | что-то не проверено: нет инструмента, сбой, старая база, ошибка настройки |

Отчёты: `report.md` (людям), `report.json` (автоматизации), `report.sarif` (CI и IDE).

PASS не означает «продукт безопасен»: он не заменяет ручной разбор, моделирование
угроз и тестирование на проникновение.

## Состояние

- 53 автотеста проходят (Docker в них имитируется).
- 04.12.2026 на macOS с Colima версия 0.1.0 прошла `setup`, `lock`, самопроверку и проверку
  самой себя (PASS).
- Ещё **не проверены на настоящем Docker**: `pin`, `upgrade`, `verify`, офлайн-режим,
  проверка по адресу git.
- Не запускались: workflow GitHub, публикация и проверка подписи, checkov, opengrep,
  `Dockerfile.vendor`, шаблоны CI для продуктов в `ci/`.

## Дальше

1. Проверить 0.2.0 на настоящем Docker и в GitHub Actions.
2. Пилот на реальном проекте.
3. Базовая линия находок, выгрузка в DefectDojo.
4. Модули llm (promptfoo, garak), detect (Sigma и эталонные логи), dast (ZAP).

Подробнее: [офлайн-режим](docs/offline.md), [безопасность и стандарты](docs/security.md).
