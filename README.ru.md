# OpenFrontier

Исследование PS2-версии Jak and Daxter: The Lost Frontier, SCUS_975.58. Этап 3.

В первом блоке интеграции проверены 807 из 1 945 функций и 1 403 из 4 067 мест вызова. Играбельной сборки пока нет.

[Методика проверки](docs/links01.md) · [Работа с PCSX2](docs/pcsx2.md) · [Очередь задач](results/block01-summary.json)

**[Эксперимент на 100 процедурах, расчёт затрат и работа трёх агентов](docs/experiment100.md)**

[Сравнение с OpenRAC](docs/reuse.md) · [Проверка четырёх объектов](docs/subset.md) · [Таблицы](results/)

[Пилот на восьми процедурах](docs/pilot.md)

- [Отчёт о двух репозиториях](docs/research.md)
- [Исходный план исследования до получения ISO](docs/plan.md)
- [Контрольные данные](baseline.json) и [версии источников](sources.json)

## Запуск в PowerShell

Из каталога OpenFrontier с Python 3.10 или новее. Внешние пакеты не требуются.

~~~powershell
python -m unittest -v
~~~

Для исследования своей копии игры укажите корень смонтированного диска PS2 или папку с его файлами. Замените D:\ на свой путь.

~~~powershell
python inspect_disc.py D:\
Get-Content -Raw local\disc.json
~~~

Программа читает дерево папок, метаданные и таблицы символов. Она не запускает игру. Файл ISO напрямую не поддерживается. Каждый запуск заменяет local/disc.json. Храните местные копии и результаты в local/ вне Git. Перед публикацией проверяйте список файлов.

В отчёте boot2 — путь из SYSTEM.CNF, machine=8 — идентификатор MIPS в ELF32 LE. В candidates попадают ELF, сигнатуры SNR2 и HIG!, файлы .rel и .wad. Поле unsupported сообщает, какое допущение о структуре SNR2 не подтвердилось. common_imports и common_exports — точные совпадения с общим словарём двух проектов. Отсутствие совпадений возможно даже при общей технологии.

## Воспроизведение сравнения

Если обе локальные копии уже есть, передайте путь к их общей папке. Анализ читает объекты Git по зафиксированным хешам без запуска чужих скриптов. Для копий в исходном рабочем каталоге команда выглядит так.

~~~powershell
python references.py ..\..\work --check
~~~

Для нового компьютера с Git можно загрузить историю без развёртывания рабочих деревьев.

~~~powershell
git clone --no-checkout https://github.com/OpenRAC/rac5-sm-decomp.git local/rac5-sm-decomp
git clone --no-checkout https://github.com/OpenRAC/rac-sac-decomp.git local/rac-sac-decomp
python references.py local --check
~~~

Запуск без --check перезаписывает baseline.json. При обновлении источников сверяйте схемы таблиц и изменения отчёта. Для автономных тестов Git и сеть не нужны.
