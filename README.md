# RC2 (Python)

Реализация блочного шифра RC2 (RFC 2268), режима CBC с PKCS#7, хеш-функции Дэвиса — Мейера и контроля целостности HMAC (Encrypt-then-MAC).

## Требования

Python 3.8+ (сторонние библиотеки не нужны).

## Запуск

**Запустить все тесты:**
```bash
python3 main.py
```

**Работа со своими файлами:**
```bash
# Зашифровать файл
python3 main.py encrypt input.txt output.rc2 password

# Расшифровать файл (с проверкой целостности)
python3 main.py decrypt output.rc2 restored.txt password

# Посчитать хеш файла
python3 main.py hash input.txt
```

## Файлы

- `rc2.py` — сам шифр RC2
- `modes.py` — режим CBC и padding PKCS#7
- `integrity.py` — хеш Дэвиса — Мейера, HMAC и работа с файлами
- `main.py` — тесты и запуск из консоли