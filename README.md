# Black Trade Fan Roulette (RU)

Фанатский full-stack проект рулетки по мотивам Black Russia.
Без реальных денег и без официального брендинга.

## Стек
- Frontend: HTML/CSS/Vanilla JS
- Backend: Node.js + Express
- DB: SQLite
- Auth: JWT (HttpOnly cookie)
- Хеширование: bcrypt
- Email: Nodemailer

## Установка и запуск
1. `npm install`
2. `copy .env.example .env`
3. Заполните SMTP и JWT в `.env`
4. `npm run init-db`
5. `npm run seed`
6. `npm start`
7. Откройте `http://localhost:3000`

## Подтверждение Email
- Регистрация и вход требуют подтверждения почты кодом (6 цифр).
- Код отправляется через:
- `RESEND_API_KEY` (если задан) или SMTP (`SMTP_HOST`, `SMTP_USER`, `SMTP_PASS`).
- Без рабочей почтовой отправки регистрация/вход не завершаются.

## Настройка Resend (опционально)
1. Получите API-ключ в Resend.
2. Укажите в `.env`:
- `RESEND_API_KEY=...`
- `RESEND_FROM=Black Russia <ваш_verified_sender@домен>`
3. Перезапустите сервер.

## Публичный URL (Render)
`render.yaml` уже добавлен в проект для автоконфигурации.

1. Залейте проект в GitHub.
2. В Render создайте `Web Service` из репозитория.
3. Build command:
```bash
npm install && npm run init-db && npm run seed
```
4. Start command:
```bash
npm start
```
5. Добавьте ENV из `.env.example` (особенно `JWT_SECRET`, SMTP/Resend).
6. Получите URL вида `https://<app-name>.onrender.com`.

## SQL для выдачи admin
```sql
UPDATE users SET is_admin = 1 WHERE nickname = 'ВашNick_Name';
```

## Что реализовано
- Регистрация: Nick_Name, Password, Server, Real name
- JWT авторизация и защита роутов
- Daily free spin (24h cooldown)
- Взвешенный выпад призов + редкости
- Сохранение заявок в `pending`
- Email админу при "Забрать приз"
- Профиль, история, leaderboard
- Админка: пользователи, бан, заявки, смена статусов, логи, статистика, пул призов
- Rate limiting, проверка входных данных

## Важные пути ассетов
- `/client/black_trade/assets/`
- `/client/black_trade/assets/prize_assets/`
- `/client/black_trade/assets/dice.gif`
