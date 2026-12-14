# ReadStreak (C# / ASP.NET Core)

    dotnet run

Откройте http://localhost:5000

Работает сразу: регистрация и вход по email/паролю, загрузка PDF, чтение, «Отметить прочитанным», стрик.
Данные: папка `data/` (db.json и PDF-файлы).

## Вход через Google
1. https://console.cloud.google.com → APIs & Services → Credentials → Create credentials → OAuth client ID → Web application.
2. Authorized redirect URI: `http://localhost:5000/signin-google`
3. (OAuth consent screen: тип External, добавьте свой email в Test users.)
4. Впишите Client ID и Client secret в `appsettings.json` (Google:ClientId / Google:ClientSecret) и перезапустите.

Нужен .NET SDK 8+ и интернет (NuGet, pdf.js и шрифт с CDN).
