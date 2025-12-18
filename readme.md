Blug – REST API (Datasäkerhet)
Frontend ingår inte.

Projektet är byggt med:

- Node.js
- Express
- PostgreSQL
- express-session (för autentisering)
- pg-promise (för databas)

Funktionalitet: Användare:
- Registrera ny användare
- Logga in
- Logga ut

Autentisering sker med **session och cookies**.

Roller: Två roller används:

- **user** – vanlig användare
- **admin** – administratör

Roller används för att styra åtkomst till olika endpoints.

Forum:
- Visa alla forum
- Skapa forum (inloggad användare)
- Uppdatera forum (endast admin)
- Ta bort forum (endast admin)

Trådar:
- Visa alla trådar
- Skapa ny tråd i ett forum
- Uppdatera tråd (ägare eller admin)
- Ta bort tråd (ägare eller admin)

När en användare skapar en tråd blir användaren **trådägare**.

Inlägg (Posts):
- Visa alla inlägg i en tråd
- Skapa nytt inlägg
- Uppdatera eget inlägg
- Ta bort eget inlägg

Admin kan uppdatera och ta bort alla inlägg.


Säkerhet: Följande säkerhetslösningar används i projektet:

Autentisering:
- Session‑baserad autentisering
- Cookies med `httpOnly` och `sameSite` inställningar

Auktorisering (ACL):
- Roller kontrolleras via middleware
- Endpoints skyddas beroende på roll och ägarskap

Skydd mot attacker:
- **SQL Injection**: parametriserade queries används via pg‑promise
- **XSS**: API:t returnerar endast JSON, rendering sker i frontend
- **CSRF**: låg risk eftersom API:t inte använder formulär
- **DDoS**: rate limiting är inte implementerat men kan läggas till

Databas:
PostgreSQL används.

Tabeller:
- users
- forums
- threads
- posts

Lösenord sparas som **hashade värden**.

Hur man startar projektet:

1. Installera Node.js och PostgreSQL
2. Skapa databas i PostgreSQL
3. Ändra databasuppgifter i projektet
4. Installera dependencies: npm install
5. Starta servern: node index.js
Servern körs på: http://localhost:3000

Testning:
API:t testas med **Thunder Client**.

- Alla endpoints är testade manuellt
- JSON används i request body
