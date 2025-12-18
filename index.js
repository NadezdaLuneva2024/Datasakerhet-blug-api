// ===============================
// 1) IMPORTERA SAKER (bibliotek)
// ===============================

// Express = verktyg för att bygga ett API (routes som /login osv)
import express from "express"

// express-session = verktyg som sparar "inloggad användare" i en session (cookie)
import session from "express-session"

// pg-promise = verktyg för att prata med PostgreSQL-databasen
import pgPromise from "pg-promise"

// crypto = verktyg från Node för att göra hash (för lösenord)
import crypto from "crypto"


// ===============================
// 2) SKAPA APP + PORT
// ===============================

// Här skapar vi själva Express-appen (vårt API)
const app = express()

// Port = vilken dörr servern lyssnar på
// Om vi kör lokalt: http://localhost:3000
const port = 3000


// ===============================
// 3) MIDDLEWARE FÖR JSON
// ===============================

// Detta gör att Express kan läsa JSON från request body.
// Exempel: när vi skickar { "username": "...", "password": "..." }
app.use(express.json())


// ===============================
// 4) SESSION (COOKIE-BASERAD LOGIN)
// ===============================

// Denna middleware skapar sessioner.
// En session är som en "liten låda" för varje användare.
// I den lådan kan vi spara t.ex. { id, username, role } efter login.
app.use(session({
  // Namn på cookie som skickas till webbläsare/klient
  name: "blug.sid",

  // secret = hemlig sträng som signerar session-cookien.
  // I riktig produktion ska det ligga i env-variabel.
  secret: "min-hemlighet",

  // resave = vi sparar inte session hela tiden, bara när den ändras
  resave: false,

  // saveUninitialized = vi skapar inte session för någon som inte gör något
  saveUninitialized: false,

  cookie: {
    // httpOnly = JavaScript i browser får INTE läsa cookie.
    // Bra mot XSS (svårare att stjäla cookie).
    httpOnly: true,

    // sameSite = hjälper mot CSRF lite.
    // "lax" är en ganska vanlig och ok nivå.
    sameSite: "lax",

    // secure = cookie bara via HTTPS.
    // Här är false för att vi kör lokalt utan HTTPS.
    secure: false
  }
}))


// ===============================
// 5) DATABAS-KOPPLING (PostgreSQL)
// ===============================

// Här är uppgifter för att koppla mot Postgres.
const connection = {
  host: "localhost",
  user: "postgres",
  password: "1111",    // <-- ändra om ditt lösenord är annat
  port: 5432,
  database: "blug"     // <-- ändra om din databas heter annat
}

// Skapa pg-promise "motor"
const pg = pgPromise()

// Skapa db-objektet som vi använder för queries.
// options: "-c search_path=public" säger att vi använder public schema.
const db = pg({ ...connection, options: "-c search_path=public" })


// ===============================
// 6) HASH AV LÖSENORD
// ===============================

// salt = extra text som blandas in när vi hashar.
// I riktig produktion ska salt vara hemligt i env/secret manager.
// Här är det bara skolprojekt.
const salt = "mitt-salt"

// Funktion som gör om ett ord (lösenord) till en hash.
// Hash = en “mixad sträng” som inte ska gå att läsa tillbaka lätt.
function hash(word) {
  // pbkdf2Sync = en metod som gör lösenordshashning med många iterationer.
  // 1000 = antal varv (här ganska lågt men ok för skola)
  // 64 = längd på output
  // "sha512" = hash-algoritm
  return crypto.pbkdf2Sync(word, salt, 1000, 64, "sha512").toString("hex")
}


// ===============================
// 7) MIDDLEWARE FÖR ACCESS CONTROL (ACL)
// ===============================

// requireAuth = "du måste vara inloggad".
// Om inte inloggad => 401.
function requireAuth(req, res, next) {
  // req.session.user finns bara efter login
  if (!req.session.user) {
    return res.status(401).json({ message: "Ej inloggad." })
  }

  // next() betyder "ok, fortsätt till endpoint"
  next()
}

// requireAdmin = "du måste vara admin".
// Om inte inloggad => 401.
// Om inloggad men inte admin => 403.
function requireAdmin(req, res, next) {
  if (!req.session.user) {
    return res.status(401).json({ message: "Ej inloggad." })
  }

  // role måste vara exakt "admin"
  if (req.session.user.role !== "admin") {
    return res.status(403).json({ message: "Forbidden." })
  }

  next()
}

// requirePostOwnerOrAdmin = "du måste vara ägare av inlägget eller admin".
// Används när man PATCH/DELETE på posts/:id.
async function requirePostOwnerOrAdmin(req, res, next) {
  // Ta id från URL och gör till number
  const postId = Number(req.params.id)

  // Kontroll: måste vara ett riktigt heltal
  if (!Number.isInteger(postId)) {
    return res.status(400).json({ message: "Ogiltigt post-id." })
  }

  // Om inte inloggad => 401
  if (!req.session.user) {
    return res.status(401).json({ message: "Ej inloggad." })
  }

  // Om admin => får alltid fortsätta
  if (req.session.user.role === "admin") return next()

  // Om inte admin: hämta inläggets author_id från databasen.
  // Viktigt: $1 + [postId] = skydd mot SQL injection.
  const post = await db.oneOrNone(
    "SELECT author_id FROM posts WHERE id = $1",
    [postId]
  )

  // Om inlägg inte finns => 404
  if (!post) {
    return res.status(404).json({ message: "Inlägg hittades inte." })
  }

  // Om author_id inte är samma som inloggade user.id => 403
  if (Number(post.author_id) !== Number(req.session.user.id)) {
    return res.status(403).json({ message: "Forbidden." })
  }

  // Om allt ok => fortsätt
  return next()
}

// requireThreadOwnerOrAdmin = "du måste vara trådägare eller admin".
// Används när man vill skydda tråd-ändring/tagnings-bort.
async function requireThreadOwnerOrAdmin(req, res, next) {
  const threadId = Number(req.params.id)

  if (!Number.isInteger(threadId)) {
    return res.status(400).json({ message: "Ogiltigt thread-id." })
  }

  if (!req.session.user) {
    return res.status(401).json({ message: "Ej inloggad." })
  }

  // Admin får alltid
  if (req.session.user.role === "admin") return next()

  // Hämta owner_id från threads
  const thread = await db.oneOrNone(
    "SELECT owner_id FROM threads WHERE id = $1",
    [threadId]
  )

  if (!thread) {
    return res.status(404).json({ message: "Tråd hittades inte." })
  }

  // Om du inte är owner => 403
  if (Number(thread.owner_id) !== Number(req.session.user.id)) {
    return res.status(403).json({ message: "Forbidden." })
  }

  next()
}


// ===============================
// 8) ROOT ENDPOINT
// ===============================

// GET / = bara för att se att servern lever.
app.get("/", (req, res) => {
  res.json({ message: "Blug API kör!" })
})


// ===============================
// 9) USERS: REGISTRERING
// ===============================

/**
 * POST /users
 * Skapar en ny användare.
 * Body: { username, email, password }
 */
app.post("/users", async (req, res) => {
  // Plocka ut värden från JSON-body
  const { username, email, password } = req.body

  // Om något saknas => 400 (bad request)
  if (!username || !email || !password) {
    return res.status(400).json({ message: "username, email och password krävs." })
  }

  // Kolla om username eller email redan finns.
  // Parameteriserat => skydd mot SQL injection.
  const existing = await db.oneOrNone(
    "SELECT id FROM users WHERE username = $1 OR email = $2",
    [username, email]
  )

  // Om finns => 409 (conflict)
  if (existing) {
    return res.status(409).json({ message: "Username eller email är redan upptagen." })
  }

  // Skapa användaren i DB.
  // Vi sparar INTE lösenordet i klartext.
  // Vi sparar hash(password).
  await db.none(
    "INSERT INTO users (username, email, password_hash, role) VALUES ($1, $2, $3, 'user')",
    [username, email, hash(password)]
  )

  // 201 = created
  return res.status(201).json({ message: "Du har registrerat dig." })
})


// ===============================
// 10) LOGIN: KOLLA STATUS
// ===============================

/**
 * GET /login
 * Returnerar inloggad user eller säger att ingen är inloggad.
 */
app.get("/login", (req, res) => {
  // Om session.user finns => vi är inloggade
  if (req.session.user) {
    return res.status(200).json({
      username: req.session.user.username,
      role: req.session.user.role
    })
  }

  // Om inte inloggad => vi returnerar ändå 200 men med text
  return res.status(200).json({ message: "Ingen är inloggad." })
})


// ===============================
// 11) LOGIN: LOGGA IN
// ===============================

/**
 * POST /login
 * Body: { username, password }
 */
app.post("/login", async (req, res) => {
  // Om någon redan är inloggad i samma session => 409
  if (req.session.user) {
    return res.status(409).json({ message: "Någon är redan inloggad." })
  }

  const { username, password } = req.body

  // Måste skicka både username och password
  if (!username || !password) {
    return res.status(400).json({ message: "username och password krävs." })
  }

  // Hämta användare från DB.
  // Vi tar även is_banned för att blockera.
  const user = await db.oneOrNone(
    "SELECT id, username, role, password_hash, is_banned FROM users WHERE username = $1",
    [username]
  )

  // Om user inte finns => 404 (vi avslöjar inte för mycket)
  if (!user) {
    return res.status(404).json({ message: "Fel användarnamn eller lösenord." })
  }

  // Om user är bannad => 403
  if (user.is_banned) {
    return res.status(403).json({ message: "Kontot är blockerat." })
  }

  // Jämför hash av skickat password med password_hash i DB.
  // Om fel => 404 (igen: samma meddelande, bra för säkerhet)
  if (hash(password) !== user.password_hash) {
    return res.status(404).json({ message: "Fel användarnamn eller lösenord." })
  }

  // Om rätt: spara minimal info i sessionen.
  // Vi sparar INTE password.
  req.session.user = { id: user.id, username: user.username, role: user.role }

  return res.status(200).json({ message: `Välkommen ${user.username}!` })
})


// ===============================
// 12) LOGIN: LOGGA UT
// ===============================

/**
 * DELETE /login
 * Loggar ut användaren.
 */
app.delete("/login", requireAuth, (req, res) => {
  // destroy tar bort sessionen
  req.session.destroy((err) => {
    if (err) {
      return res.status(500).json({ message: "Något gick fel vid utloggning." })
    }
    return res.status(200).json({ message: "Du har loggat ut." })
  })
})


// ===============================
// 13) FORUMS: LISTA
// ===============================

/**
 * GET /forums
 * Returnerar forum + antal trådar i varje forum.
 */
app.get("/forums", async (req, res) => {
  // db.any = många rader
  // LEFT JOIN betyder: forum visas även om den har 0 trådar.
  const forums = await db.any(`
    SELECT 
      f.id,
      f.name,
      COUNT(t.id)::int AS amount_of_threads
    FROM forums f
    LEFT JOIN threads t ON t.forum_id = f.id
    GROUP BY f.id
    ORDER BY f.id;
  `)

  return res.status(200).json(forums)
})


// ===============================
// 14) FORUMS: SKAPA
// ===============================

/**
 * POST /forum
 * Skapar forum. Kräver inloggning.
 * Body: { name }
 */
app.post("/forum", requireAuth, async (req, res) => {
  const { name } = req.body

  // Måste skicka name
  if (!name) return res.status(400).json({ message: "name krävs." })

  try {
    // created_by = den som är inloggad
    await db.none(
      "INSERT INTO forums (name, created_by) VALUES ($1, $2)",
      [name, req.session.user.id]
    )

    return res.status(201).json({ message: "Forum has been created." })
  } catch (e) {
    // Om name redan finns (unique constraint) => 409
    return res.status(409).json({ message: "Forum name är redan upptaget." })
  }
})


// ===============================
// 15) FORUMS: UPPDATERA (ADMIN)
// ===============================

/**
 * PATCH /forums/:id
 * Admin-only.
 * Body: { name, description }
 */
app.patch("/forums/:id", requireAdmin, async (req, res) => {
  const id = Number(req.params.id)
  const { name, description } = req.body

  if (!Number.isInteger(id)) return res.status(400).json({ message: "Ogiltigt id." })

  // COALESCE = om värdet är null => behåll gamla värdet
  const updated = await db.result(
    `UPDATE forums
     SET 
       name = COALESCE($2, name),
       description = COALESCE($3, description)
     WHERE id = $1`,
    [id, name ?? null, description ?? null]
  )

  // Om ingen rad ändrades => forum fanns inte
  if (updated.rowCount === 0) return res.status(404).json({ message: "Forum hittades inte." })

  return res.status(200).json({ message: "Forum updated." })
})


// ===============================
// 16) FORUMS: TA BORT (ADMIN)
// ===============================

/**
 * DELETE /forums/:id
 * Admin-only.
 */
app.delete("/forums/:id", requireAdmin, async (req, res) => {
  const id = Number(req.params.id)
  if (!Number.isInteger(id)) return res.status(400).json({ message: "Ogiltigt id." })

  const deleted = await db.result("DELETE FROM forums WHERE id = $1", [id])

  if (deleted.rowCount === 0) return res.status(404).json({ message: "Forum hittades inte." })

  return res.status(200).json({ message: "Forum deleted." })
})


// ===============================
// 17) THREADS: LISTA
// ===============================

/**
 * GET /threads
 * Lista alla trådar med forum + ägare (username).
 */
app.get("/threads", async (req, res) => {
  const threads = await db.any(`
    SELECT
      t.id,
      t.title,
      t.created_at AS created,
      u.username AS owner,
      f.name AS forum
    FROM threads t
    JOIN users u ON u.id = t.owner_id
    JOIN forums f ON f.id = t.forum_id
    ORDER BY t.id;
  `)

  return res.status(200).json(threads)
})


// ===============================
// 18) THREADS: SKAPA
// ===============================

/**
 * POST /threads
 * Skapar tråd. Kräver login.
 * Body: { title, description, forum }
 *
 * OBS: forum skickas som namn, och vi letar id i DB.
 */
app.post("/threads", requireAuth, async (req, res) => {
  const { title, description, forum } = req.body

  // title och forum måste finnas
  if (!title || !forum) {
    return res.status(400).json({ message: "title och forum krävs." })
  }

  // Hitta forum via namn => få forum_id
  const foundForum = await db.oneOrNone(
    "SELECT id, name FROM forums WHERE name = $1",
    [forum]
  )

  // Om forum inte finns => 404
  if (!foundForum) {
    return res.status(404).json({ message: "Forum hittades inte." })
  }

  // Skapa tråd. owner_id = inloggade användaren.
  const created = await db.one(
    `INSERT INTO threads (forum_id, title, description, owner_id)
     VALUES ($1, $2, $3, $4)
     RETURNING id`,
    [foundForum.id, title, description ?? null, req.session.user.id]
  )

  return res.status(201).json({
    message: `${title} - has been created in ${foundForum.name}.`,
    thread_id: created.id
  })
})


// ===============================
// 19) THREADS: HÄMTA TRÅD VIA TITEL + POSTS
// ===============================

/**
 * GET /threads/by-title/:title
 * Returnerar tråd + alla inlägg i den tråden.
 */
app.get("/threads/by-title/:title", async (req, res) => {
  const title = req.params.title

  // Hämta tråden
  const thread = await db.oneOrNone(
    `SELECT
       t.id,
       t.title,
       t.owner_id,
       t.created_at AS created,
       t.forum_id,
       t.description
     FROM threads t
     WHERE t.title = $1`,
    [title]
  )

  if (!thread) return res.status(404).json({ message: "Tråd hittades inte." })

  // Hämta posts i tråden
  const messages = await db.any(
    `SELECT
       p.id,
       p.content AS text,
       u.username AS "user",
       p.created_at AS date
     FROM posts p
     JOIN users u ON u.id = p.author_id
     WHERE p.thread_id = $1
     ORDER BY p.id`,
    [thread.id]
  )

  return res.status(200).json({ thread, messages })
})


// ===============================
// 20) THREADS: TA BORT (OWNER ELLER ADMIN)
// ===============================

/**
 * DELETE /threads/:id
 * Kräver login.
 * Admin får alltid. Annars bara owner.
 */
app.delete("/threads/:id", requireAuth, async (req, res) => {
  const threadId = Number(req.params.id)

  if (!Number.isInteger(threadId)) {
    return res.status(400).json({ message: "Ogiltigt thread-id." })
  }

  // Admin = delete direkt
  if (req.session.user.role === "admin") {
    const result = await db.result("DELETE FROM threads WHERE id = $1", [threadId])

    if (result.rowCount === 0) {
      return res.status(404).json({ message: "Tråd hittades inte." })
    }

    return res.status(200).json({ message: "Tråd borttagen." })
  }

  // Om inte admin: kolla owner
  const thread = await db.oneOrNone("SELECT owner_id FROM threads WHERE id = $1", [threadId])

  if (!thread) {
    return res.status(404).json({ message: "Tråd hittades inte." })
  }

  if (Number(thread.owner_id) !== Number(req.session.user.id)) {
    return res.status(403).json({ message: "Forbidden." })
  }

  await db.none("DELETE FROM threads WHERE id = $1", [threadId])
  return res.status(200).json({ message: "Tråd borttagen." })
})


// ===============================
// 21) POSTS: LISTA I EN TRÅD
// ===============================

/**
 * GET /threads/:threadId/posts
 * Returnerar posts i en tråd.
 */
app.get("/threads/:threadId/posts", async (req, res) => {
  const threadId = Number(req.params.threadId)
  if (!Number.isInteger(threadId)) return res.status(400).json({ message: "Ogiltigt threadId." })

  const posts = await db.any(
    `SELECT
       p.id,
       p.content AS text,
       u.username AS "user",
       p.created_at AS date
     FROM posts p
     JOIN users u ON u.id = p.author_id
     WHERE p.thread_id = $1
     ORDER BY p.id`,
    [threadId]
  )

  return res.status(200).json(posts)
})


// ===============================
// 22) POSTS: SKAPA
// ===============================

/**
 * POST /posts
 * Skapar inlägg. Kräver login.
 * Body: { thread_id, content }
 */
app.post("/posts", requireAuth, async (req, res) => {
  const { thread_id, content } = req.body
  const threadId = Number(thread_id)

  // thread_id måste vara nummer och content måste finnas
  if (!Number.isInteger(threadId) || !content) {
    return res.status(400).json({ message: "thread_id och content krävs." })
  }

  // Kolla att tråden finns, annars kan vi inte posta i den
  const thread = await db.oneOrNone("SELECT id FROM threads WHERE id = $1", [threadId])
  if (!thread) return res.status(404).json({ message: "Tråd hittades inte." })

  // Skapa post med author_id = inloggade user.id
  const created = await db.one(
    `INSERT INTO posts (thread_id, author_id, content)
     VALUES ($1, $2, $3)
     RETURNING id`,
    [threadId, req.session.user.id, content]
  )

  return res.status(201).json({ message: "Inlägg skapat.", post_id: created.id })
})


// ===============================
// 23) POSTS: UPPDATERA (OWNER ELLER ADMIN)
// ===============================

/**
 * PATCH /posts/:id
 * Kräver owner eller admin.
 * Body: { content }
 */
app.patch("/posts/:id", requirePostOwnerOrAdmin, async (req, res) => {
  const postId = Number(req.params.id)
  const { content } = req.body

  if (!content) return res.status(400).json({ message: "content krävs." })

  const updated = await db.result(
    "UPDATE posts SET content = $2, updated_at = NOW() WHERE id = $1",
    [postId, content]
  )

  if (updated.rowCount === 0) return res.status(404).json({ message: "Inlägg hittades inte." })

  return res.status(200).json({ message: "Inlägg uppdaterat." })
})


// ===============================
// 24) POSTS: TA BORT (OWNER ELLER ADMIN)
// ===============================

/**
 * DELETE /posts/:id
 * Kräver owner eller admin.
 */
app.delete("/posts/:id", requirePostOwnerOrAdmin, async (req, res) => {
  const postId = Number(req.params.id)

  const deleted = await db.result("DELETE FROM posts WHERE id = $1", [postId])

  if (deleted.rowCount === 0) return res.status(404).json({ message: "Inlägg hittades inte." })

  return res.status(200).json({ message: "Inlägg borttaget." })
})


// ===============================
// 25) THREADS: UPPDATERA (OWNER ELLER ADMIN)
// ===============================

/**
 * PATCH /threads/:id
 * Kräver login.
 * Admin får alltid. Annars bara owner.
 * Body: { newtitle, newdescription }
 */
app.patch("/threads/:id", requireAuth, async (req, res) => {
  const threadId = Number(req.params.id)
  const { newtitle, newdescription } = req.body

  if (!Number.isInteger(threadId)) {
    return res.status(400).json({ message: "Ogiltigt thread-id." })
  }

  // Om inte admin: kolla att user är owner
  if (req.session.user.role !== "admin") {
    const thread = await db.oneOrNone("SELECT owner_id FROM threads WHERE id = $1", [threadId])
    if (!thread) return res.status(404).json({ message: "Tråd hittades inte." })

    if (Number(thread.owner_id) !== Number(req.session.user.id)) {
      return res.status(403).json({ message: "Forbidden." })
    }
  }

  // Uppdatera. COALESCE betyder: om null => behåll gamla.
  const result = await db.result(
    `UPDATE threads
     SET title = COALESCE($2, title),
         description = COALESCE($3, description)
     WHERE id = $1`,
    [threadId, newtitle ?? null, newdescription ?? null]
  )

  if (result.rowCount === 0) return res.status(404).json({ message: "Tråd hittades inte." })

  return res.status(200).json({ message: "Tråd uppdaterad." })
})


// ===============================
// 26) STARTA SERVERN
// ===============================

// Nu startar vi servern och börjar lyssna på port 3000.
app.listen(port, () => {
  console.log(`Servern kör på http://localhost:${port}`)
})
