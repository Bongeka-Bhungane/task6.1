const http = require("http");
const fs = require("fs");
const path = require("path");
const url = require("url");
const sqlite3 = require("sqlite3").verbose();

const PORT = 3000;

// --- Database setup ---
const db = new sqlite3.Database(path.join(__dirname, "database.sqlite"));
db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE,
    password TEXT,
    email TEXT,
    createdAt TEXT,
    loggedIn INTEGER DEFAULT 0
  )`);
});

// --- Helpers ---
function parseBody(req, callback) {
  let body = "";
  req.on("data", (chunk) => (body += chunk));
  req.on("end", () => {
    try {
      callback(JSON.parse(body));
    } catch {
      callback({});
    }
  });
}

function sendJSON(res, status, obj) {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(obj));
}

function serveStaticFile(res, filePath) {
  fs.readFile(filePath, (err, content) => {
    if (err) {
      res.writeHead(404);
      res.end("Not Found");
    } else {
      let ext = path.extname(filePath);
      let contentType =
        ext === ".html"
          ? "text/html"
          : ext === ".css"
          ? "text/css"
          : ext === ".js"
          ? "application/javascript"
          : "text/plain";

      res.writeHead(200, { "Content-Type": contentType });
      res.end(content);
    }
  });
}

// --- Server ---
const server = http.createServer((req, res) => {
  const parsedUrl = url.parse(req.url, true);

  // Health check
  if (req.method === "GET" && parsedUrl.pathname === "/api/health") {
    return sendJSON(res, 200, { ok: true });
  }

  // Signup
  if (req.method === "POST" && parsedUrl.pathname === "/api/signup") {
    return parseBody(req, ({ username, email, password }) => {
      if (!username || !email || !password) {
        return sendJSON(res, 400, {
          error: "username, email and password are required",
        });
      }
      const createdAt = new Date().toISOString();
      db.get(
        "SELECT id FROM users WHERE username = ?",
        [username],
        (err, row) => {
          if (err) return sendJSON(res, 500, { error: "Database error" });
          if (row)
            return sendJSON(res, 409, { error: "Username already exists" });

          db.run(
            "INSERT INTO users (username, password, email, createdAt, loggedIn) VALUES (?, ?, ?, ?, 0)",
            [username, password, email, createdAt],
            function (err2) {
              if (err2)
                return sendJSON(res, 500, { error: "Failed to create user" });
              return sendJSON(res, 201, {
                id: this.lastID,
                username,
                email,
                createdAt,
                loggedIn: false,
              });
            }
          );
        }
      );
    });
  }

  // Login
  if (req.method === "POST" && parsedUrl.pathname === "/api/login") {
    return parseBody(req, ({ username, password }) => {
      if (!username || !password) {
        return sendJSON(res, 400, {
          error: "username and password are required",
        });
      }
      db.get(
        "SELECT * FROM users WHERE username = ?",
        [username],
        (err, row) => {
          if (err) return sendJSON(res, 500, { error: "Database error" });
          if (!row || row.password !== password) {
            return sendJSON(res, 401, {
              error: "Invalid username or password",
            });
          }
          db.run(
            "UPDATE users SET loggedIn = 1 WHERE id = ?",
            [row.id],
            (err2) => {
              if (err2)
                return sendJSON(res, 500, { error: "Failed to update login" });
              return sendJSON(res, 200, {
                username: row.username,
                email: row.email,
                createdAt: row.createdAt,
                loggedIn: true,
              });
            }
          );
        }
      );
    });
  }

  // Logout
  if (req.method === "POST" && parsedUrl.pathname === "/api/logout") {
    return parseBody(req, ({ username }) => {
      if (!username)
        return sendJSON(res, 400, { error: "username is required" });

      db.run(
        "UPDATE users SET loggedIn = 0 WHERE username = ?",
        [username],
        function (err) {
          if (err) return sendJSON(res, 500, { error: "Database error" });
          if (this.changes === 0)
            return sendJSON(res, 404, { error: "User not found" });
          return sendJSON(res, 200, { ok: true });
        }
      );
    });
  }

  // Profile
  if (req.method === "GET" && parsedUrl.pathname === "/api/profile") {
    const { username } = parsedUrl.query;
    if (!username)
      return sendJSON(res, 400, { error: "username query param required" });

    db.get("SELECT * FROM users WHERE username = ?", [username], (err, row) => {
      if (err) return sendJSON(res, 500, { error: "Database error" });
      if (!row) return sendJSON(res, 404, { error: "User not found" });
      if (!row.loggedIn) return sendJSON(res, 401, { error: "Not logged in" });

      return sendJSON(res, 200, {
        username: row.username,
        email: row.email,
        createdAt: row.createdAt,
        loggedIn: !!row.loggedIn,
      });
    });
  }

  // Fallback → serve static files from /public
  let filePath = path.join(
    __dirname,
    "public",
    parsedUrl.pathname === "/" ? "index.html" : parsedUrl.pathname
  );
  serveStaticFile(res, filePath);
});

server.listen(PORT, () => {
  console.log(`Server running at http://localhost:${PORT}`);
});
