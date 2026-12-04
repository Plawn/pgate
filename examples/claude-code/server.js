// The app of the example project: one page, the number of active users.
// It reads DATABASE_URL, which `pgate run -- npm start` gives it; there is
// no password and no .env.
const http = require("node:http");
const { Pool } = require("pg");

if (!process.env.DATABASE_URL) {
  console.error("DATABASE_URL is not set: start the app with `pgate run -- npm start`");
  process.exit(1);
}

const pool = new Pool({ connectionString: process.env.DATABASE_URL });
const port = Number(process.env.PORT || 3000);

const server = http.createServer(async (_request, response) => {
  try {
    const { rows } = await pool.query(
      "select count(*)::int as active_users from users where active",
    );
    response.writeHead(200, { "content-type": "application/json" });
    response.end(JSON.stringify(rows[0]) + "\n");
  } catch (error) {
    response.writeHead(500, { "content-type": "text/plain" });
    response.end(`${error.message}\n`);
  }
});

server.listen(port, "127.0.0.1", () => {
  console.log(`listening on http://127.0.0.1:${port}/`);
});
