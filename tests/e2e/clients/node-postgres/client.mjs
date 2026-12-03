// node-postgres (its own protocol implementation, in JavaScript).
import fs from "node:fs";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import pg from "pg";
import copyStreams from "pg-copy-streams";

const env = process.env;
const T = env.E2E_PREFIX;
const ROWS = Number(env.E2E_COPY_ROWS ?? 200000);
const PAD = "0".repeat(64);

const config = {
  host: env.PGHOST,
  port: Number(env.PGPORT),
  database: env.PGDATABASE,
  user: env.PGUSER,
  // verify-full: the CA of the port, the name asked for, and our certificate.
  ssl:
    env.PGSSLMODE === "disable"
      ? false
      : {
          ca: fs.readFileSync(env.PGSSLROOTCERT),
          cert: fs.readFileSync(env.PGSSLCERT),
          key: fs.readFileSync(env.PGSSLKEY),
        },
};

function result(scenario, status, detail = "") {
  console.log(`RESULT ${scenario} ${status} ${String(detail).replace(/\s+/g, " ").slice(0, 200)}`);
}

function assert(condition, message) {
  if (!condition) throw new Error(message ?? "assertion failed");
}

async function withClient(run) {
  const client = new pg.Client(config);
  await client.connect();
  try {
    return await run(client);
  } finally {
    await client.end().catch(() => {});
  }
}

const scenarios = {
  simple: () =>
    withClient(async (client) => {
      const { rows } = await client.query("select 1+1 as n");
      assert(rows[0].n === 2);
    }),

  prepared: () =>
    withClient(async (client) => {
      for (let a = 0; a < 3; a++) {
        const { rows } = await client.query({
          name: "e2e_add",
          text: "select $1::int + $2::int as n",
          values: [a, 40],
        });
        assert(rows[0].n === a + 40);
      }
    }),

  transaction: () =>
    withClient(async (client) => {
      await client.query(`drop table if exists ${T}_tx`);
      await client.query(`create table ${T}_tx (id int primary key, v text)`);
      await client.query("begin");
      await client.query(`insert into ${T}_tx values (1, 'lost')`);
      await client.query("rollback");
      await client.query("begin");
      await client.query(`insert into ${T}_tx values ($1, $2)`, [2, "kept"]);
      await client.query("commit");
      const { rows } = await client.query(`select v from ${T}_tx`);
      assert(rows.length === 1 && rows[0].v === "kept", JSON.stringify(rows));
    }),

  copy: () =>
    withClient(async (client) => {
      await client.query(`drop table if exists ${T}_copy`);
      await client.query(`create table ${T}_copy (id int, payload text)`);
      function* lines() {
        for (let i = 0; i < ROWS; i++) yield `${i}\t${PAD}\n`;
      }
      await pipeline(Readable.from(lines()), client.query(copyStreams.from(`copy ${T}_copy from stdin`)));
      let back = 0;
      const out = client.query(copyStreams.to(`copy ${T}_copy to stdout`));
      for await (const chunk of out) for (const byte of chunk) if (byte === 10) back++;
      assert(back === ROWS, `${back} rows back`);
      return `${ROWS} rows each way`;
    }),

  notify: () =>
    withClient((listener) =>
      withClient(async (sender) => {
        const got = new Promise((resolve, reject) => {
          listener.once("notification", (message) => resolve(message.payload));
          setTimeout(() => reject(new Error("no notification in 10 s")), 10000).unref();
        });
        await listener.query(`listen ${T}_ch`);
        await sender.query(`notify ${T}_ch, 'hello'`);
        assert((await got) === "hello");
      }),
    ),

  // node-postgres has no documented cancellation: `Client#cancel` is what
  // pg-pool and query timeouts of applications use.
  cancel: () =>
    withClient(async (client) => {
      const started = Date.now();
      const running = client.query("select pg_sleep(30)");
      setTimeout(() => new pg.Client(config).cancel(client, client.activeQuery), 1000);
      try {
        await running;
      } catch (error) {
        assert(error.code === "57014", `${error.code} ${error.message}`);
        assert(Date.now() - started < 15000, "cancelled too late");
        return;
      }
      throw new Error("the query was not cancelled");
    }),
};

for (const [name, run] of Object.entries(scenarios)) {
  try {
    result(name, "ok", (await run()) ?? "");
  } catch (error) {
    result(name, "fail", `${error.code ?? ""} ${error.message}`);
  }
}
process.exit(0);
