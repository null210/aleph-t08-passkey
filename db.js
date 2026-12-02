// DATABASE_URL(Supabase Postgres)이 있으면 그것을, 없으면 메모리 DB(PGlite)를 쓴다.
const SCHEMA = `
create table if not exists users(id text primary key, name text unique not null, note text not null default '');
create table if not exists passkeys(
  id text primary key, user_id text not null references users(id) on delete cascade,
  public_key text not null, counter bigint not null, transports jsonb, name text not null);
create table if not exists fails(ip text primary key, n int not null, until_ts bigint not null);`;

const ready = (async () => {
  const url = process.env.DATABASE_URL;
  let db;
  if (url) {
    const { default: pg } = await import('pg');
    // Supabase 풀러는 인증서 체인을 검증하기 어려워 ssl 검증을 끈다(shortcut: 운영 강화 시 CA 지정)
    db = new pg.Pool({ connectionString: url, ssl: { rejectUnauthorized: false }, max: 1 });
  } else {
    const { PGlite } = await import('@electric-sql/pglite');
    db = new PGlite();
  }
  for (const stmt of SCHEMA.split(';').map((s) => s.trim()).filter(Boolean)) await db.query(stmt);
  return db;
})();

export const query = async (sql, params = []) => (await ready).query(sql, params);
