// Minimal D1-compatible wrapper over node:sqlite so the real Worker routes can run in tests.
import { DatabaseSync } from "node:sqlite";

export function makeD1(schemaSql: string): any {
  const db = new DatabaseSync(":memory:");
  db.exec(schemaSql);
  const stmt = (sql: string, params: unknown[] = []) => {
    const s = {
      bind: (...p: unknown[]) => stmt(sql, p),
      first: async () => (db.prepare(sql).get(...(params as any[])) as any) ?? null,
      all: async () => ({ results: db.prepare(sql).all(...(params as any[])) as any[] }),
      run: async () => {
        const r = db.prepare(sql).run(...(params as any[]));
        return { meta: { changes: Number(r.changes), last_row_id: Number(r.lastInsertRowid) } };
      },
    };
    return s;
  };
  return {
    prepare: (sql: string) => stmt(sql),
    batch: async (list: any[]) => Promise.all(list.map((s) => s.run())),
    _raw: db,
  };
}
