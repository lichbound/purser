"""Frozen migration 1, as released in slice 9. Append migrations elsewhere."""

LEDGER_SQL = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS runs (
 id TEXT PRIMARY KEY, config TEXT NOT NULL, state TEXT NOT NULL, handle TEXT);
CREATE TABLE IF NOT EXISTS steps (
 run TEXT NOT NULL, name TEXT NOT NULL, state TEXT NOT NULL,
 generation INTEGER NOT NULL DEFAULT 1, effect TEXT NOT NULL DEFAULT 'none',
 approval TEXT, PRIMARY KEY(run, name));
CREATE TABLE IF NOT EXISTS attempts (
 run TEXT NOT NULL, step TEXT NOT NULL, generation INTEGER NOT NULL,
 state TEXT NOT NULL, handles TEXT NOT NULL DEFAULT '{}',
 PRIMARY KEY(run, step, generation));
CREATE TABLE IF NOT EXISTS outbox (
 id TEXT PRIMARY KEY, run TEXT NOT NULL, peer TEXT NOT NULL, method TEXT NOT NULL,
 request TEXT NOT NULL, state TEXT NOT NULL, reply TEXT, error TEXT);
CREATE TABLE IF NOT EXISTS artifacts (
 run TEXT NOT NULL, step TEXT NOT NULL, generation INTEGER NOT NULL,
 object TEXT NOT NULL, version INTEGER NOT NULL, digest TEXT NOT NULL,
 PRIMARY KEY(run, step, generation));
CREATE TABLE IF NOT EXISTS pauses (
 run TEXT NOT NULL, step TEXT NOT NULL, generation INTEGER NOT NULL,
 reason TEXT NOT NULL, automatic INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY(run, step, generation));
CREATE TABLE IF NOT EXISTS artifact_evidence (
 run TEXT NOT NULL, step TEXT NOT NULL, generation INTEGER NOT NULL,
 written_by TEXT, PRIMARY KEY(run, step, generation));
CREATE TABLE IF NOT EXISTS events (
 seq INTEGER PRIMARY KEY AUTOINCREMENT, run TEXT NOT NULL, at REAL NOT NULL,
 kind TEXT NOT NULL, subject TEXT NOT NULL, state TEXT NOT NULL, detail TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS history_runs_insert
                AFTER INSERT ON runs BEGIN
                INSERT INTO events(run,at,kind,subject,state,detail)
                VALUES (NEW.id,(julianday('now')-2440587.5)*86400,'runs',NEW.id,NEW.state,'{}'); END;
CREATE TRIGGER IF NOT EXISTS history_runs_update
                AFTER UPDATE ON runs WHEN OLD.state IS NOT NEW.state BEGIN
                INSERT INTO events(run,at,kind,subject,state,detail)
                VALUES (NEW.id,(julianday('now')-2440587.5)*86400,'runs',NEW.id,NEW.state,'{}'); END;
CREATE TRIGGER IF NOT EXISTS history_steps_insert
                AFTER INSERT ON steps BEGIN
                INSERT INTO events(run,at,kind,subject,state,detail)
                VALUES (NEW.run,(julianday('now')-2440587.5)*86400,'steps',NEW.name,NEW.state,json_object('generation',NEW.generation,'effect',NEW.effect,'approval',NEW.approval)); END;
CREATE TRIGGER IF NOT EXISTS history_steps_update
                AFTER UPDATE ON steps WHEN OLD.state IS NOT NEW.state OR OLD.generation IS NOT NEW.generation OR OLD.effect IS NOT NEW.effect OR OLD.approval IS NOT NEW.approval BEGIN
                INSERT INTO events(run,at,kind,subject,state,detail)
                VALUES (NEW.run,(julianday('now')-2440587.5)*86400,'steps',NEW.name,NEW.state,json_object('generation',NEW.generation,'effect',NEW.effect,'approval',NEW.approval)); END;
CREATE TRIGGER IF NOT EXISTS history_outbox_insert
                AFTER INSERT ON outbox BEGIN
                INSERT INTO events(run,at,kind,subject,state,detail)
                VALUES (NEW.run,(julianday('now')-2440587.5)*86400,'outbox',NEW.id,NEW.state,json_object('method',NEW.method,'peer',NEW.peer,'reply',CASE WHEN NEW.method IN ('mail','status','approval_request','approval_status') THEN NEW.reply ELSE NULL END)); END;
CREATE TRIGGER IF NOT EXISTS history_outbox_update
                AFTER UPDATE ON outbox WHEN OLD.state IS NOT NEW.state OR OLD.reply IS NOT NEW.reply BEGIN
                INSERT INTO events(run,at,kind,subject,state,detail)
                VALUES (NEW.run,(julianday('now')-2440587.5)*86400,'outbox',NEW.id,NEW.state,json_object('method',NEW.method,'peer',NEW.peer,'reply',CASE WHEN NEW.method IN ('mail','status','approval_request','approval_status') THEN NEW.reply ELSE NULL END)); END;
"""

WORKER_SQL = """
CREATE TABLE IF NOT EXISTS current (id INTEGER PRIMARY KEY CHECK(id=1), assignment TEXT);
CREATE TABLE IF NOT EXISTS commands (id TEXT PRIMARY KEY, fingerprint TEXT, op TEXT,
 idem TEXT, generation INTEGER, state TEXT, reply TEXT);
CREATE TABLE IF NOT EXISTS audit (n INTEGER PRIMARY KEY, command TEXT, op TEXT,
 idem TEXT, generation INTEGER, outcome TEXT, decision TEXT);
"""

CHANNEL_SQL = """
CREATE TABLE IF NOT EXISTS workers(
 peer TEXT PRIMARY KEY, token TEXT, expires REAL, used INTEGER, public TEXT);
"""
