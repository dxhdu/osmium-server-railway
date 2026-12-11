import { createCipheriv, createDecipheriv, createHash, hkdfSync, randomBytes, randomUUID } from "node:crypto";
import { openLayoutModeration } from "./moderation.mjs";
import { maxIconBytes, readLayoutIcon } from "./image.mjs";
import { sqliteTransaction } from "../storage-records.mjs";
import { encodeTouchLayouts, validTouchLayoutId, TOUCH_LAYOUT_MAX_BYTES } from "../touch-layouts.mjs";

const dayMs = 86_400_000;
const limits = { share: 1000, market: 5 };
const uuid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const present = value => typeof value === "string" && uuid.test(value);
const dayOf = now => Math.floor((now + 8 * 3_600_000) / dayMs);
const hasUnsafeText = value => /[\p{Cc}\p{Bidi_Control}]/u.test(value);
const mailTries = 4;
const pageSize = 20;

const normalize = value => value.normalize("NFKC").trim().replace(/\s+/gu, " ").toLowerCase();

function boundedText(value, limit) {
  return typeof value === "string" && [...value].length <= limit && Buffer.byteLength(value) <= 4 * limit;
}

function fingerprint(layout) {
  const keys = layout.buttons.map(button => [
    button.id, button.label, button.action, button.keyLabel, button.comboLabels, button.mouseButton, button.stickLabels,
    Boolean(button.sprintShift), Boolean(button.stickAsWheel), Boolean(button.toggle), Boolean(button.aimDrag),
    button.x, button.y, button.size, button.opacity
  ]);
  return createHash("sha256").update(JSON.stringify(keys)).digest("hex");
}

export const submissionBodyLimit = TOUCH_LAYOUT_MAX_BYTES + Math.ceil(maxIconBytes / 3) * 4 + 4096;

export class LayoutExchangeError extends Error {
  constructor(status, code) {
    super(code);
    this.status = status;
    this.code = code;
  }
}

function requireInput(condition, status = 400, code = "INVALID_INPUT") {
  if (!condition) throw new LayoutExchangeError(status, code);
}

export function readListingId(value) {
  requireInput(present(value));
  return value;
}

export function readListingCursor(value) {
  if (value === null) return Number.MAX_SAFE_INTEGER;
  const number = Number(value);
  requireInput(/^\d{1,16}$/.test(value) && Number.isSafeInteger(number) && number > 0);
  return number;
}

function listingQuery(value, limit = 80) {
  if (value === null) return "";
  requireInput(boundedText(value, limit) && !hasUnsafeText(value));
  const normalized = normalize(value);
  requireInput(boundedText(normalized, limit));
  return normalized;
}

export function readLayoutSubmission(input, bytes, validateEmail) {
  requireInput(input && typeof input === "object" && !Array.isArray(input));
  const { kind, requestId, layout } = input;
  requireInput(kind === "share" || kind === "market");
  requireInput(typeof requestId === "string" && /^[a-zA-Z0-9_-]{22,64}$/.test(requestId));
  const fields = kind === "share" ? ["kind", "requestId", "layout", "email", "source"] :
    ["kind", "requestId", "layout", "game", "description", "icon", "listingId", "revision"];
  requireInput(Object.keys(input).every(key => fields.includes(key)));
  const encoded = encodeTouchLayouts([layout]);
  requireInput(!encoded.error, encoded.error === "size" ? 413 : 400,
    encoded.error === "size" ? "PAYLOAD_TOO_LARGE" : "INVALID_INPUT");
  requireInput(layout.buttons.length && ![layout.name, ...layout.buttons.flatMap(button =>
    [button.label, button.keyLabel, ...button.comboLabels, ...button.stickLabels])].some(hasUnsafeText));
  requireInput(Buffer.byteLength(encoded.json) - layout.id.length + 43 <= TOUCH_LAYOUT_MAX_BYTES + 2,
    413, "PAYLOAD_TOO_LARGE");
  const digest = createHash("sha256").update(bytes).digest("hex");
  if (kind === "share") {
    requireInput(input.source == null || validTouchLayoutId(input.source));
    return { kind, requestId, layout, digest, email: validateEmail(input.email), source: input.source ?? null };
  }
  requireInput(boundedText(input.game, 80) && !hasUnsafeText(input.game));
  const game = input.game.normalize("NFKC").trim().replace(/\s+/gu, " ");
  requireInput(boundedText(normalize(game), 80) && /[\p{L}\p{N}]/u.test(game));
  requireInput(typeof input.description === "string");
  const description = input.description.trim();
  requireInput([...description].length <= 300 && Buffer.byteLength(description) <= 1200 &&
    !hasUnsafeText(description.replaceAll("\n", "")));
  requireInput(input.icon == null || (typeof input.icon === "string" &&
    input.icon.length <= Math.ceil(maxIconBytes / 3) * 4));
  const { listingId, revision } = input;
  requireInput((listingId === undefined && revision === undefined) ||
    (present(listingId) && Number.isSafeInteger(revision) && revision >= 0));
  return { kind, requestId, layout, digest, game, description, icon: input.icon ?? null, listingId, revision };
}

export function openLayoutExchange(db, accountStorage, secret, mail) {
  const key = Buffer.from(hkdfSync("sha256", secret, "Osmium Layout Exchange", "contents-v1", 32));
  const flagged = openLayoutModeration();
  let timer;
  let delivery;
  db.exec(`
    CREATE TABLE IF NOT EXISTS layout_exchange_captcha (
      uid TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, device TEXT NOT NULL, scope TEXT NOT NULL,
      id TEXT NOT NULL, digest TEXT NOT NULL, expires INTEGER NOT NULL, PRIMARY KEY(uid, device, scope, id)
    ) WITHOUT ROWID;
    CREATE INDEX IF NOT EXISTS layout_exchange_captcha_expires ON layout_exchange_captcha(expires);
    CREATE TABLE IF NOT EXISTS layout_exchange_submissions (
      uid TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, id TEXT NOT NULL, digest TEXT NOT NULL,
      kind TEXT NOT NULL, day INTEGER NOT NULL, listing TEXT, result_status TEXT, PRIMARY KEY(uid,id)
    ) WITHOUT ROWID;
    CREATE INDEX IF NOT EXISTS layout_exchange_submissions_quota ON layout_exchange_submissions(uid,kind,day);
    CREATE INDEX IF NOT EXISTS layout_exchange_submissions_day ON layout_exchange_submissions(day);
    CREATE TABLE IF NOT EXISTS layout_exchange_shares (
      seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE,
      sender TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      recipient TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      address_hash TEXT NOT NULL, payload BLOB, created INTEGER NOT NULL, expires INTEGER NOT NULL,
      accepted INTEGER, next_mail INTEGER NOT NULL, tries INTEGER NOT NULL DEFAULT 0,
      listing TEXT REFERENCES layout_exchange_listings(id) ON DELETE SET NULL
    );
    CREATE INDEX IF NOT EXISTS layout_exchange_shares_inbox ON layout_exchange_shares(recipient,accepted,seq);
    CREATE INDEX IF NOT EXISTS layout_exchange_shares_expires ON layout_exchange_shares(expires);
    CREATE INDEX IF NOT EXISTS layout_exchange_shares_mail ON layout_exchange_shares(next_mail) WHERE next_mail > 0;
    CREATE TABLE IF NOT EXISTS layout_exchange_listings (
      seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE,
      author TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      payload BLOB NOT NULL, icon BLOB, status TEXT NOT NULL CHECK (status IN ('published','rejected')),
      created INTEGER NOT NULL, revision INTEGER NOT NULL DEFAULT 0, reviewed INTEGER NOT NULL DEFAULT 0,
      fingerprint TEXT NOT NULL,
      uses INTEGER NOT NULL DEFAULT 0, shares INTEGER NOT NULL DEFAULT 0,
      score INTEGER GENERATED ALWAYS AS (2 * uses + shares) VIRTUAL
    );
    CREATE INDEX IF NOT EXISTS layout_exchange_listings_public ON layout_exchange_listings(status,score DESC,seq DESC);
    CREATE INDEX IF NOT EXISTS layout_exchange_listings_author ON layout_exchange_listings(author,seq);
    CREATE TABLE IF NOT EXISTS layout_exchange_copies (
      uid TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, copy TEXT NOT NULL,
      listing TEXT NOT NULL REFERENCES layout_exchange_listings(id) ON DELETE CASCADE,
      PRIMARY KEY(uid,copy)
    ) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS layout_exchange_engagement (
      listing TEXT NOT NULL REFERENCES layout_exchange_listings(id) ON DELETE CASCADE,
      uid TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, action TEXT NOT NULL,
      PRIMARY KEY(listing,uid,action)
    ) WITHOUT ROWID;
    CREATE INDEX IF NOT EXISTS layout_exchange_likes
      ON layout_exchange_engagement(listing) WHERE action='like';
    CREATE INDEX IF NOT EXISTS layout_exchange_favorites
      ON layout_exchange_engagement(uid,listing) WHERE action='favorite';
    CREATE TABLE IF NOT EXISTS layout_exchange_catalog (
      seq INTEGER PRIMARY KEY REFERENCES layout_exchange_listings(seq) ON DELETE CASCADE,
      game_key TEXT NOT NULL, game TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS layout_exchange_game ON layout_exchange_catalog(game_key,seq);
    CREATE VIRTUAL TABLE IF NOT EXISTS layout_exchange_search USING fts5(text, tokenize='trigram');
    CREATE TRIGGER IF NOT EXISTS layout_exchange_remove_search AFTER DELETE ON layout_exchange_catalog BEGIN
      DELETE FROM layout_exchange_search WHERE rowid=old.seq;
    END;
  `);

  sqliteTransaction(db, () => {
    if (!db.prepare("PRAGMA table_info(layout_exchange_submissions)").all().some(column => column.name === "result_status")) {
      db.exec("ALTER TABLE layout_exchange_submissions ADD COLUMN result_status TEXT");
    }
    if (!db.prepare("PRAGMA table_info(layout_exchange_listings)").all().some(column => column.name === "reviewed")) {
      db.exec("ALTER TABLE layout_exchange_listings ADD COLUMN reviewed INTEGER NOT NULL DEFAULT 0");
      db.exec("UPDATE layout_exchange_listings SET reviewed=1 WHERE revision>0");
    }
    db.exec(`
      WITH missing AS (
        SELECT c.listing,count(*) AS total FROM layout_exchange_copies c
        WHERE c.copy='market-' || c.listing AND NOT EXISTS (
          SELECT 1 FROM layout_exchange_engagement e WHERE e.listing=c.listing AND e.uid=c.uid AND e.action='use'
        ) GROUP BY c.listing
      )
      UPDATE layout_exchange_listings SET uses=uses+missing.total
        FROM missing WHERE layout_exchange_listings.id=missing.listing;
      INSERT OR IGNORE INTO layout_exchange_engagement(listing,uid,action)
        SELECT listing,uid,'use' FROM layout_exchange_copies WHERE copy='market-' || listing;
    `);
  });

  function seal(context, value) {
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", key, iv);
    cipher.setAAD(Buffer.from(context));
    const body = Buffer.concat([cipher.update(JSON.stringify(value)), cipher.final()]);
    return Buffer.concat([iv, cipher.getAuthTag(), body]);
  }

  function open(context, raw) {
    const bytes = Buffer.from(raw);
    const cipher = createDecipheriv("aes-256-gcm", key, bytes.subarray(0, 12));
    cipher.setAAD(Buffer.from(context));
    cipher.setAuthTag(bytes.subarray(12, 28));
    return JSON.parse(Buffer.concat([cipher.update(bytes.subarray(28)), cipher.final()]).toString("utf8"));
  }

  const submission = db.prepare("SELECT digest, listing, result_status FROM layout_exchange_submissions WHERE uid=? AND id=?");
  const count = db.prepare("SELECT count(*) AS n FROM layout_exchange_submissions WHERE uid=? AND kind=? AND day=?");
  const grant = db.prepare("SELECT digest,expires FROM layout_exchange_captcha WHERE uid=? AND device=? AND scope=? AND id=?");
  const dropGrant = db.prepare("DELETE FROM layout_exchange_captcha WHERE uid=? AND device=? AND scope=? AND id=?");
  const getListing = db.prepare("SELECT * FROM layout_exchange_listings WHERE id=?");
  const listingMeta = db.prepare("SELECT id,author,status,fingerprint,revision,uses FROM layout_exchange_listings WHERE id=?");
  const dropListing = db.prepare("DELETE FROM layout_exchange_listings WHERE id=? AND author=?");
  const getShare = db.prepare("SELECT * FROM layout_exchange_shares WHERE id=? AND recipient=? AND expires>?");
  const activeUser = db.prepare("SELECT 1 FROM users WHERE id=? AND locked=0");
  const publicPublisher = db.prepare("SELECT id,username_enc,avatar_enc FROM users WHERE id=? AND locked=0");
  const findCopy = db.prepare("SELECT listing FROM layout_exchange_copies WHERE uid=? AND copy=?");
  const putCopy = db.prepare("INSERT OR IGNORE INTO layout_exchange_copies VALUES(?,?,?)");
  const addEngagement = db.prepare("INSERT OR IGNORE INTO layout_exchange_engagement VALUES(?,?,?)");
  const removeEngagement = db.prepare("DELETE FROM layout_exchange_engagement WHERE listing=? AND uid=? AND action=?");
  const engagement = db.prepare(`SELECT
    (SELECT count(*) FROM layout_exchange_engagement WHERE listing=? AND action='like') AS likes,
    EXISTS(SELECT 1 FROM layout_exchange_engagement WHERE listing=? AND uid=? AND action='like') AS liked,
    EXISTS(SELECT 1 FROM layout_exchange_engagement WHERE listing=? AND uid=? AND action='favorite') AS favorite`);
  const addUse = db.prepare("UPDATE layout_exchange_listings SET uses=uses+1 WHERE id=?");
  const addShare = db.prepare("UPDATE layout_exchange_listings SET shares=shares+1 WHERE id=?");

  function checkSubmission(auth, input, now) {
    const previous = submission.get(auth.userId, input.requestId);
    if (previous) {
      requireInput(previous.digest === input.digest, 409, "CONCURRENT_OPERATION");
      return { result: result(previous.listing, previous.result_status) };
    }
    if (input.listingId) {
      const target = listingMeta.get(input.listingId);
      requireInput(target?.author === auth.userId, 404, "NOT_FOUND");
      requireInput(target.revision === input.revision, 409, "CONCURRENT_OPERATION");
    }
    requireInput(count.get(auth.userId, input.kind, dayOf(now)).n < limits[input.kind], 429,
      input.kind === "share" ? "LAYOUT_SHARE_DAILY_LIMIT" : "LAYOUT_MARKET_DAILY_LIMIT");
    const proof = grant.get(auth.userId, auth.deviceId, auth.scope, input.requestId);
    return { allowed: proof?.expires > now && proof.digest === input.digest };
  }

  function allowSubmission(payload, now) {
    requireInput(activeUser.get(payload.userId), 403, "FORBIDDEN");
    if (submission.get(payload.userId, payload.requestId)) return;
    db.prepare(`INSERT INTO layout_exchange_captcha VALUES(?,?,?,?,?,?)
      ON CONFLICT(uid,device,scope,id) DO UPDATE SET digest=excluded.digest,expires=excluded.expires`)
      .run(payload.userId, payload.deviceId, payload.scope, payload.requestId, payload.digest, now + 120_000);
  }

  function result(id, status) {
    if (!id) return {};
    const listing = listingMeta.get(id);
    requireInput(listing, 404, "NOT_FOUND");
    return { id, status: status ?? listing.status };
  }

  function share(input, uid, hash, now) {
    const receiver = db.prepare("SELECT id FROM users WHERE email_hmac=? AND has_email=1 AND locked=0").get(hash);
    if (!receiver || receiver.id === uid) return;
    const fromCopy = input.source && findCopy.get(uid, input.source)?.listing;
    const candidate = fromCopy || (input.source?.startsWith("market-") && input.source.slice(7));
    const original = candidate && listingMeta.get(candidate);
    const listing = original?.status === "published" &&
      original.fingerprint === fingerprint(input.layout) ? original.id : null;
    const id = randomUUID();
    db.prepare(`INSERT INTO layout_exchange_shares (id,sender,recipient,address_hash,payload,created,expires,next_mail,listing)
      VALUES(?,?,?,?,?,?,?,?,?)`).run(id, uid, receiver.id, hash, seal("share:" + id, input.layout), now, now + 30 * dayMs, now, listing);
  }

  function indexListing(seq, { layout, game, description }) {
    const gameKey = normalize(game);
    const canonical = db.prepare("SELECT game FROM layout_exchange_catalog WHERE game_key=? ORDER BY seq LIMIT 1")
      .get(gameKey)?.game ?? game;
    db.prepare("INSERT INTO layout_exchange_catalog VALUES(?,?,?)").run(seq, gameKey, canonical);
    db.prepare("INSERT INTO layout_exchange_search(rowid,text) VALUES(?,?)")
      .run(seq, normalize([layout.name, game, description].join(" ")));
  }

  function publish(input, uid, now) {
    const icon = input.icon === null ? null : readLayoutIcon(input.icon);
    requireInput(input.icon === null || icon !== null);
    const status = flagged(input) ? "rejected" : "published";
    const { layout, game, description } = input;
    const content = { layout, game, description };
    if (input.listingId) {
      const id = input.listingId;
      if (status === "rejected") return { id, status };
      const { seq } = getListing.get(id);
      const updated = db.prepare(`UPDATE layout_exchange_listings
        SET payload=?,icon=?,status=?,revision=revision+1,reviewed=0,fingerprint=?
        WHERE id=? AND author=? AND revision=?`).run(seal("listing:" + id, content),
        icon && seal("icon:" + id, icon), status, fingerprint(layout), id, uid, input.revision);
      requireInput(updated.changes, 409, "CONCURRENT_OPERATION");
      db.prepare("DELETE FROM layout_exchange_catalog WHERE seq=?").run(seq);
      indexListing(seq, content);
      return { id, status };
    }
    const id = randomUUID();
    const inserted = db.prepare(`INSERT INTO layout_exchange_listings(id,author,payload,icon,status,created,fingerprint)
      VALUES(?,?,?,?,?,?,?)`).run(id, uid, seal("listing:" + id, content), icon && seal("icon:" + id, icon),
        status, now, fingerprint(layout));
    if (status === "published") indexListing(inserted.lastInsertRowid, content);
    return { id, status };
  }

  function submit(auth, input, emailHash, now) {
    return sqliteTransaction(db, () => {
      const check = checkSubmission(auth, input, now);
      if (check.result) return check.result;
      requireInput(activeUser.get(auth.userId) && check.allowed, 403, "CAPTCHA_FAILED");
      const publication = input.kind === "market" ? publish(input, auth.userId, now) : null;
      if (input.kind === "share") share(input, auth.userId, emailHash, now);
      const rejectedUpdate = input.listingId && publication.status === "rejected";
      db.prepare("INSERT INTO layout_exchange_submissions(uid,id,digest,kind,day,listing,result_status) VALUES(?,?,?,?,?,?,?)")
        .run(auth.userId, input.requestId, input.digest, input.kind, dayOf(now), publication?.id ?? null,
          rejectedUpdate ? "rejected" : null);
      dropGrant.run(auth.userId, auth.deviceId, auth.scope, input.requestId);
      return publication ?? {};
    });
  }

  function describeEngagement(id, uid) {
    const { likes, liked, favorite } = engagement.get(id, id, uid, id, uid);
    return { likes, liked: Boolean(liked), favorite: Boolean(favorite) };
  }

  function publisher(id) {
    return publicPublisher.get(id);
  }

  function describeListing(row, uid, detailed = false) {
    const { layout, game, description } = open("listing:" + row.id, row.payload);
    const item = { id: row.id, name: layout.name, game, description, createdAt: row.created, status: row.status,
      uses: row.uses, shares: row.shares, ...(uid && { author: row.author, ...describeEngagement(row.id, uid) }) };
    return detailed ? { ...item, layout, icon: row.icon ? open("icon:" + row.id, row.icon) : null,
      revision: row.revision } : item;
  }

  function page(view, uid, before, now, reviewFilter = null) {
    const limit = pageSize;
    let rows, describe;
    if (view === "inbox") {
      rows = db.prepare(`SELECT seq,id,payload,created FROM layout_exchange_shares
        WHERE recipient=? AND accepted IS NULL AND expires>? AND seq<? ORDER BY seq DESC LIMIT ?`)
        .all(uid, now, before, limit + 1);
      describe = row => ({ id: row.id, name: open("share:" + row.id, row.payload).name, createdAt: row.created });
    } else {
      const selection = "SELECT seq,id,author,payload,status,created,uses,shares FROM layout_exchange_listings WHERE seq<?";
      const predicates = {
        mine: [" AND author=?", uid],
        review: reviewFilter === "unreviewed" ? [" AND reviewed=0"] :
          [" AND (? IS NULL OR status=?)", reviewFilter, reviewFilter]
      };
      requireInput(Object.hasOwn(predicates, view));
      const [predicate, ...params] = predicates[view];
      rows = db.prepare(selection + predicate + " ORDER BY seq DESC LIMIT ?").all(before, ...params, limit + 1);
      describe = row => describeListing(row, uid);
    }
    const selected = rows.slice(0, limit);
    return { items: selected.map(describe), next: rows.length > limit ? String(selected.at(-1).seq) : null };
  }

  function marketPage(search, game, cursor, uid, favorites) {
    const query = listingQuery(search);
    const gameKey = listingQuery(game);
    const exactId = query.startsWith("market-") ? query.slice(7) : query;
    let beforeScore = Number.MAX_SAFE_INTEGER;
    let beforeSequence = Number.MAX_SAFE_INTEGER;
    if (cursor !== null) {
      requireInput(/^\d{1,16}-\d{1,16}$/.test(cursor));
      [beforeScore, beforeSequence] = cursor.split("-").map(Number);
      requireInput(Number.isSafeInteger(beforeScore) && Number.isSafeInteger(beforeSequence) && beforeSequence > 0);
    }
    const where = ["m.status='published'", "(m.score,m.seq)<(?,?)"];
    const parameters = [beforeScore, beforeSequence];
    if (favorites) {
      where.push("m.id IN (SELECT listing FROM layout_exchange_engagement WHERE uid=? AND action='favorite')");
      parameters.push(uid);
    }
    if (gameKey) {
      where.push("c.game_key=?");
      parameters.push(gameKey);
    }
    if (present(exactId)) {
      where.push("m.id=?");
      parameters.push(exactId);
    } else if (query) {
      if ([...query].length >= 3) {
        where.push("m.seq IN (SELECT rowid FROM layout_exchange_search WHERE layout_exchange_search MATCH ?)");
        parameters.push('"' + query.replaceAll('"', '""') + '"');
      } else {
        where.push("m.seq IN (SELECT rowid FROM layout_exchange_search WHERE instr(text,?)>0)");
        parameters.push(query);
      }
    }
    const rows = db.prepare(`SELECT m.seq,m.score,m.id,m.author,m.payload,m.status,m.created,m.uses,m.shares
      FROM layout_exchange_listings m JOIN layout_exchange_catalog c ON c.seq=m.seq WHERE ${where.join(" AND ")}
      ORDER BY m.score DESC,m.seq DESC LIMIT ?`).all(...parameters, pageSize + 1);
    const selected = rows.slice(0, pageSize);
    const last = selected.at(-1);
    return { items: selected.map(row => describeListing(row, uid)),
      next: rows.length > pageSize ? last.score + "-" + last.seq : null };
  }

  function games(search, cursor) {
    const query = listingQuery(search);
    const before = listingQuery(cursor);
    const rows = db.prepare(`SELECT game_key AS id,min(game) AS name,count(*) AS total FROM layout_exchange_catalog
      WHERE game_key>? AND (?='' OR instr(game_key,?)>0) GROUP BY game_key ORDER BY game_key LIMIT ?`)
      .all(before, query, query, pageSize + 1);
    const selected = rows.slice(0, pageSize);
    return { items: selected, next: rows.length > pageSize ? selected.at(-1).id : null };
  }

  function detail(view, uid, id, now) {
    if (view === "inbox") {
      const row = getShare.get(id, uid, now);
      requireInput(row?.payload && row.accepted === null, 404, "NOT_FOUND");
      const layout = open("share:" + id, row.payload);
      return { id, name: layout.name, layout, createdAt: row.created };
    }
    const row = getListing.get(id);
    requireInput(row && (view === "review" || (view === "market" && row.status === "published") ||
      (view === "mine" && row.author === uid)), 404, "NOT_FOUND");
    return describeListing(row, uid, true);
  }

  function setEngagement(uid, id, action, enabled) {
    requireInput((action === "like" || action === "favorite") && typeof enabled === "boolean");
    return sqliteTransaction(db, () => {
      requireInput(activeUser.get(uid), 403, "FORBIDDEN");
      const listing = listingMeta.get(id);
      requireInput(listing?.status === "published", 404, "NOT_FOUND");
      if (enabled) addEngagement.run(id, uid, action);
      else removeEngagement.run(id, uid, action);
      return { ...describeEngagement(id, uid), uses: listing.uses };
    });
  }

  function deleteListing(uid, id) {
    requireInput(activeUser.get(uid), 403, "FORBIDDEN");
    requireInput(dropListing.run(id, uid).changes, 404, "NOT_FOUND");
    return { id };
  }

  function importLayout(view, uid, id, now) {
    requireInput(activeUser.get(uid), 403, "FORBIDDEN");
    if (view === "market") {
      const row = getListing.get(id);
      requireInput(row?.status === "published", 404, "NOT_FOUND");
      const { layout } = open("listing:" + id, row.payload);
      const copy = "market-" + id;
      const imported = accountStorage.importLayout(uid, { ...layout, id: copy }, () => {
        putCopy.run(uid, copy, id);
        recordUse(id, uid);
      });
      return { ...imported, uses: listingMeta.get(id).uses };
    }
    requireInput(view === "inbox");
    const row = getShare.get(id, uid, now);
    requireInput(row, 404, "NOT_FOUND");
    if (row.accepted !== null) return { id: "share-" + id };
    const layout = open("share:" + id, row.payload);
    const copy = "share-" + id;
    return accountStorage.importLayout(uid, { ...layout, id: copy }, () => {
      db.prepare("UPDATE layout_exchange_shares SET accepted=?,payload=NULL,next_mail=0 WHERE id=?").run(now, id);
      if (row.listing) {
        putCopy.run(uid, copy, row.listing);
        if (addEngagement.run(row.listing, uid, "share").changes) addShare.run(row.listing);
      }
    });
  }

  function recordUse(listing, uid) {
    if (addEngagement.run(listing, uid, "use").changes) addUse.run(listing);
  }

  function markUsed(uid, id, layout) {
    const link = findCopy.get(uid, id);
    const listing = link && listingMeta.get(link.listing);
    if (listing?.status !== "published" || fingerprint(layout) !== listing.fingerprint) return;
    sqliteTransaction(db, () => recordUse(listing.id, uid));
  }

  function review(id, revision, status) {
    requireInput(["published", "rejected"].includes(status) && Number.isSafeInteger(revision) && revision >= 0);
    const row = getListing.get(id);
    const update = db.prepare("UPDATE layout_exchange_listings SET status=?,revision=revision+1,reviewed=1 WHERE id=? AND revision=?")
      .run(status, id, revision);
    requireInput(update.changes, 409, "CONCURRENT_OPERATION");
    if (row.status !== status) {
      if (status === "published") indexListing(row.seq, open("listing:" + id, row.payload));
      else db.prepare("DELETE FROM layout_exchange_catalog WHERE seq=?").run(row.seq);
    }
    return { status, revision: revision + 1 };
  }

  async function sendPending() {
    const now = Date.now();
    const rows = db.prepare(`UPDATE layout_exchange_shares SET tries=tries+1,next_mail=?
      WHERE seq IN (SELECT seq FROM layout_exchange_shares WHERE next_mail>0 AND next_mail<=?
        AND expires>? AND tries<? ORDER BY next_mail LIMIT 4)
      RETURNING seq,recipient,address_hash,tries`).all(now + 5 * 60_000, now, now, mailTries);
    for (const row of rows) {
      let next = 0;
      try {
        const account = db.prepare("SELECT email_enc FROM users WHERE id=? AND email_hmac=? AND has_email=1 AND locked=0")
          .get(row.recipient, row.address_hash);
        if (account && db.prepare("SELECT 1 FROM layout_exchange_shares WHERE seq=? AND accepted IS NULL").get(row.seq)) {
          await mail(row.recipient, account.email_enc);
        }
      } catch {
        if (row.tries < mailTries) next = Date.now() + 60_000 * 2 ** row.tries;
        else console.warn("[LayoutExchange] Share notification delivery failed");
      }
      db.prepare("UPDATE layout_exchange_shares SET next_mail=? WHERE seq=? AND accepted IS NULL").run(next, row.seq);
    }
  }

  function prune(now) {
    db.prepare("DELETE FROM layout_exchange_captcha WHERE expires<=?").run(now);
    db.prepare("DELETE FROM layout_exchange_submissions WHERE day<?").run(dayOf(now) - 2);
    db.prepare("DELETE FROM layout_exchange_shares WHERE expires<=?").run(now);
  }

  function start() {
    let maintainAt = 0;
    timer = setInterval(() => {
      if (delivery) return;
      const now = Date.now();
      if (now >= maintainAt) {
        maintainAt = now + 60_000;
        try { prune(now); } catch { console.error("[LayoutExchange] Maintenance failed"); }
      }
      delivery = sendPending().catch(() => console.error("[LayoutExchange] Notification queue failed"))
        .finally(() => { delivery = null; });
    }, 3000).unref();
  }

  return { checkSubmission, allowSubmission, submit, page, marketPage, games, detail, publisher, setEngagement,
    deleteListing, importLayout, markUsed, review, start,
    async close() {
      clearInterval(timer);
      await delivery;
    } };
}
