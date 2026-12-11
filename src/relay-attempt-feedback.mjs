const recentWindow = 5 * 60_000;
const maxNetworks = 80;
const maxAccounts = 32;

export class RelayAttemptFeedback {
  #nodes = new WeakMap();

  constructor(db) {
    db.exec(`CREATE TABLE IF NOT EXISTS community_attempt_failures (
      day TEXT NOT NULL, node TEXT NOT NULL, stage TEXT NOT NULL, count INTEGER NOT NULL,
      PRIMARY KEY(day,node,stage)
    ) WITHOUT ROWID`);
    this.insert = db.prepare(`INSERT INTO community_attempt_failures VALUES(?,?,?,1)
      ON CONFLICT(day,node,stage) DO UPDATE SET count=count+1`);
    this.read = db.prepare("SELECT stage, sum(count) AS count FROM community_attempt_failures WHERE day=? GROUP BY stage");
  }

  record(day, node, stage) {
    this.insert.run(day, node, stage);
  }

  totals(day) {
    return Object.assign({ prepare: 0, connect: 0, interrupted: 0 },
      Object.fromEntries(this.read.all(day).map(({ stage, count }) => [stage, count])));
  }

  network(route) {
    if (route.channel !== "video" || !route.user) return null;
    const { clientGeo, hostGeo } = route;
    if (!clientGeo?.asn || !hostGeo?.asn) return null;
    return JSON.stringify([clientGeo.asn, hostGeo.asn, Boolean(route.webController)]);
  }

  observe(state, route, succeeded, now) {
    const network = this.network(route);
    if (!network) return;
    let groups = this.#nodes.get(state);
    if (!groups) this.#nodes.set(state, groups = new Map());
    const accounts = groups.get(network) ?? new Map();
    groups.delete(network);
    groups.set(network, accounts);
    if (groups.size > maxNetworks) groups.delete(groups.keys().next().value);
    accounts.delete(route.user);
    accounts.set(route.user, { succeeded, at: now });
    if (accounts.size > maxAccounts) accounts.delete(accounts.keys().next().value);
  }

  penalty(state, route, now) {
    const accounts = this.#nodes.get(state)?.get(this.network(route));
    if (!accounts) return 0;
    let ready = 0, failed = 0;
    for (const sample of accounts.values()) {
      if (now - sample.at >= recentWindow) continue;
      if (sample.succeeded) ready++;
      else failed++;
    }
    return Number(failed >= 3 && failed > ready * 2);
  }
}
