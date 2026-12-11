export const accountSessionsMax = 10;
export const accountBpsMax = 50_000_000;
export const relayLeaseMs = 12_000;

const floorBps = { video: 900_000, audio: 250_000 };
const targetBps = { video: accountBpsMax, audio: 1_000_000 };

const leasableBps = Math.floor(accountBpsMax / 1.02);
const webSessionBps = Math.floor(10_000_000 / 1.02);
const webAudioBps = Math.floor(1_000_000 / 1.02);

export class RelayAccountLimits {
  accounts = new Map();
  grants = new Map();
  nodeGrants = new Map();
  webReservations = new Map();

  canOpen(accounts, sid) {
    return accounts.every(id => {
      const sessions = this.accounts.get(id)?.sessions;
      return !sessions || sessions.has(sid) || sessions.size < accountSessionsMax;
    });
  }

  hold(accounts, sid, change) {
    for (const id of accounts) {
      let state = this.accounts.get(id);
      if (!state) this.accounts.set(id, state = { sessions: new Map(), reserved: 0 });
      const count = (state.sessions.get(sid) ?? 0) + change;
      if (count > 0) state.sessions.set(sid, count);
      else state.sessions.delete(sid);
      if (!state.sessions.size) this.accounts.delete(id);
    }
  }

  budget(route, capacity, releasableBps = 0) {
    const floor = Math.min(floorBps[route.channel], capacity * (route.channel === "video" ? .75 : .25));
    const webLimit = route.webController ? Math.min(
      route.channel === "audio" ? webAudioBps : webSessionBps - webAudioBps,
      webSessionBps - (this.webReservations.get(route.sid) ?? 0) + releasableBps
    ) : Infinity;
    const budget = Math.min(webLimit, targetBps[route.channel], capacity * (route.channel === "video" ? .75 : .25),
      ...route.accounts.map(id => {
        const { sessions, reserved } = this.accounts.get(id);
        const remaining = leasableBps - reserved + releasableBps;
        const futureAudioSessions = accountSessionsMax - Number(route.channel === "audio");
        const future = (accountSessionsMax - sessions.size) * floorBps.video + futureAudioSessions * floorBps.audio;
        return Math.min(remaining, Math.max(floor, remaining - future));
      }));
    return budget >= floor && budget >= 8_000 ? Math.floor(budget) : 0;
  }

  reserve(route, state, id, hardBps, now) {
    const grant = { id, route, state, ws: state.ws, hardBps, bps: hardBps, until: now, retired: false };
    this.hold(route.accounts, route.sid, 1);
    for (const account of route.accounts) this.accounts.get(account).reserved += hardBps;
    if (route.webController) {
      this.webReservations.set(route.sid, (this.webReservations.get(route.sid) ?? 0) + hardBps);
    }
    this.grants.set(id, grant);
    state.quotaGrants.add(grant);
    let grants = this.nodeGrants.get(state.node.id);
    if (!grants) this.nodeGrants.set(state.node.id, grants = new Set());
    grants.add(grant);
    return grant;
  }

  grantsForNode(id) {
    return this.nodeGrants.get(id) ?? [];
  }

  retire(grant) {
    if (grant) grant.retired = true;
  }

  release(grant) {
    if (!grant || !this.grants.delete(grant.id)) return;
    grant.state.quotaGrants.delete(grant);
    const grants = this.nodeGrants.get(grant.state.node.id);
    grants.delete(grant);
    if (!grants.size) this.nodeGrants.delete(grant.state.node.id);
    for (const account of grant.route.accounts) this.accounts.get(account).reserved -= grant.hardBps;
    if (grant.route.webController) {
      const remaining = this.webReservations.get(grant.route.sid) - grant.hardBps;
      if (remaining > 0) this.webReservations.set(grant.route.sid, remaining);
      else this.webReservations.delete(grant.route.sid);
    }
    this.hold(grant.route.accounts, grant.route.sid, -1);
    grant.onReleased?.();
  }

  collect(now) {
    for (const grant of this.grants.values()) {
      if (grant.retired && grant.until <= now) this.release(grant);
    }
  }
}
