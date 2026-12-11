const second = 1000;
const failureWindow = 8 * second;
const lossWindow = 6 * second;
const firstProbeAge = 30 * second;
const holdTime = 10 * second;
const sustainedTime = 180 * second;
const diagnosisTime = 25 * second;
const updateInterval = 2 * second;

function majority(affected, total) {
  return affected >= Math.max(2, Math.ceil(total * 0.6));
}

export function relayNetwork(geo) {
  const provider = geo?.asn || geo?.isp;
  return provider ? JSON.stringify([geo.country || "", geo.region || "", provider]) : "";
}

export class RelayRoutingHealth {
  failures = new Map();
  reports = new Map();
  probeSlots = 0;
  holdUntil = 0;
  restrictedAt = 0;
  highSince = null;
  probeSince = null;
  incident = 0;
  verifiedProbeUsers = new Set();

  status(now) {
    return now < this.holdUntil ? "degraded" : this.probeSlots ? "probing" : "available";
  }

  restrict(now) {
    this.incident++;
    this.probeSlots = 1;
    this.restrictedAt = now;
    this.probeSince = null;
    this.verifiedProbeUsers.clear();
    this.holdUntil = now + holdTime;
    this.highSince = null;
  }

  disconnect(route, role, active, now, independent = false) {
    const sample = { user: route.user, sid: route.sid, routeId: route.routeId, channel: route.channel,
      query: route.notifyDiagnosis, role, at: now, answered: false,
      network: relayNetwork(role === "host" ? route.hostGeo : route.clientGeo) };
    this.failures.set(route.user, sample);
    const failures = [...this.failures.values()].filter(entry => now - entry.at <= failureWindow);
    const users = new Set([...active.map(entry => entry.user), ...failures.map(entry => entry.user)]);
    if (!majority(failures.length, users.size) || this.probeSlots ||
        independent && new Set(failures.map(entry => entry.network).filter(Boolean)).size < 2) return false;
    this.restrict(now);
    for (const failure of failures) {
      failure.incident = this.incident;
      this.reports.set(failure.routeId, failure);
      failure.requestedAt = now;
      failure.queriedAt = now;
      failure.query?.(failure.routeId, failure.role);
    }
    return true;
  }

  repeatDiagnosis(routeId, sid, channel, role, now) {
    const report = this.reports.get(routeId);
    if (!report || report.answered || report.incident !== this.incident ||
        report.sid !== sid || report.channel !== channel || report.role !== role ||
        now - report.requestedAt > diagnosisTime || now - report.queriedAt < updateInterval) return;
    report.queriedAt = now;
    report.query?.(routeId, role);
  }

  diagnose(routeId, sid, channel, role, reason, now) {
    const report = this.reports.get(routeId);
    if (!report || report.incident !== this.incident || report.sid !== sid || report.channel !== channel ||
        report.role !== role || report.answered || now - report.requestedAt > diagnosisTime) return;
    report.answered = true;
    report.reason = reason;
    const reports = [...this.reports.values()].filter(entry => entry.incident === this.incident);
    if (reports.length >= 2 && reports.every(entry => entry.answered && entry.reason === "relay_unreachable")) {
      this.holdUntil = Math.max(this.holdUntil, report.requestedAt + 60 * second);
      this.probeSince = null;
    }
  }

  sample(route, loss, now) {
    if (now - route.activeAt < lossWindow) return;
    const samples = route.lossSamples ??= [];
    if (samples.length && now - samples.at(-1).at < updateInterval - 300) return;
    samples.push({ at: now, loss });
    while (samples.length && now - samples[0].at > 20 * second) samples.shift();
  }

  evaluate(active, probes, now, independent = false) {
    for (const [user, failure] of this.failures) if (now - failure.at > failureWindow) this.failures.delete(user);
    for (const [id, report] of this.reports) if (now - report.requestedAt > diagnosisTime) this.reports.delete(id);
    const losing = new Set(), spiking = new Set(), users = new Set();
    const samples = new Map();
    for (const route of active) {
      users.add(route.user);
      if (route.channel !== "video" || !route.lossSamples?.length) continue;
      const recent = route.lossSamples.filter(sample => now - sample.at <= lossWindow);
      if (recent.length < 2 || now - recent.at(-1).at > updateInterval + second) continue;
      const average = recent.reduce((sum, sample) => sum + sample.loss, 0) / recent.length;
      samples.set(route, average);
      if (average > 15) losing.add(route.user);
      if (average > 30 && route.lossSamples.some(sample => now - sample.at > lossWindow && sample.loss <= 10)) {
        spiking.add(route.user);
      }
    }

    if (this.probeSlots) {
      if (active.length === 0 && this.failures.size === 0 && this.reports.size === 0 &&
          now >= this.holdUntil && now - this.restrictedAt >= sustainedTime) {
        this.probeSlots = 0;
        this.probeSince = null;
        this.verifiedProbeUsers.clear();
        return {};
      }
      const failed = [], healthy = new Set(), observedUsers = new Set();
      for (const route of probes) {
        if (now - route.activeAt < firstProbeAge + lossWindow) continue;
        const observed = route.lossSamples?.filter(sample => sample.at >= route.activeAt + firstProbeAge &&
          now - sample.at <= lossWindow) ?? [];
        if (observed.length < 3 || observed.at(-1).at - observed[0].at < 3400 || now - observed.at(-1).at > 3000) continue;
        observedUsers.add(route.user);
        const loss = observed.reduce((sum, sample) => sum + sample.loss, 0) / observed.length;
        if (loss > 30) failed.push(route);
        if (loss <= 10) {
          healthy.add(route.user);
          this.verifiedProbeUsers.add(route.user);
        }
      }
      if (failed.length) {
        this.restrict(now);
        return { routes: failed };
      }
      if (now < this.holdUntil || healthy.size < Math.max(1, Math.ceil(observedUsers.size * 0.6))) this.probeSince = null;
      else if (this.probeSince === null) this.probeSince = now;
      else if (now - this.probeSince >= 12 * second) {
        if (this.probeSlots === 4) {
          if (this.verifiedProbeUsers.size >= 2) this.probeSlots = 0;
        }
        else this.probeSlots *= 2;
        this.probeSince = now;
      }
      return {};
    }

    const distinctNetworks = affected => new Set(active.filter(route => affected.has(route.user))
      .map(route => relayNetwork(route.clientGeo)).filter(Boolean)).size;
    const widespread = majority(losing.size, users.size) && (!independent || distinctNetworks(losing) >= 2);
    const spike = majority(spiking.size, users.size) && (!independent || distinctNetworks(spiking) >= 2);
    if (widespread) this.highSince ??= now;
    else this.highSince = null;
    if (spike || (this.highSince !== null && now - this.highSince >= sustainedTime)) {
      const affected = spike ? spiking : losing;
      this.restrict(now);
      return { routes: active.filter(route => affected.has(route.user)) };
    }

    const routes = [];
    for (const route of active) {
      if (independent && this.networks?.has(relayNetwork(route.clientGeo))) continue;
      if (!(samples.get(route) > 15) || users.size !== 1) route.highLossSince = null;
      else {
        route.highLossSince ??= now;
        if (now - route.highLossSince >= sustainedTime) routes.push(route);
      }
    }
    return { routes };
  }
}
