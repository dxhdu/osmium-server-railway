export function passwordMatchesAccount(password, ...identifiers) {
  const normalize = value => value.normalize("NFKC").trim().toLowerCase();
  const normalized = normalize(password);
  return identifiers.some(identifier => identifier && normalized === normalize(identifier));
}
