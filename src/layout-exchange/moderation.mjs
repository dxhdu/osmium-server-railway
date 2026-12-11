import { readFileSync } from "node:fs";

const normalize = value => value.normalize("NFKC").toLowerCase().replace(/\p{Default_Ignorable_Code_Point}/gu, "");
const compact = value => value.replace(/[^\p{L}\p{N}]/gu, "");

export function openLayoutModeration() {
  const file = name => readFileSync(new URL("./words/" + name, import.meta.url), "utf8");
  const han = new Map();
  for (const line of file("zh.txt").split(/\r?\n/)) {
    const word = compact(normalize(line));
    if (!/\p{Script=Han}/u.test(word) || [...word].length < 2) continue;
    const first = word.codePointAt(0);
    if (!han.has(first)) han.set(first, new Set());
    han.get(first).add(word);
  }
  const latin = new Map();
  for (const line of file("en.txt").split(/\r?\n/)) {
    const word = normalize(line).trim().split(/[^\p{L}\p{N}]+/u).filter(Boolean);
    if (!word.length || word.join("").length < 3) continue;
    const head = word[0];
    if (!latin.has(head)) latin.set(head, []);
    latin.get(head).push(word);
  }
  if (!han.size || !latin.size) throw new Error("Missing layout moderation dictionaries");

  function matches(text) {
    const value = normalize(text);
    const joined = compact(value);
    for (let i = 0; i < joined.length;) {
      const point = joined.codePointAt(i);
      const candidates = han.get(point);
      if (candidates) for (const word of candidates) if (joined.startsWith(word, i)) return true;
      i += point > 0xffff ? 2 : 1;
    }
    const tokens = value.split(/[^\p{L}\p{N}]+/u).filter(Boolean);
    return tokens.some((token, i) => latin.get(token)?.some(word =>
      word.every((part, j) => part === tokens[i + j])));
  }

  return ({ layout, game, description }) => matches(layout.name) || matches(game) || matches(description) ||
    layout.buttons.some(button => [button.label, button.keyLabel, ...button.comboLabels, ...button.stickLabels].some(matches));
}
