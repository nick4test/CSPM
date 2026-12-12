import type { FlatRecord } from "../types";

export const EXACT_FIELDS = new Set(["sev", "severity", "kind", "type", "gap", "mitre"]);
export const QUERY_FIELDS = new Set([
  "sev", "severity", "dom", "domain", "phase", "svc", "service",
  "res", "resource", "check", "txt", "text", "detail", "fix",
  "kind", "type", "gap", "mitre",
]);

export type QueryAst =
  | { t: "clause"; k: string; v: string }
  | { t: "word"; v: string }
  | { t: "and"; a: QueryAst; b: QueryAst }
  | { t: "or"; a: QueryAst; b: QueryAst }
  | { t: "not"; a: QueryAst };

type Token =
  | { t: "op"; v: string }
  | { t: "clause"; k: string; v: string }
  | { t: "word"; v: string };

function unquote(x: string): string {
  return x.length >= 2 && x.startsWith('"') && x.endsWith('"') ? x.slice(1, -1) : x;
}

export function tokenize(s: string): Token[] {
  const tokens: Token[] = [];
  let i = 0;
  while (i < s.length) {
    const c = s[i];
    if (c === " " || c === "\t" || c === "\n" || c === "\r") {
      i++;
      continue;
    }
    if (c === "(" || c === ")" || c === "|") {
      tokens.push({ t: "op", v: c });
      i++;
      continue;
    }
    if (c === "&") {
      tokens.push({ t: "op", v: "&" });
      i++;
      continue;
    }
    if (c === "!" || c === "~") {
      tokens.push({ t: "op", v: "!" });
      i++;
      continue;
    }
    let buf = "";
    let j = i;
    while (j < s.length) {
      const d = s[j];
      if (/[\s()|&]/.test(d)) break;
      if (d === '"') {
        let k = j + 1;
        while (k < s.length && s[k] !== '"') k++;
        if (k >= s.length) throw new Error('unterminated quote — close it with "');
        buf += s.slice(j, k + 1);
        j = k + 1;
        continue;
      }
      buf += d;
      j++;
    }
    if (j === i) {
      i++;
      continue;
    }
    i = j;
    const m = buf.match(/^([A-Za-z_][A-Za-z0-9_]*):(.*)$/);
    if (m && QUERY_FIELDS.has(m[1].toLowerCase())) {
      tokens.push({ t: "clause", k: m[1].toLowerCase(), v: unquote(m[2]) });
    } else {
      tokens.push({ t: "word", v: unquote(buf) });
    }
  }
  return tokens;
}

export function parseQuery(str: string): QueryAst | null {
  const s = (str || "").trim();
  if (!s) return null;
  const tokens = tokenize(s);
  let pos = 0;

  const peek = () => tokens[pos];
  const isWord = (x: Token | undefined, rx: RegExp) =>
    !!x && x.t === "word" && rx.test(x.v);

  function unary(): QueryAst {
    const x = peek();
    if (x && x.t === "op" && x.v === "!") {
      pos++;
      return { t: "not", a: unary() };
    }
    if (isWord(x, /^not$/i)) {
      pos++;
      return { t: "not", a: unary() };
    }
    if (!x) throw new Error("unexpected end of query");
    if (x.t === "op" && x.v === "(") {
      pos++;
      const e = orExpr();
      if (!peek() || peek()!.v !== ")") throw new Error('missing ")"');
      pos++;
      return e;
    }
    if (x.t === "clause" || x.t === "word") {
      if (isWord(x, /^(and|or)$/i)) {
        throw new Error(`unexpected "${x.v}" — it must sit between two terms`);
      }
      pos++;
      return x;
    }
    throw new Error(`unexpected "${x.v}"`);
  }

  function andExpr(): QueryAst {
    let a = unary();
    for (;;) {
      const x = peek();
      if (!x || (x.t === "op" && (x.v === ")" || x.v === "|"))) break;
      if (isWord(x, /^or$/i)) break;
      if (x.t === "op" && x.v === "&") pos++;
      else if (isWord(x, /^and$/i)) pos++;
      else if (x.t === "op") break;
      a = { t: "and", a, b: unary() };
    }
    return a;
  }

  function orExpr(): QueryAst {
    let a = andExpr();
    for (;;) {
      const x = peek();
      if (x && x.t === "op" && x.v === "|") {
        pos++;
        a = { t: "or", a, b: andExpr() };
        continue;
      }
      if (isWord(x, /^or$/i)) {
        pos++;
        a = { t: "or", a, b: andExpr() };
        continue;
      }
      break;
    }
    return a;
  }

  const ast = orExpr();
  if (pos < tokens.length) throw new Error(`unexpected "${tokens[pos].v}"`);
  return ast;
}

function getField(rec: FlatRecord, k: string): string {
  switch (k) {
    case "sev":
    case "severity":
      return String(rec.severity || "").toLowerCase();
    case "dom":
    case "domain":
    case "phase":
      return String(rec.domain || "").toLowerCase();
    case "mitre":
      return String(rec.mitre || "").toLowerCase();
    case "kind":
    case "type":
      return rec.gap ? "gap" : "finding";
    case "gap":
      return rec.gap ? "true" : "false";
    case "svc":
    case "service":
      return String(rec.svc || "").toLowerCase();
    case "res":
    case "resource":
      return String(rec.resource || "").toLowerCase();
    case "check":
      return String(rec.check || "").toLowerCase();
    case "detail":
      return String(rec.detail || "").toLowerCase();
    case "fix":
      return String(rec.ref || "").toLowerCase();
    default:
      return `${rec.check || ""} ${rec.resource || ""} ${rec.detail || ""} ${rec.ref || ""} ${rec.svc || ""} ${rec.domain || ""} ${rec.severity || ""} ${rec.gap ? "permission_gap" : "finding"}`.toLowerCase();
  }
}

function matchOne(k: string, rec: FlatRecord, val: string): boolean {
  const v = getField(rec, k);
  if (EXACT_FIELDS.has(k)) return v === val || v.startsWith(val);
  return v.includes(val);
}

export function evalQuery(node: QueryAst | null, rec: FlatRecord): boolean {
  if (!node) return true;
  switch (node.t) {
    case "clause": {
      const vals = node.v
        .toLowerCase()
        .split(",")
        .map((x) => x.trim())
        .filter(Boolean);
      if (!vals.length) return true;
      return vals.some((v) => matchOne(node.k, rec, v));
    }
    case "word":
      return matchOne("txt", rec, node.v.toLowerCase());
    case "and":
      return evalQuery(node.a, rec) && evalQuery(node.b, rec);
    case "or":
      return evalQuery(node.a, rec) || evalQuery(node.b, rec);
    case "not":
      return !evalQuery(node.a, rec);
  }
}

export function summarizeHits(hits: FlatRecord[]) {
  const sev: Record<string, number> = {
    CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0,
  };
  const checks = new Set<string>();
  const phases = new Set<string>();
  let gaps = 0;
  for (const h of hits) {
    if (h.gap) {
      gaps++;
      sev.INFO++;
    } else {
      sev[h.severity] = (sev[h.severity] || 0) + 1;
    }
    if (h.check) checks.add(h.check);
    if (h.domain) phases.add(h.domain);
  }
  return {
    hits: hits.length,
    sev,
    checks: checks.size,
    phases: phases.size,
    gaps,
  };
}
