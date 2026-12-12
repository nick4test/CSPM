/* qengine.js — shared finding query engine (browser + Node).
   Loaded by report_attack.html via <script> and required by server.js so the
   front end and the API evaluate identical query strings. */
(function (root, factory) {
  var api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.QEngine = api;
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  var SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
  var EXACT = { sev: 1, severity: 1, kind: 1, type: 1, gap: 1, mitre: 1 };
  var FIELDS = ["sev", "severity", "dom", "domain", "phase", "svc", "service",
                "res", "resource", "check", "txt", "text", "detail", "fix",
                "kind", "type", "gap", "mitre"];
  var DQ = String.fromCharCode(34);

  function unq(x) {
    return (x.length >= 2 && x.charAt(0) === DQ && x.charAt(x.length - 1) === DQ) ? x.slice(1, -1) : x;
  }

  function lex(s) {
    var t = [], i = 0;
    while (i < s.length) {
      var c = s.charAt(i);
      if (c === "\n" || c === "\t" || c === " " || c === "\r") { i++; continue; }
      if (c === "(" || c === ")" || c === "|") { t.push({ t: "op", v: c }); i++; continue; }
      if (c === "&") { t.push({ t: "op", v: "&" }); i++; continue; }
      if (c === "!" || c === "~") { t.push({ t: "op", v: "!" }); i++; continue; }
      var buf = "", j = i;
      while (j < s.length) {
        var d = s.charAt(j);
        if (/[\s()|&\n]/.test(d)) break;
        if (d === DQ) {
          var k = j + 1;
          while (k < s.length && s.charAt(k) !== DQ) k++;
          if (k >= s.length) throw new Error("unterminated quote — close it with \"");
          buf += s.slice(j, k + 1);
          j = k + 1;
          continue;
        }
        buf += d; j++;
      }
      if (j === i) { i++; continue; }
      i = j;
      var m = buf.match(/^([A-Za-z_][A-Za-z0-9_]*):(.*)$/);
      if (m && FIELDS.indexOf(m[1].toLowerCase()) >= 0) t.push({ t: "clause", k: m[1].toLowerCase(), v: unq(m[2]) });
      else t.push({ t: "word", v: unq(buf) });
    }
    return t;
  }

  function parse(str) {
    str = (str || "").trim();
    if (!str) return null;
    var t = lex(str), p = 0;
    function peek() { return t[p]; }
    function isWord(x, rx) { return x && x.t === "word" && rx.test(x.v); }
    function unary() {
      var x = peek();
      if (x && x.t === "op" && x.v === "!") { p++; return { t: "not", a: unary() }; }
      if (isWord(x, /^not$/i)) { p++; return { t: "not", a: unary() }; }
      if (!x) throw new Error("unexpected end of query");
      if (x.t === "op" && x.v === "(") {
        p++;
        var e = orExpr();
        if (!peek() || peek().v !== ")") throw new Error('missing ")"');
        p++;
        return e;
      }
      if (x.t === "clause" || x.t === "word") {
        if (isWord(x, /^(and|or)$/i)) throw new Error('unexpected "' + x.v + '" — it must sit between two terms');
        p++;
        return x;
      }
      throw new Error('unexpected "' + x.v + '"');
    }
    function andExpr() {
      var a = unary();
      for (;;) {
        var x = peek();
        if (!x || (x.t === "op" && (x.v === ")" || x.v === "|"))) break;
        if (isWord(x, /^or$/i)) break;
        if (x.t === "op" && x.v === "&") p++;
        else if (isWord(x, /^and$/i)) p++;
        else if (x.t === "op") break;
        a = { t: "and", a: a, b: unary() };
      }
      return a;
    }
    function orExpr() {
      var a = andExpr();
      for (;;) {
        var x = peek();
        if (x && x.t === "op" && x.v === "|") { p++; a = { t: "or", a: a, b: andExpr() }; continue; }
        if (isWord(x, /^or$/i)) { p++; a = { t: "or", a: a, b: andExpr() }; continue; }
        break;
      }
      return a;
    }
    var ast = orExpr();
    if (p < t.length) throw new Error('unexpected "' + t[p].v + '"');
    return ast;
  }

  function field(rec, k) {
    switch (k) {
      case "sev": case "severity": return String(rec.severity || "").toLowerCase();
      case "dom": case "domain": case "phase": return String(rec.domain || "").toLowerCase();
      case "mitre": return String(rec.mitre || "").toLowerCase();
      case "kind": case "type": return rec.gap ? "gap" : "finding";
      case "gap": return rec.gap ? "true" : "false";
      case "svc": case "service": return String(rec.svc || "").toLowerCase();
      case "res": case "resource": return String(rec.resource || "").toLowerCase();
      case "check": return String(rec.check || "").toLowerCase();
      case "detail": return String(rec.detail || "").toLowerCase();
      case "fix": return String(rec.ref || "").toLowerCase();
      default: return String(rec.check || "") + " " + String(rec.resource || "") + " " +
                 String(rec.detail || "") + " " + String(rec.ref || "") + " " +
                 String(rec.svc || "") + " " + String(rec.domain || "") + " " +
                 String(rec.severity || "") + " " + (rec.gap ? "permission_gap" : "finding");
    }
  }

  function matchOne(k, rec, val) {
    var v = field(rec, k).toLowerCase();
    if (EXACT[k]) return v === val || v.indexOf(val) === 0;
    return v.indexOf(val) >= 0;
  }

  function evalNode(node, rec) {
    if (!node) return true;
    switch (node.t) {
      case "clause": {
        var vals = String(node.v).toLowerCase().split(",").map(function (s) { return s.trim(); }).filter(Boolean);
        if (!vals.length) return true;
        for (var i = 0; i < vals.length; i++) if (matchOne(node.k, rec, vals[i])) return true;
        return false;
      }
      case "word": return matchOne("txt", rec, String(node.v).toLowerCase());
      case "and": return evalNode(node.a, rec) && evalNode(node.b, rec);
      case "or": return evalNode(node.a, rec) || evalNode(node.b, rec);
      case "not": return !evalNode(node.a, rec);
    }
    return true;
  }

  function summarize(hits) {
    var c = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 }, ch = {}, ph = {}, gaps = 0;
    hits.forEach(function (h) {
      if (h.gap) { gaps++; c.INFO++; } else c[h.severity] = (c[h.severity] || 0) + 1;
      if (h.check) ch[h.check] = 1;
      if (h.domain) ph[h.domain] = (ph[h.domain] || 0) + 1;
    });
    return { hits: hits.length, sev: c, checks: Object.keys(ch).length,
             phases: Object.keys(ph).length, gaps: gaps };
  }

  return {
    SEV_ORDER: SEV_ORDER, FIELDS: FIELDS, EXACT: EXACT,
    lex: lex, parse: parse, field: field,
    run: function (records, q) {
      var ast = parse(q);
      if (!ast) return { ast: null, hits: [], total: records.length };
      return { ast: ast, hits: records.filter(function (r) { return evalNode(ast, r); }) };
    },
    eval: evalNode, summarize: summarize
  };
});