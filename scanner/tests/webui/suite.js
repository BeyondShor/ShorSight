// Behavioural tests for the single-file web UI, run under node against a DOM stub that
// records every innerHTML assignment. Driven by ../test_webui.py, which splices the app's
// <script> blocks out of inventory/static/index.html so the *shipped* file is what runs.
//
// The point of the hostile fixture: the UI renders *imported* CBOMs (a supplier's, a
// hand-written one, another tool's) — that is the whole premise of A3/A4 — so every value
// it displays is untrusted input, not just the ones ShorSight produced itself.
const app = require('./app.js');

const P = '"><img src=x onerror=alert(1)>';   // breaks out of an attribute *and* a text node
let fails = 0;
const ok = (name, cond, extra = '') => {
  console.log(`  ${cond ? 'PASS' : 'FAIL'}  ${name}${extra ? ' — ' + extra : ''}`);
  if (!cond) fails++;
};

function hostileCbom() {
  return {
    bomFormat: "CycloneDX", specVersion: "1.7",
    metadata: {
      component: { name: P, 'bom-ref': 'target/x' },
      properties: [
        { name: "crypto:source", value: `${P} (repo)` },
        { name: "crypto:sink", value: JSON.stringify({ symbol: P, library: P, source: P, location: P, line: 1 }) },
        { name: "crypto:provenance", value: JSON.stringify({ label: P, webUrl: "javascript:alert(1)", host: "github", commit: P, pathPrefix: P }) }]
    },
    components: [
      {
        type: "cryptographic-asset", "bom-ref": "crypto/x", name: P,
        cryptoProperties: { assetType: "algorithm", algorithmProperties: { primitive: P, mode: P, parameterSetIdentifier: P }, oid: P },
        properties: ["quantumStatus", "classicalStatus", "family", "name", "rationale", "cwe",
                     "library", "source", "confidence"].map(n => ({ name: "crypto:" + n, value: P })),
        evidence: { occurrences: [{ location: P, line: 7, symbol: P, additionalContext: P }] }
      },
      { type: "library", "bom-ref": "lib/x", name: P, version: P, purl: P,
        properties: [{ name: "crypto:dependencyScope", value: P }, { name: "crypto:cveStatus", value: P }] }],
    vulnerabilities: [{ id: P, "bom-ref": "vuln/x", description: P,
                        source: { name: P, url: "javascript:alert(1)" },
                        ratings: [{ severity: P, score: 9.9 }], affects: [{ ref: "lib/x" }], cwes: [79] }],
    dependencies: [{ ref: "lib/x", provides: ["crypto/x"] }]
  };
}

function hostileGovernance() {
  return {
    compliance: {
      policy: P, checked: 1, compliant: false,
      violations: [{ component: P, name: P, kind: P, severity: P, detail: P, reference: P, sources: [P] }],
      recommendations: [{ id: P, severity: P, libraries: [P], components: [P], cwes: [P], sources: [P] }],
      timeline: [{ component: P, name: P, year: 2030, kind: P, detail: P, sources: [P] }],
      waived: [{ component: P, kind: P, detail: P, reason: P, expires: 2030, expiring_soon: true, approved_by: P }]
    },
    risk: {
      params: { crqcYear: 2035, crqcYearSignatures: 2030, migrationYears: 3, yearsUntilCrqc: 9,
                yearsUntilCrqcSignatures: 4, defaultShelfLifeYears: 10 },
      buckets: { acute: 1, quantum: 0, none: 0 },
      items: [{ component: P, name: P, primitive: P, category: "acute", role: P, quantum: P, classical: P,
                sources: [P], cves: [{ id: P, severity: P, library: P }], cwes: [P], urgent: true, priority: 0,
                summary: P, mosca: P, deadlineYear: 2030, startByYear: 2027, migrationStatus: P, vendorDependency: false }],
      assets: [{ asset: P, kind: P, shelfLifeYears: 10, criticality: P, owner: P, riskOwner: P,
                 dataClassification: P, acute: 1, quantum: 0, none: 0, urgent: true, verdicts: [P],
                 deadlineYear: 2030, securityObjectives: {}, economicDamage: null, migrationYears: 3,
                 impactState: "provisional" }],
      unknowns: [{ label: P, info: P, asset: P, category: "quantum", urgent: true, summary: P, mosca: P }],
      riskMatrix: {
        axes: { impact: [P], urgencyAcute: [P], urgencyQuantum: [P], category: [P] },
        acute: { cells: [{ urgency: 1, impact: 1, category: P, categoryRank: 1, count: 1,
          tuples: [{ component: P, asset: P, role: P, primitive: P, urgency: 1, impactLevel: 1,
                     impactState: "provisional", category: P, categoryRank: 1, allowedTreatments: ["avoid"],
                     treatment: P, treatmentNote: P, decidedBy: P, migrationStatus: P,
                     vendorDependency: false, quantum: P, classical: P }] }] },
        quantum: { cells: [] }
      }
    },
    camm: {
      level: 0, levelName: P, nextLevel: 1,
      categories: { K: { met: 0, total: 1 }, P: { met: 0, total: 1 }, S: { met: 0, total: 1 } },
      requirements: [{ id: P, level: 1, category: "K", name: P, description: P, problem: P,
                       acceptance: P, example: P, status: "no", auto: false, note: P }],
      gaps: [], metCount: 0, total: 1
    }
  };
}

function renderAll(editable) {
  globalThis.window.__SERVE__ = editable;
  app.RAW_CBOM = hostileCbom();
  app.MODEL = app.parseCBOM(app.RAW_CBOM);
  app.GOVRESULT = hostileGovernance();
  app.GOV = { policy: {}, risk: {}, assets: { [P]: { owner: P, riskOwner: P, dataClassification: P } },
              components: {}, treatments: {}, unknowns: [{ label: P, info: P, asset: P }],
              camm: { [P]: { status: 'no', note: P } } };
  const mark = app.SINK.length;
  for (const fn of ['renderAlgos', 'renderCompliance', 'renderRisk', 'renderMaturity']) {
    try { app[fn](app.MODEL); } catch (e) { ok(`${fn} (${editable ? 'edit' : 'read-only'})`, false, e.message); }
  }
  return app.SINK.slice(mark).join('\n');
}

// --- escaping ---------------------------------------------------------------------------
ok('esc() covers & < > "', app.esc('&<>"') === '&amp;&lt;&gt;&quot;');
ok('esc() tolerates null/undefined', app.esc(null) === '' && app.esc(undefined) === '');

// --- linkify: bare URLs in free text become real links, without becoming an XSS hole -------
// It runs on policy sources, waiver justifications and CAMM notes — all untrusted text.
ok('linkify makes a bare URL clickable',
   app.linkify('Source: https://blog.cloudflare.com/post-quantum-roadmap/') ===
   'Source: <a href="https://blog.cloudflare.com/post-quantum-roadmap/" target="_blank" ' +
   'rel="noopener noreferrer">https://blog.cloudflare.com/post-quantum-roadmap/</a>');
ok('linkify leaves a trailing sentence dot out of the href', (() => {
  const h = app.linkify('see https://example.org/a.');
  return h.includes('href="https://example.org/a"') && h.endsWith('</a>.');
})());
ok('linkify keeps escaping the surrounding text',
   !/<img src=x/.test(app.linkify(`${P} https://example.org`)));
ok('linkify never links javascript:',
   !/href="javascript:/i.test(app.linkify('javascript:alert(1)')));
ok('linkify cannot break out of the href attribute', (() => {
  // a quote inside the URL run is an entity by the time the pattern sees it
  const h = app.linkify('https://example.org/"onmouseover=alert(1)');
  return !/onmouseover=alert\(1\)"/.test(h) && !h.includes('"onmouseover');
})());
ok('linkify preserves a query string', (() => {
  const h = app.linkify('https://example.org/p?a=1&b=2');
  return h.includes('href="https://example.org/p?a=1&amp;b=2"');
})());
ok('linkify tolerates null/undefined', app.linkify(null) === '' && app.linkify(undefined) === '');

for (const editable of [false, true]) {
  const html = renderAll(editable);
  const mode = editable ? 'edit mode' : 'read-only';
  const raw = (html.match(/<img src=x onerror=/g) || []).length;
  const esc = (html.match(/&lt;img src=x onerror=/g) || []).length;
  ok(`${mode}: rendered something`, html.length > 500, `${html.length} chars`);
  ok(`${mode}: no unescaped payload`, raw === 0, `${raw} raw / ${esc} escaped`);
  ok(`${mode}: no javascript: href`, !/href="javascript:/i.test(html));
}

// --- URLs out of the document -------------------------------------------------------------
ok('blobUrl rejects a javascript: base',
   app.blobUrl({ webUrl: 'javascript:alert(1)', host: 'github', commit: 'a', pathPrefix: '' }, 'a.py', 3) === '');
ok('blobUrl rejects a relative base',
   app.blobUrl({ webUrl: '//evil.example', host: 'github' }, 'a.py', 3) === '');
ok('blobUrl builds a normal deep link',
   app.blobUrl({ webUrl: 'https://github.com/o/r', host: 'github', commit: 'abc', pathPrefix: '' }, 'src/a.py', 7)
   === 'https://github.com/o/r/blob/abc/src/a.py#L7');
for (const [host, expect] of [['gitlab', '/-/blob/'], ['bitbucket', '/src/'], ['gitea', '/src/commit/'], ['other', '/blob/']]) {
  ok(`blobUrl handles ${host}`,
     app.blobUrl({ webUrl: 'https://h/o/r', host, commit: 'c', pathPrefix: '' }, 'a.py', 1).includes(expect));
}

// --- robustness against a malformed document ----------------------------------------------
for (const [name, doc] of [['{}', {}], ['components:null', { components: null }],
                           ['component without properties', { components: [{ type: 'cryptographic-asset', name: 'X' }] }],
                           ['vulnerability without ratings', { components: [], vulnerabilities: [{ id: 'CVE-1', affects: [{ ref: 'lib/x' }] }] }],
                           ['occurrence without location', { components: [{ type: 'cryptographic-asset', name: 'X', evidence: { occurrences: [{}] } }] }]]) {
  let m = null, crashed = false;
  try { m = app.parseCBOM(doc); } catch (e) { crashed = true; }
  ok(`parseCBOM survives ${name}`, !crashed && m && Array.isArray(m.algos));
}

// --- merge: must agree with cbom/merge.py --------------------------------------------------
const A = { components: [{ 'bom-ref': 'crypto/md5', name: 'MD5' }, { 'bom-ref': 'lib/h', name: 'H' }],
            metadata: { properties: [{ name: 'crypto:source', value: 'a (local)' }], component: { 'bom-ref': 'target/a', name: 'a' } },
            dependencies: [{ ref: 'lib/h', provides: ['crypto/md5'] }, { ref: 'crypto/md5' }, { ref: 'target/a', dependsOn: ['lib/h'] }] };
const B = JSON.parse(JSON.stringify(A).replace(/md5/g, 'sha-256').replace(/MD5/g, 'SHA-256').replace(/target\/a/g, 'target/b'));
const M = app.mergeCBOM(A, B);
const refs = new Set(M.components.map(c => c['bom-ref'])); refs.add('target/inventory');
ok('merge: exactly one root', M.dependencies.filter(e => e.ref.startsWith('target/')).length === 1);
ok('merge: graph never dangles', M.dependencies.every(e => refs.has(e.ref) &&
   (e.dependsOn || []).concat(e.provides || []).every(r => refs.has(r))));
ok('merge: provides unioned',
   JSON.stringify(M.dependencies.find(e => e.ref === 'lib/h').provides) === '["crypto/md5","crypto/sha-256"]');
ok('merge is idempotent', JSON.stringify(app.mergeCBOM(M, M).dependencies) === JSON.stringify(M.dependencies));
ok('merge without graphs stays without',
   app.mergeCBOM({ components: [] }, { components: [] }).dependencies === undefined);
ok('merge unions occurrences', (() => {
  const x = { components: [{ 'bom-ref': 'c/1', name: 'X', evidence: { occurrences: [{ location: 'a', line: 1 }] } }] };
  const y = { components: [{ 'bom-ref': 'c/1', name: 'X', evidence: { occurrences: [{ location: 'b', line: 2 }] } }] };
  return app.mergeCBOM(x, y).components[0].evidence.occurrences.length === 2;
})());

console.log(fails ? `\n${fails} FAILED` : `\nall passed`);
process.exit(fails ? 1 : 0);
