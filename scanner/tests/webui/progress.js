// Behavioural test for the progress strip in the shipped UI.
//
// The shared stub.js has no element registry (its classList is a no-op and every
// getElementById returns a fresh node), which is exactly what the *rendering* tests need
// and exactly what this one cannot use. So it lifts the progress helpers out of the
// shipped index.html and runs them against a tiny stub that does record class and style
// changes — the file under test is still the one that ships.
const fs = require('fs');

const html = fs.readFileSync(process.argv[2], 'utf8');
const app = [...html.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)]
  .map(m => m[1]).filter(b => b.split('\n').length > 50).join('\n');

const from = app.indexOf('function progShow');
const to = app.indexOf('function runScan');
if (from < 0 || to < 0 || to <= from) {
  console.log('FAIL  could not locate the progress helpers in index.html');
  process.exit(1);
}
const helpers = app.slice(from, to);

const els = {};
for (const id of ['scanprog', 'spWhat', 'spStage', 'spCount', 'spFill']) {
  els[id] = { id, textContent: '', style: {}, _cls: new Set(),
    classList: { add: c => els[id]._cls.add(c), remove: c => els[id]._cls.delete(c),
                 contains: c => els[id]._cls.has(c) } };
}
els.scanprog.classList.add('hide');
const $ = sel => els[sel.replace('#', '')];
eval(helpers);

const view = () => ({
  hidden: els.scanprog._cls.has('hide'), sweeping: els.scanprog._cls.has('indet'),
  what: els.spWhat.textContent, stage: els.spStage.textContent,
  count: els.spCount.textContent, width: els.spFill.style.width });

let fails = 0;
const ok = (name, cond) => { if (!cond) { fails++; console.log('FAIL  ' + name); }
                             else console.log('ok    ' + name); };

ok('starts hidden', view().hidden);

progShow('my-repo');
ok('progShow reveals the strip', !view().hidden);
ok('progShow names the target', view().what === 'my-repo');
ok('progShow starts indeterminate', view().sweeping);

progPaint({ label: 'my-repo', stage: 'cloning repository…', total: 0, current: 0, percent: null });
ok('an unmeasurable stage sweeps', view().sweeping);
ok('an unmeasurable stage shows its text', view().stage === 'cloning repository…');
ok('an unmeasurable stage shows no numbers', view().count === '');

progPaint({ label: 'my-repo', stage: 'reading 1050 files', total: 1050, current: 525,
            percent: 50.0, phase: 'files' });
ok('a measured phase stops sweeping', !view().sweeping);
ok('a measured phase fills to the percentage', view().width === '50%');
ok('a measured phase shows the count', view().count === '525 / 1050 files  ·  50.0%');

const before = JSON.stringify(view());
progPaint({ unknown: true });
ok('an unknown poll changes nothing', JSON.stringify(view()) === before);
progPaint(null);
ok('a failed poll changes nothing', JSON.stringify(view()) === before);

// Regression: an inline width beats the CSS sweep rule, so going back to indeterminate
// must clear it — otherwise the bar keeps whatever width the file count reached.
progPaint({ label: 'my-repo', stage: 'looking up CVEs (OSV)…', total: 0, current: 0, percent: null });
ok('returning to a sweep clears the inline width', view().width === '');
ok('returning to a sweep clears the count', view().count === '');
ok('returning to a sweep re-enables the animation', view().sweeping);

progPaint({ total: 10, current: 10, percent: 100, phase: 'files', stage: 'done' });
ok('a complete phase reads 100%', view().width === '100%');

console.log(fails ? `\n${fails} FAILED` : `\nall passed`);
process.exit(fails ? 1 : 0);
