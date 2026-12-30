// Çeviri denetimi (npm run i18n): 1) her dil kaynak dille (tr) aynı anahtarlara sahip mi, yer tutucular aynı mı;
// 2) kodda (web/ui/src ve varsa kapalı modüller, pro/ui) kullanılan sabit t("…") anahtarları kaynak dilde var mı; 3) kaynak dilde olup kodda geçmeyen anahtarlar.
// Hata varsa çıkış kodu 1.
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const src = join(dirname(fileURLToPath(import.meta.url)), '..', 'src');
const code = [join(src, '..', 'ui', 'src'), join(src, '..', '..', 'pro', 'ui')].filter(existsSync);
const SOURCE = 'tr';

function flat(ns, o, out, pre = ns) {
  for (const [k, v] of Object.entries(o)) {
    const key = pre + '.' + k;
    if (v && typeof v === 'object' && !('other' in v)) flat(ns, v, out, key);
    else out[key] = v;
  }
  return out;
}
function load(lang) {
  const out = {};
  for (const f of readdirSync(join(src, 'locales', lang))) if (f.endsWith('.json')) flat(f.slice(0, -5), JSON.parse(readFileSync(join(src, 'locales', lang, f), 'utf8')), out);
  return out;
}
const holes = v => [...JSON.stringify(v).matchAll(/\{(\w+)\}/g)].map(m => m[1]).sort().join(',');
function walk(d, out = []) {
  for (const f of readdirSync(d)) {
    const p = join(d, f);
    if (statSync(p).isDirectory()) walk(p, out); else if (f.endsWith('.rs') && f !== 'i18n.rs') out.push(p);
  }
  return out;
}

const langs = readdirSync(join(src, 'locales'));
const base = load(SOURCE);
let bad = 0;
const say = (m, list) => { if (list.length) { bad += list.length; console.log(`\n${m} (${list.length})`); for (const x of list.slice(0, 40)) console.log('  ' + x); if (list.length > 40) console.log(`  … +${list.length - 40}`); } };

for (const l of langs) {
  if (l === SOURCE) continue;
  const m = load(l);
  say(`[${l}] eksik anahtar`, Object.keys(base).filter(k => !(k in m)));
  say(`[${l}] kaynakta olmayan anahtar`, Object.keys(m).filter(k => !(k in base)));
  say(`[${l}] yer tutucu farkı`, Object.keys(base).filter(k => k in m && holes(base[k]) !== holes(m[k])));
}

const used = new Set(), dyn = new Set();
const spaces = new Set(Object.keys(base).map(k => k.split('.')[0]));
for (const p of code.flatMap(d => walk(d))) {
  const s = readFileSync(p, 'utf8');
  for (const m of s.matchAll(/\b(?:t|te|tf)\(\s*"([a-z_]+\.[^"{]+)"/g)) used.add(m[1]);
  for (const m of s.matchAll(/"([a-z_]+(?:\.[\w-]+)*\.)\{/g)) if (spaces.has(m[1].split('.')[0])) dyn.add(m[1]);      // format!("ad.{x}"): önek
  for (const m of s.matchAll(/"([a-z_]+(?:\.[\w-]+)+)"/g)) if (m[1] in base) used.add(m[1]);                        // t(if … { "a.b" } else { "a.c" })
}
say('kodda kullanılan ama kaynak dilde olmayan anahtar', [...used].filter(k => !(k in base)));
const unused = Object.keys(base).filter(k => !used.has(k) && ![...dyn].some(p => k.startsWith(p)));
if (unused.length) console.log(`\nbilgi: kodda sabit olarak geçmeyen ${unused.length} anahtar (dinamik kullanılıyor ya da ${code.length > 1 ? 'eski' : 'yalnız kapalı modüllerde'} olabilir)`);

console.log(`\n${langs.length} dil, ${Object.keys(base).length} anahtar, ${used.size} sabit kullanım: ${bad ? bad + ' sorun' : 'sorun yok'}`);
process.exit(bad ? 1 : 0);
