// Dil eşliği (node scripts/locale-parity.mjs <dil> [ad_alanı…]): her ad alanında anahtar kümesi, yer tutucular ve
// çoğul biçimi kaynak dille (tr) aynı mı. Ad alanı verilmezse kaynaktaki bütün dosyalar denetlenir. Sorun varsa çıkış kodu 1.
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..', 'src', 'locales');
const [lang, ...only] = process.argv.slice(2);
if (!lang) { console.error('kullanım: node scripts/locale-parity.mjs <dil> [ad_alanı…]'); process.exit(2); }

const isPlural = v => v && typeof v === 'object' && 'other' in v;
function flat(o, out = {}, pre = '') {
  for (const [k, v] of Object.entries(o)) {
    if (v && typeof v === 'object' && !isPlural(v)) flat(v, out, pre + k + '.');
    else out[pre + k] = v;
  }
  return out;
}
const read = (code, ns) => flat(JSON.parse(readFileSync(join(root, code, ns + '.json'), 'utf8')));
const holes = v => [...new Set([...v.matchAll(/\{(\w+)\}/g)].map(m => m[1]))].sort().join(',');

let bad = 0;
for (const ns of only.length ? only : readdirSync(join(root, 'tr')).filter(f => f.endsWith('.json')).map(f => f.slice(0, -5))) {
  const errs = [], src = read('tr', ns);
  if (!existsSync(join(root, lang, ns + '.json'))) errs.push('dosya yok');
  else {
    const dst = read(lang, ns);
    for (const k of Object.keys(src)) if (!(k in dst)) errs.push(`eksik: ${k}`);
    for (const [k, v] of Object.entries(dst)) {
      if (!(k in src)) { errs.push(`fazla: ${k}`); continue; }
      const s = src[k];
      if (isPlural(s) !== isPlural(v)) { errs.push(`çoğul biçimi farklı: ${k}`); continue; }
      for (const form of isPlural(s) ? new Set([...Object.keys(s), ...Object.keys(v)]) : ['']) {
        const a = form ? s[form] : s, b = form ? v[form] : v;
        if (typeof a !== 'string' || typeof b !== 'string' || !b) errs.push(`değer eksik: ${k} ${form}`);
        else if (holes(a) !== holes(b)) errs.push(`yer tutucu farkı: ${k} ${form} [${holes(a)}] ≠ [${holes(b)}]`);
      }
    }
  }
  bad += errs.length;
  console.log(`${errs.length ? 'HATA' : 'tamam'}  ${ns}: ${Object.keys(src).length} anahtar`);
  for (const e of errs) console.log('  ' + e);
}
process.exit(bad ? 1 : 0);
