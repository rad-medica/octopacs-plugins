// Dev only: stores two small synthetic CT studies (real pixels, so viewers and /rendered work) over STOW-RS.
//   node scripts/dev-seed.mjs http://127.0.0.1:8080 path/to/admin.token
import { readFileSync } from 'node:fs';
const [base, tokenFile] = process.argv.slice(2);
const H = { Authorization: 'Bearer ' + readFileSync(tokenFile, 'utf8').trim() };
const ROOT = '1.2.826.0.1.3680043.9.9999.7', CT = '1.2.840.10008.5.1.4.1.1.2', SIZE = 128;
const el = (g, e, vr, val) => {
  let v = Buffer.isBuffer(val) ? val : Buffer.from(val, 'latin1');
  if (v.length % 2) v = Buffer.concat([v, Buffer.from(vr === 'UI' ? '\0' : ' ')]);
  const long = vr === 'OW' || vr === 'OB', h = Buffer.alloc(long ? 12 : 8);
  h.writeUInt16LE(g, 0); h.writeUInt16LE(e, 2); h.write(vr, 4, 'latin1');
  if (long) h.writeUInt32LE(v.length, 8); else h.writeUInt16LE(v.length, 6);
  return Buffer.concat([h, v]);
};
const us = (n) => { const b = Buffer.alloc(2); b.writeUInt16LE(n); return b; };
function dicom(o) {
  const meta = Buffer.concat([el(2, 1, 'OB', Buffer.from([0, 1])), el(2, 2, 'UI', CT), el(2, 3, 'UI', o.sop), el(2, 0x10, 'UI', '1.2.840.10008.1.2.1'), el(2, 0x12, 'UI', ROOT + '.0')]);
  const len = Buffer.alloc(4); len.writeUInt32LE(meta.length);
  const px = Buffer.alloc(SIZE * SIZE * 2);
  for (let y = 0; y < SIZE; y++) for (let x = 0; x < SIZE; x++) {
    // A disc that moves with the slice, on a gradient: enough to tell images apart while scrolling.
    const d = Math.hypot(x - SIZE / 2 - (o.n - 2) * 10, y - SIZE / 2);
    px.writeUInt16LE(d < 24 + o.series * 6 ? 1800 : 200 + x * 4 + y * 2, (y * SIZE + x) * 2);
  }
  const ds = Buffer.concat([
    el(8, 0x16, 'UI', CT), el(8, 0x18, 'UI', o.sop), el(8, 0x20, 'DA', o.date), el(8, 0x30, 'TM', '093000'), el(8, 0x50, 'SH', o.acc), el(8, 0x60, 'CS', 'CT'),
    el(8, 0x80, 'LO', 'Hospital de Prueba'), el(8, 0x1030, 'LO', 'TC torax'), el(8, 0x103e, 'LO', 'Serie ' + o.series),
    el(0x10, 0x10, 'PN', o.name), el(0x10, 0x20, 'LO', o.pid), el(0x10, 0x30, 'DA', '19700101'), el(0x10, 0x40, 'CS', 'F'),
    el(0x20, 0xd, 'UI', o.study), el(0x20, 0xe, 'UI', `${o.study}.${o.series}`), el(0x20, 0x10, 'SH', '1'), el(0x20, 0x11, 'IS', String(o.series)), el(0x20, 0x13, 'IS', String(o.n)),
    el(0x28, 2, 'US', us(1)), el(0x28, 4, 'CS', 'MONOCHROME2'), el(0x28, 0x10, 'US', us(SIZE)), el(0x28, 0x11, 'US', us(SIZE)),
    el(0x28, 0x100, 'US', us(16)), el(0x28, 0x101, 'US', us(12)), el(0x28, 0x102, 'US', us(11)), el(0x28, 0x103, 'US', us(0)),
    el(0x28, 0x1050, 'DS', '1000'), el(0x28, 0x1051, 'DS', '2000'), el(0x7fe0, 0x10, 'OW', px),
  ]);
  return Buffer.concat([Buffer.alloc(128), Buffer.from('DICM'), el(2, 0, 'UL', len), meta, ds]);
}
for (const [i, name, pid, date] of [[1, 'GARCIA^ANA', 'PAC-0001', '20261201'], [2, 'PEREZ^JUAN', 'PAC-0005', '20261205']]) {
  for (let series = 1; series <= 2; series++) for (let n = 1; n <= 4; n++) {
    const study = `${ROOT}.${i}`, b = 'seed' + i + series + n;
    const body = Buffer.concat([Buffer.from(`--${b}\r\nContent-Type: application/dicom\r\n\r\n`), dicom({ sop: `${study}.${series}.${n}`, study, series, n, date, acc: 'ACC70' + i, name, pid }), Buffer.from(`\r\n--${b}--\r\n`)]);
    const r = await fetch(base + '/dicomweb/studies', { method: 'POST', body, headers: { ...H, 'Content-Type': `multipart/related; type="application/dicom"; boundary=${b}`, Accept: 'application/dicom+json' } });
    if (!r.ok) console.log(study, series, n, r.status, (await r.text()).slice(0, 200));
  }
  console.log('stored', `${ROOT}.${i}`, name);
}
