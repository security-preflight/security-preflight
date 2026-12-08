// Refresh packages/core/src/deps/data/popular.json from two packages on the public registries:
//   npm:  npm-high-impact (MIT, by Titus Wormer), lib/top-download.js: npm packages with 1M+ weekly downloads, by downloads
//   PyPI: guarddog (Apache-2.0, by Datadog), guarddog/analyzer/metadata/resources/top_pypi_packages.json,
//         itself taken from hugovk/top-pypi-packages (PyPI download statistics from the public BigQuery dataset), by downloads
// Only names are kept. Run: node scripts/refresh-dep-data.mjs   (network: registry.npmjs.org, pypi.org, files.pythonhosted.org)
import { gunzipSync, inflateRawSync } from 'node:zlib';
import { writeFileSync, readFileSync } from 'node:fs';

const KEEP = 10000;
const OUT = 'packages/core/src/deps/data/popular.json';

async function getJson(url) {
  const r = await fetch(url);
  if (!r.ok) throw new Error(`${url}: ${r.status}`);
  return r.json();
}
async function getBuf(url) {
  const r = await fetch(url);
  if (!r.ok) throw new Error(`${url}: ${r.status}`);
  return Buffer.from(await r.arrayBuffer());
}

function untar(buf) {
  const files = new Map();
  for (let off = 0; off + 512 <= buf.length;) {
    const name = buf
      .subarray(off, off + 100)
      .toString('utf8')
      .replace(/\0.*$/s, '');
    if (!name) break;
    const size = parseInt(
      buf
        .subarray(off + 124, off + 136)
        .toString('utf8')
        .replace(/\0.*$/s, '')
        .trim() || '0',
      8,
    );
    files.set(name, buf.subarray(off + 512, off + 512 + size));
    off += 512 + Math.ceil(size / 512) * 512;
  }
  return files;
}

function unzipOne(buf, wanted) {
  // find the end of central directory, then the entry
  let eocd = buf.length - 22;
  while (eocd >= 0 && buf.readUInt32LE(eocd) !== 0x06054b50) eocd--;
  const count = buf.readUInt16LE(eocd + 10);
  let p = buf.readUInt32LE(eocd + 16);
  for (let i = 0; i < count; i++) {
    const method = buf.readUInt16LE(p + 10),
      csize = buf.readUInt32LE(p + 20),
      nlen = buf.readUInt16LE(p + 28),
      xlen = buf.readUInt16LE(p + 30),
      clen = buf.readUInt16LE(p + 32),
      local = buf.readUInt32LE(p + 42);
    const name = buf.subarray(p + 46, p + 46 + nlen).toString('utf8');
    if (name === wanted) {
      const ln = buf.readUInt16LE(local + 26),
        lx = buf.readUInt16LE(local + 28);
      const data = buf.subarray(local + 30 + ln + lx, local + 30 + ln + lx + csize);
      return method === 0 ? data : inflateRawSync(data);
    }
    p += 46 + nlen + xlen + clen;
  }
  throw new Error('not in archive: ' + wanted);
}

const nhi = await getJson('https://registry.npmjs.org/npm-high-impact/latest');
const tgz = untar(gunzipSync(await getBuf(nhi.dist.tarball)));
const js = tgz.get('package/lib/top-download.js').toString('utf8');
const npm = [...js.matchAll(/'((?:@[^'/]+\/)?[^']+)'/g)].map(m => m[1]).slice(0, KEEP);

const gd = await getJson('https://pypi.org/pypi/guarddog/json');
const wheel = gd.urls.find(u => u.filename.endsWith('.whl'));
const top = JSON.parse(
  unzipOne(await getBuf(wheel.url), 'guarddog/analyzer/metadata/resources/top_pypi_packages.json').toString('utf8'),
);
const pypi = top.packages.slice(0, KEEP).map(n => n.toLowerCase().replace(/[-_.]+/g, '-'));

let old = {};
try {
  old = JSON.parse(readFileSync(OUT, 'utf8'));
} catch {
  /* first run */
}
const data = {
  about:
    'Popular package names, most downloaded first, for typosquat checks (DEP005). Refreshed by scripts/refresh-dep-data.mjs.',
  sources: {
    npm: {
      package: `npm-high-impact@${nhi.version}`,
      file: 'lib/top-download.js',
      licence: 'MIT',
      note: 'npm packages with 1M+ weekly downloads, ordered by downloads',
    },
    pypi: {
      package: `guarddog@${gd.info.version}`,
      file: 'guarddog/analyzer/metadata/resources/top_pypi_packages.json',
      licence: 'Apache-2.0',
      note: `from hugovk/top-pypi-packages, snapshot ${new Date(top.downloaded_timestamp * 1000).toISOString().slice(0, 10)}`,
    },
  },
  refreshed: new Date().toISOString().slice(0, 10),
  npm,
  pypi,
};
writeFileSync(OUT, JSON.stringify(data) + '\n');
console.log(
  `npm ${npm.length} (was ${old.npm?.length ?? 0}), pypi ${pypi.length} (was ${old.pypi?.length ?? 0}) -> ${OUT}`,
);
