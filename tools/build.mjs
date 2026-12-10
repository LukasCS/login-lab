// Builds the playground into site/: the TypeScript of web/ and src/ as one file, plus the page.
import { cp, mkdir, rm } from 'node:fs/promises';
import { build } from 'esbuild';

await rm('site', { recursive: true, force: true });
await mkdir('site');
const result = await build({ entryPoints: ['web/main.ts'], outfile: 'site/app.js', bundle: true, format: 'esm', target: 'es2022', minify: true, metafile: true });
for (const file of ['index.html', 'style.css', 'icon.svg']) await cp(`web/${file}`, `site/${file}`);
const inside = Object.keys(result.metafile.inputs);
if (inside.some((file) => file.includes('server.ts') || file.startsWith('node:'))) throw new Error('The page must not contain server code.');
console.log(`site/app.js: ${(result.metafile.outputs['site/app.js'].bytes / 1024).toFixed(1)} KB from ${inside.length} files (${inside.join(', ')})`);
