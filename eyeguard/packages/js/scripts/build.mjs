import { execFileSync } from 'node:child_process';
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const require = createRequire(import.meta.url);

let tscPath;
try {
  tscPath = require.resolve('typescript/bin/tsc');
} catch {
  // Fallback for package managers that do not expose bin files through exports.
  tscPath = join(root, 'node_modules', 'typescript', 'bin', 'tsc');
}

const runTsc = (args) => {
  execFileSync(process.execPath, [tscPath, ...args], {
    cwd: root,
    stdio: 'inherit',
  });
};

rmSync(join(root, 'dist'), { recursive: true, force: true });

// ESM build + type declarations (library source only; tests and bench are
// compiled separately into .test-dist so the published dist stays runtime-only).
runTsc([
  '-p',
  'tsconfig.build.json',
  '--outDir',
  'dist/esm',
  '--declaration',
  '--declarationDir',
  'dist/types',
]);

// CommonJS build (library source only). A nested package.json marks dist/cjs
// as CommonJS even though the root package is "type": "module".
runTsc(['-p', 'tsconfig.cjs.json']);

mkdirSync(join(root, 'dist/cjs'), { recursive: true });
writeFileSync(
  join(root, 'dist/cjs/package.json'),
  `${JSON.stringify({ type: 'commonjs' }, null, 2)}\n`,
);
