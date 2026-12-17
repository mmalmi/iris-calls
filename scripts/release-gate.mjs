import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdirSync, readFileSync, rmSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const rootDir = path.resolve(__dirname, '..')
const tsDir = path.join(rootDir, 'ts')
const packDir = path.join(rootDir, 'dist-release')

function run(label, cmd, args, cwd = rootDir) {
  console.log(`\n==> ${label}`)
  const res = spawnSync(cmd, args, { cwd, stdio: 'inherit' })
  if (res.status !== 0) {
    throw new Error(`${label} failed with exit code ${res.status}`)
  }
}

run('Rust unit, session, and v4.0/v4.1 vector parity tests (debug)', 'cargo', ['test'])
run('Rust optimized ChaCha20-Poly1305 throughput & test suite (release)', 'cargo', ['test', '--release'])
run('TypeScript frozen install & build/test (with v4.0/v4.1 vector parity)', 'pnpm', ['--dir', 'ts', 'install', '--frozen-lockfile'])
run('TypeScript test suite', 'pnpm', ['--dir', 'ts', 'test'])
run('TypeScript call simulations & benchmarks', 'pnpm', ['--dir', 'ts', 'bench'])
run('Rust release call simulations & benchmarks', 'cargo', ['run', '--release', '--example', 'bench_calls'])
run('Live bidirectional Rust <-> TypeScript interop gate', 'node', ['scripts/test-interop.mjs'])
run('Cargo package verification (crates.io dry-run)', 'cargo', ['package', '--allow-dirty'])

rmSync(packDir, { recursive: true, force: true })
mkdirSync(packDir, { recursive: true })
run('Pack @iris/calls tarball', 'pnpm', ['pack', '--pack-destination', packDir], tsDir)

const pkg = JSON.parse(readFileSync(path.join(tsDir, 'package.json'), 'utf8'))
const tgzName = `iris-calls-${pkg.version}.tgz`
const tgzPath = path.join(packDir, tgzName)
const sha512 = `sha512-${createHash('sha512').update(readFileSync(tgzPath)).digest('base64')}`
console.log(`\nRELEASE_GATE_OK`)
console.log(`  tarball: ${tgzPath}`)
console.log(`  sha512:  ${sha512}`)
