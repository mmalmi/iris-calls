import { copyFileSync, mkdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const srcDir = join(root, 'src', 'opus')
const dstDir = join(root, 'dist', 'opus')

mkdirSync(dstDir, { recursive: true })
for (const file of ['opus.js', 'opus.wasm', 'opus.d.ts', 'LICENSE']) {
  copyFileSync(join(srcDir, file), join(dstDir, file))
}
