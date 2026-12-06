import fs from 'node:fs';
import path from 'node:path';
import { scanProject } from './scan.js';

/**
 * Initialize envy.toml in targetDir based on detected languages.
 * Protects existing files unless force=true.
 *
 * @param {string} targetDir
 * @param {{ force?: boolean }} [options]
 */
export function initProject(targetDir, options = {}) {
  const resolvedRoot = path.resolve(targetDir);
  const configPath = path.join(resolvedRoot, 'envy.toml');

  if (fs.existsSync(configPath) && !options.force) {
    throw new Error(`Refusing to overwrite existing ${configPath} without --force`);
  }

  const manifest = scanProject(resolvedRoot);
  const langs = manifest.languages_detected || [];

  let emitTarget = 'zod';
  let emitOut = 'src/env.schema.ts';
  if (langs.includes('python') && !langs.includes('typescript') && !langs.includes('javascript')) {
    emitTarget = 'pydantic';
    emitOut = 'env_settings.py';
  } else if (langs.includes('go') && !langs.includes('typescript')) {
    emitTarget = 'go';
    emitOut = 'config/env_config.go';
  } else if (langs.includes('rust') && !langs.includes('typescript')) {
    emitTarget = 'rust';
    emitOut = 'src/env_config.rs';
  } else if (langs.includes('csharp') && !langs.includes('typescript')) {
    emitTarget = 'csharp';
    emitOut = 'EnvOptions.cs';
  } else if (langs.includes('java') && !langs.includes('typescript')) {
    emitTarget = 'java';
    emitOut = 'EnvConfig.java';
  }

  const langsToml = langs.length > 0
    ? `[${langs.map((l) => JSON.stringify(l)).join(', ')}]`
    : '[]';

  const content = [
    '# envy configuration — https://github.com/HauLTCE/envy',
    '',
    '[scan]',
    `# Detected languages/environments (leave empty [] to auto-detect all 110+ supported environments)`,
    `languages = ${langsToml}`,
    'include = []',
    'exclude = []',
    '',
    '[infer]',
    'required = "strict"   # "strict" | "lenient"',
    'unknown = "warn"      # "warn" | "fail" | "ignore"',
    '',
    '[emit]',
    `target = ${JSON.stringify(emitTarget)}`,
    `out = ${JSON.stringify(emitOut)}`,
    '',
    '[secrets]',
    'scan_literals = true',
    'allowlist = []',
    '',
  ].join('\n');

  fs.writeFileSync(configPath, content, 'utf8');

  return {
    configPath,
    languagesDetected: langs,
    variablesFound: manifest.stats.variables_total,
    emitTarget,
  };
}
