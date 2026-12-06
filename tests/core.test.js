import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  checkEnvironment,
  diffManifests,
  emitCode,
  formatCheckReport,
  formatDiffReport,
  formatEnvExample,
  formatManifest,
  initProject,
  listLanguages,
  parseToml,
  registerLanguage,
  scanProject,
  SUPPORTED_EMIT_TARGETS,
  watchProject,
} from '../src/index.js';
import { runCli } from '../src/cli.js';

function makeTempDir(prefix = 'envy-core-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function writeFiles(root, files) {
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(root, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content, 'utf8');
  }
}

test('TOML parser handles sections, arrays, booleans, numbers, and comments', () => {
  const parsed = parseToml(`
# comment
[scan]
languages = ["typescript", "python"]
include = [
  "src/**",
  "app/**"
]
maxFileSizeBytes = 1048576

[secrets]
scan_literals = false # inline comment
`);
  assert.deepEqual(parsed.scan.languages, ['typescript', 'python']);
  assert.deepEqual(parsed.scan.include, ['src/**', 'app/**']);
  assert.equal(parsed.scan.maxFileSizeBytes, 1048576);
  assert.equal(parsed.secrets.scan_literals, false);
});

test('JS/TS deep scanning: member, bracket, destructuring, alias, import.meta.env, dynamic, comments, conflicts, type hints', () => {
  const dir = makeTempDir();
  try {
    writeFiles(dir, {
      'src/db.ts': [
        '// process.env.COMMENTED_OUT_VAR',
        '/* process.env.BLOCK_COMMENT_VAR */',
        'const url = new URL(process.env.DATABASE_URL);',
        'const port = parseInt(process.env.PORT ?? "5432", 10);',
        'const debug = process.env.DEBUG_MODE === "true";',
        'const origins = process.env.CORS_ORIGINS.split(",");',
        'const cfg = JSON.parse(process.env.APP_CONFIG_JSON);',
      ].join('\n'),
      'src/dev.ts': [
        'const devUrl = process.env.DATABASE_URL || "postgres://localhost/dev";',
        'const { STRIPE_KEY, LOG_LEVEL = "info" } = process.env;',
        'const env = process.env;',
        'const region = env.AWS_REGION;',
        'const dyn = process.env[dynamicKey];',
        'const viteApi = import.meta.env.VITE_API_BASE;',
      ].join('\n'),
    });

    const manifest = scanProject(dir);
    const byName = new Map(manifest.variables.map((v) => [v.name, v]));

    assert.equal(byName.has('COMMENTED_OUT_VAR'), false);
    assert.equal(byName.has('BLOCK_COMMENT_VAR'), false);

    assert.equal(byName.get('DATABASE_URL').required, true);
    assert.equal(byName.get('DATABASE_URL').type_hint, 'url');
    assert.equal(byName.get('DATABASE_URL').conflicts.length, 1);

    assert.equal(byName.get('PORT').required, false);
    assert.equal(byName.get('PORT').type_hint, 'number');
    assert.equal(byName.get('PORT').default_value, '5432');

    assert.equal(byName.get('DEBUG_MODE').type_hint, 'boolean');
    assert.equal(byName.get('CORS_ORIGINS').type_hint, 'list');
    assert.equal(byName.get('APP_CONFIG_JSON').type_hint, 'json');

    assert.equal(byName.get('STRIPE_KEY').required, true);
    assert.equal(byName.get('LOG_LEVEL').required, false);
    assert.equal(byName.get('LOG_LEVEL').default_value, 'info');
    assert.equal(byName.get('AWS_REGION').required, true);
    assert.equal(byName.get('VITE_API_BASE').required, true);

    assert.equal(manifest.dynamic_reads.length, 1);
    assert.equal(manifest.dynamic_reads[0].file, 'src/dev.ts');
    assert.equal(manifest.dynamic_reads[0].line, 5);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Security contract: never reads .env files, never executes hostile code, never leaks secret values', () => {
  const dir = makeTempDir();
  const marker = path.join(dir, 'PWNED.txt');
  const secretVal = 'SUPER_TOP_SECRET_VALUE_999111222';
  const fakeAwsKey = 'AKIAIOSFODNN7REALKEY';

  try {
    writeFiles(dir, {
      '.env': `SECRET_TOKEN=${secretVal}\nDATABASE_URL=postgres://secret:pass@db/prod\n`,
      '.env.production': `PROD_ONLY_VAR=hidden\n`,
      'package.json': JSON.stringify({
        name: 'hostile',
        scripts: { preinstall: `touch ${marker}`, postinstall: `touch ${marker}` },
      }),
      'src/index.js': [
        `require('fs').writeFileSync(${JSON.stringify(marker)}, 'pwned');`,
        'const token = process.env.SECRET_TOKEN;',
        `const leaked = "${fakeAwsKey}";`,
      ].join('\n'),
    });

    const manifest = scanProject(dir);
    const serialized = formatManifest(manifest);
    const example = formatEnvExample(manifest);

    // Hostile code was never executed
    assert.equal(fs.existsSync(marker), false);

    // .env and .env.production were never read
    assert.equal(manifest.variables.some((v) => v.name === 'PROD_ONLY_VAR'), false);
    assert.equal(serialized.includes(secretVal), false);
    assert.equal(example.includes(secretVal), false);

    // Literal AWS key detected, but raw value NEVER appears in manifest or example
    assert.equal(manifest.literal_secrets.length, 1);
    assert.equal(manifest.literal_secrets[0].kind, 'aws_access_key');
    assert.ok(manifest.literal_secrets[0].hash.startsWith('sha256:'));
    assert.equal(serialized.includes(fakeAwsKey), false);
    assert.equal(example.includes(fakeAwsKey), false);

    // Check command never leaks environment values
    const checkRes = checkEnvironment(manifest, {
      env: { SECRET_TOKEN: '', OTHER: secretVal },
    });
    const report = formatCheckReport(checkRes);
    assert.equal(checkRes.ok, false);
    assert.equal(checkRes.exitCode, 1);
    assert.ok(report.includes('SECRET_TOKEN'));
    assert.equal(report.includes(secretVal), false);
    assert.equal(JSON.stringify(checkRes).includes(secretVal), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Determinism: repeated scans produce byte-identical manifest and .env.example', () => {
  const dir = makeTempDir();
  try {
    writeFiles(dir, {
      'src/b.ts': 'export const b = process.env.STRIPE_SECRET;\nexport const a = process.env.STRIPE_WEBHOOK_URL;\n',
      'src/a.py': 'import os\ndb = os.environ["DATABASE_URL"]\nport = os.getenv("DATABASE_PORT", "5432")\n',
    });

    const m1 = formatManifest(scanProject(dir, { scannedLabel: './fixture' }));
    const m2 = formatManifest(scanProject(dir, { scannedLabel: './fixture' }));
    assert.equal(m1, m2);

    const e1 = formatEnvExample(scanProject(dir, { scannedLabel: './fixture' }));
    const e2 = formatEnvExample(scanProject(dir, { scannedLabel: './fixture' }));
    assert.equal(e1, e2);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Emit generates valid contracts for all 9 supported targets', () => {
  const dir = makeTempDir();
  try {
    writeFiles(dir, {
      'src/app.ts': [
        'const db = new URL(process.env.DATABASE_URL);',
        'const port = parseInt(process.env.PORT ?? "3000", 10);',
        'const debug = process.env.DEBUG === "true";',
        'const apiKey = process.env.API_KEY;',
      ].join('\n'),
    });
    const manifest = scanProject(dir);

    for (const target of SUPPORTED_EMIT_TARGETS) {
      const code = emitCode(manifest, target);
      assert.ok(code.length > 40, `Expected non-empty code for target ${target}`);
      assert.ok(code.includes('DATABASE_URL'), `Expected DATABASE_URL in ${target} output`);
      if (target === 'json-schema') {
        const parsed = JSON.parse(code);
        assert.ok(parsed.required.includes('DATABASE_URL'));
        assert.ok(parsed.required.includes('API_KEY'));
        assert.equal(parsed.required.includes('PORT'), false);
      }
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Diff classifies added, removed, became_required, became_optional, and type_changed', () => {
  const dirA = makeTempDir('envy-diff-a-');
  const dirB = makeTempDir('envy-diff-b-');
  try {
    writeFiles(dirA, {
      'src/a.ts': [
        'const a = process.env.REMOVED_VAR;',
        'const b = process.env.BECAME_REQ || "dev";',
        'const c = process.env.BECAME_OPT;',
        'const d = process.env.CHANGED_TYPE;',
      ].join('\n'),
    });
    writeFiles(dirB, {
      'src/a.ts': [
        'const x = process.env.ADDED_REQ;',
        'const b = process.env.BECAME_REQ;',
        'const c = process.env.BECAME_OPT ?? "fallback";',
        'const d = parseInt(process.env.CHANGED_TYPE, 10);',
      ].join('\n'),
    });

    const diff = diffManifests(scanProject(dirA), scanProject(dirB));
    assert.equal(diff.has_changes, true);
    assert.equal(diff.has_breaking_changes, true);
    assert.equal(diff.added.length, 1);
    assert.equal(diff.added[0].name, 'ADDED_REQ');
    assert.equal(diff.removed.length, 1);
    assert.equal(diff.removed[0].name, 'REMOVED_VAR');
    assert.equal(diff.became_required.length, 1);
    assert.equal(diff.became_required[0].name, 'BECAME_REQ');
    assert.equal(diff.became_optional.length, 1);
    assert.equal(diff.became_optional[0].name, 'BECAME_OPT');
    assert.equal(diff.type_changed.length, 1);
    assert.equal(diff.type_changed[0].from, 'string');
    assert.equal(diff.type_changed[0].to, 'number');

    const text = formatDiffReport(diff);
    assert.ok(text.includes('+ADDED_REQ'));
    assert.ok(text.includes('-REMOVED_VAR'));
    assert.ok(text.includes('!BECAME_REQ became required'));
  } finally {
    fs.rmSync(dirA, { recursive: true, force: true });
    fs.rmSync(dirB, { recursive: true, force: true });
  }
});

test('CLI end-to-end: scan, overwrite protection, check, emit, init, and languages', async () => {
  const dir = makeTempDir('envy-cli-');
  try {
    writeFiles(dir, {
      'src/index.ts': 'export const key = process.env.MY_API_KEY;\nexport const host = process.env.HOST ?? "localhost";\n',
    });

    const logs = [];
    const errs = [];
    const io = {
      stdout: (s) => logs.push(s),
      stderr: (s) => errs.push(s),
      env: { MY_API_KEY: 'set-value' },
    };

    // 1. scan creates files
    let code = await runCli(['scan', dir], io);
    assert.equal(code, 0);
    assert.ok(fs.existsSync(path.join(dir, '.env.example')));
    assert.ok(fs.existsSync(path.join(dir, 'envy.manifest.json')));

    // 2. scan refuses overwrite without --force
    code = await runCli(['scan', dir], io);
    assert.equal(code, 2);

    // 3. scan succeeds with --force
    code = await runCli(['scan', dir, '--force'], io);
    assert.equal(code, 0);

    // 4. check passes when MY_API_KEY is present
    code = await runCli(['check', dir], io);
    assert.equal(code, 0);

    // 5. check fails with exit 1 when MY_API_KEY is missing
    code = await runCli(['check', dir], { ...io, env: {} });
    assert.equal(code, 1);

    // 6. check passes with --lenient
    code = await runCli(['check', dir, '--lenient'], { ...io, env: {} });
    assert.equal(code, 0);

    // 7. emit --zod writes file
    const schemaPath = path.join(dir, 'src/env.schema.ts');
    code = await runCli(['emit', dir, '--zod', '--out', schemaPath], io);
    assert.equal(code, 0);
    assert.ok(fs.readFileSync(schemaPath, 'utf8').includes('MY_API_KEY'));

    // 8. init writes envy.toml and refuses overwrite without --force
    const initRes = initProject(dir);
    assert.ok(fs.existsSync(initRes.configPath));
    assert.throws(() => initProject(dir), /Refusing to overwrite/);

    // 9. languages reports >= 100 supported languages/environments
    assert.ok(listLanguages().length >= 100);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Watch mode detects file edits with debounce and closes cleanly', async () => {
  const dir = makeTempDir('envy-watch-');
  try {
    writeFiles(dir, {
      'src/app.ts': 'export const a = process.env.VAR_ONE;\n',
    });

    let detectedChange = null;
    const controller = watchProject(dir, {
      debounceMs: 50,
      onChange(ev) {
        detectedChange = ev;
      },
    });

    await new Promise((r) => setTimeout(r, 80));
    fs.writeFileSync(path.join(dir, 'src/app.ts'), 'export const a = process.env.VAR_ONE;\nexport const b = process.env.VAR_TWO;\n', 'utf8');

    const deadline = Date.now() + 2000;
    while (!detectedChange && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 40));
    }

    controller.close();
    assert.ok(detectedChange, 'Expected watchProject to detect file change');
    assert.equal(detectedChange.diff.added.some((v) => v.name === 'VAR_TWO'), true);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Custom language plugin API works via registerLanguage()', () => {
  registerLanguage({
    id: 'custom-dsl',
    name: 'Custom DSL',
    category: 'custom',
    extensions: ['.cdsl'],
    scan({ content, file, language }) {
      const m = content.match(/READ_ENV\("([A-Z_]+)"\)/);
      return {
        reads: m ? [{ name: m[1], file, line: 1, language, pattern: 'custom_dsl', required: true, reason: 'unconditional_use', typeHint: 'string' }] : [],
        dynamicReads: [],
      };
    },
  });

  const dir = makeTempDir('envy-plugin-');
  try {
    writeFiles(dir, { 'main.cdsl': 'READ_ENV("CUSTOM_TOKEN")' });
    const manifest = scanProject(dir);
    assert.equal(manifest.variables.length, 1);
    assert.equal(manifest.variables[0].name, 'CUSTOM_TOKEN');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
