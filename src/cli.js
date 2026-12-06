import fs from 'node:fs';
import path from 'node:path';
import { checkEnvironment, formatCheckReport } from './check.js';
import { diffManifests, formatDiffReport, resolveManifestInput } from './diff.js';
import { emitCode, SUPPORTED_EMIT_TARGETS } from './emit/codegen.js';
import { formatEnvExample } from './emit/example.js';
import { initProject } from './init.js';
import { listLanguages } from './languages/registry.js';
import { ENVY_VERSION, formatManifest, scanProject } from './scan.js';
import { watchProject } from './watch.js';

const HELP_TEXT = `envy v${ENVY_VERSION} — Undocumented Config Detective

Usage:
  envy scan [dir] [options]        Scan a project and write .env.example + envy.manifest.json
  envy check [dir] [options]       Preflight check required env var names (never prints values)
  envy emit [dir] [options]        Emit typed config code (--zod, --pydantic, --go, --csharp, --rust, --ts, --java, --json-schema)
  envy diff <base> [head] [opts]   Compare two manifests, directories, or git refs (e.g. main..HEAD)
  envy watch [dir] [options]       Watch project files and report live config drift
  envy init [dir] [options]        Create an envy.toml tailored to detected languages
  envy languages [options]         List all supported coding languages and environments

Common options:
  --json                           Emit machine-readable JSON output
  --force                          Allow overwriting existing output files
  --lang <id1,id2>                 Restrict scan to specific language/environment IDs
  --include <glob>                 Include only matching paths (repeatable)
  --exclude <glob>                 Exclude matching paths (repeatable)
  --lenient                        Treat conflicts as optional / warn instead of failing check
  --no-secrets                     Skip hardcoded literal secret scanning
  -h, --help                       Show help
  -v, --version                    Show version
`;

/**
 * Simple, zero-dependency argv parser.
 * @param {string[]} argv
 */
export function parseArgs(argv) {
  const positionals = [];
  const flags = {};
  const multi = { include: [], exclude: [], lang: [] };

  let i = 0;
  while (i < argv.length) {
    const arg = argv[i];
    if (arg === '--') {
      positionals.push(...argv.slice(i + 1));
      break;
    }
    if (arg.startsWith('--')) {
      const eq = arg.indexOf('=');
      if (eq !== -1) {
        const key = arg.slice(2, eq);
        const val = arg.slice(eq + 1);
        assignFlag(key, val, flags, multi);
      } else {
        const key = arg.slice(2);
        const next = argv[i + 1];
        const valueFlags = new Set([
          'out', 'out-example', 'out-manifest', 'manifest', 'env-file',
          'target', 'lang', 'include', 'exclude', 'category', 'debounce', 'config',
        ]);
        if (valueFlags.has(key) && next !== undefined && !next.startsWith('-')) {
          assignFlag(key, next, flags, multi);
          i++;
        } else {
          flags[key] = true;
        }
      }
    } else if (arg.startsWith('-') && arg.length > 1) {
      for (const ch of arg.slice(1)) {
        if (ch === 'h') flags.help = true;
        else if (ch === 'v') flags.version = true;
        else if (ch === 'f') flags.force = true;
        else flags[ch] = true;
      }
    } else {
      positionals.push(arg);
    }
    i++;
  }

  return { positionals, flags, multi };
}

function assignFlag(key, val, flags, multi) {
  if (key === 'include' || key === 'exclude') {
    multi[key].push(val);
  } else if (key === 'lang') {
    multi.lang.push(...val.split(',').map((s) => s.trim()).filter(Boolean));
  } else {
    flags[key] = val;
  }
}

function safeWriteFile(filePath, content, force) {
  const resolved = path.resolve(filePath);
  if (fs.existsSync(resolved) && !force) {
    throw new Error(`Refusing to overwrite existing file "${filePath}" without --force`);
  }
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  fs.writeFileSync(resolved, content, 'utf8');
}

/**
 * Run the envy CLI programmatically or from bin/envy.js.
 * @param {string[]} argv
 * @param {{ stdout?: (s: string) => void, stderr?: (s: string) => void, env?: Record<string, string | undefined> }} [io]
 * @returns {Promise<number>} exit code
 */
export async function runCli(argv, io = {}) {
  const out = io.stdout || ((s) => process.stdout.write(s + '\n'));
  const err = io.stderr || ((s) => process.stderr.write(s + '\n'));

  const { positionals, flags, multi } = parseArgs(argv);

  if (flags.version) {
    out(`envy ${ENVY_VERSION}`);
    return 0;
  }

  if (flags.help || positionals.length === 0) {
    out(HELP_TEXT.trimEnd());
    return 0;
  }

  const command = positionals[0];

  try {
    if (command === 'languages') {
      const langs = listLanguages({ category: typeof flags.category === 'string' ? flags.category : undefined });
      if (flags.json) {
        out(JSON.stringify(langs, null, 2));
        return 0;
      }
      out(`Supported coding languages & environments (${langs.length}):`);
      for (const l of langs) {
        const patterns = [...l.extensions, ...l.filenames].join(', ') || 'path/content';
        out(`  ${l.id.padEnd(22)} ${l.category.padEnd(14)} ${l.name} (${patterns})`);
      }
      return 0;
    }

    if (command === 'scan') {
      const targetDir = positionals[1] || '.';
      const manifest = scanProject(targetDir, {
        languages: multi.lang,
        include: multi.include,
        exclude: multi.exclude,
        requiredMode: flags.lenient ? 'lenient' : 'strict',
        scanSecrets: !flags['no-secrets'],
        configPath: typeof flags.config === 'string' ? flags.config : undefined,
      });

      const manifestJson = formatManifest(manifest);
      const envExample = formatEnvExample(manifest);

      if (flags.stdout || flags['dry-run']) {
        if (flags.json) {
          out(manifestJson.trimEnd());
        } else {
          out(envExample.trimEnd());
        }
      } else {
        const outManifest = typeof flags['out-manifest'] === 'string'
          ? flags['out-manifest']
          : path.join(targetDir, 'envy.manifest.json');
        const outExample = typeof flags['out-example'] === 'string'
          ? flags['out-example']
          : path.join(targetDir, '.env.example');

        safeWriteFile(outManifest, manifestJson, Boolean(flags.force));
        safeWriteFile(outExample, envExample, Boolean(flags.force));

        if (flags.json) {
          out(manifestJson.trimEnd());
        } else {
          out(`Scanned ${manifest.stats.files_scanned} file(s) across ${manifest.languages_detected.length} language(s)/environment(s).`);
          out(`  -> ${outExample} (${manifest.stats.variables_total} vars: ${manifest.stats.variables_required} required, ${manifest.stats.variables_optional} optional)`);
          out(`  -> ${outManifest}`);
          if (manifest.stats.dynamic_reads > 0) {
            out(`  -> ${manifest.stats.dynamic_reads} dynamic read(s) reported (not guessed)`);
          }
          if (manifest.stats.literal_secrets > 0) {
            out(`  -> WARNING: ${manifest.stats.literal_secrets} literal secret(s) detected (hashed in manifest)`);
          }
        }
      }

      if (flags['fail-on-secrets'] && manifest.stats.literal_secrets > 0) return 1;
      if (flags['fail-on-dynamic'] && manifest.stats.dynamic_reads > 0) return 1;
      return 0;
    }

    if (command === 'check') {
      const targetDir = positionals[1] || '.';
      let manifest;
      if (typeof flags.manifest === 'string') {
        manifest = JSON.parse(fs.readFileSync(flags.manifest, 'utf8'));
      } else {
        manifest = scanProject(targetDir, {
          languages: multi.lang,
          include: multi.include,
          exclude: multi.exclude,
          requiredMode: flags.lenient ? 'lenient' : 'strict',
          scanSecrets: false,
          configPath: typeof flags.config === 'string' ? flags.config : undefined,
        });
      }

      const result = checkEnvironment(manifest, {
        env: io.env,
        envFile: typeof flags['env-file'] === 'string' ? flags['env-file'] : undefined,
        lenient: Boolean(flags.lenient),
        failOnDynamic: Boolean(flags['fail-on-dynamic']),
      });

      if (flags.json) {
        out(JSON.stringify(result, null, 2));
      } else {
        out(formatCheckReport(result));
      }
      return result.exitCode;
    }

    if (command === 'emit') {
      const targetDir = positionals[1] || '.';
      const target = resolveEmitTarget(flags);

      const manifest = typeof flags.manifest === 'string'
        ? JSON.parse(fs.readFileSync(flags.manifest, 'utf8'))
        : scanProject(targetDir, {
            languages: multi.lang,
            include: multi.include,
            exclude: multi.exclude,
            requiredMode: flags.lenient ? 'lenient' : 'strict',
            scanSecrets: false,
            configPath: typeof flags.config === 'string' ? flags.config : undefined,
          });

      const code = emitCode(manifest, target);

      if (typeof flags.out === 'string') {
        safeWriteFile(flags.out, code, Boolean(flags.force));
        out(`Emitted ${target} config contract -> ${flags.out}`);
      } else {
        out(code.trimEnd());
      }
      return 0;
    }

    if (command === 'diff') {
      const arg1 = positionals[1];
      const arg2 = positionals[2];
      if (!arg1) {
        err('Usage: envy diff <base> <head>  OR  envy diff <ref1>..<ref2>');
        return 2;
      }

      let baseInput = arg1;
      let headInput = arg2;
      if (!headInput && arg1.includes('..')) {
        const parts = arg1.split('..');
        baseInput = parts[0];
        headInput = parts[1] || 'HEAD';
      }
      if (!headInput) {
        err('Usage: envy diff <base> <head>  OR  envy diff <ref1>..<ref2>');
        return 2;
      }

      const baseManifest = resolveManifestInput(baseInput);
      const headManifest = resolveManifestInput(headInput);
      const diff = diffManifests(baseManifest, headManifest);

      if (flags.json) {
        out(JSON.stringify(diff, null, 2));
      } else {
        out(formatDiffReport(diff));
      }

      if ((flags['fail-on-drift'] || flags['exit-code']) && diff.has_changes) return 1;
      if (flags['fail-on-breaking'] && diff.has_breaking_changes) return 1;
      return 0;
    }

    if (command === 'init') {
      const targetDir = positionals[1] || '.';
      const res = initProject(targetDir, { force: Boolean(flags.force) });
      if (flags.json) {
        out(JSON.stringify(res, null, 2));
      } else {
        out(`Initialized ${res.configPath} (${res.languagesDetected.length} language(s) detected, ${res.variablesFound} var(s), emit target: ${res.emitTarget}).`);
      }
      return 0;
    }

    if (command === 'watch') {
      const targetDir = positionals[1] || '.';
      const debounceMs = typeof flags.debounce === 'string' ? Number.parseInt(flags.debounce, 10) : 150;
      const controller = watchProject(targetDir, {
        debounceMs: Number.isFinite(debounceMs) ? debounceMs : 150,
        scanOptions: {
          languages: multi.lang,
          include: multi.include,
          exclude: multi.exclude,
        },
        onInitial(manifest) {
          out(`Watching ${targetDir} (${manifest.stats.variables_total} vars across ${manifest.stats.files_scanned} files). Press Ctrl+C to stop.`);
        },
        onChange({ diff, triggerFile }) {
          if (diff.has_changes) {
            out(`[change: ${triggerFile}]`);
            out(formatDiffReport(diff));
          }
        },
        onError(e) {
          err(`Watch error: ${e.message}`);
        },
      });

      await new Promise((resolve) => {
        const stop = () => {
          controller.close();
          resolve();
        };
        process.once('SIGINT', stop);
        process.once('SIGTERM', stop);
      });
      return 0;
    }

    err(`Unknown command: "${command}". Run "envy --help" for usage.`);
    return 2;
  } catch (e) {
    err(`Error: ${e.message}`);
    return 2;
  }
}

function resolveEmitTarget(flags) {
  if (typeof flags.target === 'string') return flags.target;
  for (const t of SUPPORTED_EMIT_TARGETS) {
    if (flags[t]) return t;
  }
  if (flags.ts) return 'typescript';
  if (flags.cs || flags.dotnet) return 'csharp';
  if (flags.rs) return 'rust';
  if (flags.example) return 'dotenv';
  return 'zod';
}
